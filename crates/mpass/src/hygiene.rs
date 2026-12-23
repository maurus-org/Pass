//! Protection of the process itself (spec §7.7).

use rustix::fs::Mode;
use rustix::mm::{MlockAllFlags, mlockall};
use rustix::process::{
    DumpableBehavior, Resource, Rlimit, getrlimit, set_dumpable_behavior, setrlimit, umask,
};

use crate::error::CliError;

const MEMLOCK_WARNING: &str = "memory locking is unavailable; secrets may reach swap";

/// Protects the process. Call it before anything else: before any secret
/// exists, any file is created or any thread started.
///
/// In this order:
/// 1. The umask becomes 0o077. This cannot fail.
/// 2. The process becomes non-dumpable: no core dumps, and no reading of its
///    memory by other processes of the same user. Failure is fatal.
/// 3. The core size limit becomes 0, soft and hard. Failure is fatal. On its
///    own this would not be enough: Linux ignores it when core dumps are piped
///    to a program, as most distributions do.
/// 4. All memory, present and future, is locked against swapping, if there is
///    no limit on that. Otherwise nothing is locked and a warning is returned.
///
/// # Errors
/// [`CliError::Harden`] if step 2 or 3 fails.
pub fn harden_process() -> Result<Vec<&'static str>, CliError> {
    umask(Mode::from_raw_mode(0o077));
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|_| CliError::Harden("cannot turn off memory access by other processes"))?;
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).map_err(|_| CliError::Harden("cannot turn off core dumps"))?;

    let mut warnings = Vec::new();
    let hard = getrlimit(Resource::Memlock).maximum;
    let raised = Rlimit {
        current: hard,
        maximum: hard,
    };
    if setrlimit(Resource::Memlock, raised).is_err() || !lock_memory(hard) {
        warnings.push(MEMLOCK_WARNING);
    }
    Ok(warnings)
}

/// Locks all memory, present and future, if `limit` is unlimited. Returns
/// whether it is locked.
///
/// With a finite limit nothing may be locked. Locking future memory would make
/// the 256 MiB allocation of Argon2id fail, so that no vault could be
/// unlocked; locking only the present memory can crash the process when its
/// stack grows past the limit.
fn lock_memory(limit: Option<u64>) -> bool {
    limit.is_none() && mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE).is_ok()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use maurus_core::{CoreError, DataDir, KdfParams, SecretString, Session};
    use rustix::fs::Mode;
    use rustix::process::{
        DumpableBehavior, Resource, Rlimit, dumpable_behavior, geteuid, getrlimit, setrlimit, umask,
    };

    use super::*;
    use crate::test_child;

    const MIB: u64 = 1 << 20;

    /// The locked memory of this process, in KiB.
    fn locked_kib() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmLck:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    /// Creates and unlocks a vault with the normal, 256 MiB parameters.
    fn unlock_default_vault() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir {
            root: tmp.path().join("data"),
        };
        let password = SecretString::from("correct horse battery staple");
        drop(Session::init(&dir, &password, KdfParams::DEFAULT).unwrap());
        Session::unlock(&dir, &password).unwrap();
        // Still told apart from a wrong password.
        assert_eq!(
            Session::unlock(&dir, &SecretString::from("wrong")).err(),
            Some(CoreError::Crypto)
        );
    }

    #[test]
    fn harden_makes_process_non_dumpable() {
        if test_child::is_child() {
            harden_process().unwrap();
            assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable));
            return;
        }
        test_child::run("hygiene::tests::harden_makes_process_non_dumpable");
    }

    #[test]
    fn core_limit_zero() {
        if test_child::is_child() {
            harden_process().unwrap();
            // The hard limit too, so nothing can raise it again.
            let zero = Rlimit {
                current: Some(0),
                maximum: Some(0),
            };
            assert_eq!(getrlimit(Resource::Core), zero);
            return;
        }
        test_child::run("hygiene::tests::core_limit_zero");
    }

    #[test]
    fn umask_keeps_new_files_private() {
        if test_child::is_child() {
            umask(Mode::empty());
            harden_process().unwrap();
            assert_eq!(umask(Mode::empty()), Mode::from_raw_mode(0o077));
            return;
        }
        test_child::run("hygiene::tests::umask_keeps_new_files_private");
    }

    #[test]
    fn unlock_works_with_8_mib_memlock_limit() {
        if test_child::is_child() {
            // Root ignores the limit, so it would prove nothing.
            assert!(!geteuid().is_root());
            let hard = getrlimit(Resource::Memlock)
                .maximum
                .map_or(8 * MIB, |hard| hard.min(8 * MIB));
            let limit = Rlimit {
                current: Some(hard / 2),
                maximum: Some(hard),
            };
            setrlimit(Resource::Memlock, limit).unwrap();
            assert_eq!(harden_process(), Ok(vec![MEMLOCK_WARNING]));
            assert_eq!(locked_kib(), 0);
            unlock_default_vault();
            assert_eq!(locked_kib(), 0);
            return;
        }
        test_child::run_unprivileged("hygiene::tests::unlock_works_with_8_mib_memlock_limit");
    }

    /// Whether the kernel lets this process lock any amount of memory: with
    /// `CAP_IPC_LOCK`, or without a limit. The capability counts only in the
    /// first user namespace; root of another one shows it all the same.
    fn may_lock_everything() -> bool {
        const CAP_IPC_LOCK: u32 = 14;
        // The first user namespace always has this number (PROC_USER_INIT_INO).
        let namespace = fs::read_link("/proc/self/ns/user").unwrap();
        let first = namespace.as_os_str() == "user:[4026531837]";
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("CapEff:")).unwrap();
        let capabilities = line.split_whitespace().nth(1).unwrap();
        let capabilities = u64::from_str_radix(capabilities, 16).unwrap();
        (first && capabilities & (1 << CAP_IPC_LOCK) != 0)
            || getrlimit(Resource::Memlock).current.is_none()
    }

    /// Present and later memory is locked, and unlock works all the same.
    fn check_everything_is_locked() {
        let before = locked_kib();
        assert!(before > 0);
        let more = vec![1u8; 8 << 20];
        assert!(locked_kib() >= before + 8 * 1024);
        drop(more);
        unlock_default_vault();
    }

    #[test]
    fn unlimited_memlock_locks_everything() {
        if test_child::is_child() {
            let limit = Rlimit {
                current: Some(MIB),
                maximum: None,
            };
            if setrlimit(Resource::Memlock, limit).is_err() {
                test_child::not_run("may not set an unlimited memlock limit");
                return;
            }
            assert_eq!(harden_process(), Ok(vec![]));
            assert_eq!(getrlimit(Resource::Memlock).current, None);
            check_everything_is_locked();
            return;
        }
        test_child::run("hygiene::tests::unlimited_memlock_locks_everything");
    }

    /// The same without changing the limit, for root without the right to
    /// raise it: root may lock memory whatever the limit is.
    #[test]
    fn memory_is_locked_only_without_a_limit() {
        if test_child::is_child() {
            for limit in [0, 8 * MIB, 1 << 40] {
                assert!(!lock_memory(Some(limit)));
                assert_eq!(locked_kib(), 0);
            }
            if may_lock_everything() {
                assert!(lock_memory(None));
                check_everything_is_locked();
            } else {
                test_child::not_run("may not lock memory");
            }
            return;
        }
        test_child::run("hygiene::tests::memory_is_locked_only_without_a_limit");
    }
}
