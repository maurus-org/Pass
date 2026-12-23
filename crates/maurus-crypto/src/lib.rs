//! Cryptographic primitives and the key hierarchy of Maurus Pass. No I/O.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-util", not(debug_assertions)))]
compile_error!("test-util must never be enabled in a release build");

#[cfg(test)]
mod tests {
    #[test]
    fn workspace_builds() {
        // Passing means the workspace compiles and the test harness runs.
    }
}
