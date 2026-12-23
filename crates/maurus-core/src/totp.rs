//! TOTP codes (RFC 6238).
//!
//! The `otpauth://` parameters are parsed here rather than by `totp-rs`, which
//! refuses 80-bit secrets and has no way to check what it parsed. Every buffer
//! allocated here that holds the secret is sized once and wiped on drop. What
//! the HMAC leaves on the stack is listed in `SECURITY.md`.

use std::fmt::Write;

use totp_rs::{Algorithm, Builder, Secret};
use zeroize::Zeroizing;

use crate::CoreError;

/// The only error: it must not say what was wrong with a secret.
const INVALID: CoreError = CoreError::InvalidInput("invalid TOTP secret");

const URI_SCHEME: &str = "otpauth:";
const URI_PREFIX: &str = "otpauth://totp/";

/// Secret sizes in bytes. Many sites still issue 80-bit secrets.
const MIN_SECRET: usize = 10;
const MAX_SECRET: usize = 128;
const MAX_DIGITS: u64 = 8;

struct Params {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u8,
    period: u64,
}

/// Returns the code at `now_unix` and the seconds until it changes, which is
/// from 1 to the period.
///
/// `secret` is an `otpauth://totp/` URI or a base32 secret. In base32, case,
/// spaces and trailing `=` padding are ignored.
///
/// # Errors
///
/// [`CoreError::InvalidInput`] for every input that is not accepted. The error
/// never holds any of the input.
pub fn totp_now(secret: &str, now_unix: u64) -> Result<(Zeroizing<String>, u64), CoreError> {
    let is_uri = secret
        .as_bytes()
        .get(..URI_SCHEME.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(URI_SCHEME.as_bytes()));
    let params = if is_uri {
        parse_uri(secret)?
    } else {
        Params {
            secret: decode_secret(secret.as_bytes())?,
            algorithm: Algorithm::SHA1,
            digits: 6,
            period: 30,
        }
    };

    // The compliance check is skipped for the sake of 80-bit secrets. All that
    // it would otherwise catch is checked while parsing.
    let totp = Builder::new()
        .with_algorithm(params.algorithm)
        .with_digits(params.digits)
        .with_step_duration(params.period)
        .with_secret(Secret::from(params.secret.as_slice()))
        .build_noncompliant();

    let mut code = Zeroizing::new(String::with_capacity(MAX_DIGITS as usize));
    write!(code, "{}", totp.generate(now_unix)).map_err(|_| INVALID)?;
    Ok((code, params.period - now_unix % params.period))
}

fn parse_uri(uri: &str) -> Result<Params, CoreError> {
    let rest = uri
        .as_bytes()
        .get(..URI_PREFIX.len())
        .filter(|head| head.eq_ignore_ascii_case(URI_PREFIX.as_bytes()))
        .map(|_| &uri[URI_PREFIX.len()..])
        .ok_or(INVALID)?;
    let (_label, query) = rest.split_once('?').ok_or(INVALID)?;

    let (mut secret, mut algorithm, mut digits, mut period, mut issuer) =
        (None, None, None, None, None);
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let mut name = percent_decode(name)?;
        // `Digits=8` must not be ignored in favour of the default.
        name.make_ascii_lowercase();
        let value = percent_decode(value)?;
        let slot = match name.as_slice() {
            b"secret" => &mut secret,
            b"algorithm" => &mut algorithm,
            b"digits" => &mut digits,
            b"period" => &mut period,
            b"issuer" => &mut issuer,
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(INVALID);
        }
    }

    Ok(Params {
        secret: decode_secret(&secret.ok_or(INVALID)?)?,
        algorithm: match algorithm {
            None => Algorithm::SHA1,
            Some(name) if name.eq_ignore_ascii_case(b"SHA1") => Algorithm::SHA1,
            Some(name) if name.eq_ignore_ascii_case(b"SHA256") => Algorithm::SHA256,
            Some(name) if name.eq_ignore_ascii_case(b"SHA512") => Algorithm::SHA512,
            Some(_) => return Err(INVALID),
        },
        digits: match digits {
            None => 6,
            Some(text) => parse_number(&text, 6, MAX_DIGITS)? as u8,
        },
        period: match period {
            None => 30,
            // Zero would divide by zero in `totp-rs`.
            Some(text) => parse_number(&text, 1, 300)?,
        },
    })
}

/// Decodes `%XX` escapes. The output is never longer than the input.
fn percent_decode(text: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut decoded = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let mut hex = || {
                let digit = char::from(bytes.next()?).to_digit(16)?;
                u8::try_from(digit).ok()
            };
            let (high, low) = (hex().ok_or(INVALID)?, hex().ok_or(INVALID)?);
            high << 4 | low
        } else {
            byte
        });
    }
    Ok(decoded)
}

/// Parses decimal digits only (no sign) into a number from `min` to `max`.
fn parse_number(text: &[u8], min: u64, max: u64) -> Result<u64, CoreError> {
    std::str::from_utf8(text)
        .ok()
        .filter(|text| text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .filter(|number| (min..=max).contains(number))
        .ok_or(INVALID)
}

/// Decodes base32 (RFC 4648) into 10 to 128 bytes. Bits left over after the
/// last whole byte are dropped.
///
/// Written here because the `base32` crate may leave unwiped copies behind.
fn decode_secret(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut secret = Zeroizing::new(Vec::with_capacity(MAX_SECRET));
    let (mut buffer, mut bits) = (Zeroizing::new(0u16), 0u32);
    let mut padded = false;
    for &byte in text {
        let value = match byte {
            b' ' => continue,
            b'=' => {
                padded = true;
                continue;
            }
            // Padding belongs at the end.
            _ if padded => return Err(INVALID),
            b'a'..=b'z' => byte - b'a',
            b'A'..=b'Z' => byte - b'A',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(INVALID),
        };
        // At most 7 bits are waiting, so 12 are held after the shift. Those
        // already written out fall off the top.
        *buffer = *buffer << 5 | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if secret.len() == MAX_SECRET {
                return Err(INVALID);
            }
            secret.push((*buffer >> bits) as u8);
        }
    }
    if secret.len() < MIN_SECRET {
        return Err(INVALID);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    // "1234567890" repeated to 9, 10, 20, 32, 64, 128 and 129 bytes. The
    // expected codes were computed independently of this crate.
    const B32_20: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn b32_of_128_and_129() -> (String, String) {
        let head = B32_20.repeat(6);
        (
            format!("{head}GEZDGNBVGY3TQ==="),
            format!("{head}GEZDGNBVGY3TQOI="),
        )
    }

    fn code(input: &str, now: u64) -> (String, u64) {
        let (code, left) = totp_now(input, now).unwrap();
        (code.to_string(), left)
    }

    fn uri(params: &str) -> String {
        format!("otpauth://totp/Example:alice?{params}")
    }

    fn assert_refused(input: &str) {
        let error = totp_now(input, 59).expect_err(input);
        assert_eq!(
            error,
            CoreError::InvalidInput("invalid TOTP secret"),
            "{input}"
        );
    }

    #[test]
    fn totp_rfc6238_vector() {
        let input = uri(&format!("secret={B32_20}&digits=8"));
        assert_eq!(code(&input, 59), ("94287082".into(), 1));
        let sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let input = uri(&format!("secret={sha256}&digits=8&algorithm=SHA256"));
        assert_eq!(code(&input, 59).0, "46119246");
        let sha512 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
                      GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
        let input = uri(&format!("secret={sha512}&digits=8&algorithm=sha512"));
        assert_eq!(code(&input, 59).0, "90693936");
    }

    #[test]
    fn totp_seven_digits() {
        let input = uri(&format!("secret={B32_20}&digits=7"));
        assert_eq!(code(&input, 59).0, "4287082");
    }

    #[test]
    fn totp_accepts_base32() {
        for input in [
            B32_20,
            "gezdgnbvgy3tqojqgezdgnbvgy3tqojq",
            "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
            " GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ==== ",
        ] {
            assert_eq!(code(input, 59), ("287082".into(), 1), "{input}");
        }
    }

    #[test]
    fn totp_accepts_80_bit_secret() {
        assert_eq!(code("GEZDGNBVGY3TQOJQ", 59).0, "263420");
        assert_eq!(code(&uri("secret=GEZDGNBVGY3TQOJQ"), 59).0, "263420");
    }

    #[test]
    fn totp_secret_length_limits() {
        let (b32_128, b32_129) = b32_of_128_and_129();
        assert_eq!(code(&b32_128, 59).0, "459718");
        assert_refused(&b32_129);
        assert_refused("GEZDGNBVGY3TQOI=");
        assert_refused(&"A".repeat(100_000));
    }

    #[test]
    fn totp_seconds_remaining() {
        assert_eq!(code(B32_20, 0).1, 30);
        assert_eq!(code(B32_20, 29).1, 1);
        assert_eq!(code(B32_20, 30).1, 30);
        assert_eq!(code(B32_20, u64::MAX), ("277486".into(), 15));
        let one = uri(&format!("secret={B32_20}&period=1"));
        assert_eq!(code(&one, u64::MAX).1, 1);
        let longest = uri(&format!("secret={B32_20}&period=300"));
        assert_eq!(code(&longest, 0).1, 300);
        let minute = uri(&format!("secret={B32_20}&period=60&digits=8"));
        assert_eq!(code(&minute, 59), ("84755224".into(), 1));
    }

    #[test]
    fn totp_parses_uri_parameters() {
        for input in [
            uri(&format!(
                "issuer=Ex%20ample&secret={B32_20}&image=a&image=b"
            )),
            uri("%73ecret=gezd%20gnbv%20gy3t%20qojq%47EZDGNBVGY3TQOJQ%3D%3D&"),
            format!("OTPAUTH://TOTP/x?secret={B32_20}&algorithm=Sha1&digits=6&period=30"),
        ] {
            assert_eq!(code(&input, 59), ("287082".into(), 1), "{input}");
        }
    }

    #[test]
    fn totp_parameter_names_ignore_case() {
        let input = uri(&format!("SECRET={B32_20}&Digits=8&Period=60"));
        assert_eq!(code(&input, 59), ("84755224".into(), 1));
        let sha256 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let input = uri(&format!("Secret={sha256}&%44igits=8&ALGORITHM=SHA256"));
        assert_eq!(code(&input, 59).0, "46119246");
        for params in [
            "Secret=GEZDGNBVGY3TQOJQ",
            "digits=6&Digits=6",
            "period=30&PERIOD=30",
            "algorithm=SHA1&Algorithm=SHA1",
            "issuer=a&Issuer=b",
        ] {
            assert_refused(&uri(&format!("secret={B32_20}&{params}")));
        }
    }

    #[test]
    fn totp_rejects_zero_period() {
        assert_refused(&uri(&format!("secret={B32_20}&period=0")));
    }

    #[test]
    fn totp_rejects_bad_parameters() {
        for params in [
            "period=301",
            "period=18446744073709551616",
            "period=+30",
            "period=-1",
            "period=",
            "period",
            "digits=5",
            "digits=9",
            "digits=262",
            "digits=%2B6",
            "algorithm=MD5",
            "algorithm=STEAM",
            "algorithm=",
            "secret=GEZDGNBVGY3TQOJQ",
            "%73ecret=GEZDGNBVGY3TQOJQ",
            "digits=6&digits=6",
            "period=30&period=30",
            "algorithm=SHA1&algorithm=SHA1",
            "issuer=a&issuer=b",
            "issuer=%",
            "issuer=%2",
            "issuer=%zz",
            "issuer=%+1",
        ] {
            assert_refused(&uri(&format!("secret={B32_20}&{params}")));
        }
    }

    #[test]
    fn totp_rejects_other_uris() {
        for input in [
            format!("otpauth://hotp/x?secret={B32_20}&counter=1"),
            format!("otpauth://totpx/x?secret={B32_20}"),
            format!("otpauth://totp?secret={B32_20}"),
            format!("otpauth:totp/x?secret={B32_20}"),
            format!("https://totp/x?secret={B32_20}"),
            "otpauth://totp/x".into(),
            "otpauth://totp/x?".into(),
            "otpauth://totp/x?issuer=a".into(),
            "otpauth://totp/x?secret=".into(),
            "otpauth://totp/x?secret=%C3%A9".into(),
            "otpauth://totp/x?secret=%FF".into(),
            "otpauth://".into(),
        ] {
            assert_refused(&input);
        }
    }

    #[test]
    fn totp_rejects_garbage() {
        for input in [
            "",
            " ",
            "====",
            "not a secret!",
            "GEZDGNBVGY3TQOJ1",
            "GEZDGNBV=GY3TQOJQ",
            "GEZDGNBVGY3TQOJQ\n",
            "otpauth\u{e9}\u{e9}",
            "éééééééé",
        ] {
            assert_refused(input);
        }
        let input = "hunter2-do-not-echo";
        let error = totp_now(input, 0).unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
        assert!(!format!("{error:?}").contains("hunter2"));
    }
}
