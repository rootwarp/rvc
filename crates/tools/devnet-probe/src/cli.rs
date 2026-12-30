//! What the command lines of the probe share.

use std::time::Duration;

/// The error for an argument the probe does not take: only a flag's key is named, never a
/// value, which may be a URL with a key in it.
#[must_use]
pub fn unknown_argument(arg: &str) -> String {
    let key = arg.split_once('=').map_or(arg, |(key, _)| key);
    let flag_like = key.len() <= 32
        && key.strip_prefix("--").is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if flag_like {
        format!("unknown argument {key} (a flag and its value are two arguments)")
    } else {
        "unknown argument (not shown: it may hold a URL)".into()
    }
}

/// The longest duration a flag takes: one day.
pub const MAX_SECONDS: u64 = 86_400;

/// The duration that `flag` gives in seconds, 1 to [`MAX_SECONDS`].
///
/// # Errors
///
/// `value` is not such a number.
pub fn seconds(flag: &str, value: &str) -> Result<Duration, String> {
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    match digits.then(|| value.parse::<u64>().ok()).flatten() {
        None => Err(format!("{flag}: not a number")),
        Some(0) => Err(format!("{flag} must be at least 1")),
        Some(s) if s > MAX_SECONDS => Err(format!("{flag} must be at most {MAX_SECONDS}")),
        Some(s) => Ok(Duration::from_secs(s)),
    }
}
