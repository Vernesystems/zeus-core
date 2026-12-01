//! File name sanitising and collision handling (01 section 12.3, 03 section 3.2).
//!
//! Every name that reaches the file system passes through [`sanitize_filename`]. The rules are
//! deliberately the *union* of what Windows, macOS and Linux forbid, so a file downloaded on one
//! system can be copied to another and the manifest paths stay portable:
//!
//! * path separators and `..` removed; control characters, NUL, bidirectional overrides and
//!   zero-width characters removed;
//! * `< > : " | ? *` replaced by `_`; trailing dots and spaces removed;
//! * Windows device names (`CON PRN AUX NUL COM1`-`COM9` `LPT1`-`LPT9`, with or without an
//!   extension) prefixed with `_`;
//! * alternate-data-stream syntax (`name:stream`) neutralised;
//! * a name that is only dots becomes `download`;
//! * Unicode NFC; length limited to 255 UTF-8 bytes (and 255 UTF-16 units) preserving the extension.

use zeus_types::limits::MAX_FILE_NAME_BYTES;

use crate::error::{FsError, FsResult};

/// Why a name was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SanitizeReason {
    /// A path separator or `..` was removed.
    PathSeparators,
    /// A control character, NUL, bidirectional override or zero-width character was removed.
    InvisibleCharacters,
    /// A character illegal on Windows was replaced.
    IllegalCharacters,
    /// Trailing dots or spaces were removed.
    TrailingDotsOrSpaces,
    /// A Windows device name was prefixed.
    ReservedDeviceName,
    /// Alternate data stream syntax was neutralised.
    StreamSyntax,
    /// The name consisted only of dots and became `download`.
    OnlyDots,
    /// The name was empty and a default was used.
    EmptyFallback,
    /// The name was normalised to Unicode NFC.
    Normalised,
    /// The name was shortened to the length limit.
    Truncated,
}

/// Options of [`sanitize_filename`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizeOptions {
    /// Longest result in UTF-8 bytes (default 255).
    pub max_bytes: usize,
    /// Name used when nothing usable remains.
    pub fallback: String,
}

impl Default for SanitizeOptions {
    fn default() -> Self {
        Self {
            max_bytes: MAX_FILE_NAME_BYTES,
            fallback: "download".to_owned(),
        }
    }
}

impl SanitizeOptions {
    /// Options for a download destination: at most [`crate::MAX_DOWNLOAD_NAME_BYTES`], so the
    /// `<name>.zpart` data file beside it still fits the 255-byte limit.
    #[must_use]
    pub fn download() -> Self {
        Self {
            max_bytes: crate::fs::MAX_DOWNLOAD_NAME_BYTES,
            ..Self::default()
        }
    }
}

/// A sanitised name and what changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedName {
    /// The safe name: one path component, never empty.
    pub name: String,
    /// The reasons the input was altered; empty when it was already safe.
    pub reasons: Vec<SanitizeReason>,
}

impl SanitizedName {
    /// True when the input was altered.
    #[must_use]
    pub fn changed(&self) -> bool {
        !self.reasons.is_empty()
    }
}

/// Makes `raw` (untrusted text from a header, a URL or a hint) a safe single path component.
///
/// Fails with [`FsError::InvalidName`] only when nothing usable remains after every rule and the
/// fallback is itself unusable.
pub fn sanitize_filename(raw: &str, options: &SanitizeOptions) -> FsResult<SanitizedName> {
    use unicode_normalization::UnicodeNormalization;
    let mut reasons = Vec::new();
    let normalized: String = raw.nfc().collect();
    if normalized != raw {
        reasons.push(SanitizeReason::Normalised);
    }
    let mut name = String::new();
    for c in normalized.chars() {
        if matches!(c, '/' | '\\') {
            reasons.push(SanitizeReason::PathSeparators);
        } else if c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            reasons.push(SanitizeReason::InvisibleCharacters);
        } else if "<>:\"|?*".contains(c) {
            name.push('_');
            reasons.push(if c == ':' {
                SanitizeReason::StreamSyntax
            } else {
                SanitizeReason::IllegalCharacters
            });
        } else {
            name.push(c);
        }
    }
    if !name.is_empty() && name.chars().all(|c| c == '.') {
        name = "download".into();
        reasons.push(SanitizeReason::OnlyDots);
    }
    if name.contains("..") {
        name = name.replace("..", "_");
        reasons.push(SanitizeReason::PathSeparators);
    }
    let max = options.max_bytes.min(255);
    if max == 0 {
        return Err(FsError::InvalidName("zero name length limit"));
    }
    // Trimming, the device-name prefix and truncation can each undo another: truncation can end
    // the name in a space or dot or expose a device stem ("CON" + spaces), and the "_" prefix can
    // push a name over the limit. Repeat until no step changes the name. The prefix is added at
    // most once (a name starting with "_" is never a device name), so this ends within a few
    // rounds; each round also only shortens the name or adds that single prefix.
    loop {
        if name.len() > max || name.encode_utf16().count() > 255 {
            let (stem, ext) = name
                .rsplit_once('.')
                .filter(|(_, ext)| ext.len() < max / 2)
                .map_or((name.as_str(), String::new()), |(s, e)| {
                    (s, format!(".{e}"))
                });
            let mut shortened = stem.to_string();
            while shortened.len() + ext.len() > max
                || shortened.encode_utf16().count() + ext.encode_utf16().count() > 255
            {
                if shortened.pop().is_none() {
                    break;
                }
            }
            name = shortened + &ext;
            reasons.push(SanitizeReason::Truncated);
        }
        let trimmed = name.trim_end_matches(['.', ' ']);
        if trimmed.len() != name.len() {
            name = trimmed.to_owned();
            reasons.push(SanitizeReason::TrailingDotsOrSpaces);
        }
        if name.is_empty() {
            return sanitized_fallback(raw, options);
        }
        if is_reserved_device_name(&name) {
            name.insert(0, '_');
            reasons.push(SanitizeReason::ReservedDeviceName);
            continue;
        }
        if name.len() <= max && name.encode_utf16().count() <= 255 {
            break;
        }
    }
    // Each reason once, in the order it first applied (the loop above can repeat a step).
    let mut seen = std::collections::HashSet::new();
    reasons.retain(|r| seen.insert(*r));
    Ok(SanitizedName { name, reasons })
}

/// Whether Windows treats `name` as a device rather than a file: `CON PRN AUX NUL CONIN$ CONOUT$`,
/// `COM1`-`COM9`, `LPT1`-`LPT9` and the superscript `COM¹`-`COM³`, `LPT¹`-`LPT³`, in any case, with
/// or without an extension, and with trailing spaces before the extension (`"CON .txt"`).
///
/// The single definition for both [`sanitize_filename`] (which neutralises such names) and
/// [`crate::directory::validate_filename`] (which rejects them), so the sanitizer can never emit a
/// name the file-system layer refuses.
pub(crate) fn is_reserved_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_uppercase();
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str()) {
        return true;
    }
    let mut chars = stem.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let digit = chars.next();
    (prefix == "COM" || prefix == "LPT")
        && chars.next().is_none()
        && digit.is_some_and(|d| matches!(d, '1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'))
}

/// The sanitized `options.fallback`, used when nothing usable remains of `raw`.
fn sanitized_fallback(raw: &str, options: &SanitizeOptions) -> FsResult<SanitizedName> {
    if options.fallback.is_empty() || options.fallback == raw {
        return Err(FsError::InvalidName("unusable fallback"));
    }
    let mut fallback = sanitize_filename(
        &options.fallback,
        &SanitizeOptions {
            fallback: String::new(),
            ..options.clone()
        },
    )?;
    fallback.reasons.push(SanitizeReason::EmptyFallback);
    Ok(fallback)
}

/// How to pick a new name when the desired one is taken (03 section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CollisionStrategy {
    /// `name (1).ext`, `name (2).ext`, ... before the extension. The default (`overwrite = rename`).
    #[default]
    Counter,
    /// `name~<4 hex of a hash of the original>.ext`, used when shortening a too-long name.
    HashSuffix,
}

/// Returns `desired` if `is_taken` says it is free, otherwise the first free variant under `strategy`.
/// When `case_insensitive` is true, two names that differ only in case count as the same name.
pub fn unique_name(
    desired: &str,
    is_taken: &dyn Fn(&str) -> bool,
    strategy: CollisionStrategy,
    case_insensitive: bool,
) -> FsResult<String> {
    let desired = sanitize_filename(desired, &SanitizeOptions::default())?.name;
    let taken = |n: &str| is_taken(n) || (case_insensitive && is_taken(&n.to_lowercase()));
    if !taken(&desired) {
        return Ok(desired);
    }
    let (stem, ext) = desired
        .rsplit_once('.')
        .map_or((desired.as_str(), String::new()), |(s, e)| {
            (s, format!(".{e}"))
        });
    for n in 1..=100_000u32 {
        let suffix = match strategy {
            CollisionStrategy::Counter => format!(" ({n})"),
            CollisionStrategy::HashSuffix => {
                use std::hash::{Hash, Hasher};
                let mut hash = std::collections::hash_map::DefaultHasher::new();
                desired.hash(&mut hash);
                if n == 1 {
                    format!("~{:04x}", hash.finish() & 0xffff)
                } else {
                    format!("~{:04x} ({n})", hash.finish() & 0xffff)
                }
            }
        };
        // Keep the extension only while at least the stem's first character still fits beside it
        // and the suffix. A pathologically long extension (a hostile Content-Disposition) is
        // otherwise truncated together with the stem, so the shortening below always terminates.
        let room = MAX_FILE_NAME_BYTES.saturating_sub(suffix.len() + ext.len());
        let keep_ext = room > 0 && stem.chars().next().is_none_or(|c| c.len_utf8() <= room);
        let (base, ext) = if keep_ext {
            (stem, ext.as_str())
        } else {
            (desired.as_str(), "")
        };
        let mut shortened = base.to_string();
        while shortened.len() + suffix.len() + ext.len() > MAX_FILE_NAME_BYTES {
            if shortened.pop().is_none() {
                break;
            }
        }
        let candidate = format!("{shortened}{suffix}{ext}");
        if !taken(&candidate) {
            return Ok(candidate);
        }
    }
    Err(FsError::AlreadyExists)
}

/// The key under which a path is reserved in the journal (`reservations` table, 03 section 3.2):
/// the normalised path, case-folded when the file system is case-insensitive.
#[must_use]
pub fn reservation_key(path: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        path.to_lowercase()
    } else {
        path.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let o = SanitizeOptions::default();
        assert_eq!(o.max_bytes, 255);
        assert_eq!(o.fallback, "download");
    }

    /// Runs `unique_name` on a worker thread so a regression to an endless loop fails the test
    /// instead of hanging the suite.
    fn unique_name_within_timeout(desired: &str, taken: Vec<String>) -> FsResult<String> {
        let desired = desired.to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let is_taken = move |n: &str| taken.iter().any(|t| t == n);
            let _ = tx.send(unique_name(
                &desired,
                &is_taken,
                CollisionStrategy::Counter,
                false,
            ));
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("unique_name did not return within 10 s")
    }

    #[test]
    fn unique_name_counts_before_the_extension() {
        let name = unique_name_within_timeout("file.txt", vec!["file.txt".into()]).unwrap();
        assert_eq!(name, "file (1).txt");
    }

    #[test]
    fn unique_name_terminates_when_the_extension_leaves_no_room_for_the_suffix() {
        // 255 bytes: a one-byte stem and a 254-byte extension. " (1)" plus the extension alone
        // exceeds 255 bytes, so the stem cannot absorb the suffix.
        let desired = format!("a.{}", "x".repeat(253));
        let name = unique_name_within_timeout(&desired, vec![desired.clone()]).unwrap();
        assert_ne!(name, desired);
        assert!(name.len() <= 255, "{} bytes", name.len());
        assert!(name.ends_with(" (1)"), "{name}");
    }

    #[test]
    fn unique_name_terminates_when_a_multibyte_stem_cannot_fit() {
        // The extension leaves exactly one byte for the stem, but its first char is two bytes.
        let desired = format!("é.{}", "x".repeat(250));
        let name = unique_name_within_timeout(&desired, vec![desired.clone()]).unwrap();
        assert!(name.len() <= 255, "{} bytes", name.len());
        assert!(name.starts_with('é') && name.ends_with(" (1)"), "{name}");
    }

    #[test]
    fn download_names_leave_room_for_the_partial_file() {
        for raw in [
            "a".repeat(300),
            format!("{}.tar.zst", "b".repeat(300)),
            "é".repeat(200),
        ] {
            let name = sanitize_filename(&raw, &SanitizeOptions::download())
                .unwrap()
                .name;
            let partial = crate::zpart_path(std::path::Path::new(&name));
            assert!(
                crate::directory::validate_filename(partial.as_os_str()).is_ok(),
                "{} + .zpart is not a valid name",
                name.len()
            );
        }
    }

    #[test]
    fn reservation_keys_fold_case_only_when_asked() {
        assert_eq!(
            reservation_key("C:\\Users\\Ada\\A.zip", true),
            "c:\\users\\ada\\a.zip"
        );
        assert_eq!(reservation_key("/home/Ada/A.zip", false), "/home/Ada/A.zip");
    }

    #[test]
    fn every_device_name_is_neutralised_into_a_valid_name() {
        for raw in [
            "CON",
            "aux.txt",
            "nul.tar.gz",
            "COM1",
            "lpt9.log",
            "CONIN$",
            "conout$.log",
            "COM\u{b9}.txt",
            "lpt\u{b3}",
            "CON .txt",
            "nul   .tar.gz",
        ] {
            let sanitized = sanitize_filename(raw, &SanitizeOptions::default()).unwrap();
            assert!(
                crate::directory::validate_filename(std::ffi::OsStr::new(&sanitized.name)).is_ok(),
                "{raw:?} became {:?}, which is still a device name",
                sanitized.name
            );
            assert!(
                sanitized
                    .reasons
                    .contains(&SanitizeReason::ReservedDeviceName),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn names_that_only_look_like_devices_are_kept() {
        for raw in [
            "CONSOLE.txt",
            "COM10",
            "LPT0.txt",
            "nullable",
            "aux-data.bin",
        ] {
            let sanitized = sanitize_filename(raw, &SanitizeOptions::default()).unwrap();
            assert_eq!(sanitized.name, raw);
        }
    }

    #[test]
    fn validation_rejects_superscript_devices_with_a_padded_stem() {
        let name = std::ffi::OsStr::new("COM\u{b9} .txt");
        assert!(crate::directory::validate_filename(name).is_err());
    }

    fn sanitized(raw: &str) -> String {
        sanitize_filename(raw, &SanitizeOptions::default())
            .unwrap()
            .name
    }
    fn assert_valid(raw: &str, name: &str) {
        assert!(name.len() <= 255, "{} bytes", name.len());
        assert!(
            crate::directory::validate_filename(std::ffi::OsStr::new(name)).is_ok(),
            "input of {} bytes became an invalid name ending in {:?}",
            raw.len(),
            name.chars().last()
        );
    }

    #[test]
    fn truncation_never_leaves_a_trailing_space_or_dot() {
        for raw in [
            format!("{} {}", "a".repeat(254), "b".repeat(10)),
            format!("{}.{}", "a".repeat(254), "b".repeat(200)),
            format!("{}   {}", "a".repeat(253), "b".repeat(10)),
        ] {
            let name = sanitized(&raw);
            assert!(!name.ends_with([' ', '.']), "{:?}", name.chars().last());
            assert_valid(&raw, &name);
        }
    }

    #[test]
    fn truncation_that_exposes_a_device_name_is_neutralised() {
        // Truncating then trimming leaves just "CON".
        let raw = format!("CON{}x", " ".repeat(300));
        let name = sanitized(&raw);
        assert_eq!(name, "_CON");
        assert_valid(&raw, &name);
        // A device name prefixed at the length limit still fits.
        let raw = format!("CON.{}", "x".repeat(251));
        let name = sanitized(&raw);
        assert!(name.starts_with("_CON."), "{name}");
        assert_valid(&raw, &name);
    }

    #[test]
    fn a_name_that_truncates_to_nothing_uses_the_fallback() {
        let raw = format!("{}x", " ".repeat(300));
        assert_eq!(sanitized(&raw), "download");
    }
}
