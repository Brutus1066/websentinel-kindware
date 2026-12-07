//! Remote text is hostile until it has been through here.

use serde_json::Value;

/// Makes remote text safe for a terminal: one line, no control characters
/// (so no escape sequences), no invisible or direction-changing characters,
/// and at most `max_chars` long.
pub fn clean(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut length = 0;
    let mut pending_space = false;
    for c in input.chars() {
        if c.is_whitespace() {
            pending_space = length > 0;
            continue;
        }
        if c.is_control() || is_invisible(c) {
            continue;
        }
        let needed = 1 + usize::from(pending_space);
        if length + needed > max_chars {
            // Make room for the ellipsis inside the limit.
            if length == max_chars {
                out.pop();
            }
            out.push('…');
            return out;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
        length += needed;
    }
    out
}

fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{FEFF}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{E0000}'..='\u{E007F}')
}

/// Applies [`clean`] to every string inside a JSON value.
pub fn clean_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(clean(s, 1000)),
        Value::Array(items) => items.iter().map(clean_value).collect(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| (clean(k, 100), clean_value(v)))
            .collect(),
        other => other.clone(),
    }
}

/// `CVE-` + four digits + `-` + four or more digits, and nothing else.
pub fn is_cve_id(id: &str) -> bool {
    let Some((year, number)) = id.strip_prefix("CVE-").and_then(|r| r.split_once('-')) else {
        return false;
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    year.len() == 4 && digits(year) && (4..=19).contains(&number.len()) && digits(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_escapes_and_direction_overrides() {
        assert_eq!(clean("a\u{1b}[31mred\u{7}\u{9b}x", 99), "a[31mredx");
        assert_eq!(clean("safe\u{202e}txt\u{200b}", 99), "safetxt");
        assert_eq!(clean("  one\r\n\ttwo  ", 99), "one two");
    }

    #[test]
    fn never_exceeds_the_limit() {
        assert_eq!(clean("abcdef", 6), "abcdef");
        assert_eq!(clean("abcdefg", 6), "abcde…");
        for max in 1..12 {
            assert!(clean("ab cd éé ff gg", max).chars().count() <= max);
        }
    }

    #[test]
    fn validates_cve_ids() {
        assert!(is_cve_id("CVE-2024-4577"));
        assert!(is_cve_id("CVE-2026-145693"));
        for bad in [
            "",
            "CVE-2024-",
            "CVE-24-4577",
            "cve-2024-4577",
            "CVE-2024-4577&x=1",
        ] {
            assert!(!is_cve_id(bad), "{bad}");
        }
    }
}
