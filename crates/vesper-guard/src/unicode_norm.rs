//! Deterministic Unicode NFKC & casefold prefilters for G1-G8 path, secret, and triage checks.
//! Zero external crate dependencies; 100% pure ASCII source (`byte < 128`).

/// Casefolds path/command text for G1 secret and protected-path matching, handling
/// Unicode casefold confusables (`\u{212a}` Kelvin `K`, `\u{017f}` Long `s`,
/// `\u{0130}` dotted `I`, `\u{0131}` dotless `i`, combining dot above `\u{0307}`,
/// and fullwidth ASCII `U+FF01..=U+FF5E`).
pub fn fold_for_secret_and_path(input: &str) -> String {
    if input.is_ascii() {
        return input.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(input.len());
    let mut prev_was_i = false;
    for ch in input.chars() {
        match ch {
            '\u{212a}' => {
                out.push('k');
                prev_was_i = false;
            }
            '\u{017f}' => {
                out.push('s');
                prev_was_i = false;
            }
            '\u{0130}' | '\u{0131}' => {
                out.push('i');
                prev_was_i = true;
            }
            '\u{0307}' if prev_was_i => {
                // Strip combining dot above following 'i'/'I'/'\u{0130}' so "\u{0130}d_rsa" -> "id_rsa".
            }
            '\u{3000}' | '\u{00a0}' => {
                out.push(' ');
                prev_was_i = false;
            }
            '\u{ff01}'..='\u{ff5e}' => {
                let ascii = ((ch as u32) - 0xFEE0) as u8 as char;
                let low = ascii.to_ascii_lowercase();
                out.push(low);
                prev_was_i = low == 'i';
            }
            _ if ch.is_ascii() => {
                let low = ch.to_ascii_lowercase();
                out.push(low);
                prev_was_i = low == 'i';
            }
            _ => {
                prev_was_i = false;
                for lc in ch.to_lowercase() {
                    if lc == 'i' {
                        prev_was_i = true;
                    }
                    out.push(lc);
                }
            }
        }
    }
    out
}

/// Normalizes compatibility/fullwidth characters (NFKC subset needed for G7 `[RED-1..5]` tags
/// and signal matching) and collapses consecutive whitespace into single ASCII spaces.
pub fn nfkc_collapse_ws(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_ws = true;
    for ch in input.chars() {
        let mapped = match ch {
            '\u{ff01}'..='\u{ff5e}' => ((ch as u32) - 0xFEE0) as u8 as char,
            '\u{3000}' | '\u{00a0}' => ' ',
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            '\u{212a}' => 'K',
            '\u{017f}' => 's',
            _ => ch,
        };
        if mapped.is_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(mapped);
            in_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_kelvin_long_s_dotted_i_and_fullwidth() {
        assert_eq!(fold_for_secret_and_path("tls_private.\u{212a}ey"), "tls_private.key");
        assert_eq!(fold_for_secret_and_path(".\u{017f}sh/config"), ".ssh/config");
        assert_eq!(fold_for_secret_and_path("client_\u{017f}ecret.json"), "client_secret.json");
        assert_eq!(fold_for_secret_and_path("\u{0130}d_rsa"), "id_rsa");
        assert_eq!(
            nfkc_collapse_ws("  \u{ff3b}\u{ff32}\u{ff25}\u{ff24}\u{ff0d}\u{ff11}\u{ff3d}   OAuth  "),
            "[RED-1] OAuth"
        );
    }
}
