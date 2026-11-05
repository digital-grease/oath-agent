//! Punycode's encoder (RFC 3492), for the one use the public suffix list has
//! for it: a rule the list writes in Unicode, `公司.cn`, compared with a
//! [`crate::egress::HostName`], which holds the A-label, `xn--55qx5d.cn`.
//!
//! The encoder alone, since nothing here reads an A-label back into
//! Unicode. Pure, with every addition checked: a label whose encoding would
//! overflow RFC 3492's integer is no label at all, and the caller is told.

/// RFC 3492 parameters for punycode.
const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

/// The prefix of an A-label (RFC 5890).
pub(super) const ACE_PREFIX: &str = "xn--";

/// `label` encoded by punycode, without the `xn--` prefix: its basic code
/// points in order, then a hyphen if there were any, then the deltas.
/// `None` if the encoding overflows, which only an absurdly long label
/// can make it do.
pub(super) fn encode(label: &str) -> Option<String> {
    let input: Vec<u32> = label.chars().map(u32::from).collect();
    let mut output: String = label.chars().filter(char::is_ascii).collect();
    let basic = u32::try_from(output.len()).ok()?;
    if basic > 0 {
        output.push('-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut handled = basic;
    let total = u32::try_from(input.len()).ok()?;
    while handled < total {
        let next = input.iter().copied().filter(|&c| c >= n).min()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for &c in &input {
            if c < n {
                delta = delta.checked_add(1)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        T_MIN
                    } else if k >= bias + T_MAX {
                        T_MAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(output)
}

/// RFC 3492 bias adaptation.
const fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

/// The basic code point for a digit, 0 to 35: `a` to `z`, then `0` to `9`.
fn digit(d: u32) -> char {
    let byte = match d {
        0..=25 => b'a' + u8::try_from(d).unwrap_or(0),
        _ => b'0' + u8::try_from(d - 26).unwrap_or(0),
    };
    char::from(byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 3492 samples, and labels the public suffix list writes in Unicode,
    // each against the encoding Python's own `punycode` codec gives.
    #[test]
    fn a_label_encodes_as_rfc_3492_says() {
        for (label, encoded) in [
            ("ليهمابتكلموشعربي؟", "egbpdaj6bu4bxfgehfvwxn"),
            ("他们为什么不说中文", "ihqwcrb4cv8a8dqg056pqjye"),
            ("Pročprostěnemluvíčesky", "Proprostnemluvesky-uyb24dma41a"),
            ("למההםפשוטלאמדבריםעברית", "4dbcagdahymbxekheh6e0a7fei0b"),
            (
                "почемужеонинеговорятпорусски",
                "b1abfaaepdrnnbgefbadotcwatmq2g4l",
            ),
            ("3年B組金八先生", "3B-ww4c5e180e575a65lsy2b"),
            (
                "安室奈美恵-with-SUPER-MONKEYS",
                "-with-SUPER-MONKEYS-pc58ag80a8qai00g7n9n",
            ),
            ("MajiでKoiする5秒前", "MajiKoi5-783gue6qz075azm5e"),
            ("公司", "55qx5d"),
            ("香港", "j6w193g"),
            ("ಭಾರತ", "2scrj9c"),
            ("বাংলা", "54b7fta0cc"),
            ("aéroport", "aroport-bya"),
            ("ü", "tda"),
        ] {
            assert_eq!(encode(label).as_deref(), Some(encoded), "{label}");
        }
    }

    // An encoding whose delta would pass RFC 3492's integer is no encoding:
    // `None`, which the matcher judges a public suffix, failing closed.
    #[test]
    fn an_encoding_that_would_overflow_is_none() {
        let long = "ü\u{10FFFF}".repeat(5_000);
        assert_eq!(encode(&long), None);
        assert!(crate::public_suffix::is_public_suffix(&format!(
            "{long}.com"
        )));
    }
}
