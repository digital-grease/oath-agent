//! A theme's colours: what a person writes, what each depth sends, and how
//! two compare.
//!
//! Commodity colour arithmetic with no dependency: sRGB to CIE L*a*b* for the
//! nearest colour a lower depth has, and WCAG's relative luminance for
//! contrast.

use std::fmt;

/// The sixteen names, by their ANSI number: `black` is 0, `bright_white`
/// 15.
pub const NAMES: [&str; 16] = [
    "black",
    "red",
    "green",
    "yellow",
    "blue",
    "magenta",
    "cyan",
    "white",
    "bright_black",
    "bright_red",
    "bright_green",
    "bright_yellow",
    "bright_blue",
    "bright_magenta",
    "bright_cyan",
    "bright_white",
];

/// The word for the terminal's own colour.
pub const NONE: &str = "none";

/// xterm's default values for the sixteen, the estimate a colour above
/// them is brought down against at 16, since the terminal's own palette is
/// not known.
const XTERM_SIXTEEN: [(u8, u8, u8); 16] = [
    (0, 0, 0),
    (205, 0, 0),
    (0, 205, 0),
    (205, 205, 0),
    (0, 0, 238),
    (205, 0, 205),
    (0, 205, 205),
    (229, 229, 229),
    (127, 127, 127),
    (255, 0, 0),
    (0, 255, 0),
    (255, 255, 0),
    (92, 92, 255),
    (255, 0, 255),
    (0, 255, 255),
    (255, 255, 255),
];

/// The levels of the 6×6×6 cube, colours 16 to 231.
const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];

/// A colour as a theme names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Colour {
    /// The terminal's own: `none`.
    Reset,
    /// One of the sixteen, 0 to 15, drawn in the terminal's own palette.
    Named(u8),
    /// One of the 240 fixed colours, 16 to 255, whose values every
    /// terminal shares.
    Indexed(u8),
    /// `#rrggbb`.
    Rgb(u8, u8, u8),
}

/// The depth the client draws at. No colour at all is not a depth: the client
/// then draws `mono`'s styles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Depth {
    /// The sixteen names alone.
    Sixteen,
    /// The sixteen and the 240 fixed colours.
    TwoFiftySix,
    /// Any `#rrggbb`.
    TrueColour,
}

impl Depth {
    /// Every depth, lowest first.
    pub const ALL: [Self; 3] = [Self::Sixteen, Self::TwoFiftySix, Self::TrueColour];

    /// Its word, as `OATH_COLOR_DEPTH` and `[shell] color_depth` take it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sixteen => "16",
            Self::TwoFiftySix => "256",
            Self::TrueColour => "truecolor",
        }
    }

    /// The depth `word` names; `None` for any other.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "16" => Some(Self::Sixteen),
            "256" => Some(Self::TwoFiftySix),
            "truecolor" => Some(Self::TrueColour),
            _ => None,
        }
    }

    /// The depth the terminal says it takes (step 4): `COLORTERM` of
    /// `truecolor` or `24bit` true colour, a `TERM` holding `256color` 256, and
    /// anything else 16.
    #[must_use]
    pub fn detected(colorterm: Option<&str>, term: Option<&str>) -> Self {
        if matches!(colorterm, Some("truecolor" | "24bit")) {
            Self::TrueColour
        } else if term.is_some_and(|term| term.contains("256color")) {
            Self::TwoFiftySix
        } else {
            Self::Sixteen
        }
    }
}

impl fmt::Display for Depth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sixteen => "16 colours",
            Self::TwoFiftySix => "256 colours",
            Self::TrueColour => "true colour",
        })
    }
}

impl Colour {
    /// The colour `word` names: one of the sixteen names, `ansi:N`,
    /// `#rrggbb` or `none`; `None` for anything else.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        if word == NONE {
            return Some(Self::Reset);
        }
        if let Some(index) = NAMES.iter().position(|name| *name == word) {
            return u8::try_from(index).ok().map(Self::Named);
        }
        if let Some(number) = word.strip_prefix("ansi:") {
            if number.is_empty()
                || !number.bytes().all(|b| b.is_ascii_digit())
                || (number.len() > 1 && number.starts_with('0'))
            {
                return None;
            }
            let index: u8 = number.parse().ok()?;
            return Some(if index < 16 {
                Self::Named(index)
            } else {
                Self::Indexed(index)
            });
        }
        let hex = word.strip_prefix('#')?;
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let channel = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).ok();
        Some(Self::Rgb(channel(0)?, channel(2)?, channel(4)?))
    }

    /// Whether `word` is a colour's own name, which no palette entry may
    /// take: one of the sixteen, or `none`.
    #[must_use]
    pub fn is_name(word: &str) -> bool {
        word == NONE || NAMES.contains(&word)
    }

    /// The colour as it is sent at `depth`: itself where the depth has it,
    /// and otherwise the nearest the depth has.
    #[must_use]
    pub fn sent(self, depth: Depth) -> Self {
        match (self, depth) {
            (Self::Rgb(r, g, b), Depth::TwoFiftySix) => Self::Indexed(nearest_fixed((r, g, b))),
            (Self::Rgb(r, g, b), Depth::Sixteen) => Self::Named(nearest_named((r, g, b))),
            (Self::Indexed(index), Depth::Sixteen) => {
                Self::Named(nearest_named(fixed_value(index)))
            }
            (other, _) => other,
        }
    }

    /// Its value where every terminal shares it: a fixed colour's or a hex
    /// colour's; `None` for the sixteen and the terminal's own, whose
    /// values are the terminal's.
    #[must_use]
    pub fn known(self) -> Option<(u8, u8, u8)> {
        match self {
            Self::Indexed(index) => Some(fixed_value(index)),
            Self::Rgb(r, g, b) => Some((r, g, b)),
            Self::Reset | Self::Named(_) => None,
        }
    }

    /// The colour Ratatui draws for it.
    #[must_use]
    pub fn drawn(self) -> ratatui::style::Color {
        use ratatui::style::Color;
        match self {
            Self::Reset => Color::Reset,
            Self::Named(index) => match index {
                0 => Color::Black,
                1 => Color::Red,
                2 => Color::Green,
                3 => Color::Yellow,
                4 => Color::Blue,
                5 => Color::Magenta,
                6 => Color::Cyan,
                7 => Color::Gray,
                8 => Color::DarkGray,
                9 => Color::LightRed,
                10 => Color::LightGreen,
                11 => Color::LightYellow,
                12 => Color::LightBlue,
                13 => Color::LightMagenta,
                14 => Color::LightCyan,
                _ => Color::White,
            },
            Self::Indexed(index) => Color::Indexed(index),
            Self::Rgb(r, g, b) => Color::Rgb(r, g, b),
        }
    }
}

impl fmt::Display for Colour {
    /// As a theme writes it, so `oath theme show` prints what reads back.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reset => f.write_str(NONE),
            Self::Named(index) => f.write_str(NAMES[usize::from(*index).min(15)]),
            Self::Indexed(index) => write!(f, "ansi:{index}"),
            Self::Rgb(r, g, b) => write!(f, "#{r:02X}{g:02X}{b:02X}"),
        }
    }
}

/// The value of fixed colour `index`, 16 to 255; for 0 to 15, xterm's
/// estimate.
fn fixed_value(index: u8) -> (u8, u8, u8) {
    match index {
        0..=15 => XTERM_SIXTEEN[usize::from(index)],
        16..=231 => {
            let at = index - 16;
            (
                CUBE[usize::from(at / 36)],
                CUBE[usize::from((at / 6) % 6)],
                CUBE[usize::from(at % 6)],
            )
        }
        _ => {
            let level = 8 + 10 * (index - 232);
            (level, level, level)
        }
    }
}

/// The fixed colour, 16 to 255, nearest `rgb`; never 0 to 15, whose values
/// are the terminal's.
fn nearest_fixed(rgb: (u8, u8, u8)) -> u8 {
    let target = lab(rgb);
    (16..=255u8)
        .min_by(|a, b| {
            distance(target, lab(fixed_value(*a)))
                .total_cmp(&distance(target, lab(fixed_value(*b))))
        })
        .unwrap_or(16)
}

/// The chroma under which a colour is a grey, brought down to 16 by its
/// lightness alone.
///
/// **Provisional**: a palette's tinted greys (Nord's Polar Night, a
/// status bar's background) sit under it, and its muted hues (Nord's
/// red, Catppuccin's text, with a tint of blue) at or above it.
const GREY_CHROMA: f64 = 20.0;

/// The one of the sixteen nearest `rgb`, measured against xterm's values:
/// a grey the black, white or grey of its lightness; a colour the named
/// colour of its hue, then its lightness. Nearest in L*a*b* alone would
/// bring every muted hue of a palette to grey, and two different colours
/// of it to one.
fn nearest_named(rgb: (u8, u8, u8)) -> u8 {
    let target = lab(rgb);
    let chroma = target.1.hypot(target.2);
    if chroma < GREY_CHROMA {
        return [0u8, 8, 7, 15]
            .into_iter()
            .min_by(|a, b| {
                let l = |i: u8| (lab(XTERM_SIXTEEN[usize::from(i)]).0 - target.0).abs();
                l(*a).total_cmp(&l(*b))
            })
            .unwrap_or(0);
    }
    let away = |index: u8| {
        let candidate = lab(XTERM_SIXTEEN[usize::from(index)]);
        let scale = chroma / candidate.1.hypot(candidate.2).max(f64::EPSILON);
        let (a, b) = (candidate.1 * scale, candidate.2 * scale);
        0.25 * (candidate.0 - target.0).powi(2) + (a - target.1).powi(2) + (b - target.2).powi(2)
    };
    [1u8, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14]
        .into_iter()
        .min_by(|a, b| away(*a).total_cmp(&away(*b)))
        .unwrap_or(1)
}

/// An sRGB channel made linear.
fn linear(channel: u8) -> f64 {
    let c = f64::from(channel) / 255.0;
    if c <= 0.040_45 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// `rgb` in CIE L*a*b*, D65.
fn lab(rgb: (u8, u8, u8)) -> (f64, f64, f64) {
    let (r, g, b) = (linear(rgb.0), linear(rgb.1), linear(rgb.2));
    let x = (0.412_456_4 * r + 0.357_576_1 * g + 0.180_437_5 * b) / 0.950_47;
    let y = 0.212_672_9 * r + 0.715_152_2 * g + 0.072_175 * b;
    let z = (0.019_333_9 * r + 0.119_192 * g + 0.950_304_1 * b) / 1.088_83;
    let f = |t: f64| {
        if t > 0.008_856 {
            t.cbrt()
        } else {
            7.787 * t + 16.0 / 116.0
        }
    };
    let (fx, fy, fz) = (f(x), f(y), f(z));
    (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))
}

fn distance(a: (f64, f64, f64), b: (f64, f64, f64)) -> f64 {
    (a.0 - b.0).powi(2) + (a.1 - b.1).powi(2) + (a.2 - b.2).powi(2)
}

/// WCAG's relative luminance of `rgb`.
fn luminance(rgb: (u8, u8, u8)) -> f64 {
    0.2126 * linear(rgb.0) + 0.7152 * linear(rgb.1) + 0.0722 * linear(rgb.2)
}

/// The contrast of `a` against `b`, from 1 (the same) to 21 (black on
/// white).
#[must_use]
pub fn contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (light, dark) = if la >= lb { (la, lb) } else { (lb, la) };
    (light + 0.05) / (dark + 0.05)
}

/// `fg` halfway to `bg`: how a dim foreground is measured.
#[must_use]
pub fn halfway(fg: (u8, u8, u8), bg: (u8, u8, u8)) -> (u8, u8, u8) {
    let mid = |a: u8, b: u8| u8::try_from((u16::from(a) + u16::from(b)) / 2).unwrap_or(u8::MAX);
    (mid(fg.0, bg.0), mid(fg.1, bg.1), mid(fg.2, bg.2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_colour_is_a_name_an_ansi_number_a_hex_or_none_and_nothing_else() {
        assert_eq!(Colour::parse("cyan"), Some(Colour::Named(6)));
        assert_eq!(Colour::parse("bright_white"), Some(Colour::Named(15)));
        assert_eq!(Colour::parse("ansi:3"), Some(Colour::Named(3)));
        assert_eq!(Colour::parse("ansi:244"), Some(Colour::Indexed(244)));
        assert_eq!(
            Colour::parse("#6E93be"),
            Some(Colour::Rgb(0x6E, 0x93, 0xBE))
        );
        assert_eq!(Colour::parse("none"), Some(Colour::Reset));
        for refused in [
            "Cyan", "ansi:256", "ansi:", "ansi:-1", "ansi:007", "#12345", "#1234567", "#ggggggg",
            "6E93BE", "", "grey",
        ] {
            assert_eq!(Colour::parse(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_colour_reads_back_as_it_is_written() {
        for word in ["cyan", "bright_black", "ansi:244", "#6E93BE", "none"] {
            assert_eq!(Colour::parse(word).unwrap().to_string(), word);
        }
    }

    // A hex colour at 256 is the nearest of the 240 fixed colours, never one of
    // the sixteen, whose values are the terminal's.
    #[test]
    fn a_hex_colour_at_256_is_the_nearest_fixed_colour_and_never_one_of_the_sixteen() {
        assert_eq!(
            Colour::Rgb(0, 0, 0).sent(Depth::TwoFiftySix),
            Colour::Indexed(16)
        );
        assert_eq!(
            Colour::Rgb(255, 255, 255).sent(Depth::TwoFiftySix),
            Colour::Indexed(231)
        );
        assert_eq!(
            Colour::Rgb(0x87, 0xAF, 0xFF).sent(Depth::TwoFiftySix),
            Colour::Indexed(111)
        );
        assert_eq!(
            Colour::Rgb(0x30, 0x30, 0x30).sent(Depth::TwoFiftySix),
            Colour::Indexed(236)
        );
        for r in (0..=255u8).step_by(17) {
            for g in (0..=255u8).step_by(51) {
                let Colour::Indexed(index) = Colour::Rgb(r, g, 200).sent(Depth::TwoFiftySix) else {
                    panic!("not fixed");
                };
                assert!(index >= 16);
            }
        }
    }

    #[test]
    fn at_16_a_colour_is_the_nearest_of_the_sixteen_and_the_sixteen_stay_themselves() {
        assert_eq!(
            Colour::Rgb(250, 10, 10).sent(Depth::Sixteen),
            Colour::Named(9)
        );
        assert_eq!(
            Colour::Rgb(20, 20, 20).sent(Depth::Sixteen),
            Colour::Named(0)
        );
        assert_eq!(Colour::Indexed(231).sent(Depth::Sixteen), Colour::Named(15));
        // A muted hue keeps its hue, and a tinted grey is a grey.
        assert_eq!(
            Colour::Rgb(0xBF, 0x61, 0x6A).sent(Depth::Sixteen),
            Colour::Named(9)
        );
        assert_eq!(
            Colour::Rgb(0xA3, 0xBE, 0x8C).sent(Depth::Sixteen),
            Colour::Named(2)
        );
        assert_eq!(
            Colour::Rgb(0x2E, 0x34, 0x40).sent(Depth::Sixteen),
            Colour::Named(0)
        );
        assert_eq!(
            Colour::Rgb(0x4C, 0x56, 0x6A).sent(Depth::Sixteen),
            Colour::Named(8)
        );
        assert_eq!(Colour::Named(4).sent(Depth::Sixteen), Colour::Named(4));
        assert_eq!(Colour::Reset.sent(Depth::Sixteen), Colour::Reset);
        assert_eq!(
            Colour::Rgb(1, 2, 3).sent(Depth::TrueColour),
            Colour::Rgb(1, 2, 3)
        );
    }

    #[test]
    fn detection_takes_colorterm_then_term() {
        assert_eq!(Depth::detected(Some("truecolor"), None), Depth::TrueColour);
        assert_eq!(
            Depth::detected(Some("24bit"), Some("xterm")),
            Depth::TrueColour
        );
        assert_eq!(
            Depth::detected(None, Some("tmux-256color")),
            Depth::TwoFiftySix
        );
        assert_eq!(Depth::detected(Some("yes"), Some("xterm")), Depth::Sixteen);
        assert_eq!(Depth::detected(None, None), Depth::Sixteen);
    }

    #[test]
    fn contrast_runs_from_one_to_twenty_one() {
        assert!((contrast((0, 0, 0), (255, 255, 255)) - 21.0).abs() < 0.01);
        assert!((contrast((90, 90, 90), (90, 90, 90)) - 1.0).abs() < f64::EPSILON);
        assert_eq!(halfway((200, 100, 0), (0, 100, 200)), (100, 100, 100));
    }
}
