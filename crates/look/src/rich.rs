//! Rich text, `rtf`: a stream of words and of commands to whatever sets them, in groups.

use oath_core::look::{Kind, Refused};

use crate::office::Document;
use crate::paper::{Paper, row};

/// How deep groups may lie within one another.
const DEEPEST: usize = 512;

/// What holds within a group.
#[derive(Debug, Clone, Copy)]
struct Within {
    /// Whether its words are the document's.
    said: bool,
    hidden: bool,
    struck: bool,
    /// How many letters stand in for one written by its number, for a program that does
    /// not know it.
    stand_in: usize,
}

/// Read rich text.
pub(crate) fn read(bytes: &[u8]) -> Result<Document, Refused> {
    if !bytes.starts_with(b"{\\rtf") {
        return Err(Refused::Unknown);
    }
    let mut paper = Paper::default();
    paper.begin("page 1", "");
    let mut groups = vec![Within {
        said: true,
        hidden: false,
        struck: false,
        stand_in: 1,
    }];
    let (mut cells, mut page, mut skip) = (Vec::new(), 1, 0_usize);
    let (mut hidden, mut struck) = (0, 0);
    let mut deeper = 0_usize;
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        at += 1;
        let now = *groups.last().unwrap_or(&Within {
            said: false,
            hidden: false,
            struck: false,
            stand_in: 1,
        });
        let mut say = |paper: &mut Paper, word: char| {
            if now.said && !now.hidden && !now.struck {
                paper.say(word.encode_utf8(&mut [0; 4]));
            }
            hidden += usize::from(now.said && now.hidden);
            struck += usize::from(now.said && now.struck);
        };
        match byte {
            b'{' if groups.len() >= DEEPEST => deeper += 1,
            b'{' => groups.push(now),
            b'}' if deeper > 0 => deeper -= 1,
            b'}' => {
                if groups.len() > 1 {
                    groups.pop();
                }
            }
            b'\r' | b'\n' => {}
            b'\\' => {
                let Some(&next) = bytes.get(at) else {
                    break;
                };
                if !next.is_ascii_alphabetic() {
                    at += 1;
                    match next {
                        b'\'' => {
                            let code = bytes
                                .get(at..at + 2)
                                .and_then(|two| std::str::from_utf8(two).ok())
                                .and_then(|two| u8::from_str_radix(two, 16).ok());
                            at += 2;
                            if skip > 0 {
                                skip -= 1;
                            } else if let Some(code) = code {
                                say(&mut paper, western(code));
                            }
                        }
                        b'~' => say(&mut paper, ' '),
                        b'_' => say(&mut paper, '-'),
                        // What a program that does not know it is to leave out.
                        b'*' => {
                            if let Some(group) = groups.last_mut() {
                                group.said = false;
                            }
                        }
                        b'\\' | b'{' | b'}' => say(&mut paper, char::from(next)),
                        b'\n' | b'\r' => paper.end_line(),
                        _ => {}
                    }
                    continue;
                }
                let word = at;
                while bytes.get(at).is_some_and(u8::is_ascii_alphabetic) {
                    at += 1;
                }
                let command = &bytes[word..at];
                let number = at;
                if bytes.get(at) == Some(&b'-') {
                    at += 1;
                }
                while bytes.get(at).is_some_and(u8::is_ascii_digit) {
                    at += 1;
                }
                let number = std::str::from_utf8(&bytes[number..at])
                    .ok()
                    .and_then(|said| said.parse::<i64>().ok());
                if bytes.get(at) == Some(&b' ') {
                    at += 1;
                }
                let off = number == Some(0);
                match command {
                    b"par" | b"line" | b"sect" if now.said => {
                        if cells.is_empty() {
                            paper.end_line();
                        } else {
                            paper.say("\n");
                        }
                    }
                    b"tab" => say(&mut paper, '\t'),
                    b"cell" if now.said => cells.push(paper.take_line()),
                    b"row" if now.said => {
                        let line = row(&std::mem::take(&mut cells));
                        paper.say(&line);
                        paper.end_line();
                    }
                    b"page" if now.said => {
                        page += 1;
                        paper.begin(&format!("page {page}"), "");
                    }
                    b"emdash" => say(&mut paper, '\u{2014}'),
                    b"endash" => say(&mut paper, '\u{2013}'),
                    b"bullet" => say(&mut paper, '\u{2022}'),
                    b"lquote" => say(&mut paper, '\u{2018}'),
                    b"rquote" => say(&mut paper, '\u{2019}'),
                    b"ldblquote" => say(&mut paper, '\u{201C}'),
                    b"rdblquote" => say(&mut paper, '\u{201D}'),
                    b"u" => {
                        let code = number.unwrap_or(0);
                        let code = if code < 0 { code + 65_536 } else { code };
                        let said = u32::try_from(code).ok().and_then(char::from_u32);
                        say(&mut paper, said.unwrap_or('\u{FFFD}'));
                        skip = now.stand_in;
                    }
                    b"bin" => {
                        at = at.saturating_add(usize::try_from(number.unwrap_or(0)).unwrap_or(0));
                    }
                    _ => {
                        if let Some(group) = groups.last_mut() {
                            match command {
                                b"v" => group.hidden = !off,
                                b"deleted" => group.struck = !off,
                                b"uc" => {
                                    group.stand_in = number
                                        .and_then(|n| usize::try_from(n).ok())
                                        .unwrap_or(1)
                                        .min(16);
                                }
                                b"plain" => (group.hidden, group.struck) = (false, false),
                                b"fonttbl" | b"colortbl" | b"stylesheet" | b"info" | b"pict"
                                | b"header" | b"headerl" | b"headerr" | b"headerf" | b"footer"
                                | b"footerl" | b"footerr" | b"footerf" | b"object"
                                | b"listtable" | b"revtbl" | b"themedata" | b"datastore"
                                | b"fldinst" => group.said = false,
                                _ => {}
                            }
                        }
                    }
                }
            }
            byte if skip > 0 => {
                let _ = byte;
                skip -= 1;
            }
            byte => say(&mut paper, western(byte)),
        }
    }
    let mut holds = Vec::new();
    if hidden > 0 {
        holds.push("hidden words, left out".to_owned());
    }
    if struck > 0 {
        holds.push("words struck out, left out".to_owned());
    }
    let (words, pictures) = paper.finish();
    Ok(Document {
        kind: Kind::Writing,
        words,
        pages: (page > 1).then_some(page),
        pictures,
        holds,
    })
}

/// The letter `code` is in the alphabet Windows writes western languages in.
fn western(code: u8) -> char {
    const UNLIKE: [char; 32] = [
        '€', '\u{FFFD}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{FFFD}', 'Ž',
        '\u{FFFD}', '\u{FFFD}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ',
        '\u{FFFD}', 'ž', 'Ÿ',
    ];
    match code {
        0x80..=0x9F => UNLIKE[usize::from(code - 0x80)],
        code => char::from(code),
    }
}
