//! Recordings: how long one is, and a part of it as sound any model that hears takes:
//! one voice, so many samples a second, with nothing of how it was kept. Each is read where
//! it is, since one may be gigabytes.

use std::path::Path;
use std::time::{Duration, Instant};

use oath_core::look::{Asked, Form, Found, Given, Kind, RECORDING_WITHIN, Refused, What};
use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::errors::Error;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatReader, SeekMode, SeekTo, Track, TrackType};
use symphonia::core::io::MediaSourceStream;
use symphonia::core::units::Time;

use crate::Taken;
use crate::programs::{self, Cut, Recording};

/// The most sound given at once, in thousandths of a second.
///
/// **Provisional**: an hour, which at 16,000 samples a second is 115 MB.
const LONGEST: u64 = 60 * 60 * 1_000;

/// Whether `bytes` begin as something with sound or moving pictures in it does.
pub(crate) fn is_a_recording(bytes: &[u8]) -> bool {
    let at = |from: usize, what: &[u8]| bytes.get(from..from + what.len()) == Some(what);
    // An MP3 with nothing before its sound, or AAC: a frame's first bytes, which say
    // things no frame says where they are something else's.
    let framed = bytes.len() > 4
        && bytes[0] == 0xFF
        && bytes[1] & 0xE0 == 0xE0
        && bytes[1] & 0x18 != 0x08
        && (bytes[1] & 0x06 != 0 || bytes[1] & 0xF0 == 0xF0)
        && bytes[2] & 0xF0 != 0xF0
        && bytes[2] & 0x0C != 0x0C;
    at(0, b"ID3")
        || at(0, b"OggS")
        || at(0, b"fLaC")
        || at(0, b"caff")
        || at(0, b"\x1A\x45\xDF\xA3")
        || at(0, b"RIFF") && (at(8, b"WAVE") || at(8, b"AVI "))
        || at(0, b"FORM") && (at(8, b"AIFF") || at(8, b"AIFC"))
        || at(0, b"FLV")
        || at(0, b"\x30\x26\xB2\x75\x8E\x66\xCF\x11")
        || at(4, b"ftyp")
        || framed
}

/// Read the recording at `file`, which begins with `head`.
pub(crate) fn read(file: &Path, head: &[u8], asked: &Asked) -> Taken {
    let format = format_of(head, &asked.name);
    let recording = Recording {
        file,
        format: &format.clone(),
        deadline: Instant::now()
            + asked.within.map_or(RECORDING_WITHIN, |within| {
                Duration::from_millis(within).min(RECORDING_WITHIN)
            }),
    };
    let opened = open(file, &asked.name);
    let video = match &opened {
        Some(opened) => opened.first_track(TrackType::Video).is_some(),
        None => !matches!(
            format.as_str(),
            "mp3" | "wav" | "ogg" | "flac" | "aiff" | "m4a"
        ),
    };
    let millis = opened
        .as_ref()
        .and_then(|opened| opened.tracks().iter().filter_map(length).max())
        .or_else(|| recording.length());
    if opened.is_none() && millis.is_none() {
        return Err(if programs::hears() {
            Refused::Damaged {
                detail: "no sound or picture could be found in it".to_owned(),
            }
        } else {
            Refused::Needs {
                program: "ffmpeg".to_owned(),
                does: "read a recording of this kind".to_owned(),
            }
        });
    }
    let mut found = Found {
        kind: if video { Kind::Video } else { Kind::Sound },
        format,
        pages: None,
        sheets: Vec::new(),
        millis,
        pixels: None,
        holds: Vec::new(),
        lost: Vec::new(),
        given: Vec::new(),
    };
    let mut parts = Vec::new();
    let Some(show) = &asked.show else {
        return Ok((found, parts));
    };
    let from = show.from.unwrap_or(0);
    let until = show.until.or(millis).unwrap_or(u64::MAX);
    if from >= until || millis.is_some_and(|millis| from >= millis) {
        return Err(Refused::NotThere {
            detail: format!(
                "is {} long",
                millis.map_or_else(|| "shorter".to_owned(), clock)
            ),
        });
    }
    match show.form {
        Form::Sound { rate } => {
            let mut until = until;
            if until - from > LONGEST {
                until = from + LONGEST;
                found.lost.push(format!("the sound after {}", clock(until)));
            }
            let heard = opened.and_then(|opened| {
                let again = || open(file, &asked.name);
                decode(opened, again, from, until, rate)
            });
            let wav = match heard {
                Some(samples) => wave(&samples, rate),
                // A codec the reader does not know.
                None => recording.sound(from, until, rate)?,
            };
            found.given.push(Given {
                what: What::Sound {
                    from,
                    until: until.min(millis.unwrap_or(until)),
                },
                media_type: "audio/wav".to_owned(),
                bytes: wav.len() as u64,
            });
            parts.push(wav);
        }
        Form::Clip {
            side,
            frames,
            bytes,
        } if video => {
            let until = until.min(millis.unwrap_or(until));
            let cut = recording.clip((from, until), side, frames, bytes)?;
            let until = cut.until;
            give(&mut found, &mut parts, What::Clip { from, until }, cut);
        }
        Form::Voice | Form::Clip { .. } => {
            let cut = recording.voice(from, until.min(millis.unwrap_or(until)))?;
            let until = cut.until;
            give(&mut found, &mut parts, What::Sound { from, until }, cut);
        }
        Form::Pictures { side } if video => {
            let until = until.min(millis.unwrap_or(until));
            let frames = recording.frames(from, until, show.most, side)?;
            if let Some(until) = frames.until {
                found.lost.push(format!(
                    "the frames after {}, which took too long to find: ask for a shorter part",
                    clock(until)
                ));
            }
            for (number, (at, frame)) in (1..).zip(frames.found) {
                found.given.push(Given {
                    what: What::Page {
                        number,
                        at: Some(at),
                    },
                    media_type: "image/jpeg".to_owned(),
                    bytes: frame.len() as u64,
                });
                parts.push(frame);
            }
        }
        _ => {}
    }
    Ok((found, parts))
}

/// Give `cut`, which is `what` of it.
fn give(found: &mut Found, parts: &mut Vec<Vec<u8>>, what: What, cut: Cut) {
    found.given.push(Given {
        what,
        media_type: cut.media_type.to_owned(),
        bytes: cut.bytes.len() as u64,
    });
    parts.push(cut.bytes);
}

/// `millis` as a person reads a clock.
pub(crate) fn clock(millis: u64) -> String {
    let seconds = millis / 1_000;
    let (hours, minutes, seconds) = (seconds / 3_600, seconds / 60 % 60, seconds % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// The ending such a file has, by what it begins with, or else by the one it has.
fn format_of(bytes: &[u8], name: &str) -> String {
    let ending = name
        .rsplit_once('.')
        .map(|(_, ending)| ending.to_ascii_lowercase())
        .filter(|ending| ending.len() <= 5 && ending.bytes().all(|b| b.is_ascii_alphanumeric()));
    let at = |from: usize, what: &[u8]| bytes.get(from..from + what.len()) == Some(what);
    let known = if at(0, b"fLaC") {
        "flac"
    } else if at(8, b"WAVE") {
        "wav"
    } else if at(8, b"AVI ") {
        "avi"
    } else if at(0, b"FORM") {
        "aiff"
    } else if at(0, b"ID3") {
        "mp3"
    } else {
        return ending.unwrap_or_else(|| {
            let kind = if at(0, b"OggS") {
                "ogg"
            } else if at(0, b"\x1A\x45\xDF\xA3") {
                "webm"
            } else if at(4, b"ftyp") {
                "mp4"
            } else {
                "mp3"
            };
            kind.to_owned()
        });
    };
    known.to_owned()
}

fn open(file: &Path, name: &str) -> Option<Box<dyn FormatReader>> {
    let file = std::fs::File::open(file).ok()?;
    let source = MediaSourceStream::new(Box::new(file), Default::default());
    let mut hint = Hint::new();
    if let Some((_, ending)) = name.rsplit_once('.') {
        hint.with_extension(ending);
    }
    symphonia::default::get_probe()
        .probe(&hint, source, Default::default(), Default::default())
        .ok()
}

/// How long `track` is, in thousandths of a second, where it says.
fn length(track: &Track) -> Option<u64> {
    let base = track.time_base?;
    let duration = track.duration?;
    millis(base.calc_duration(duration)?.as_secs_f64())
}

fn millis(seconds: f64) -> Option<u64> {
    (seconds.is_finite() && seconds >= 0.0).then(|| (seconds * 1_000.0).round() as u64)
}

/// The sound `opened` holds from `from` until `until`, as one voice of `rate` samples a
/// second, sought and not read from its beginning; nothing where its codec is not known.
/// It is opened `again` where it could not be sought in.
fn decode(
    mut opened: Box<dyn FormatReader>,
    again: impl FnOnce() -> Option<Box<dyn FormatReader>>,
    from: u64,
    until: u64,
    rate: u32,
) -> Option<Vec<i16>> {
    /// How long before what is wanted it is read from: what is heard then is made of what
    /// went before it.
    const BEFORE: u64 = 1_000;
    let track = opened.default_track(TrackType::Audio)?;
    let (id, base) = (track.id, track.time_base?);
    let begins = from.saturating_sub(BEFORE);
    if begins > 0 {
        let sought = Time::try_from_secs_f64(begins as f64 / 1_000.0).is_some_and(|time| {
            let to = SeekTo::Time {
                time,
                track_id: Some(id),
            };
            // No later than asked: what it says it found is the truth of it.
            opened.seek(SeekMode::Accurate, to).is_ok_and(|found| {
                base.calc_time(found.actual_ts)
                    .and_then(|at| millis(at.as_secs_f64()))
                    .is_some_and(|at| at <= from)
            })
        });
        if !sought {
            opened = again()?;
        }
    }
    let track = opened.default_track(TrackType::Audio)?;
    let mut decoder = symphonia::default::get_codecs()
        .make_audio_decoder(
            track.codec_params.as_ref()?.audio()?,
            &AudioDecoderOptions::default(),
        )
        .ok()?;
    let mut held: Vec<f32> = Vec::new();
    let mut of_rate = 0;
    let mut interleaved: Vec<f32> = Vec::new();
    while let Ok(Some(packet)) = opened.next_packet() {
        if packet.track_id != id {
            continue;
        }
        let begins = millis(base.calc_time(packet.pts)?.as_secs_f64()).unwrap_or(0);
        if begins >= until {
            break;
        }
        let decoded = match decoder.decode(&packet) {
            Ok(decoded) => decoded,
            Err(Error::DecodeError(_)) => continue,
            Err(_) => break,
        };
        let frames = decoded.frames();
        if frames == 0 {
            continue;
        }
        of_rate = decoded.spec().rate();
        interleaved.resize(decoded.samples_interleaved(), 0.0);
        decoded.copy_to_slice_interleaved(&mut interleaved);
        let voices = interleaved.len() / frames;
        for (at, frame) in interleaved.chunks_exact(voices.max(1)).enumerate() {
            let when = begins + at as u64 * 1_000 / u64::from(of_rate.max(1));
            if when >= from && when < until {
                held.push(frame.iter().sum::<f32>() / voices as f32);
            }
        }
    }
    (of_rate > 0 && !held.is_empty()).then(|| resampled(&held, of_rate, rate))
}

/// `held`, sound of `from` samples a second, as `to` a second: each the sound around it,
/// with nothing left of what so few could not carry.
fn resampled(held: &[f32], from: u32, to: u32) -> Vec<i16> {
    let whole = |sample: f32| (sample.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16;
    if from == to {
        return held.iter().copied().map(whole).collect();
    }
    let step = f64::from(from) / f64::from(to);
    // Wider as fewer samples are kept, so that what is too high to keep is averaged out.
    let wide = step.max(1.0);
    let reach = (8.0 * wide).ceil() as isize;
    let count = (held.len() as f64 / step) as usize;
    (0..count)
        .map(|at| {
            let centre = at as f64 * step;
            let near = centre.floor() as isize;
            let (mut sum, mut weights) = (0.0, 0.0);
            for one in near - reach + 1..=near + reach {
                let Some(sample) = usize::try_from(one).ok().and_then(|one| held.get(one)) else {
                    continue;
                };
                let away = (one as f64 - centre) / wide;
                let sinc = if away.abs() < 1e-9 {
                    1.0
                } else {
                    (std::f64::consts::PI * away).sin() / (std::f64::consts::PI * away)
                };
                let window = 0.5 + 0.5 * (std::f64::consts::PI * away / 8.0).cos();
                let weight = if away.abs() < 8.0 { sinc * window } else { 0.0 };
                sum += f64::from(*sample) * weight;
                weights += weight;
            }
            whole(if weights.abs() > 1e-9 {
                (sum / weights) as f32
            } else {
                0.0
            })
        })
        .collect()
}

/// `samples` as a WAV file of one voice.
fn wave(samples: &[i16], rate: u32) -> Vec<u8> {
    let bytes = u32::try_from(samples.len() * 2).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(44 + samples.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&bytes.saturating_add(36).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&rate.saturating_mul(2).to_le_bytes());
    out.extend_from_slice(b"\x02\0\x10\0data");
    out.extend_from_slice(&bytes.to_le_bytes());
    for sample in samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second and a half of a tone, two voices, as a WAV file.
    fn tone(rate: u32, pitch: f64) -> Vec<u8> {
        let samples: Vec<i16> = (0..rate * 3 / 2)
            .map(|at| {
                let when = f64::from(at) / f64::from(rate);
                ((when * pitch * std::f64::consts::TAU).sin() * 20_000.0) as i16
            })
            .collect();
        wave(&samples, rate)
    }

    fn asked(form: Form, from: Option<u64>, until: Option<u64>) -> Asked {
        Asked {
            name: "call.wav".into(),
            show: Some(oath_core::look::Show {
                form,
                from,
                until,
                ..Default::default()
            }),
            ..Asked::default()
        }
    }

    fn heard(bytes: Vec<u8>, asked: &Asked) -> Taken {
        crate::look(bytes, asked)
    }

    fn loudness(wav: &[u8]) -> f64 {
        let samples: Vec<f64> = wav[44..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|two| f64::from(i16::from_le_bytes([two[0], two[1]])))
            .collect();
        (samples.iter().map(|one| one * one).sum::<f64>() / samples.len() as f64).sqrt()
    }

    // A part of a recording is as long as was asked, of the rate asked, and sounds as it
    // did; what is too high for so few samples is gone, not heard as something else.
    #[test]
    fn a_part_of_a_recording_is_that_part_of_it() {
        let form = Form::Sound { rate: 16_000 };
        let (found, parts) =
            heard(tone(48_000, 440.0), &asked(form, Some(250), Some(1_250))).unwrap();
        assert_eq!((found.kind, found.millis), (Kind::Sound, Some(1_500)));
        assert_eq!(parts[0].len(), 44 + 16_000 * 2);
        assert!((loudness(&parts[0]) - 14_142.0).abs() < 300.0);

        let (_, high) = heard(tone(48_000, 11_000.0), &asked(form, None, None)).unwrap();
        assert!(loudness(&high[0]) < 300.0, "{}", loudness(&high[0]));

        let refused = heard(tone(8_000, 440.0), &asked(form, Some(2_000), None)).unwrap_err();
        assert_eq!(refused.to_string(), "is 0:01 long");
        assert_eq!(clock(3_725_000), "1:02:05");
    }
}
