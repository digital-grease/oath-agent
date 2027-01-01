//! What only another program of this machine's can do, asked of it where it is there:
//! LibreOffice, to lay out what an office program wrote; FFmpeg, for what is seen in a
//! video and for sound of kinds nothing here knows; Tesseract, for the words of a scan;
//! libheif, for a photograph a phone took. Each runs in the sandbox this does, on the one
//! file, with nothing of the person's: no network, no home, no folder.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use oath_core::look::{FFMPEG, HEIF, Helper, OFFICE, Refused, TESSERACT};

/// How long one may take.
///
/// **Provisional**: LibreOffice's first start, and a long document; the sandbox ends the
/// whole not long after.
const LONGEST: Duration = Duration::from_secs(90);

/// The most of what one says that is read.
const MOST_SAID: u64 = 8 * 1024 * 1024;

/// `helper`, where this machine has it.
fn program(helper: &Helper) -> Option<PathBuf> {
    helper.below(Path::new("/"))
}

fn needed(helper: &Helper, does: &str) -> Result<PathBuf, Refused> {
    program(helper).ok_or_else(|| Refused::Needs {
        program: helper.names[0].to_owned(),
        does: does.to_owned(),
    })
}

/// A folder of the sandbox's own that a program works in, removed when it is let go.
pub(crate) struct Bench(PathBuf);

impl Bench {
    /// One with `bytes` in it as the file `name`.
    pub(crate) fn with(bytes: &[u8], name: &str) -> Result<(Self, PathBuf), Refused> {
        Self::laid(name, |file| std::fs::write(file, bytes))
    }

    /// One in which `file`, which stays where it is, is also called `name`: what reads one
    /// may tell its kind by its ending.
    fn naming(file: &Path, name: &str) -> Result<(Self, PathBuf), Refused> {
        let file = std::path::absolute(file).map_err(|error| Refused::Damaged {
            detail: error.to_string(),
        })?;
        Self::laid(name, |named| std::os::unix::fs::symlink(&file, named))
    }

    fn laid(
        name: &str,
        lay: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(Self, PathBuf), Refused> {
        static MADE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let folder =
            std::env::temp_dir().join(format!("oath-look-{}-{number}", std::process::id()));
        let file = folder.join(name);
        std::fs::create_dir_all(&folder)
            .and_then(|()| lay(&file))
            .map_err(|_| Refused::TooMuch {
                detail: "there is no room for a copy of it".to_owned(),
            })?;
        Ok((Self(folder), file))
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a program said.
struct Said {
    out: Vec<u8>,
    err: String,
    done: bool,
}

/// Run `command`, ended when it takes too long.
fn run(command: &mut Command) -> Option<Said> {
    run_until(command.stdin(Stdio::null()), Instant::now() + LONGEST)
}

/// How long one that was told to end may take to.
const ENDS_WITHIN: Duration = Duration::from_secs(20);

/// Run `command`, FFmpeg, until `deadline`: told then to end, by the letter it takes for it,
/// it finishes what it is writing, so that what it had done by then is whole.
fn run_to(command: &mut Command, deadline: Instant) -> Option<Said> {
    run_until(command.stdin(Stdio::piped()), deadline)
}

fn run_until(command: &mut Command, deadline: Instant) -> Option<Said> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let (out, err) = (child.stdout.take()?, child.stderr.take()?);
    let read = |mut from: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut said = Vec::new();
            let _ = from.by_ref().take(MOST_SAID).read_to_end(&mut said);
            // Read past it, so that nothing waits to be heard.
            let _ = std::io::copy(&mut from, &mut std::io::sink());
            said
        })
    };
    let (out, err) = (read(Box::new(out)), read(Box::new(err)));
    let mut asked = child.stdin.take();
    let mut deadline = deadline;
    let done = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) if asked.is_some() => {
                let told = asked.take().map(|mut asked| asked.write_all(b"q"));
                deadline = match told {
                    Some(Ok(())) => Instant::now() + ENDS_WITHIN,
                    _ => deadline,
                };
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    Some(Said {
        out: out.join().ok()?,
        err: String::from_utf8_lossy(&err.join().ok()?).into_owned(),
        done,
    })
}

/// Whether this machine can lay out what an office program wrote.
pub(crate) fn lays_out() -> bool {
    program(&OFFICE).is_some()
}

/// `bytes`, a file of the `format` that ending names, as LibreOffice writes it `to`
/// another: `pdf`, or a kind this reads.
pub(crate) fn converted(
    bytes: &[u8],
    format: &str,
    to: &str,
    does: &str,
) -> Result<Vec<u8>, Refused> {
    let office = needed(&OFFICE, does)?;
    let (bench, file) = Bench::with(bytes, &format!("file.{format}"))?;
    let profile = format!("-env:UserInstallation=file://{}/profile", bench.0.display());
    run(Command::new(office)
        .arg(profile)
        .args(["--headless", "--norestore", "--convert-to", to, "--outdir"])
        .arg(bench.0.join("out"))
        .arg(&file));
    std::fs::read(bench.0.join(format!("out/file.{to}"))).map_err(|_| Refused::Damaged {
        detail: "LibreOffice could not open it".to_owned(),
    })
}

/// Whether this machine reads recordings of every kind.
pub(crate) fn hears() -> bool {
    program(&FFMPEG).is_some()
}

fn seconds(millis: u64) -> String {
    format!("{}.{:03}", millis / 1_000, millis % 1_000)
}

/// A recording or a video that FFmpeg reads, where it is.
pub(crate) struct Recording<'f> {
    pub(crate) file: &'f Path,
    /// The ending a file of its kind has.
    pub(crate) format: &'f str,
    /// When what reads it is told to end.
    pub(crate) deadline: Instant,
}

/// A part of a recording, written anew.
pub(crate) struct Cut {
    pub(crate) bytes: Vec<u8>,
    pub(crate) media_type: &'static str,
    /// Until when in the recording it goes: less far than was asked where its time was up, or
    /// the bytes it may be were reached.
    pub(crate) until: u64,
}

/// The frames found in a part of a video, each with when it is.
pub(crate) struct Frames {
    pub(crate) found: Vec<(u64, Vec<u8>)>,
    /// How far into it they were looked for, where that is not to its end.
    pub(crate) until: Option<u64>,
}

/// What writes moving pictures, the first that a build of FFmpeg has and that works: many are
/// built without one or another for its licence, and some have one in name alone.
const WRITERS: [&str; 4] = ["libx264", "libopenh264", "libvpx-vp9", "mpeg4"];

/// How `writer` writes moving pictures in no more than `rate` bits a second: as good as is
/// wanted in fewer where that is enough.
fn written_by(command: &mut Command, writer: &str, rate: u64) {
    let (most, held) = (rate.to_string(), (2 * rate).to_string());
    let wanted = |bits: u64| rate.min(bits).to_string();
    command.args(["-c:v", writer]);
    match writer {
        "libx264" => command.args(["-preset", "veryfast", "-crf", "28"]),
        "libvpx-vp9" => command.args(["-deadline", "realtime", "-cpu-used", "7", "-crf", "38"]),
        "libopenh264" => command.args(["-b:v", &wanted(400_000)]),
        _ => command.args(["-b:v", &wanted(800_000)]),
    };
    if writer == "libvpx-vp9" {
        command.args(["-b:v", &most]);
    }
    command.args(["-maxrate", &most, "-bufsize", &held]);
}

/// Sound as what every build of FFmpeg writes of itself, and every provider that hears takes.
const AAC: &[&str] = &["aac", "-b:a", "32k"];

/// How many samples a second of sound made small keeps: what the providers keep of it.
const VOICE_RATE: &str = "24000";

/// What that sound takes, in bits a second, with what holds it; and the least moving pictures
/// are made of: fewer, and nothing could be told in them.
const SOUND: u64 = 36_000;
const LEAST_PICTURE: u64 = 40_000;

/// Nothing a recording says beside what is seen and heard in it: who made it and where,
/// what its parts are called, its subtitles, and what else was written into it.
const ALONE: [&str; 6] = ["-map_metadata", "-1", "-map_chapters", "-1", "-sn", "-dn"];

impl Recording<'_> {
    fn bench(&self) -> Result<(Bench, PathBuf), Refused> {
        Bench::naming(self.file, &format!("file.{}", self.format))
    }

    /// How long it is, in thousandths of a second, as FFmpeg reads it.
    pub(crate) fn length(&self) -> Option<u64> {
        let (_bench, file) = self.bench().ok()?;
        length_of(&file)
    }

    /// The sound of it from `from` until `until`, as one voice in a WAV file.
    pub(crate) fn sound(&self, from: u64, until: u64, rate: u32) -> Result<Vec<u8>, Refused> {
        let ffmpeg = needed(&FFMPEG, "read sound of this kind")?;
        let (bench, file) = self.bench()?;
        let out = bench.0.join("out.wav");
        let mut command = Command::new(ffmpeg);
        part(&mut command, &[], &file, from, until);
        command.args(["-vn", "-ac", "1", "-ar", &rate.to_string()]);
        command.args(["-c:a", "pcm_s16le"]).args(ALONE).arg(&out);
        let said = run_to(&mut command, self.deadline);
        match std::fs::read(&out) {
            Ok(wav) if said.is_some_and(|said| said.done) => Ok(wav),
            _ => Err(silent()),
        }
    }

    /// The sound of it from `from` until `until`, as one voice made small.
    pub(crate) fn voice(&self, from: u64, until: u64) -> Result<Cut, Refused> {
        let ffmpeg = needed(&FFMPEG, "make sound small enough to send")?;
        let (bench, file) = self.bench()?;
        let out = bench.0.join("out.m4a");
        let mut command = Command::new(ffmpeg);
        part(&mut command, &[], &file, from, until);
        command.args(["-vn", "-ac", "1", "-ar", VOICE_RATE, "-c:a"]);
        command.args(AAC).args(ALONE).arg(&out);
        run_to(&mut command, self.deadline);
        cut(&out, "audio/mp4", from, until).ok_or_else(|| {
            if about(&file).is_some_and(|about| about.contains(": Audio: ")) {
                // It may be heard as it is.
                Refused::Damaged {
                    detail: "its sound could not be made small".to_owned(),
                }
            } else {
                silent()
            }
        })
    }

    /// The part of it from `from` until `until`, its sound with it, `side` pixels at most on
    /// the longer side and `frames` of a thousand seconds, in no more than `bytes`.
    pub(crate) fn clip(
        &self,
        (from, until): (u64, u64),
        side: u32,
        frames: u32,
        bytes: u64,
    ) -> Result<Cut, Refused> {
        let ffmpeg = needed(&FFMPEG, "cut a part out of a video and make it small")?;
        let (bench, file) = self.bench()?;
        let frames = frames.max(1);
        let every = 1_000_000 / u64::from(frames);
        // A picture as often as is wanted, or a little less.
        let mut keys = self.keys_come_within(&ffmpeg, &file, from, until, every + every / 4);
        let pace = format!(
            "showinfo,fps={frames}/1000,scale='min({side},iw*sar)':'min({side},ih)':\
             force_original_aspect_ratio=decrease:force_divisible_by=2,setsar=1,format=yuv420p"
        );
        // What holds it is some of it too. Where the rest would not hold the whole part, as
        // plain as it may be, as much of it as it does.
        let bits = (bytes - bytes / 16) * 8;
        let longest = bits * 1_000 / (LEAST_PICTURE + SOUND);
        let mut until = until.min(from.saturating_add(longest.max(1)));
        for writer in WRITERS {
            let (holds, sound, hertz): (_, &[&str], _) = if writer == "libvpx-vp9" {
                ("webm", &["libopus", "-b:a", "32k"], "48000")
            } else {
                ("mp4", AAC, VOICE_RATE)
            };
            // Once more, shorter, where it came out larger than it was held to; and with every
            // frame of it read, where those that stand by themselves are too few.
            for _ in 0..3 {
                if Instant::now() >= self.deadline {
                    break;
                }
                let out = bench.0.join(format!("out.{holds}"));
                let span = until.saturating_sub(from).max(1);
                let mut command = Command::new(&ffmpeg);
                part(&mut command, keys_alone(keys), &file, from, until);
                // Each frame read says when it is where they are few.
                let pace = pace
                    .strip_prefix("showinfo,")
                    .filter(|_| !keys)
                    .unwrap_or(&pace);
                command.args(["-map", "0:v:0", "-map", "0:a:0?", "-vf", pace]);
                written_by(
                    &mut command,
                    writer,
                    (bits * 1_000 / span).saturating_sub(SOUND).max(1_000),
                );
                command.args(["-ac", "1", "-ar", hertz, "-c:a"]).args(sound);
                let said = run_to(command.args(ALONE).arg(&out), self.deadline);
                // Rarer further on than where it was asked.
                if keys && said.is_some_and(|said| said.done && widest(&said.err, span) > 2 * every)
                {
                    keys = false;
                    continue;
                }
                let media_type = if holds == "webm" {
                    "video/webm"
                } else {
                    "video/mp4"
                };
                let Some(cut) = cut(&out, media_type, from, until) else {
                    break;
                };
                let size = cut.bytes.len() as u64;
                if size <= bytes {
                    return Ok(cut);
                }
                until = from + (span * bytes / size * 9 / 10).max(1);
            }
        }
        Err(Refused::Damaged {
            detail: "no part of it could be cut out".to_owned(),
        })
    }

    /// Frames of it from `from` until `until`, `side` pixels at most on the longer side: at an
    /// even pace, and where one scene gives way to another, at most `most` of them.
    pub(crate) fn frames(
        &self,
        from: u64,
        until: u64,
        most: Option<u32>,
        side: u32,
    ) -> Result<Frames, Refused> {
        let ffmpeg = needed(&FFMPEG, "show what is seen in a video")?;
        let (bench, file) = self.bench()?;
        let most = most.unwrap_or(20).clamp(1, 200);
        let span = until.saturating_sub(from).max(1);
        let every = (span / u64::from(most)).max(1);
        let pace = seconds(every);
        // A change of scene is shown where it is half as long after the one before, so that no
        // more than as many again are found, and all of it is looked through however often its
        // scene changes. Each is a key frame where the rest of them come often enough.
        let half = seconds((every / 2).max(1));
        let wanted = format!(
            "select='isnan(prev_selected_t)+gte(t-prev_selected_t,{pace})\
             +gt(scene,0.4)*gte(t-prev_selected_t,{half})',\
             scale='min({side},iw)':'min({side},ih)':force_original_aspect_ratio=decrease,showinfo"
        );
        let mut keys = self.keys_come_within(&ffmpeg, &file, from, until, every / 2);
        let (mut found, said) = loop {
            let mut command = Command::new(&ffmpeg);
            part(&mut command, keys_alone(keys), &file, from, from + span);
            command.args(["-an", "-sn", "-vf", &wanted, "-fps_mode", "passthrough"]);
            command.args(["-frames:v", &(most * 2 + 2).to_string(), "-q:v", "3"]);
            command.args(["-map_metadata", "-1"]);
            let said = run_to(command.arg(bench.0.join("frame-%05d.jpg")), self.deadline)
                .ok_or_else(|| Refused::TooMuch {
                    detail: "its frames took too long to find: ask for a shorter part".to_owned(),
                })?;
            // Rarer further on than where it was asked.
            if keys && widest(&said.err, span) > 2 * every && Instant::now() < self.deadline {
                keys = false;
                continue;
            }
            break (Vec::new(), said);
        };
        for (number, at) in (1..).zip(times(&said.err)) {
            let Ok(frame) = std::fs::read(bench.0.join(format!("frame-{number:05}.jpg"))) else {
                break;
            };
            found.push((from + at, frame));
        }
        let Some((last, _)) = found.last() else {
            return Err(Refused::Damaged {
                detail: "nothing could be seen in it".to_owned(),
            });
        };
        // Told to end, it had looked as far as the last it found, and a little on.
        let until = (Instant::now() >= self.deadline).then(|| (last + 1).min(until));
        let step = found.len().div_ceil(most as usize).max(1);
        Ok(Frames {
            found: found.into_iter().step_by(step).collect(),
            until,
        })
    }

    /// Whether the frames that stand by themselves, which are read many times faster than
    /// every frame is, come within `often` thousandths of a second of one another: as they
    /// do in what begins the part from `from` until `until`.
    fn keys_come_within(
        &self,
        ffmpeg: &Path,
        file: &Path,
        from: u64,
        until: u64,
        often: u64,
    ) -> bool {
        /// The least of it that is asked: some of those a screen's recording has, which are
        /// the furthest apart.
        const ASKED: u64 = 60_000;
        // Enough that two of them so far apart would show.
        let asked = often.saturating_mul(2).max(ASKED);
        let until = until.min(from.saturating_add(asked));
        let mut command = Command::new(ffmpeg);
        part(&mut command, keys_alone(true), file, from, until);
        command.args(["-map", "0:v:0", "-vf", "scale=16:16,showinfo"]);
        command.args(["-fps_mode", "passthrough", "-f", "null", "-"]);
        let soon = self.deadline.min(Instant::now() + LONGEST);
        let Some(said) = run_to(&mut command, soon).filter(|said| said.done) else {
            return false;
        };
        widest(&said.err, until.saturating_sub(from)) <= often
    }
}

/// The longest time without a frame, among those FFmpeg said it showed of a part `span` long.
fn widest(said: &str, span: u64) -> u64 {
    let mut before = 0;
    times(said)
        .into_iter()
        .chain([span])
        .map(|at| at.saturating_sub(std::mem::replace(&mut before, at)))
        .max()
        .unwrap_or(span)
}

/// What has FFmpeg read no frame but those that stand by themselves, where `alone`.
const fn keys_alone(alone: bool) -> &'static [&'static str] {
    if alone {
        &["-skip_frame:v", "nokey"]
    } else {
        &[]
    }
}

/// Have `command` read `file` from `from` until `until`, `how` it is to be read.
fn part(command: &mut Command, how: &[&str], file: &Path, from: u64, until: u64) {
    command.args(["-hide_banner", "-y"]).args(how);
    command.args(["-ss", &seconds(from)]);
    if until != u64::MAX {
        command.args(["-t", &seconds(until.saturating_sub(from))]);
    }
    command.arg("-i").arg(file);
}

/// When each frame was that FFmpeg said it showed, in thousandths of a second from where it
/// began.
fn times(said: &str) -> Vec<u64> {
    said.lines()
        .filter(|line| line.contains("showinfo"))
        .filter_map(|line| line.split_once("pts_time:"))
        .filter_map(|(_, at)| at.split_whitespace().next()?.parse::<f64>().ok())
        .map(|at| (at.max(0.0) * 1_000.0).round() as u64)
        .collect()
}

/// What FFmpeg says of the recording at `file`: how long it is, and what is in it.
fn about(file: &Path) -> Option<String> {
    let mut command = Command::new(program(&FFMPEG)?);
    command.args(["-nostdin", "-hide_banner", "-i"]).arg(file);
    run(&mut command).map(|said| said.err)
}

/// How long the recording at `file` is, in thousandths of a second, as FFmpeg reads it.
fn length_of(file: &Path) -> Option<u64> {
    let about = about(file)?;
    let at = about.split_once("Duration: ")?.1;
    let clock = at.split(',').next()?.trim();
    let mut millis = 0.0;
    for part in clock.split(':') {
        millis = millis * 60.0 + part.parse::<f64>().ok()?;
    }
    Some((millis * 1_000.0).round() as u64)
}

/// What was written to `out` of the part from `from` until `until`, where it holds anything.
fn cut(out: &Path, media_type: &'static str, from: u64, until: u64) -> Option<Cut> {
    /// How much shorter than it was asked for a part may be and be all of it: its last
    /// picture stands for a second or so.
    const NEAR: u64 = 2_000;
    let length = length_of(out).filter(|length| *length > 0)?;
    let reached = from.saturating_add(length);
    Some(Cut {
        bytes: std::fs::read(out).ok()?,
        media_type,
        until: if reached.saturating_add(NEAR) >= until {
            until
        } else {
            reached
        },
    })
}

fn silent() -> Refused {
    Refused::NotThere {
        detail: "has no sound in it that could be read".to_owned(),
    }
}

/// Whether this machine can read the words of a scan.
pub(crate) fn reads_scans() -> bool {
    program(&TESSERACT).is_some()
}

/// The words in `png`, a picture of a page, as Tesseract reads them, in every language it
/// was given here.
pub(crate) fn words_in(png: &[u8]) -> Option<String> {
    static LANGUAGES: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let tesseract = program(&TESSERACT)?;
    let languages = LANGUAGES.get_or_init(|| {
        run(Command::new(&tesseract).arg("--list-langs"))
            .map(|said| String::from_utf8_lossy(&said.out).into_owned())
            .unwrap_or_default()
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|one| !one.is_empty() && *one != "osd" && !one.contains('/'))
            .take(6)
            .collect::<Vec<_>>()
            .join("+")
    });
    let (_bench, file) = Bench::with(png, "page.png").ok()?;
    let mut command = Command::new(&tesseract);
    command.arg(file).arg("stdout");
    if !languages.is_empty() {
        command.args(["-l", languages]);
    }
    // One of its own each: pages are read beside one another.
    let said = run(command.env("OMP_THREAD_LIMIT", "1"))?;
    said.done
        .then(|| String::from_utf8_lossy(&said.out).trim().to_owned())
}

/// Whether `bytes` are a photograph of the kind phones take, which `libheif` reads.
pub(crate) fn is_heif(bytes: &[u8]) -> bool {
    bytes.get(4..8) == Some(b"ftyp")
        && bytes.get(8..12).is_some_and(|brand| {
            [
                b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif",
            ]
            .iter()
            .any(|known| *known == brand)
        })
}

/// That photograph as a PNG.
pub(crate) fn photograph(bytes: &[u8]) -> Result<Vec<u8>, Refused> {
    let heif = needed(&HEIF, "open a photograph of the kind phones take")?;
    let (bench, file) = Bench::with(bytes, "photo.heic")?;
    let out = bench.0.join("photo.png");
    run(Command::new(heif).arg(file).arg(&out));
    std::fs::read(&out).map_err(|_| Refused::Damaged {
        detail: "it does not decode as the photograph it says it is".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // What is out of time is told to end, and what it then finishes is kept; what does not
    // end when it is told to, or is no one to be told, is ended.
    #[test]
    fn a_program_out_of_time_is_told_to_end_and_what_it_finishes_is_kept() {
        let sh = |script: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            command
        };
        let now = Instant::now();
        let said = run_to(&mut sh("echo some; dd bs=1 count=1 2>/dev/null"), now).unwrap();
        assert!(said.done);
        assert_eq!(said.out, b"some\nq");
        let soon = now + Duration::from_millis(200);
        let said = run_until(sh("exec sleep 600").stdin(Stdio::null()), soon);
        assert!(said.is_none());
        let said = run_to(&mut sh("echo all of it"), now + LONGEST).unwrap();
        assert_eq!(said.out, b"all of it\n");
    }
}
