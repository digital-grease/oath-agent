//! What only another program of this machine's can do, asked of it where it is there:
//! LibreOffice, to lay out what an office program wrote; FFmpeg, for what is seen in a
//! video and for sound of kinds nothing here knows; Tesseract, for the words of a scan;
//! libheif, for a photograph a phone took. Each runs in the sandbox this does, on the one
//! file, with nothing of the person's: no network, no home, no folder.

use std::io::Read as _;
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
struct Bench(PathBuf);

impl Bench {
    /// One with `bytes` in it as the file `name`.
    fn with(bytes: &[u8], name: &str) -> Result<(Self, PathBuf), Refused> {
        static MADE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let folder =
            std::env::temp_dir().join(format!("oath-look-{}-{number}", std::process::id()));
        let file = folder.join(name);
        std::fs::create_dir_all(&folder)
            .and_then(|()| std::fs::write(&file, bytes))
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
    let mut child = command
        .stdin(Stdio::null())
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
    let begun = Instant::now();
    let done = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if begun.elapsed() < LONGEST => {
                std::thread::sleep(Duration::from_millis(20));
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

/// How long a recording is, in thousandths of a second, as FFmpeg reads it.
pub(crate) fn length(bytes: &[u8], format: &str) -> Option<u64> {
    let ffmpeg = program(&FFMPEG)?;
    let (_bench, file) = Bench::with(bytes, &format!("file.{format}")).ok()?;
    let said = run(Command::new(ffmpeg)
        .args(["-nostdin", "-hide_banner", "-i"])
        .arg(file))?;
    let at = said.err.split_once("Duration: ")?.1;
    let clock = at.split(',').next()?.trim();
    let mut millis = 0.0;
    for part in clock.split(':') {
        millis = millis * 60.0 + part.parse::<f64>().ok()?;
    }
    Some((millis * 1_000.0).round() as u64)
}

/// The sound of a recording from `from` until `until`, as one voice in a WAV file.
pub(crate) fn sound(
    bytes: &[u8],
    format: &str,
    from: u64,
    until: u64,
    rate: u32,
) -> Result<Vec<u8>, Refused> {
    let ffmpeg = needed(&FFMPEG, "read sound of this kind")?;
    let (bench, file) = Bench::with(bytes, &format!("file.{format}"))?;
    let out = bench.0.join("out.wav");
    let mut command = Command::new(ffmpeg);
    command
        .args(["-nostdin", "-hide_banner", "-ss", &seconds(from), "-i"])
        .arg(file);
    if until != u64::MAX {
        command.args(["-t", &seconds(until - from)]);
    }
    let said = run(command
        .args([
            "-vn",
            "-ac",
            "1",
            "-ar",
            &rate.to_string(),
            "-c:a",
            "pcm_s16le",
        ])
        .args(["-map_metadata", "-1"])
        .arg(&out));
    match std::fs::read(&out) {
        Ok(wav) if said.is_some_and(|said| said.done) => Ok(wav),
        _ => Err(Refused::NotThere {
            detail: "has no sound in it that could be read".to_owned(),
        }),
    }
}

/// Frames of a video from `from` until `until`, `side` pixels at most on the longer
/// side: at an even pace, and where one scene gives way to another, at most `most` of
/// them; each with when it is.
pub(crate) fn frames(
    bytes: &[u8],
    format: &str,
    from: u64,
    until: u64,
    most: Option<u32>,
    side: u32,
) -> Result<Vec<(u64, Vec<u8>)>, Refused> {
    let ffmpeg = needed(&FFMPEG, "show what is seen in a video")?;
    let (bench, file) = Bench::with(bytes, &format!("file.{format}"))?;
    let most = most.unwrap_or(20).clamp(1, 200);
    let span = until.saturating_sub(from).max(1);
    let pace = seconds((span / u64::from(most)).max(1));
    // No more than as many again for its changes of scene.
    let wanted = format!(
        "select='isnan(prev_selected_t)+gte(t-prev_selected_t,{pace})+gt(scene,0.4)',\
         scale='min({side},iw)':'min({side},ih)':force_original_aspect_ratio=decrease,showinfo"
    );
    let said = run(Command::new(ffmpeg)
        .args([
            "-nostdin",
            "-hide_banner",
            "-ss",
            &seconds(from),
            "-t",
            &seconds(span),
            "-i",
        ])
        .arg(file)
        .args(["-an", "-sn", "-vf", &wanted, "-fps_mode", "passthrough"])
        .args([
            "-frames:v",
            &(most * 2).to_string(),
            "-q:v",
            "3",
            "-map_metadata",
            "-1",
        ])
        .arg(bench.0.join("frame-%05d.jpg")))
    .ok_or_else(|| Refused::TooMuch {
        detail: "its frames took too long to find: ask for a shorter part".to_owned(),
    })?;
    let mut frames = Vec::new();
    let shown = said
        .err
        .lines()
        .filter(|line| line.contains("showinfo"))
        .filter_map(|line| line.split_once("pts_time:"))
        .filter_map(|(_, at)| at.split_whitespace().next()?.parse::<f64>().ok());
    for (number, at) in (1..).zip(shown) {
        let Ok(frame) = std::fs::read(bench.0.join(format!("frame-{number:05}.jpg"))) else {
            break;
        };
        frames.push((from + (at.max(0.0) * 1_000.0).round() as u64, frame));
    }
    if frames.is_empty() {
        return Err(Refused::Damaged {
            detail: "nothing could be seen in it".to_owned(),
        });
    }
    let step = frames.len().div_ceil(most as usize).max(1);
    Ok(frames.into_iter().step_by(step).collect())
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
