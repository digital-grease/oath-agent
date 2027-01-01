//! Videos, where this machine has what reads one: without it, that is what is said.

use std::io::{Seek as _, SeekFrom, Write as _};

use oath_core::look::{Asked, Form, Kind, MAX_FILE_BYTES, Refused, Show, What};

use super::{pictures, shown};

/// Four seconds of moving pictures and a tone, whose scene changes half way, that say where
/// they were filmed; nothing where nothing here can make them.
fn film() -> Option<Vec<u8>> {
    let folder = tempfile::tempdir().unwrap();
    let out = folder.path().join("film.mp4");
    let made = std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-v", "error"])
        .args([
            "-f",
            "lavfi",
            "-i",
            "color=red:size=320x240:rate=10:duration=2",
        ])
        .args([
            "-f",
            "lavfi",
            "-i",
            "color=blue:size=320x240:rate=10:duration=2",
        ])
        .args(["-f", "lavfi", "-i", "sine=frequency=440:duration=4"])
        .args([
            "-filter_complex",
            "[0][1]concat=n=2:v=1[v]",
            "-map",
            "[v]",
            "-map",
            "2",
        ])
        .args(["-c:v", "mpeg4", "-c:a", "aac"])
        .args(["-metadata", "title=filmed at home"])
        .arg(&out)
        .status()
        .is_ok_and(|status| status.success());
    made.then(|| std::fs::read(out).unwrap())
}

// A video is shown as frames of it, at an even pace and where its scene changes, each with
// when it is, no larger than asked; and what is heard in it is sound by itself.
#[test]
fn a_video_is_shown_as_frames_and_heard_as_sound() {
    let Some(film) = film() else {
        // An MP4 with nothing in it: what it would take to read one is said.
        let empty = b"\0\0\0\x18ftypisom\0\0\0\0isomiso2".to_vec();
        let refused = shown("film.mp4", empty, pictures(100)).unwrap_err();
        assert!(matches!(refused, Refused::Needs { .. }), "{refused}");
        return;
    };
    let show = Show {
        most: Some(4),
        ..pictures(160)
    };
    let (found, parts) = shown("film.mp4", film.clone(), show).unwrap();
    assert_eq!(found.kind, Kind::Video);
    assert!(
        found
            .millis
            .is_some_and(|millis| (3_900..=4_200).contains(&millis))
    );
    let when: Vec<u64> = found
        .given
        .iter()
        .map(|given| match given.what {
            What::Page { at, .. } => at.unwrap(),
            _ => panic!("{given:?}"),
        })
        .collect();
    assert!((3..=4).contains(&when.len()), "{when:?}");
    assert!(when.is_sorted() && when[0] == 0, "{when:?}");
    let colour = |bytes: &[u8]| {
        let frame = image::load_from_memory(bytes).unwrap().to_rgb8();
        assert_eq!(frame.dimensions(), (160, 120));
        frame.get_pixel(80, 60).0
    };
    let (first, last) = (colour(&parts[0]), colour(parts.last().unwrap()));
    assert!(first[0] > 200 && last[2] > 200, "{first:?} {last:?}");

    let part = Asked {
        name: "film.mp4".into(),
        show: Some(Show {
            form: Form::Sound { rate: 16_000 },
            from: Some(1_000),
            until: Some(3_000),
            ..Show::default()
        }),
        ..Asked::default()
    };
    let (_, parts) = oath_look::look(film, &part).unwrap();
    let seconds = (parts[0].len() - 44) as f64 / 32_000.0;
    assert!((1.9..=2.1).contains(&seconds), "{seconds}");
}

/// What FFmpeg makes of `source`, one of its own, written `how`; nothing where it is not here.
fn made(source: &str, how: &[&str]) -> Option<Vec<u8>> {
    let folder = tempfile::tempdir().unwrap();
    let out = folder.path().join("film.mp4");
    std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-v", "error", "-f", "lavfi", "-i", source])
        .args(["-c:v", "mpeg4"])
        .args(how)
        .arg(&out)
        .status()
        .is_ok_and(|status| status.success())
        .then(|| std::fs::read(out).unwrap())
}

/// When each frame shown of `film` is, at most `most` of them from `from`.
fn frames_at(film: Vec<u8>, from: u64, most: u32) -> Vec<u64> {
    let show = Show {
        from: Some(from),
        most: Some(most),
        ..pictures(64)
    };
    let (found, _) = shown("film.mp4", film, show).unwrap();
    let at = found.given.iter().map(|given| match given.what {
        What::Page { at, .. } => at.unwrap(),
        _ => panic!("{given:?}"),
    });
    at.collect()
}

// The frames shown of a video are of all of it, however often its scene changes, and however
// far apart the frames are that stand by themselves, which may be minutes.
#[test]
fn a_videos_frames_are_of_all_of_it() {
    // Frames by themselves every two minutes at the least, in both.
    let far_apart = ["-g", "600", "-sc_threshold", "1000000000"];
    let flips = "nullsrc=size=64x64:rate=5:duration=120,\
                 geq=lum='255*mod(floor(T),2)':cb=128:cr=128";
    let Some(flips) = made(flips, &far_apart) else {
        return;
    };
    let at = frames_at(flips, 0, 4);
    assert!((3..=4).contains(&at.len()), "{at:?}");
    assert!(*at.last().unwrap() >= 75_000, "{at:?}");

    let still = "color=red:size=32x32:rate=2:duration=900";
    let still = made(still, &far_apart).unwrap();
    for (from, most) in [(0, 4), (10_000, 4), (10_000, 10)] {
        let at = frames_at(still.clone(), from, most);
        assert_eq!(at.len() as u32, most, "{at:?} from {from}");
        let apart = at.windows(2).map(|two| two[1] - two[0]).max().unwrap();
        let pace = (900_000 - from) / u64::from(most);
        assert!(apart <= 2 * pace, "{at:?}");
    }
    // And it has nothing to be heard, which is not said of one that could not be made small.
    let silent = Show {
        form: Form::Voice,
        ..Show::default()
    };
    let refused = shown("film.mp4", still, silent).unwrap_err();
    assert!(matches!(refused, Refused::NotThere { .. }), "{refused:?}");
}

// A part of a video is cut out as one of its own: as long as was asked, no larger, with its
// sound and with nothing else the whole one said; no more than the bytes it may be; and of a
// recording with nothing to see in it, or where sound alone is asked for, its sound.
#[test]
fn a_part_of_a_video_is_cut_out_small_and_says_nothing_else_of_it() {
    let clip = |side, bytes| Form::Clip {
        side,
        frames: 2_000,
        bytes,
    };
    let part = |form| Show {
        form,
        from: Some(1_000),
        until: Some(4_000),
        ..Show::default()
    };
    let Some(film) = film() else {
        let empty = b"\0\0\0\x18ftypisom\0\0\0\0isomiso2".to_vec();
        let refused = shown("film.mp4", empty, part(clip(160, 1 << 20))).unwrap_err();
        assert!(matches!(refused, Refused::Needs { .. }), "{refused}");
        return;
    };
    let says = |bytes: &[u8]| bytes.windows(14).any(|some| some == b"filmed at home");
    assert!(says(&film));
    let (found, parts) = shown("film.mp4", film.clone(), part(clip(160, 1 << 20))).unwrap();
    let given = &found.given[0];
    let all = What::Clip {
        from: 1_000,
        until: 4_000,
    };
    assert_eq!(given.what, all);
    assert!(given.media_type.starts_with("video/"), "{given:?}");
    assert!(!says(&parts[0]) && parts[0].len() < film.len());

    // It is a video itself, which begins where it was cut: in red, a second before blue.
    let (again, frames) = shown("cut.mp4", parts[0].clone(), pictures(500)).unwrap();
    assert_eq!(again.kind, Kind::Video);
    let long = again.millis.unwrap();
    assert!((2_500..=3_500).contains(&long), "{long}");
    let at = |frame: usize| {
        let frame = image::load_from_memory(&frames[frame]).unwrap().to_rgb8();
        assert_eq!(frame.dimensions(), (160, 120));
        frame.get_pixel(80, 60).0
    };
    let (first, last) = (at(0), at(frames.len() - 1));
    assert!(first[0] > 200 && last[2] > 200, "{first:?} {last:?}");
    let heard = Form::Sound { rate: 16_000 };
    let (_, sound) = shown(
        "cut.mp4",
        parts[0].clone(),
        Show {
            form: heard,
            ..Show::default()
        },
    )
    .unwrap();
    assert!(sound[0].len() > 2 * 32_000, "{}", sound[0].len());

    let (found, parts) = shown("film.mp4", film.clone(), part(Form::Voice)).unwrap();
    let sound = What::Sound {
        from: 1_000,
        until: 4_000,
    };
    assert_eq!(found.given[0].what, sound);
    assert_eq!(found.given[0].media_type, "audio/mp4");
    assert!(!says(&parts[0]) && parts[0].len() < 32_000);
    let (found, _) = shown("talk.m4a", parts[0].clone(), part(clip(160, 1 << 20))).unwrap();
    assert_eq!(found.kind, Kind::Sound);
    assert!(matches!(found.given[0].what, What::Sound { .. }));

    // Held to less, it is plainer, and shorter only where the plainest would not fit.
    for (bytes, whole) in [(40_000, true), (16_000, false)] {
        let (found, parts) = shown("film.mp4", film.clone(), part(clip(160, bytes))).unwrap();
        let size = parts[0].len() as u64;
        assert!(size > 500 && size <= bytes, "{size} of {bytes}");
        let What::Clip { from, until } = found.given[0].what else {
            panic!("{:?}", found.given[0]);
        };
        assert_eq!((from, until == 4_000), (1_000, whole), "{until} of {bytes}");
        assert!(until > 2_000);
    }
}

// A recording far larger than is ever held is read where it is: what is asked for near its
// end is found there, and not by reading all there is before it.
#[test]
fn a_recording_of_hours_is_read_where_it_is() {
    const RATE: u32 = 16_000;
    let (hours, long) = (20_u32, 20 * 3_600 * u64::from(RATE) * 2);
    assert!(long > 20 * MAX_FILE_BYTES);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let mut header = b"RIFF".to_vec();
    header.extend_from_slice(&u32::try_from(long + 36).unwrap().to_le_bytes());
    header.extend_from_slice(b"WAVEfmt \x10\0\0\0\x01\0\x01\0");
    header.extend_from_slice(&RATE.to_le_bytes());
    header.extend_from_slice(&(RATE * 2).to_le_bytes());
    header.extend_from_slice(b"\x02\0\x10\0data");
    header.extend_from_slice(&u32::try_from(long).unwrap().to_le_bytes());
    file.write_all(&header).unwrap();
    // Silent, but for a second an hour before its end.
    let second = u64::from(hours - 1) * 3_600;
    file.seek(SeekFrom::Start(44 + second * u64::from(RATE) * 2))
        .unwrap();
    let loud: Vec<u8> = (0..RATE)
        .flat_map(|at| (if at % 40 < 20 { 9_000_i16 } else { -9_000 }).to_le_bytes())
        .collect();
    file.write_all(&loud).unwrap();
    file.as_file().set_len(44 + long).unwrap();

    let asked = Asked {
        name: "call.wav".into(),
        show: Some(Show {
            form: Form::Sound { rate: RATE },
            from: Some((second - 1) * 1_000),
            until: Some((second + 2) * 1_000),
            ..Show::default()
        }),
        ..Asked::default()
    };
    let begun = std::time::Instant::now();
    let (found, parts) = oath_look::look_at(file.path(), &asked).unwrap().unwrap();
    assert!(begun.elapsed().as_secs() < 30, "{:?}", begun.elapsed());
    assert_eq!(found.millis, Some(u64::from(hours) * 3_600_000));
    let samples: Vec<i16> = parts[0][44..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|two| i16::from_le_bytes(*two))
        .collect();
    assert_eq!(samples.len(), 3 * RATE as usize);
    let heard = |from: usize| {
        let second = &samples[from * RATE as usize..][..RATE as usize];
        second.iter().filter(|one| one.abs() > 4_000).count()
    };
    assert_eq!((heard(0), heard(2)), (0, 0));
    assert!(heard(1) > 15_000, "{}", heard(1));
}
