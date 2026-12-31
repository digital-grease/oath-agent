//! Videos, where this machine has what reads one: without it, that is what is said.

use oath_core::look::{Asked, Form, Kind, Refused, Show, What};

use super::{pictures, shown};

/// Four seconds of moving pictures and a tone, whose scene changes half way; nothing where
/// nothing here can make one.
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
