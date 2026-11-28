//! The theme's model: inheritance, the built-ins and the check.

use std::path::PathBuf;

use super::*;

fn person(name: &str, text: &str) -> Found {
    Found {
        name: name.to_owned(),
        origin: Origin::Person(PathBuf::from(format!(
            "/home/me/.config/oath/themes/{name}.toml"
        ))),
        text: Ok(text.to_owned()),
    }
}

fn system(name: &str, text: &str) -> Found {
    Found {
        name: name.to_owned(),
        origin: Origin::System(PathBuf::from(format!("/etc/oath/themes/{name}.toml"))),
        text: Ok(text.to_owned()),
    }
}

fn catalog(found: Vec<Found>) -> Catalog {
    Catalog::new(found, Vec::new())
}

fn errors(result: Result<Theme, Vec<ConfigError>>) -> Vec<String> {
    result
        .expect_err("refused")
        .iter()
        .map(ToString::to_string)
        .collect()
}

// Every built-in reads, resolves and passes its own check at every depth, so
// none can be shipped that the client would refuse.
#[test]
fn every_built_in_resolves_and_passes_the_check_at_every_depth() {
    let catalog = built_in();
    for (name, _) in BUILT_IN {
        let entry = catalog.entry(name).expect(name);
        assert!(entry.notices.is_empty(), "{name}: {:?}", entry.notices);
        let theme = catalog
            .resolve(name)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(!theme.description.is_empty(), "{name}");
        for depth in Depth::ALL {
            let problems = check(&theme, depth);
            assert!(problems.is_empty(), "{name} at {depth}: {problems:?}");
        }
    }
}

// No built-in's style names a colour itself, so a theme that changes a palette
// entry changes every style using it.
#[test]
fn no_built_in_style_names_a_colour_itself() {
    for (name, text) in BUILT_IN {
        let file = reader::read(text).file.expect(name);
        for (element, spec) in &file.style {
            assert!(
                !matches!(spec.fg, Some(Paint::Colour(_)))
                    && !matches!(spec.bg, Some(Paint::Colour(_))),
                "{name}: style.{}",
                element.name()
            );
        }
    }
}

// After the client was found blocky: the default is quiet, in the sixteen
// colours of the terminal's own palette. A prompt is bold behind an accented
// mark; a call's line is a step down, what it acted on and its mark in full,
// its mark green or red; the status bar is words a step down with the turn's
// state and the fill's bar in full, never a reversed block; a border a step
// down, the focused one in full; Markdown drawn in the answer's own colour but
// code.
#[test]
fn the_default_is_quiet_in_the_terminals_own_sixteen_colours() {
    let theme = built_in_theme(DEFAULT);
    let drawn = |element: Element| theme.look(element).drawn(Depth::Sixteen, false);
    use ratatui::style::Color;
    let dim = Style::new().add_modifier(Modifier::DIM);
    assert_eq!(
        drawn(Element::Prompt),
        Style::new().add_modifier(Modifier::BOLD)
    );
    assert_eq!(
        drawn(Element::PromptMark),
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    );
    assert_eq!(drawn(Element::Answer), Style::new());
    assert_eq!(
        drawn(Element::Heading),
        Style::new().add_modifier(Modifier::BOLD)
    );
    assert_eq!(drawn(Element::Code), Style::new().fg(Color::Cyan));
    assert_eq!(drawn(Element::CodeBlock), Style::new().fg(Color::Yellow));
    assert_eq!(drawn(Element::Gutter), dim);
    assert_eq!(drawn(Element::Tool), dim);
    assert_eq!(drawn(Element::ToolTarget), Style::new());
    assert_eq!(drawn(Element::ToolDone), Style::new().fg(Color::Green));
    assert_eq!(drawn(Element::ToolFailed), Style::new().fg(Color::Red));
    assert_eq!(
        drawn(Element::Failure),
        Style::new().fg(Color::Red).add_modifier(Modifier::BOLD)
    );
    assert_eq!(drawn(Element::Turn), dim);
    assert_eq!(drawn(Element::Note), dim);
    assert_eq!(drawn(Element::Event), dim);
    assert_eq!(
        drawn(Element::Match),
        Style::new().fg(Color::Black).bg(Color::Yellow)
    );
    assert_eq!(
        drawn(Element::MatchCurrent),
        Style::new()
            .fg(Color::Black)
            .bg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    );
    assert_eq!(drawn(Element::Border), dim);
    assert_eq!(drawn(Element::BorderFocused), Style::new());
    assert_eq!(drawn(Element::Status), dim);
    assert_eq!(drawn(Element::StatusTurn), Style::new());
    assert_eq!(drawn(Element::StatusFill), Style::new().fg(Color::Cyan));
    assert_eq!(drawn(Element::StatusTrack), dim);
    assert_eq!(drawn(Element::StatusWarn), Style::new().fg(Color::Yellow));
    assert_eq!(
        drawn(Element::StatusAlarm),
        Style::new().fg(Color::Red).add_modifier(Modifier::BOLD)
    );
    assert_eq!(
        drawn(Element::Questions),
        Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    );
    assert_eq!(
        drawn(Element::Selection),
        Style::new().add_modifier(Modifier::REVERSED)
    );
    assert_eq!(theme.marks, Marks::default());
    assert_eq!(theme.marks.prompt, "› ");
    assert_eq!(theme.marks.answer, "");
    assert_eq!(theme.marks.border, BorderKind::Rounded);
    // The folder is the header's, not the bar's.
    assert_eq!(
        theme.status,
        [
            StatusPart::Session,
            StatusPart::Turn,
            StatusPart::Usage,
            StatusPart::Fill
        ]
    );
    assert_eq!(drawn(Element::Header), dim);
    assert_eq!(
        drawn(Element::HeaderName),
        Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)
    );
    assert!(!theme.spinner.is_some());
    assert!(theme.banner.is_empty());
}

// With no colour, `mono`'s styles, as the client drew them without colour
// before themes.
#[test]
fn with_no_colour_the_client_draws_monos_styles_and_the_themes_marks() {
    let theme = Arc::new(
        catalog(vec![person(
            "dusk",
            "[palette]\naccent = \"#6E93BE\"\n[style]\nprompt = \"accent\"\n[marks]\nprompt = \"◇ \"\n",
        )])
        .resolve("dusk")
        .unwrap(),
    );
    let active = Active::new(Arc::clone(&theme), None);
    assert!(!active.colour());
    assert_eq!(active.theme().marks.prompt, "◇ ");
    assert_eq!(
        active.style(Element::Prompt),
        Style::new().add_modifier(Modifier::BOLD)
    );
    assert_eq!(
        active.style(Element::Match),
        Style::new().add_modifier(Modifier::REVERSED | Modifier::UNDERLINED)
    );
    assert_eq!(
        active.style(Element::StatusAlarm),
        Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD | Modifier::UNDERLINED)
    );
    assert_eq!(
        active.style(Element::ToolFailed),
        Style::new().add_modifier(Modifier::BOLD)
    );
    assert_eq!(
        active.style(Element::Questions),
        Style::new().add_modifier(Modifier::REVERSED)
    );
}

// `inherits` and nothing else resolves to the theme inherited, and a palette
// entry changed changes exactly the styles using it, the parent's among them.
#[test]
fn a_theme_inherits_what_it_does_not_set_and_its_palette_recolours_its_parents_styles() {
    let catalog = catalog(vec![
        person("same", "inherits = \"nord\"\n"),
        person(
            "warmer",
            "inherits = \"nord\"\n[palette]\naccent = \"#D08770\"\n",
        ),
    ]);
    let nord = catalog.resolve("nord").unwrap();
    let same = catalog.resolve("same").unwrap();
    for element in Element::ALL {
        assert_eq!(same.look(element), nord.look(element), "{element:?}");
    }
    assert_eq!(same.marks, nord.marks);
    assert_eq!(same.spinner, nord.spinner);
    // Every colour nord draws in its accent, nord8, is the new one, and
    // nothing else of it changes.
    let warmer = catalog.resolve("warmer").unwrap();
    let (accent, warm) = (Colour::Rgb(0x88, 0xC0, 0xD0), Colour::Rgb(0xD0, 0x87, 0x70));
    let swapped = |colour: Option<Colour>| colour.map(|c| if c == accent { warm } else { c });
    for element in Element::ALL {
        let before = nord.look(element);
        let expected = Look {
            fg: swapped(before.fg),
            bg: swapped(before.bg),
            ..before
        };
        assert_eq!(warmer.look(element), expected, "{element:?}");
    }
    assert_eq!(warmer.look(Element::PromptMark).fg, Some(warm));
    assert_eq!(warmer.look(Element::BorderFocused).fg, Some(warm));
}

#[test]
fn a_person_s_theme_with_no_inherits_starts_from_the_default() {
    let theme = catalog(vec![person("plain", "[marks]\nborder = \"rounded\"\n")])
        .resolve("plain")
        .unwrap();
    let default = built_in_theme(DEFAULT);
    assert_eq!(theme.look(Element::Prompt), default.look(Element::Prompt));
    assert_eq!(theme.marks.border, BorderKind::Rounded);
}

// A chain that loops, runs past its bound, or names no theme is refused, saying
// where.
#[test]
fn a_chain_that_loops_runs_too_deep_or_names_no_theme_is_refused() {
    let looping = catalog(vec![
        person("a", "inherits = \"b\"\n"),
        person("b", "inherits = \"a\"\n"),
    ]);
    let refused = errors(looping.resolve("a"));
    assert!(
        refused[0].contains("inherits") && refused[0].contains("comes back"),
        "{refused:?}"
    );

    let mut deep = Vec::new();
    for at in 0..=MAX_INHERITS + 1 {
        deep.push(person(
            &format!("t{at}"),
            &format!("inherits = \"t{}\"\n", at + 1),
        ));
    }
    deep.push(person(&format!("t{}", MAX_INHERITS + 2), ""));
    let refused = errors(catalog(deep).resolve("t0"));
    assert!(refused[0].contains("deep"), "{refused:?}");

    let missing = catalog(vec![person("lost", "inherits = \"nowhere\"\n")]);
    let refused = errors(missing.resolve("lost"));
    assert!(
        refused[0].starts_with("/home/me/.config/oath/themes/lost.toml:1:")
            && refused[0].contains("names no theme"),
        "{refused:?}"
    );
    assert!(errors(missing.resolve("absent"))[0].contains("oath theme list"));
}

#[test]
fn a_palette_entry_no_theme_of_the_chain_gives_is_refused_at_its_line() {
    let refused =
        errors(catalog(vec![person("typo", "[style]\n\nprompt = \"acent\"\n")]).resolve("typo"));
    assert_eq!(
        refused,
        vec![
            "/home/me/.config/oath/themes/typo.toml:3:1: style.prompt.fg: names a palette entry \
             no theme of its chain gives"
                .to_owned()
        ]
    );
}

// A name is its file's stem, matched as written; a person's theme takes the
// place of the system's and says so; neither may take a built-in's name.
#[test]
fn names_are_stems_matched_as_written_and_a_persons_theme_shadows_the_systems() {
    let catalog = catalog(vec![
        person("Nord", ""),
        person("default", ""),
        system("dusk", "description = \"the system's\"\n"),
        person("dusk", "description = \"mine\"\n"),
    ]);
    assert!(catalog.entry("Nord").is_none());
    assert!(
        catalog
            .entry("nord")
            .is_some_and(|e| e.origin == Origin::BuiltIn)
    );
    let unnamed: Vec<String> = catalog.unnamed().iter().map(ToString::to_string).collect();
    assert!(
        unnamed
            .iter()
            .any(|u| u.contains("Nord.toml") && u.contains("named as no theme")),
        "{unnamed:?}"
    );
    assert!(
        unnamed
            .iter()
            .any(|u| u.contains("default.toml") && u.contains("built-in")),
        "{unnamed:?}"
    );
    let dusk = catalog.entry("dusk").unwrap();
    assert_eq!(dusk.description(), "mine");
    assert_eq!(
        dusk.shadows,
        Some(PathBuf::from("/etc/oath/themes/dusk.toml"))
    );
    // Every listed name resolves to the file the list shows.
    for entry in catalog.entries() {
        assert_eq!(
            catalog.resolve(&entry.name).map(|t| t.name),
            Ok(entry.name.clone())
        );
    }
}

// `[theme]` in config.toml applies over whichever theme is chosen.
#[test]
fn config_tomls_theme_table_applies_over_the_chosen_theme() {
    let text = "schema_version = 1\n[theme.marks]\nborder = \"rounded\"\n[theme.style]\nprompt = { bold = false }\n";
    let catalog = Catalog::new(
        Vec::new(),
        vec![FoundOverlay {
            path: PathBuf::from("/home/me/.config/oath/config.toml"),
            layer: ConfigLayer::Person,
            text: text.to_owned(),
        }],
    );
    let nord = catalog.resolve("nord").unwrap();
    assert_eq!(nord.marks.border, BorderKind::Rounded);
    assert_eq!(nord.look(Element::Prompt).bold, Some(false));
    let shown = catalog.show("nord").unwrap();
    assert!(
        shown.contains("# [theme] in /home/me/.config/oath/config.toml:5"),
        "{shown}"
    );
}

// The check measures the colours as sent at the depth in use, so two hex
// colours that become one at 256 are refused there and allowed at true colour.
#[test]
fn a_protected_element_whose_colours_become_one_at_256_is_refused_there_alone() {
    let catalog = catalog(vec![person(
        "close",
        "[style]\nquestions = { fg = \"#303030\", bg = \"#323232\" }\n",
    )]);
    let theme = catalog.resolve("close").unwrap();
    // At true colour the two differ, under the floor.
    let at_true: Vec<_> = check(&theme, Depth::TrueColour);
    assert!(
        at_true
            .iter()
            .any(|p| p.element == Element::Questions && p.why.contains("under the floor")),
        "{at_true:?}"
    );
    let at_256 = check(&theme, Depth::TwoFiftySix);
    assert!(
        at_256
            .iter()
            .any(|p| p.element == Element::Questions && p.why.contains("background's colour")),
        "{at_256:?}"
    );
    let refused = errors(catalog.usable("close", Some(Depth::TwoFiftySix)));
    assert!(
        refused
            .iter()
            .any(|r| r.contains("close.toml:2:1: style.questions")),
        "{refused:?}"
    );
    // No colour draws mono's, so nothing of it is refused.
    assert!(catalog.usable("close", None).is_ok());
}

#[test]
fn dim_and_reverse_are_counted_and_named_colours_are_compared_by_name() {
    let theme = |style: &str| {
        catalog(vec![person("t", &format!("[style]\n{style}\n"))])
            .resolve("t")
            .unwrap()
    };
    // Readable at full strength, not dimmed.
    let dim = theme("held = { fg = \"#555555\", bg = \"#333333\", dim = true, reverse = false }");
    assert!(
        check(&dim, Depth::TrueColour)
            .iter()
            .any(|p| p.element == Element::Held)
    );
    let full = theme("held = { fg = \"#555555\", bg = \"#333333\", reverse = false }");
    assert!(
        !check(&full, Depth::TrueColour)
            .iter()
            .any(|p| p.element == Element::Held)
    );
    let named = theme("panel = { fg = \"blue\", bg = \"blue\" }");
    assert!(
        check(&named, Depth::Sixteen)
            .iter()
            .any(|p| p.element == Element::Panel)
    );
    // Nord's darkest grey, nord3, for notes on its base, about 1.7 to 1,
    // is allowed: a person may take it over the brighter one Nord's ports
    // draw comments in.
    let nord = catalog(vec![person(
        "dim-nord",
        "inherits = \"nord\"\n[palette]\ncomment = \"#4C566A\"\n",
    )])
    .resolve("dim-nord")
    .unwrap();
    let note = contrasts(&nord, Depth::TrueColour)
        .into_iter()
        .find(|(e, _)| *e == Element::Note)
        .and_then(|(_, r)| r)
        .unwrap();
    assert!((1.5..2.0).contains(&note), "{note}");
}

// The sets a person tells apart stay apart.
#[test]
fn a_theme_that_draws_a_warning_as_an_alarm_or_a_pick_as_its_row_is_refused() {
    for (style, element) in [
        (
            "status_alarm = { fg = \"yellow\", bold = false }",
            Element::StatusAlarm,
        ),
        ("match_current = { bold = false }", Element::MatchCurrent),
        ("panel_picked = { reverse = false }", Element::PanelPicked),
        ("border_focused = { dim = true }", Element::BorderFocused),
    ] {
        let theme = catalog(vec![person("t", &format!("[style]\n{style}\n"))])
            .resolve("t")
            .unwrap();
        let problems = check(&theme, Depth::Sixteen);
        assert!(
            problems
                .iter()
                .any(|p| p.element == element && p.why.contains("told apart")),
            "{style}: {problems:?}"
        );
    }
    let unselected = catalog(vec![person(
        "t",
        "[style]\nselection = { reverse = false }\n",
    )])
    .resolve("t")
    .unwrap();
    assert!(
        check(&unselected, Depth::Sixteen)
            .iter()
            .any(|p| p.element == Element::Selection)
    );
}

#[test]
fn a_spinner_pads_every_frame_to_its_widest_and_slows_its_wings_and_verbs() {
    let spinner = Spinner {
        faces: vec!["(◉)".to_owned(), "(//)".to_owned()],
        tool_faces: vec!["[◇]".to_owned()],
        wings: vec![
            ("⟦".to_owned(), "⟧".to_owned()),
            ("«".to_owned(), "»".to_owned()),
        ],
        verbs: vec!["sketching".to_owned(), "sorting".to_owned()],
    };
    assert_eq!(spinner.width(), 6);
    assert_eq!(spinner.frame(0, false).as_deref(), Some("⟦(◉)⟧ "));
    assert_eq!(spinner.frame(1, false).as_deref(), Some("⟦(//)⟧"));
    assert_eq!(spinner.frame(SLOW_TICKS, false).as_deref(), Some("«(◉)» "));
    assert_eq!(spinner.frame(0, true).as_deref(), Some("⟦[◇]⟧ "));
    assert_eq!(spinner.verb(SLOW_TICKS - 1), Some("sketching"));
    assert_eq!(spinner.verb(SLOW_TICKS), Some("sorting"));
    assert_eq!(Spinner::default().frame(3, false), None);
}

// `oath theme show` prints every element and the theme and line behind each
// value, as a theme reads back.
#[test]
fn show_prints_every_element_with_who_set_it_and_reads_back_as_the_same_theme() {
    let catalog = catalog(vec![person(
        "dusk",
        "inherits = \"nord\"\n[palette]\naccent = \"#D08770\"\n[[banner]]\ntext = \"say \\\"hi\\\"\"\n",
    )]);
    let shown = catalog.show("dusk").unwrap();
    for element in Element::ALL {
        assert!(
            shown.contains(&format!("\n{} = ", element.name())),
            "{element:?}"
        );
    }
    assert!(shown.contains("accent = \"#D08770\"  # dusk:3"), "{shown}");
    assert!(shown.contains("canvas = \"#2E3440\"  # nord:"), "{shown}");
    assert!(!shown.contains('\u{1b}'));
    let again = Catalog::new(vec![person("again", &shown)], Vec::new());
    let read = again.entry("again").unwrap();
    assert!(read.read.is_ok(), "{:?}", read.read);
    let resolved = again.resolve("again").unwrap();
    let original = catalog.resolve("dusk").unwrap();
    for element in Element::ALL {
        assert_eq!(
            resolved.look(element),
            original.look(element),
            "{element:?}"
        );
    }
    assert_eq!(resolved.banner, original.banner);
}
