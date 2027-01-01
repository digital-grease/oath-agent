//! PDFs: their words, their pages as pictures, and pages cut out of them.
//!
//! A page is instructions to draw, and its words are the letters it draws. They are
//! taken in the order it draws them, set into lines by where they fall, and each is held
//! against the page as it is drawn: one a reader would not see, white on white, under a
//! box, off the page, is said to be so, since a file can say to a model what it does not
//! show a person.

use std::sync::Arc;

use hayro::hayro_interpret::font::{Glyph, GlyphRun};
use hayro::hayro_interpret::hayro_cmap::BfString;
use hayro::hayro_interpret::{
    BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, SoftMask, TransformExt as _, interpret_page,
};
use hayro::hayro_syntax::page::Page;
use hayro::hayro_syntax::{LoadPdfError, Pdf};
use hayro::kurbo::{Affine, BezPath, Point, Rect, Vec2};
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::vello_cpu::{Pixmap, RasterizerSettings, RenderContext, Resources, TargetInit};
use hayro::{RenderCache, RenderSettings, render_into};
use oath_core::image::Region;
use oath_core::look::{
    Asked, Form, Found, Given, Kind, MAX_WORDS_BYTES, Refused, UNSEEN, What, mark, unmarked,
};

use crate::{Taken, brief, counted, pages, programs, words};

/// How much of a page's light a letter must differ by to be seen on it, of 255.
///
/// **Provisional**: pale grey on white, which a person reads with some effort, is seen.
const SEEN_FROM: u8 = 24;

/// The most threads pages are read on.
const THREADS: usize = 8;

/// Read a PDF.
pub(crate) fn read(bytes: Vec<u8>, asked: &Asked) -> Taken {
    let data: Arc<Vec<u8>> = Arc::new(bytes);
    let password = asked.password.clone().unwrap_or_default();
    let pdf = open(&data, &password)?;
    let there = u32::try_from(pdf.pages().len()).unwrap_or(u32::MAX);
    let mut found = Found {
        kind: Kind::Pdf,
        format: "pdf".to_owned(),
        pages: Some(there),
        sheets: Vec::new(),
        millis: None,
        pixels: None,
        holds: Vec::new(),
        lost: Vec::new(),
        given: Vec::new(),
    };
    let mut parts = Vec::new();
    let mut inside = Inside::of(&data, &password);
    if let Some(inside) = &inside {
        inside.say(&mut found.holds);
    }
    if asked.words {
        let mut read = all_words(&data, &password, there);
        let unread = scanned(&data, &password, &mut read);
        if unread > 0 {
            found.lost.push(format!(
                "the words of {}: they are pictures alone, which {}",
                counted(unread, "page"),
                if programs::reads_scans() {
                    "would take too long to read at once"
                } else {
                    "`tesseract` would read, were it on this machine"
                }
            ));
        }
        let mut said = String::new();
        for (page, read) in (1..).zip(read) {
            said.push_str(&mark(&format!("page {page}"), read.beside()));
            said.push('\n');
            said.push_str(&unmarked(read.text.trim_end()));
            said.push('\n');
            for comment in inside.iter().flat_map(|inside| inside.comments_on(page)) {
                said.push_str(&unmarked(comment));
                said.push('\n');
            }
            said.push('\n');
            if said.len() > MAX_WORDS_BYTES {
                found
                    .lost
                    .push(format!("the words after page {page}: they are too many"));
                break;
            }
        }
        let (given, bytes) = words(said);
        found.given.push(given);
        parts.push(bytes);
    }
    if let Some(show) = &asked.show {
        let (first, mut last) = pages(show.pages, there, "page")?;
        if let Some(most) = show.most
            && last - first >= most
        {
            last = first + most - 1;
            found.lost.push(format!(
                "the pages after page {last}: ask for them by number"
            ));
        }
        match show.form {
            Form::Pictures { side } => {
                let cache = RenderCache::new();
                for number in first..=last {
                    let drawn = draw(&pdf.pages()[number as usize - 1], &cache, side, show.region);
                    let bytes = png(drawn)?;
                    found.given.push(Given {
                        what: What::Page { number, at: None },
                        media_type: "image/png".to_owned(),
                        bytes: bytes.len() as u64,
                    });
                    parts.push(bytes);
                }
            }
            Form::Pdf => {
                let bytes = if (first, last) == (1, there) && !data_is_locked(inside.as_ref()) {
                    Arc::unwrap_or_clone(data)
                } else {
                    inside
                        .take()
                        .ok_or_else(|| damaged("its pages cannot be cut out"))?
                        .cut(first, last)?
                };
                found.given.push(Given {
                    what: What::Pdf { first, last },
                    media_type: "application/pdf".to_owned(),
                    bytes: bytes.len() as u64,
                });
                parts.push(bytes);
            }
            Form::Words | Form::Sound { .. } | Form::Voice | Form::Clip { .. } => {}
        }
    }
    Ok((found, parts))
}

fn damaged(detail: &str) -> Refused {
    Refused::Damaged {
        detail: detail.to_owned(),
    }
}

/// `bytes`, a PDF, without the password it opens by.
pub(crate) fn unlocked(bytes: Vec<u8>, password: &str) -> Result<Vec<u8>, Refused> {
    let data = Arc::new(bytes);
    let there = u32::try_from(open(&data, password)?.pages().len()).unwrap_or(u32::MAX);
    match Inside::of(&data, password) {
        inside if !data_is_locked(inside.as_ref()) => Ok(Arc::unwrap_or_clone(data)),
        Some(inside) => inside.cut(1, there),
        None => Err(damaged("its lock could not be opened")),
    }
}

fn open(data: &Arc<Vec<u8>>, password: &str) -> Result<Pdf, Refused> {
    Pdf::new_with_password(Arc::clone(data), password).map_err(|error| match error {
        LoadPdfError::Decryption(_) => Refused::Password,
        LoadPdfError::Invalid => damaged("it is no whole PDF"),
    })
}

/// Whether the PDF whose inside is `inside` opens to no one who has not its password,
/// or could not be read to tell.
fn data_is_locked(inside: Option<&Inside>) -> bool {
    inside.is_none_or(|inside| inside.locked)
}

/// The words of each of the `there` pages of `data`, in order.
fn all_words(data: &Arc<Vec<u8>>, password: &str, there: u32) -> Vec<Read> {
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .clamp(1, THREADS);
    let next = std::sync::atomic::AtomicU32::new(0);
    let read = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads.min(there as usize) {
            scope.spawn(|| {
                let Ok(pdf) = open(data, password) else {
                    return;
                };
                let cache = RenderCache::new();
                let interpreted = InterpreterCache::new();
                loop {
                    let page = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(at) = pdf.pages().get(page as usize) else {
                        return;
                    };
                    let one = of_page(at, &cache, &interpreted);
                    read.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((page, one));
                }
            });
        }
    });
    let mut read = read
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    read.sort_by_key(|(page, _)| *page);
    read.into_iter().map(|(_, one)| one).collect()
}

/// How long the scans of one document may take to read.
///
/// **Provisional**: some forty pages on an ordinary machine.
const SCANS_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// Read the words of those pages of `read` that are pictures alone, where this machine
/// has what reads a scan; how many are left unread.
fn scanned(data: &Arc<Vec<u8>>, password: &str, read: &mut [Read]) -> usize {
    let mut unread: Vec<(usize, &mut Read)> = read
        .iter_mut()
        .enumerate()
        .filter(|(_, one)| one.picture_alone)
        .collect();
    if unread.is_empty() || !programs::reads_scans() {
        return unread.len();
    }
    let begun = std::time::Instant::now();
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .clamp(1, THREADS);
    let each = unread.len().div_ceil(threads);
    std::thread::scope(|scope| {
        for some in unread.chunks_mut(each) {
            scope.spawn(|| {
                let Ok(pdf) = open(data, password) else {
                    return;
                };
                let cache = RenderCache::new();
                for (page, one) in some {
                    if begun.elapsed() > SCANS_WITHIN {
                        return;
                    }
                    // At three hundred dots an inch, which is what such a program reads best.
                    let page = &pdf.pages()[*page];
                    let (width, height) = page.render_dimensions();
                    let side = (width.max(height) / 72.0 * 300.0).clamp(1.0, 6_000.0) as u32;
                    let Ok(drawn) = png(draw(page, &cache, side, None)) else {
                        continue;
                    };
                    if let Some(said) = programs::words_in(&drawn) {
                        one.text = said;
                        one.of_a_scan = true;
                        one.picture_alone = false;
                    }
                }
            });
        }
    });
    unread.iter().filter(|(_, one)| one.picture_alone).count()
}

/// What one page says.
#[derive(Debug, Default)]
struct Read {
    text: String,
    /// Whether what it draws is a picture and its words lie under it unseen, as the
    /// program that read a scan leaves them.
    of_a_scan: bool,
    /// Whether it draws a picture over most of it and holds no word.
    picture_alone: bool,
    /// How many of its letters are in a font that does not say what they are.
    unnamed: usize,
    letters: usize,
}

impl Read {
    /// What is said of it beside its number.
    fn beside(&self) -> &'static str {
        if self.of_a_scan {
            "a scan: its words are as a program read them"
        } else if self.picture_alone {
            "a picture alone, with no words in it: look at the page to read it"
        } else if self.unnamed * 4 > self.letters {
            "in a font that does not say what its letters are: look at the page to read it"
        } else {
            ""
        }
    }
}

/// The words of `page`, set into lines.
fn of_page<'a>(
    page: &'a Page<'a>,
    cache: &RenderCache<'a>,
    interpreted: &InterpreterCache<'a>,
) -> Read {
    let (width, height) = page.render_dimensions();
    let mut taken = Letters::default();
    let mut context = Context::new(
        page.initial_transform(true).to_kurbo(),
        Rect::new(0.0, 0.0, f64::from(width), f64::from(height)),
        interpreted,
        page.xref(),
        InterpreterSettings::default(),
    );
    interpret_page(page, &mut context, &mut taken);
    let covered = taken.pictured >= f64::from(width) * f64::from(height) / 2.0;
    let of_a_scan = covered
        && !taken.letters.is_empty()
        && taken.letters.iter().filter(|l| l.undrawn).count() * 10 >= taken.letters.len() * 9;
    if !of_a_scan && !taken.letters.is_empty() {
        let longer = width.max(height).ceil();
        let side = longer.clamp(1.0, 2_000.0) as u32;
        let drawn = draw(page, cache, side, None);
        let scale = f64::from(side) / f64::from(longer);
        let mut before = false;
        for letter in &mut taken.letters {
            // A space is as what it follows is.
            before = if letter.text.trim().is_empty() {
                before
            } else {
                letter.undrawn || !seen(&drawn, letter, scale)
            };
            letter.unseen = before;
        }
    }
    let unnamed = taken.letters.iter().filter(|l| l.text == UNNAMED).count();
    Read {
        text: set(&taken.letters),
        of_a_scan,
        picture_alone: covered && taken.letters.is_empty(),
        unnamed,
        letters: taken.letters.len(),
    }
}

/// What stands for a letter whose font does not say what it is.
const UNNAMED: &str = "\u{FFFD}";

/// One letter, or the few one glyph stands for.
#[derive(Debug, Clone)]
struct Letter {
    text: String,
    /// Where it begins on its line, in points from the page's top left.
    at: Point,
    /// Where the next would.
    to: Point,
    /// How tall its font is.
    size: f64,
    /// Whether the page says it is not to be drawn.
    undrawn: bool,
    /// Whether a reader would not see it.
    unseen: bool,
}

/// The letters a page draws, and how much of it pictures cover.
#[derive(Debug, Default)]
struct Letters {
    letters: Vec<Letter>,
    pictured: f64,
}

impl<'a> Device<'a> for Letters {
    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_transparency_group(
        &mut self,
        _: f32,
        _: Option<SoftMask<'a>>,
        _: BlendMode,
        _: bool,
        _: bool,
    ) {
    }

    fn draw_glyph_run(
        &mut self,
        run: &GlyphRun<'_, 'a>,
        props: DrawProps<'a>,
        draw_mode: &DrawMode,
    ) {
        for glyph in run.glyphs() {
            let text = match glyph.as_unicode() {
                Some(BfString::Char(one)) => apart(one),
                Some(BfString::String(many)) => many,
                None => UNNAMED.to_owned(),
            };
            let placed = props.transform * glyph.transform();
            let advance = match &**glyph {
                Glyph::Outline(outline) => outline.advance_width().unwrap_or(500.0),
                Glyph::Type3(drawn) => drawn.advance_width().unwrap_or(500.0),
            };
            let at = placed * Point::ZERO;
            self.letters.push(Letter {
                text,
                at,
                to: placed * Point::new(f64::from(advance), 0.0),
                size: (placed * Point::new(0.0, 1_000.0) - at).hypot(),
                undrawn: matches!(draw_mode, DrawMode::Invisible),
                unseen: false,
            });
        }
    }

    fn draw_image(&mut self, image: Image<'a, '_>, props: ImageDrawProps<'a>) {
        let (width, height) = (f64::from(image.width()), f64::from(image.height()));
        let placed = props
            .transform
            .transform_rect_bbox(Rect::new(0.0, 0.0, width, height));
        self.pictured += placed.area().abs();
    }

    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}
}

/// `one`, a letter; two written as one sign are the two.
fn apart(one: char) -> String {
    match one {
        '\u{FB00}' => "ff".to_owned(),
        '\u{FB01}' => "fi".to_owned(),
        '\u{FB02}' => "fl".to_owned(),
        '\u{FB03}' => "ffi".to_owned(),
        '\u{FB04}' => "ffl".to_owned(),
        '\u{FB05}' | '\u{FB06}' => "st".to_owned(),
        '\u{AD}' => "-".to_owned(),
        '\u{A0}' => " ".to_owned(),
        one if one.is_control() => String::new(),
        one => one.to_string(),
    }
}

/// Whether `letter` differs from what is around it on `drawn`, the page at `scale`.
fn seen(drawn: &Pixmap, letter: &Letter, scale: f64) -> bool {
    let along = letter.to - letter.at;
    let up = Vec2::new(along.y, -along.x);
    let up = if up.hypot() > 0.0 {
        up / up.hypot() * letter.size
    } else {
        Vec2::new(0.0, -letter.size)
    };
    let corners = [
        letter.at - up * 0.3,
        letter.to - up * 0.3,
        letter.at + up,
        letter.to + up,
    ];
    let of = |pick: fn(&Point) -> f64| {
        let all = corners.iter().map(pick);
        let (low, high) = all.fold((f64::MAX, f64::MIN), |(low, high), one| {
            (low.min(one), high.max(one))
        });
        (low * scale - 1.0, high * scale + 1.0)
    };
    let ((left, right), (top, bottom)) = (of(|p| p.x), of(|p| p.y));
    let (width, height) = (f64::from(drawn.width()), f64::from(drawn.height()));
    if right < 0.0 || bottom < 0.0 || left >= width || top >= height {
        return false;
    }
    let within = |one: f64, most: f64| one.clamp(0.0, most - 1.0) as usize;
    let data = drawn.data_as_u8_slice();
    let row = usize::from(drawn.width()) * 4;
    let (mut low, mut high) = ([u8::MAX; 3], [u8::MIN; 3]);
    for y in within(top, height)..=within(bottom, height) {
        for x in within(left, width)..=within(right, width) {
            for channel in 0..3 {
                let one = data[y * row + x * 4 + channel];
                low[channel] = low[channel].min(one);
                high[channel] = high[channel].max(one);
            }
        }
    }
    (0..3).any(|channel| high[channel] - low[channel] >= SEEN_FROM)
}

/// `letters` in the order they were drawn, in words and lines, and those a reader would
/// not see set apart.
fn set(letters: &[Letter]) -> String {
    let mut out = String::new();
    let mut before: Option<&Letter> = None;
    for letter in letters {
        if letter.text.is_empty() {
            continue;
        }
        let mut set_apart = before.is_some_and(|before| before.unseen);
        if set_apart && !letter.unseen {
            out.truncate(out.trim_end_matches(' ').len());
            out.push(']');
            set_apart = false;
        }
        if let Some(before) = before {
            let along = before.to - before.at;
            let along = if along.hypot() > 0.0 {
                along / along.hypot()
            } else {
                Vec2::new(1.0, 0.0)
            };
            let size = before.size.max(letter.size).max(0.1);
            let moved = letter.at - before.to;
            let (on, off) = (moved.dot(along), moved.cross(along).abs());
            if off > size * 0.6 || on < -size * 0.6 {
                out.truncate(out.trim_end_matches(' ').len());
                if set_apart {
                    out.push(']');
                    set_apart = false;
                }
                out.push_str(if off > size * 2.2 { "\n\n" } else { "\n" });
            } else if on > size * 2.0 {
                out.push_str("  ");
            } else if on > size * 0.18 && !out.ends_with(' ') && letter.text != " " {
                out.push(' ');
            }
        }
        if letter.unseen && !set_apart {
            out.push_str(UNSEEN);
        }
        if !(letter.text == " " && (out.ends_with(' ') || out.ends_with('\n'))) {
            out.push_str(&letter.text);
        }
        before = Some(letter);
    }
    if before.is_some_and(|before| before.unseen) {
        out.push(']');
    }
    out
}

/// `page` on white, `side` pixels on its longer side, or `region` of it so.
fn draw<'a>(
    page: &'a Page<'a>,
    cache: &RenderCache<'a>,
    side: u32,
    region: Option<Region>,
) -> Pixmap {
    let (width, height) = page.render_dimensions();
    let of = |whole: f32, thousandths: u16| f64::from(whole) * f64::from(thousandths) / 1_000.0;
    let part = region.map_or(
        Rect::new(0.0, 0.0, f64::from(width), f64::from(height)),
        |region| {
            Rect::from_origin_size(
                (of(width, region.left), of(height, region.top)),
                (of(width, region.width), of(height, region.height)),
            )
        },
    );
    let longer = part.width().max(part.height()).max(1.0);
    let scale = f64::from(side.clamp(1, 8_000)) / longer;
    let sized = |one: f64| (one * scale).round().clamp(1.0, 8_000.0) as u16;
    let mut drawing = RenderContext::new(sized(part.width()), sized(part.height()));
    let transform = Affine::scale(scale)
        * Affine::translate((-part.x0, -part.y0))
        * page.initial_transform(true).to_kurbo();
    render_into(
        page,
        cache,
        &InterpreterSettings::default(),
        &RenderSettings::default(),
        &mut drawing,
        transform,
    );
    drawing.flush();
    let mut drawn = Pixmap::new(drawing.width(), drawing.height());
    drawing.render_with(
        &mut drawn,
        &mut Resources::default(),
        RasterizerSettings {
            target_init: TargetInit::Clear(WHITE),
            ..RasterizerSettings::default()
        },
    );
    drawn
}

/// `drawn` as a PNG.
fn png(drawn: Pixmap) -> Result<Vec<u8>, Refused> {
    let (width, height) = (u32::from(drawn.width()), u32::from(drawn.height()));
    let opaque: Vec<u8> = drawn
        .data_as_u8_slice()
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|pixel| [pixel[0], pixel[1], pixel[2]])
        .collect();
    let mut out = Vec::new();
    image::RgbImage::from_raw(width, height, opaque)
        .ok_or_else(|| damaged("its page could not be drawn"))?
        .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .map_err(|_| damaged("its page could not be drawn"))?;
    Ok(out)
}

/// What a PDF holds beside what it draws.
struct Inside {
    document: lopdf::Document,
    locked: bool,
    files: usize,
    /// What was written on its pages, each with the page it is on.
    comments: Vec<(u32, String)>,
}

impl Inside {
    fn of(data: &[u8], password: &str) -> Option<Self> {
        // Read again with its password where it has one: without, nothing of it is there.
        let mut document = lopdf::Document::load_mem(data).ok()?;
        let locked = document.is_encrypted() || document.was_encrypted();
        if document.is_encrypted() {
            document = lopdf::Document::load_mem_with_options(
                data,
                lopdf::LoadOptions::with_password(password),
            )
            .ok()?;
        }
        let mut inside = Self {
            locked,
            files: 0,
            comments: Vec::new(),
            document,
        };
        inside.files = inside
            .document
            .objects
            .values()
            .filter_map(|object| object.as_dict().ok())
            .filter(|dict| dict.has(b"EF"))
            .count();
        inside.comments = inside.commented();
        Some(inside)
    }

    fn text(&self, dict: &lopdf::Dictionary, key: &[u8]) -> Option<String> {
        let object = self.document.dereference(dict.get(key).ok()?).ok()?.1;
        let said = lopdf::decode_text_string(object).ok()?;
        let said = brief(&said, 600);
        (!said.is_empty()).then_some(said)
    }

    /// What is written on its pages by whoever read it.
    fn commented(&self) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        for (number, id) in self.document.get_pages() {
            let Ok(page) = self.document.get_dictionary(id) else {
                continue;
            };
            let Some(on) = page
                .get(b"Annots")
                .ok()
                .and_then(|on| self.document.dereference(on).ok())
                .and_then(|(_, on)| on.as_array().ok())
            else {
                continue;
            };
            for one in on {
                let Some(one) = self
                    .document
                    .dereference(one)
                    .ok()
                    .and_then(|(_, one)| one.as_dict().ok())
                else {
                    continue;
                };
                let kind = one.get(b"Subtype").and_then(lopdf::Object::as_name);
                if matches!(kind, Ok(b"Link" | b"Widget" | b"Popup")) {
                    continue;
                }
                if let Some(said) = self.text(one, b"Contents") {
                    let by = self
                        .text(one, b"T")
                        .map_or_else(String::new, |by| format!(" by {}", brief(&by, 80)));
                    out.push((number, format!("[comment{by}: {said}]")));
                }
            }
        }
        out
    }

    fn comments_on(&self, page: u32) -> impl Iterator<Item = &str> {
        self.comments
            .iter()
            .filter(move |(on, _)| *on == page)
            .map(|(_, said)| said.as_str())
    }

    /// Say what it holds that is not seen by looking at it.
    fn say(&self, holds: &mut Vec<String>) {
        if !self.comments.is_empty() {
            holds.push(counted(self.comments.len(), "comment"));
        }
        if self.files > 0 {
            holds.push(counted(self.files, "file within it").replace("ins", "in"));
        }
        let info = self
            .document
            .trailer
            .get(b"Info")
            .ok()
            .and_then(|info| self.document.dereference(info).ok())
            .and_then(|(_, info)| info.as_dict().ok());
        if let Some(info) = info {
            for (key, called) in [(&b"Title"[..], "title"), (b"Author", "author")] {
                if let Some(said) = self.text(info, key) {
                    holds.push(format!("{called}: {}", brief(&said, 120)));
                }
            }
        }
    }

    /// The pages from `first` to `last` alone, and nothing only the others use.
    fn cut(mut self, first: u32, last: u32) -> Result<Vec<u8>, Refused> {
        let gone: Vec<u32> = self
            .document
            .get_pages()
            .into_keys()
            .filter(|page| *page < first || *page > last)
            .collect();
        if !gone.is_empty() {
            self.document.delete_pages(&gone);
        }
        // What is left of its outline and its named places points at pages that are not
        // there, and what it would do when opened is no part of a page.
        if let Ok(catalog) = self.document.catalog_mut() {
            for key in [
                &b"Outlines"[..],
                b"Names",
                b"Dests",
                b"OpenAction",
                b"AA",
                b"StructTreeRoot",
                b"PageLabels",
            ] {
                catalog.remove(key);
            }
        }
        self.document.prune_objects();
        let mut out = Vec::new();
        self.document
            .save_to(&mut out)
            .map_err(|_| damaged("its pages could not be cut out"))?;
        Ok(out)
    }
}
