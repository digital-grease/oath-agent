//! The full-screen client.
//!
//! `oath` on a terminal opens it: a transcript pane, a panel of pending
//! questions beside it on a wide terminal, an input box and a status bar,
//! drawn with Ratatui on crossterm. It is presentation only: it drives the session
//! loop the line shell runs, [`crate::Shell`], over the client protocol as the shell
//! does, and what that loop shows it draws in the line shell's words
//! ([`crate::render`]), so the two clients cannot disagree about what happened and a
//! command typed into either does the same. It reads no configuration file: the
//! command line hands it its settings ([`ClientSettings`]).
//!
//! The client is one loop over three sources, what the session loop
//! showed, the terminal's events and a tick, updating a state
//! ([`ClientState`]) that a pure function draws ([`draw::draw`]), so a
//! screen is a function of the frames and keys that made it, and a test
//! renders it into Ratatui's `TestBackend`.
//!
//! On every way out, `:quit`, a signal, the daemon going away, the input
//! ending or a panic, in the screen's loop or in the session loop, it gives
//! the terminal back ([`screen`]) and then prints what its transcript
//! showed to the terminal's normal screen, the latest [`EXIT_LINES`],
//! headed by the session's short id and closed by the command that shows
//! the rest ([`exit_lines`]), so the run is in the terminal's scrollback as
//! the line shell's output was. A panic is caught for that, named before
//! the closing line, and then resumed.
//!
//! The line shell stays for input or output that is not a terminal, for
//! `TERM=dumb` and for `--plain` ([`wanted`]).
//!
//! It holds the frame, the transcript, its scrolling, search, selection and copy, the
//! mouse, colour, the restore and the exit print. The input box ([`input`]), several
//! lines edited as a line editor edits one, a paste and a prompt composed in the
//! person's editor each one prompt; its history, kept across clients in the state
//! directory ([`history`]) and searched with Ctrl-R; the one table of keys
//! ([`keys`]) and its overlay; Ctrl-C and Ctrl-Z; and a changed file opened in the
//! person's editor at its line ([`editor`]). For a program of the person's own, an
//! editor, the client leaves the screen and takes it again once it ends. The
//! questions panel, every approval, question and sign-in answered in place, a policy
//! answer asked once more, a prompt typed while one waits held, the overlays a
//! command opens, and the commands beside the keys in the help ([`panel`]). The
//! status bar's content ([`status`]), the turn's state, the session's usage and
//! cost, "not priced" and "plan" never a cost of zero, the context's fill and its
//! warning and alarm, and a change's "restart to apply"; a failed turn's end drawn
//! as an error; the bell, `[notify] bell`, rung for a live question and a root
//! turn's end; and the terminal's title, `[shell] title`, "waiting" and "finished",
//! the terminal's own given back on leaving.

pub mod draw;
pub mod editor;
pub mod history;
pub mod input;
pub mod keys;
pub mod layout;
pub mod markdown;
mod output;
pub mod panel;
pub mod picker;
pub mod screen;
pub mod state;
pub mod status;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_calls;
#[cfg(test)]
mod tests_input;
#[cfg(test)]
mod tests_panel;
#[cfg(test)]
mod tests_status;
#[cfg(test)]
mod tests_theme;
pub mod themed;
pub mod thinking;

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{FutureExt as _, StreamExt as _};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::{mpsc, oneshot};

pub use output::{ClientInput, ClientRenderer};
pub use state::{ClientState, Effect, Input, Look, Shown};

/// How many lines of its transcript the client prints as it leaves.
///
/// **Provisional**: a working day's exchanges, not a long session's every tool
/// call, which `oath session show` prints.
pub const EXIT_LINES: usize = 2_000;

/// The loop's tick, in milliseconds: a notice's age, and a running
/// turn's time in the status bar.
pub const TICK_MILLIS: u64 = 250;

/// The loop's tick.
const TICK: Duration = Duration::from_millis(TICK_MILLIS);

/// How long the client waits, after a signal, for the session loop to
/// detach before it leaves anyway.
///
/// **Provisional**: a detach is one round trip to a daemon on this host;
/// two seconds is far past one and short of a person waiting.
const LEAVE_WAIT: Duration = Duration::from_secs(2);

/// What the client's settings are, from `config.toml`'s `[shell]` by way of
/// the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSettings {
    /// `[shell] mouse`: whether the client takes the mouse.
    pub mouse: bool,
    /// Whether it draws in colour: `[shell] color` and no `NO_COLOR`
    /// ([`colour`]).
    pub color: bool,
    /// `[shell] print_on_exit`: whether it prints its transcript as it
    /// leaves, or only the closing line.
    pub print_on_exit: bool,
    /// The runtime directory, where `:copy file` writes and `:edit`
    /// composes.
    pub runtime_dir: PathBuf,
    /// `[shell] history`: how many prompts the history keeps; 0 none.
    pub history: u32,
    /// The history's file, `$XDG_STATE_HOME/oath/shell_history`
    /// ([`history::FILE_NAME`]); `None` keeps this run's prompts in memory
    /// alone.
    pub history_file: Option<PathBuf>,
    /// `[shell] open`: the command a changed file opens with, `{path}` and
    /// `{line}` its placeholders; `None` for `$VISUAL` or `$EDITOR`.
    pub open: Option<Vec<String>>,
    /// `[shell] open_wait`: whether the client leaves the screen and waits
    /// for the editor it opens, as for a terminal's; false starts a
    /// graphical one and goes on.
    pub open_wait: bool,
    /// `$VISUAL`, as the command line read it.
    pub visual: Option<OsString>,
    /// `$EDITOR`, as the command line read it.
    pub editor: Option<OsString>,
    /// `[shell] thinking`: whether what a model says beside its answer is
    /// shown when the client opens, which `:thinking` turns.
    pub thinking: bool,
    /// `[notify] bell`: whether the client rings the terminal's bell when
    /// a question arrives and when a turn ends.
    pub bell: bool,
    /// `[shell] title`: whether the client sets the terminal's title to
    /// the session's short id and its state.
    pub title: bool,
    /// Its themes, read by the command line, the one chosen, the depth it
    /// draws at and the reading to run again for `:theme reload`.
    pub theme: themed::ThemeSettings,
    /// The folder it opens on, named in its header before a session's
    /// snapshot names it.
    pub folder: Option<String>,
    /// The person's home, `$HOME` as the command line read it, so the
    /// header names a folder under it behind `~`.
    pub home: Option<String>,
}

/// Whether `oath` opens the full-screen client rather than the line
/// shell: both its input and its output a terminal, `TERM` set and not
/// `dumb`, and not `--plain`. A terminal with no `TERM` at all gets the line
/// shell, which needs nothing of one.
#[must_use]
pub fn wanted(
    plain: bool,
    input_is_terminal: bool,
    output_is_terminal: bool,
    term: Option<&OsStr>,
) -> bool {
    !plain
        && input_is_terminal
        && output_is_terminal
        && term.is_some_and(|term| !term.is_empty() && term != "dumb")
}

/// Whether the client draws in colour: `[shell] color`, and `NO_COLOR`
/// unset or empty (the convention's own rule).
#[must_use]
pub fn colour(setting: bool, no_color: Option<&OsStr>) -> bool {
    setting && no_color.is_none_or(OsStr::is_empty)
}

/// What the client prints as it leaves, at the terminal's `width`: with
/// `print`, the latest [`EXIT_LINES`] rows of its transcript, headed by the
/// session's short id; and the line naming the command that shows the
/// rest, without `print` after the line saying why the host ended the
/// session loop where it did, so a person is told why the client closed
/// whatever they set.
#[must_use]
pub fn exit_lines(state: &ClientState, width: usize, print: bool) -> Vec<String> {
    // The theme's goodbye, the last line printed.
    let goodbye = state.theme.theme().labels.goodbye.clone();
    let closing: Vec<String> = state
        .session
        .map(|session| format!("for the rest: oath session show {session}"))
        .into_iter()
        .chain(goodbye)
        .collect();
    if !print {
        return state.ended.iter().cloned().chain(closing).collect();
    }
    // The banner is a welcome, never printed; nor is a model's reasoning, which
    // is kept nowhere once the client has closed.
    let rows: Vec<String> = state
        .rows(width.max(1))
        .into_iter()
        .filter(|row| {
            !matches!(
                state.messages[row.message].kind,
                state::Kind::Banner | state::Kind::Thinking
            )
        })
        .map(|row| format!("{}{}", row.pad, row.text).trim_end().to_owned())
        .collect();
    let kept = rows.len().min(EXIT_LINES);
    let mut lines = Vec::with_capacity(kept + 2);
    if let Some(label) = state.session_label() {
        lines.push(if rows.len() > EXIT_LINES {
            format!("session {label}, the last {EXIT_LINES} lines of what this run showed:")
        } else {
            format!("session {label}, what this run showed:")
        });
    }
    let skipped = rows.len() - kept;
    lines.extend(rows.into_iter().skip(skipped));
    lines.extend(closing);
    lines
}

/// A file `:copy file` writes: `text`, in `dir`, the person's alone.
///
/// # Errors
///
/// When the directory cannot be made or the file written.
pub fn copy_to_file(dir: &Path, text: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    static WRITTEN: AtomicU64 = AtomicU64::new(0);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let path = dir.join(format!(
        "copied-{}-{}.txt",
        std::process::id(),
        WRITTEN.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(path)
}

/// The client, running: its screen's loop beside the work that drives the
/// session.
#[derive(Debug)]
pub struct Running {
    ui: tokio::task::JoinHandle<std::io::Result<()>>,
    /// The session loop's end, told to the screen's: with the message of
    /// a panic that ended it, for the exit print to name.
    done: Option<oneshot::Sender<Option<String>>>,
}

/// Open the client: take the terminal and start the screen's loop. The
/// session loop's renderer and input are returned, to be moved into the
/// work [`Running::alongside`] runs, so that they end with it.
///
/// # Errors
///
/// When the terminal cannot be taken; it is given back first.
pub fn start(settings: ClientSettings) -> std::io::Result<(Running, ClientRenderer, ClientInput)> {
    let screen = screen::Screen::enter(settings.mouse)?;
    let terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    let size = terminal.size()?;
    let limit = usize::try_from(settings.history).unwrap_or(usize::MAX);
    // The history, the person's alone; one that cannot be kept so is
    // neither read nor written, and the client says why.
    let mut kept = None;
    let mut refused = None;
    let mut history_file = settings.history_file.clone().filter(|_| limit > 0);
    if let Some(path) = &history_file {
        match history::load(path, limit) {
            Ok(entries) => kept = Some(entries),
            Err(error) => refused = Some(format!("the history is not kept: {error}")),
        }
    }
    if refused.is_some() {
        history_file = None;
    }
    let mut state = ClientState::new(
        (size.width, size.height),
        Look {
            color: settings.color,
            mouse: settings.mouse,
        },
    )
    .with_history(kept.unwrap_or_default(), limit)
    .with_bell(settings.bell)
    .with_home(settings.home.clone())
    .with_folder(settings.folder.clone())
    // Settled before the first frame, so none is drawn in another theme.
    .with_theme(&settings.theme);
    if let Some(refused) = refused {
        state.update(Input::Said(refused));
    }
    let (shown_tx, shown_rx) = mpsc::unbounded_channel();
    let renderer = ClientRenderer::new(shown_tx, settings.thinking);
    let (sent_tx, sent_rx) = mpsc::unbounded_channel();
    let (done_tx, done_rx) = oneshot::channel();
    let ui = tokio::spawn(screen_loop(
        Held {
            screen: Some(screen),
            events: Some(crossterm::event::EventStream::new()),
            terminal,
            history_file,
        },
        state,
        shown_rx,
        sent_tx,
        done_rx,
        settings,
    ));
    Ok((
        Running {
            ui,
            done: Some(done_tx),
        },
        renderer,
        ClientInput::new(sent_rx),
    ))
}

impl Running {
    /// Run `work`, the session loop the client draws, until it ends or the
    /// client leaves without it (a signal); then wait for the screen to
    /// give the terminal back and print what it showed. `None` when the
    /// client left first and `work` was dropped.
    ///
    /// A panic in `work` is caught, the screen told and waited for, so the
    /// terminal is given back and what it showed printed, as on every way
    /// out, and then resumed.
    ///
    /// # Errors
    ///
    /// When the screen's loop failed. A panic in it is resumed here, after
    /// the terminal was given back and what it showed printed.
    pub async fn alongside<F: Future>(mut self, work: F) -> std::io::Result<Option<F::Output>> {
        let work = std::pin::pin!(std::panic::AssertUnwindSafe(work).catch_unwind());
        let output = tokio::select! {
            output = work => output,
            ended = &mut self.ui => {
                ended_with(ended)?;
                return Ok(None);
            }
        };
        if let Some(done) = self.done.take() {
            let _ = done.send(
                output
                    .as_ref()
                    .err()
                    .map(|payload| panic_message(payload.as_ref())),
            );
        }
        let ended = ended_with((&mut self.ui).await);
        match output {
            Ok(output) => ended.map(|()| Some(output)),
            Err(payload) => {
                screen::restore();
                std::panic::resume_unwind(payload)
            }
        }
    }
}

/// What a panic said, for the exit print: its message where it is text,
/// with nothing a person cannot see.
fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    let said = payload
        .downcast_ref::<&str>()
        .map(|said| (*said).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "it said nothing".to_owned());
    oath_core::text::reveal(&said).into_owned()
}

fn ended_with(joined: Result<std::io::Result<()>, tokio::task::JoinError>) -> std::io::Result<()> {
    match joined {
        Ok(ended) => ended,
        Err(error) if error.is_panic() => {
            screen::restore();
            std::panic::resume_unwind(error.into_panic())
        }
        Err(error) => Err(std::io::Error::other(error)),
    }
}

/// A signal's next delivery, or never where it could not be listened for.
async fn delivered(signal: &mut Option<tokio::signal::unix::Signal>) {
    match signal {
        Some(signal) => {
            if signal.recv().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// What the screen's loop holds of the terminal: the screen, its events
/// and the drawing, each given up while a program of the person's own
/// has the terminal ([`away`]); and the history's file, while it can be
/// kept.
struct Held {
    screen: Option<screen::Screen>,
    events: Option<crossterm::event::EventStream>,
    terminal: Terminal<CrosstermBackend<std::io::Stdout>>,
    history_file: Option<PathBuf>,
}

/// The terminal's next event, or never while it is given up.
async fn next_event(
    events: &mut Option<crossterm::event::EventStream>,
) -> Option<std::io::Result<crossterm::event::Event>> {
    match events {
        Some(events) => events.next().await,
        None => std::future::pending().await,
    }
}

/// The signals the screen's loop leaves on.
struct Signals {
    hangup: Option<tokio::signal::unix::Signal>,
    terminate: Option<tokio::signal::unix::Signal>,
    interrupt: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    /// An interrupt the person's own program took while it had the
    /// terminal, its Ctrl-C, forgotten, so it does not leave the client.
    fn forget_interrupts(&mut self) {
        if let Some(interrupt) = &mut self.interrupt {
            while let Some(Some(())) = interrupt.recv().now_or_never() {}
        }
    }
}

/// The screen's loop ([`serve`]), and on its every way out, a panic in it
/// or in the session loop among them, the terminal given back and then
/// what it showed printed to the normal screen ([`exit_lines`]); a panic
/// named before the closing line and resumed after it.
async fn screen_loop(
    mut held: Held,
    mut state: ClientState,
    mut shown: mpsc::UnboundedReceiver<Shown>,
    sent: mpsc::UnboundedSender<String>,
    mut done: oneshot::Receiver<Option<String>>,
    settings: ClientSettings,
) -> std::io::Result<()> {
    let served = std::panic::AssertUnwindSafe(serve(
        &mut held, &mut state, &mut shown, &sent, &mut done, &settings,
    ))
    .catch_unwind()
    .await;
    let (ended, panicked, payload) = match served {
        Ok(Ok(panicked)) => (Ok(()), panicked, None),
        Ok(Err(error)) => (Err(error), None, None),
        Err(payload) => (Ok(()), Some(panic_message(payload.as_ref())), Some(payload)),
    };
    // What the session loop showed last, the host's closing among it; not
    // after a panic in the state, which may be part changed.
    if payload.is_none() {
        while let Ok(one) = shown.try_recv() {
            state.update(Input::Shown(one));
        }
    }
    let Held {
        screen,
        events,
        terminal,
        ..
    } = held;
    drop(events);
    drop(terminal);
    drop(screen);
    screen::restore();
    let width = crossterm::terminal::size().map_or(80, |(columns, _)| usize::from(columns));
    // A state a panic left part changed may not draw its rows: the closing
    // line, its session's alone, is printed all the same.
    let mut lines = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        exit_lines(&state, width, settings.print_on_exit)
    }))
    .unwrap_or_else(|_| exit_lines(&state, width, false));
    if let Some(panicked) = panicked {
        // Before the closing line, which a session's run always has.
        let at = lines.len() - usize::from(state.session.is_some());
        lines.insert(at, format!("the client ended on a panic: {panicked}"));
    }
    let mut out = std::io::stdout().lock();
    // The title it had, given back.
    if settings.title {
        let _ = out.write_all(b"\x1b[23;2t");
    }
    for line in lines {
        // A terminal that has gone takes nothing; nothing is lost.
        if writeln!(out, "{line}").is_err() {
            break;
        }
    }
    let _ = out.flush();
    drop(out);
    if let Some(payload) = payload {
        std::panic::resume_unwind(payload);
    }
    ended
}

/// The screen's loop: what the session loop showed, the terminal's events
/// and a tick, each applied to the state, which is drawn after each, until
/// the session loop ends or the client leaves; the message of a panic that
/// ended the session loop, where one did.
async fn serve(
    held: &mut Held,
    state: &mut ClientState,
    shown: &mut mpsc::UnboundedReceiver<Shown>,
    sent: &mpsc::UnboundedSender<String>,
    done: &mut oneshot::Receiver<Option<String>>,
    settings: &ClientSettings,
) -> std::io::Result<Option<String>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut events_open = true;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // A hang-up, a terminate and an interrupt from outside each leave as
    // `:quit` does, the terminal given back; raw mode keeps the terminal's own
    // keys from sending any of them.
    let mut signals = Signals {
        hangup: signal(SignalKind::hangup()).ok(),
        terminate: signal(SignalKind::terminate()).ok(),
        interrupt: signal(SignalKind::interrupt()).ok(),
    };
    let mut leaving: Option<tokio::time::Instant> = None;
    let mut drawing = true;
    // The title the terminal was given last, and the one it had, kept by
    // the terminal's own stack (XTWINOPS 22 and 23, which a terminal that
    // keeps none ignores) to be given back on leaving.
    let mut titled: Option<String> = None;
    if settings.title {
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x1b[22;2t");
        let _ = out.flush();
    }
    let leave = |leaving: &mut Option<tokio::time::Instant>| {
        if leaving.is_none() {
            let _ = sent.send(":quit".to_owned());
            *leaving = Some(tokio::time::Instant::now() + LEAVE_WAIT);
        }
    };
    loop {
        // A terminal that has gone is drawn to no more; the session loop
        // is let finish all the same. One given back, by a panic's hook, is
        // drawn to no more either: what it shows now is the exit print's.
        if drawing
            && screen::while_held(|| held.terminal.draw(|frame| draw::draw(frame, state)))
                .is_some_and(|drawn| drawn.is_err())
        {
            drawing = false;
        }
        if settings.title && drawing && screen::held() {
            let title = status::title(
                state.session_label().as_deref(),
                state.questions.hold_up(),
                state.status.finished,
                state.turn_running,
            );
            if titled.as_ref() != Some(&title) {
                let mut out = std::io::stdout();
                let _ = out.write_all(status::title_escape(&title).as_bytes());
                let _ = out.flush();
                titled = Some(title);
            }
        }
        tokio::select! {
            biased;
            one = shown.recv() => match one {
                Some(one) => {
                    // What the session showed may send what it held: a
                    // prompt held while a question waited.
                    let effects = state.update(Input::Shown(one));
                    panic_if_asked(state);
                    carry_all(effects, held, state, sent, settings, &mut signals).await?;
                }
                // The session loop ended: its end is told at once, with
                // the message of a panic that ended it.
                None => {
                    return Ok(tokio::time::timeout(LEAVE_WAIT, done)
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .flatten());
                }
            },
            ended = &mut *done => return Ok(ended.ok().flatten()),
            event = next_event(&mut held.events), if events_open => match event {
                Some(Ok(event)) => {
                    let effects = state.update(Input::Terminal(event));
                    carry_all(effects, held, state, sent, settings, &mut signals).await?;
                }
                // The terminal's input ended: the person left.
                Some(Err(_)) | None => {
                    events_open = false;
                    leave(&mut leaving);
                }
            },
            _ = tick.tick() => {
                state.update(Input::Tick);
                if leaving.is_some_and(|at| tokio::time::Instant::now() >= at) {
                    return Ok(None);
                }
            }
            () = delivered(&mut signals.hangup) => leave(&mut leaving),
            () = delivered(&mut signals.terminate) => leave(&mut leaving),
            () = delivered(&mut signals.interrupt) => leave(&mut leaving),
        }
    }
}

/// Give the terminal to `run`, a program of the person's own or a
/// suspension, and take it again once it returns: the terminal's events
/// let go first, so no key meant for the program reaches the client, the
/// screen restored as on leaving, and on return taken again and drawn
/// whole at whatever size the terminal now is.
async fn away<T: Send + 'static>(
    held: &mut Held,
    state: &mut ClientState,
    settings: &ClientSettings,
    signals: &mut Signals,
    run: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<T> {
    held.events = None;
    held.screen = None;
    let ran = tokio::task::spawn_blocking(run).await;
    // The events let go above, and a window resized since, leave word where
    // the terminal's events are waited for, and what reads them forgets a key
    // it is told of beside either until the next one comes. So that word is
    // taken first; raw mode, set again below, then has the kernel tell of
    // whatever was typed meanwhile.
    let _ = crossterm::event::poll(Duration::ZERO);
    held.screen = Some(screen::Screen::enter(settings.mouse)?);
    // Drawn whole on a cleared screen: a new drawing knows nothing of what
    // the program left, and asks the terminal nothing (a clear of the old
    // one would ask where the cursor is).
    crossterm::execute!(
        std::io::stdout(),
        crossterm::terminal::Clear(crossterm::terminal::ClearType::All)
    )?;
    held.terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))?;
    held.events = Some(crossterm::event::EventStream::new());
    signals.forget_interrupts();
    if let Ok((columns, rows)) = crossterm::terminal::size() {
        state.update(Input::Terminal(crossterm::event::Event::Resize(
            columns, rows,
        )));
    }
    ran.map_err(std::io::Error::other)
}

/// Run `command`, a program and its arguments, on the terminal, and wait.
fn run_waiting(command: &[OsString]) -> Result<std::process::ExitStatus, String> {
    let (program, arguments) = command
        .split_first()
        .ok_or_else(|| "no program to run".to_owned())?;
    std::process::Command::new(program)
        .args(arguments)
        .status()
        .map_err(|error| format!("{} could not run: {error}", program.to_string_lossy()))
}

/// Carry out what the state asked for outside itself, and what that in
/// turn asks.
async fn carry_all(
    effects: Vec<Effect>,
    held: &mut Held,
    state: &mut ClientState,
    sent: &mpsc::UnboundedSender<String>,
    settings: &ClientSettings,
    signals: &mut Signals,
) -> std::io::Result<()> {
    let mut queue: VecDeque<Effect> = effects.into();
    while let Some(effect) = queue.pop_front() {
        queue.extend(carry(effect, held, state, sent, settings, signals).await?);
    }
    Ok(())
}

/// Carry out one effect.
async fn carry(
    effect: Effect,
    held: &mut Held,
    state: &mut ClientState,
    sent: &mpsc::UnboundedSender<String>,
    settings: &ClientSettings,
    signals: &mut Signals,
) -> std::io::Result<Vec<Effect>> {
    match effect {
        Effect::Send(line) => {
            let _ = sent.send(line);
        }
        // Only whether they are there, and their sizes.
        Effect::Offer(written) => {
            let folder = state.folder.clone().map(PathBuf::from);
            let pasted = written.clone();
            let seen = tokio::task::spawn_blocking(move || {
                crate::giving::offered(&pasted, folder.as_deref())
            })
            .await;
            if let Ok(Some(what)) = seen {
                state.update(Input::Offered(super::client::state::Offer {
                    written,
                    what,
                }));
            }
        }
        // The command line's reading of the themes, run again away from
        // the screen's loop; the client reads no file itself.
        Effect::ReloadThemes => match settings.theme.reload.clone() {
            Some(source) => match tokio::task::spawn_blocking(move || (source.0)()).await {
                Ok(catalog) => {
                    state.update(Input::Themes(std::sync::Arc::new(catalog)));
                }
                Err(error) => {
                    state.update(Input::Said(format!(
                        "the themes could not be read again: {error}"
                    )));
                }
            },
            None => {
                state.update(Input::Said(
                    "there are no theme files to read again".to_owned(),
                ));
            }
        },
        // A terminal that has gone takes nothing; nothing is lost.
        Effect::Bell => {
            let mut out = std::io::stdout();
            let _ = out.write_all(b"\x07");
            let _ = out.flush();
        }
        Effect::Copy(text) => {
            let mut out = std::io::stdout();
            let _ = crossterm::execute!(
                out,
                crossterm::clipboard::CopyToClipboard::to_clipboard_from(text.as_bytes())
            );
        }
        Effect::CopyToFile(text) => {
            let said = match copy_to_file(&settings.runtime_dir, &text) {
                Ok(path) => format!(
                    "copied {} characters to {}",
                    text.chars().count(),
                    oath_core::text::reveal(&path.display().to_string())
                ),
                Err(error) => format!("could not write the copy: {error}"),
            };
            state.update(Input::Said(said));
        }
        Effect::Remember(line) => {
            if let Some(path) = &held.history_file
                && let Err(error) = history::append(path, &line)
            {
                held.history_file = None;
                state.update(Input::Said(format!("the history is not kept: {error}")));
            }
        }
        Effect::ForgetHistory => {
            if let Some(path) = &held.history_file
                && let Err(error) = history::clear(path)
            {
                state.update(Input::Said(format!(
                    "the history's file was not emptied: {error}"
                )));
            }
        }
        Effect::Compose(text) => {
            let path = match editor::compose_file(&settings.runtime_dir, &text) {
                Ok(path) => path,
                Err(error) => {
                    state.update(Input::Said(format!("no file to compose in: {error}")));
                    return Ok(Vec::new());
                }
            };
            let mut command = editor::editor(settings.visual.as_ref(), settings.editor.as_ref());
            command.push(path.clone().into_os_string());
            let ran = away(held, state, settings, signals, move || {
                run_waiting(&command)
            })
            .await?;
            let composed = match ran {
                Ok(status) if status.success() => editor::composed(&path),
                Ok(status) => {
                    let _ = std::fs::remove_file(&path);
                    Err(format!("nothing sent: the editor ended {status}"))
                }
                Err(why) => {
                    let _ = std::fs::remove_file(&path);
                    Err(format!("nothing sent: {why}"))
                }
            };
            return Ok(state.update(Input::Composed(composed)));
        }
        Effect::Open { folder, path, line } => {
            let command = editor::resolve_in(folder.as_deref(), &path).and_then(|file| {
                editor::open_command(
                    settings.open.as_deref(),
                    settings.visual.as_ref(),
                    settings.editor.as_ref(),
                    &file,
                    line,
                )
            });
            let command = match command {
                Ok(command) => command,
                Err(why) => {
                    state.update(Input::Said(why));
                    return Ok(Vec::new());
                }
            };
            let shown = oath_core::text::reveal(&path).into_owned();
            if settings.open_wait {
                let ran = away(held, state, settings, signals, move || {
                    run_waiting(&command)
                })
                .await?;
                if let Err(why) = ran {
                    state.update(Input::Said(why));
                }
            } else {
                state.update(Input::Said(match open_apart(&command) {
                    Ok(()) => format!("opened {shown}:{line}"),
                    Err(why) => why,
                }));
            }
        }
        Effect::Suspend => {
            // Stopped as the terminal's own Ctrl-Z stops a job: the whole
            // process group, the shell's `fg` continuing it.
            let _ = away(held, state, settings, signals, || {
                rustix::process::kill_current_process_group(rustix::process::Signal::TSTP)
            })
            .await?;
        }
    }
    Ok(Vec::new())
}

/// Start `command` apart from the client, a graphical editor `[shell]
/// open_wait = false` does not wait for: its own process group, so a
/// Ctrl-Z of the client's does not stop it, and nothing of the terminal,
/// so it draws nothing over the screen; reaped when it ends.
fn open_apart(command: &[OsString]) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;
    let (program, arguments) = command
        .split_first()
        .ok_or_else(|| "no program to run".to_owned())?;
    let mut child = std::process::Command::new(program)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|error| format!("{} could not run: {error}", program.to_string_lossy()))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// A panic asked for by a test, once the transcript shows what
/// `OATH_TEST_CLIENT_PANIC` names; in a build without the `test-panic`
/// feature the variable is never read.
#[cfg(feature = "test-panic")]
fn panic_if_asked(state: &ClientState) {
    if let Some(asked) = std::env::var_os("OATH_TEST_CLIENT_PANIC")
        && let Some(asked) = asked.to_str()
        && !asked.is_empty()
        && state
            .messages
            .last()
            .is_some_and(|message| message.text.contains(asked))
    {
        panic!("the client panicked, as OATH_TEST_CLIENT_PANIC asked");
    }
}

#[cfg(not(feature = "test-panic"))]
const fn panic_if_asked(_state: &ClientState) {}
