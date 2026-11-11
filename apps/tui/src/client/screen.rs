//! The terminal while the client holds it, and its restore on every way
//! out.
//!
//! The client enters raw mode and the alternate screen and turns on
//! bracketed paste and, where the settings let it, mouse reporting. Every
//! way out leaves all four and shows the cursor: the client's own end,
//! whatever ended it, the [`Screen`] dropped on an error, and a panic,
//! whose hook restores the terminal before the panic's message prints, so
//! the message is read on a terminal that works. The restore is done once,
//! whichever comes first.

use std::io::Write as _;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::{cursor, event, execute, terminal};

/// Whether the client holds the terminal, and so a restore has work to do.
static HELD: AtomicBool = AtomicBool::new(false);

/// Whether it turned mouse reporting on.
static MOUSE: AtomicBool = AtomicBool::new(false);

/// The panic hook, installed once.
static HOOK: Once = Once::new();

/// Mouse reporting of presses, releases and the wheel, in the SGR form,
/// and nothing of the pointer's motion: what `tmux` forwards and an SSH
/// session carries without a flood of reports.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReportMouse(pub bool);

impl crossterm::Command for ReportMouse {
    fn write_ansi(&self, out: &mut impl std::fmt::Write) -> std::fmt::Result {
        if self.0 {
            out.write_str("\x1b[?1000h\x1b[?1006h")
        } else {
            out.write_str("\x1b[?1006l\x1b[?1000l")
        }
    }
}

/// The terminal held by the client; dropping it gives the terminal back.
#[derive(Debug)]
pub struct Screen {
    _held: (),
}

impl Screen {
    /// Take the terminal: raw mode, the alternate screen, bracketed
    /// paste, and the mouse when `mouse`; the panic hook first, so a panic
    /// from here on restores what was taken.
    ///
    /// # Errors
    ///
    /// When the terminal refuses raw mode; whatever was taken is given
    /// back before the error returns.
    pub fn enter(mouse: bool) -> std::io::Result<Self> {
        install_panic_hook();
        terminal::enable_raw_mode()?;
        HELD.store(true, Ordering::SeqCst);
        let screen = Self { _held: () };
        let mut out = std::io::stdout();
        execute!(
            out,
            terminal::EnterAlternateScreen,
            event::EnableBracketedPaste,
            cursor::Hide
        )?;
        if mouse {
            MOUSE.store(true, Ordering::SeqCst);
            execute!(out, ReportMouse(true))?;
        }
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        restore();
    }
}

/// Give the terminal back, once: mouse reporting and bracketed paste off,
/// the normal screen, the cursor shown and raw mode left. Best effort at
/// each step, so a terminal that refuses one still gets the rest.
pub fn restore() {
    if !HELD.swap(false, Ordering::SeqCst) {
        return;
    }
    let mut out = std::io::stdout();
    if MOUSE.swap(false, Ordering::SeqCst) {
        let _ = execute!(out, ReportMouse(false));
    }
    let _ = execute!(
        out,
        event::DisableBracketedPaste,
        terminal::LeaveAlternateScreen,
        cursor::Show
    );
    let _ = terminal::disable_raw_mode();
    let _ = out.flush();
}

/// Whether the client holds the terminal now.
#[must_use]
pub fn held() -> bool {
    HELD.load(Ordering::SeqCst)
}

/// Run `draw` while the client holds the terminal, and not once it was
/// given back. The standard output is held throughout, so a restore from
/// another thread, a panic's in the session loop, writes its escapes after
/// a drawing whole, and a drawing begun after it never lands on the normal
/// screen the exit print writes. The output's lock is reentrant: a panic while
/// drawing restores from within it.
pub fn while_held<T>(draw: impl FnOnce() -> T) -> Option<T> {
    let _out = std::io::stdout().lock();
    held().then(draw)
}

/// A panic restores the terminal before its message prints: the hook before it
/// then writes to a terminal that works.
fn install_panic_hook() {
    HOOK.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore();
            before(info);
        }));
    });
}
