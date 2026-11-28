//! A reader that stops reading ends oath quietly.
//!
//! `oath events | head` closes its end of the pipe once `head` has its
//! lines, and the next line oath prints fails with `EPIPE`. Rust ignores
//! `SIGPIPE`, so the failure reaches `println!`, which panics with "failed
//! printing to stdout: Broken pipe". A C program would have been stopped by
//! the signal instead, saying nothing, and its shell reports `141`, 128 and
//! `SIGPIPE`'s 13.
//!
//! The signal is not restored. The same binary is the daemon, and a command
//! run in process is a host of its own: each writes to sockets and to the
//! pipes of the processes it starts, and a reader gone from one of those is
//! an error that command handles, never a reason to die. So `main` installs
//! a panic hook instead, which ends the process with
//! [`crate::headless::CLOSED_OUTPUT`], `141`, at once and saying nothing,
//! when the panic is a print to standard output or standard error failing
//! with `EPIPE`, and leaves every other panic to the hook before it.

use std::panic::PanicHookInfo;

use crate::headless::CLOSED_OUTPUT;

/// Install the hook, wrapping the one before it.
pub(crate) fn end_quietly_when_closed() {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if closed(info) {
            std::process::exit(i32::from(CLOSED_OUTPUT));
        }
        before(info);
    }));
}

/// Whether `info` is a print to standard output or standard error that
/// failed with `EPIPE`, as the standard library words it: `failed printing
/// to stdout: ` then the error, which ends with its number, `(os error 32)`
/// on Linux.
fn closed(info: &PanicHookInfo<'_>) -> bool {
    let payload = info.payload();
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied());
    message.is_some_and(is_closed_print)
}

/// Whether `message` is the standard library's panic for a print to
/// standard output or standard error that failed with `EPIPE`.
fn is_closed_print(message: &str) -> bool {
    let errno = format!("(os error {})", rustix::io::Errno::PIPE.raw_os_error());
    (message.starts_with("failed printing to stdout: ")
        || message.starts_with("failed printing to stderr: "))
        && message.ends_with(&errno)
}

#[cfg(test)]
mod tests {
    use super::is_closed_print;

    // Only a print that failed because its reader is gone ends the process
    // quietly: any other failure to print, or any other panic, is still
    // the panic it was.
    #[test]
    fn only_a_print_whose_reader_is_gone_is_a_closed_output() {
        assert!(is_closed_print(
            "failed printing to stdout: Broken pipe (os error 32)"
        ));
        assert!(is_closed_print(
            "failed printing to stderr: Broken pipe (os error 32)"
        ));
        assert!(!is_closed_print(
            "failed printing to stdout: No space left on device (os error 28)"
        ));
        assert!(!is_closed_print("Broken pipe (os error 32)"));
        assert!(!is_closed_print(
            "called `Result::unwrap()` on an `Err` value: failed printing to stdout: Broken pipe (os error 32)"
        ));
    }
}
