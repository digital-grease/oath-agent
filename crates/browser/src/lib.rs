//! Works a browser as a person would.
//!
//! The host starts the browser, in a sandbox of its own, and hands this crate the pipe it
//! speaks its tools' protocol on ([`wire`]). Everything here is what is said over it: which
//! pages are open, what each shows a person, and what is done to one. It reads no file,
//! opens no connection and decides nothing of authority: whether a page may go to a site is
//! the host's to answer, and it is asked.
#![forbid(unsafe_code)]

pub mod address;
pub mod keeps;
pub mod keys;
pub mod reading;
pub mod seen;
pub mod sent;
pub mod state;
pub mod step;
pub mod told;
pub mod window;
pub mod wire;
pub mod work;
