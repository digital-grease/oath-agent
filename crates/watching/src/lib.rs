//! The page a person watches an agent's browser on, in a browser of their own, and works it by
//! hand.
//!
//! A client of theirs serves it: the shell, an editor's adapter or the command line, on the
//! machine they are at, so it works where the host is elsewhere. It asks the host what a client
//! may ([`oath_protocol::watching`]) and nothing else.
//!
//! # Who may speak to it
//!
//! It is on the loopback, where every program of this machine is, and every page that is open in
//! its person's browser. So:
//!
//! - what is served to anybody says nothing: a page, its looks and its script;
//! - its address ends in a key, after a `#`, which no request carries. The page gives it once for
//!   a secret of its own, which each request then has in a header no other page can send, and which
//!   it keeps where a page at another port cannot read it, as a cookie would be;
//! - each request has to be asked of this address (`Host`) and from this page (`Origin`);
//! - it is framed by nobody, and runs no script but its own;
//! - the address is given to its person's browser in a file only they can read, so that it is in no
//!   program's arguments.
#![forbid(unsafe_code)]

mod served;
mod watched;

pub use served::{Page, Shown, show};
pub use watched::{Hosts, Watched};
