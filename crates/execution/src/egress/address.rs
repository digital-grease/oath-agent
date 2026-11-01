//! Which addresses the egress gateway connects.
//!
//! The table is the domain's, [`oath_core::address`]: the host's own fetches of
//! a URL a remote server chose judge an address by the same one, from
//! `oath-inference`, which may not depend on this crate. It is named here as
//! the gateway has always named it.

pub use oath_core::address::{METADATA_ENDPOINTS, RefusedClass, canonical, refused};
