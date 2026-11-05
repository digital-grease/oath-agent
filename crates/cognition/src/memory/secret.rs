//! The secret gate.
//!
//! Before a proposal is persisted, deterministic patterns refuse content that
//! holds credential material: known key and token prefixes, private-key
//! blocks, and an assignment of a long high-entropy value to a name like a
//! key, token, secret or password. A refusal names the pattern and quotes
//! nothing of the content, so recording it records no secret. A model cannot
//! mark content safe: nothing here takes an override.
//!
//! The patterns are `oath-core`'s ([`oath_core::secret::screen`] and
//! [`oath_core::secret::redact`]), so that what a call sends off the host and
//! what an export carries are judged by the one list the memory gate uses,
//! without a new dependency edge. The gate calls them; their tests are there.

pub use oath_core::secret::{SecretRefusal, redact, screen};
