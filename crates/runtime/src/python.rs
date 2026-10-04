//! The managed Python runtime, as a host provisions it.
//!
//! The host's half of `oath python install`: the CLI and the daemon reach the
//! execution layer's provisioning through here, because neither depends on it
//! directly.

use std::path::Path;

use oath_execution::python::provision::ManagedPython;
pub use oath_execution::python::provision::Runtime;

use crate::error::RuntimeResult;

/// The CPython version this build provisions.
pub use oath_execution::python::sources::PYTHON_VERSION;

/// Install this build's runtime under `data_dir`, or return it if it is
/// installed. Blocking: it runs `uv`, which downloads.
///
/// # Errors
///
/// Returns [`crate::RuntimeError::Python`] when it cannot be provisioned,
/// `uv` missing included.
pub fn install(data_dir: &Path) -> RuntimeResult<Runtime> {
    Ok(ManagedPython::new(data_dir).install()?)
}

/// This build's runtime under `data_dir`, if it is installed.
#[must_use]
pub fn installed(data_dir: &Path) -> Option<Runtime> {
    ManagedPython::new(data_dir).installed()
}
