//! Why something found was not catalogued.
//!
//! A refusal says what is wrong and never quotes what the extension says: a
//! project's extension is a repository's text, and a host shows refusals to
//! the person running it.

use crate::frontmatter::FrontMatterError;

/// Why an extension, or a credential binding, was not taken up.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A skill's `SKILL.md` breaks the format.
    #[error("{0}")]
    Skill(&'static str),
    /// Its front matter is outside what this build reads.
    #[error(transparent)]
    FrontMatter(FrontMatterError),
    /// An executable skill's manifest or requirements are wrong.
    #[error("{0}")]
    Manifest(&'static str),
    /// A runtime plugin's manifest is wrong.
    #[error("{0}")]
    Plugin(&'static str),
    /// An integration's configuration is wrong.
    #[error("{0}")]
    Integration(String),
    /// A package could not be read whole, or holds a link.
    #[error("the package could not be read: {0}")]
    Package(String),
    /// A project's `.oath`, or a directory in it, is not a real directory.
    #[error("{0} is not a real directory; a link refuses the project's extensions")]
    NotADirectory(&'static str),
    /// Two extensions of one class share a name across sources, and an
    /// override must be explicit.
    #[error("another {0} has this name; both are refused until one is renamed")]
    NameTaken(&'static str),
    /// A credential binding's declaration is wrong.
    #[error("{0}")]
    Credential(String),
    /// A telemetry exporter's destination in `plugins.toml` is wrong.
    #[error("{0}")]
    Destination(String),
    /// A destination declared as a wildcard on a public suffix, by a
    /// server's configuration, a skill's manifest or a binding for
    /// processes, as [`oath_core::DomainError::WildcardOnPublicSuffix`] says
    /// it. The one refusal that names what was written: the suffix, which
    /// parsed as a host name before it was judged, so nothing but lowercase
    /// letters, digits, hyphens and dots, and which tells its person what to
    /// change.
    #[error("{}", wildcard_refused(.suffix))]
    PublicSuffix {
        /// The public suffix, `github.io`.
        suffix: String,
    },
}

/// What [`Refusal::PublicSuffix`] says: what the domain's own refusal says.
fn wildcard_refused(suffix: &str) -> String {
    oath_core::DomainError::WildcardOnPublicSuffix {
        suffix: suffix.to_owned(),
    }
    .to_string()
}
