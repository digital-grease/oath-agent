//! Where in a file something an answer says was read.
//!
//! A model that answers from a document is asked to say where in it each thing stands,
//! and to give a few of its words; the host looks for them there. What it finds is kept
//! with the message: the file, the place in it, the words, and whether they stand there.
//! So a person who reads the answer goes to the page rather than taking its word.

use serde::{Deserialize, Serialize};

/// The most of a file's words a citation keeps, in bytes.
///
/// **Provisional**: some sentences, enough to know the place by.
pub const MAX_CITED_BYTES: usize = 600;

/// Where in a file something is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "in")]
pub enum Place {
    /// On a page, counted from 1.
    Page {
        /// Which.
        number: u32,
    },
    /// On a slide, counted from 1.
    Slide {
        /// Which.
        number: u32,
    },
    /// On a sheet of a spreadsheet.
    Sheet {
        /// Its name.
        name: String,
    },
    /// At a time in a recording.
    Time {
        /// When, in thousandths of a second.
        millis: u64,
    },
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Page { number } => write!(f, "p. {number}"),
            Self::Slide { number } => write!(f, "slide {number}"),
            Self::Sheet { name } => write!(f, "sheet {name}"),
            Self::Time { millis } => {
                let seconds = millis / 1_000;
                let (hours, minutes, seconds) = (seconds / 3_600, seconds / 60 % 60, seconds % 60);
                if hours > 0 {
                    write!(f, "{hours}:{minutes:02}:{seconds:02}")
                } else {
                    write!(f, "{minutes}:{seconds:02}")
                }
            }
        }
    }
}

/// Whether the words cited stand where they are said to. A closed vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CitationStanding {
    /// They do: the host found them there.
    Found,
    /// They are nowhere in the file, or the page is one no search found.
    NotFound,
    /// It cannot be told: no words were given, or none of that place can be read, as of a
    /// scan.
    Unchecked,
}

/// One thing an answer took from a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Citation {
    /// The file, as a person calls it.
    pub name: String,
    /// Its path in the workspace, where it is a file there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Its address, where it is a page of the web and no file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Where in it, where that was said or found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<Place>,
    /// Its words there, at most [`MAX_CITED_BYTES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<String>,
    /// Whether they stand there.
    pub standing: CitationStanding,
}

impl std::fmt::Display for Citation {
    /// As it stands in the answer: `[report.pdf p. 5]`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}", self.name)?;
        if let Some(place) = &self.place {
            write!(f, " {place}")?;
        }
        match self.standing {
            CitationStanding::Found => {}
            CitationStanding::NotFound if self.address.is_some() => {
                f.write_str(", found by no search")?;
            }
            CitationStanding::NotFound => f.write_str(", not found there")?,
            CitationStanding::Unchecked => f.write_str(", not checked")?,
        }
        f.write_str("]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_citation_reads_as_a_person_would_write_it() {
        let cited = |place, standing| Citation {
            name: "report.pdf".into(),
            path: Some("docs/report.pdf".into()),
            place,
            words: None,
            standing,
            address: None,
        };
        use CitationStanding as S;
        for (place, standing, said) in [
            (
                Some(Place::Page { number: 5 }),
                S::Found,
                "[report.pdf p. 5]",
            ),
            (
                Some(Place::Time { millis: 3_723_000 }),
                S::NotFound,
                "[report.pdf 1:02:03, not found there]",
            ),
            (
                Some(Place::Sheet {
                    name: "Costs".into(),
                }),
                S::Unchecked,
                "[report.pdf sheet Costs, not checked]",
            ),
            (None, S::Found, "[report.pdf]"),
        ] {
            assert_eq!(cited(place, standing).to_string(), said);
        }
    }
}
