//! What a question's change of a file is, in words: one place for them, so that the shell, the terminal and an
//! editor say the same of it.

use crate::command::ApprovalChange;
use oath_core::text::reveal;

/// What `change` does and how it stands, a sentence each, before the difference itself is shown. Whatever
/// somebody named is revealed in them.
#[must_use]
pub fn said(change: &ApprovalChange) -> Vec<String> {
    let path = reveal(&change.path);
    let mut out = Vec::new();
    if let Some(copy) = &change.copy {
        out.push(format!(
            "This is in the asking agent's own copy of the folder, {}, and not in yours.",
            reveal(copy)
        ));
    }
    if let Some(named) = &change.named {
        out.push(format!(
            "It names {}, which leads by a link to {path}: that is what it changes.",
            reveal(named)
        ));
    }
    if change.deletes {
        out.push(format!("It takes {path} away."));
    }
    if let Some(to) = &change.moved_to {
        out.push(format!("It moves {path} to {}.", reveal(to)));
    }
    if change.creates {
        out.push(format!("It makes {path}, which is not there yet."));
    }
    if let Some(why) = &change.refused {
        out.push(format!(
            "As the folder was when you were asked, it would not be done: {}.",
            reveal(why.trim_end_matches('.'))
        ));
    } else if change.secret {
        out.push(format!(
            "{path} looks like it holds a secret, so nothing that is in it is shown here."
        ));
    } else if change.unkept {
        out.push(format!(
            "What it changes in {path} could not be kept to be shown, so what the call sends is."
        ));
    } else if change.diff.is_empty() && !change.deletes && change.moved_to.is_none() {
        out.push(if change.creates {
            "It is empty.".to_owned()
        } else {
            format!("It leaves {path} as it is.")
        });
    }
    out
}

/// Whether its arguments say what it would do better than it does: nothing of the difference can be shown.
#[must_use]
pub fn is_untold(change: &ApprovalChange) -> bool {
    change.refused.is_some() || change.unkept || (change.secret && !change.deletes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_says_which_file_it_is_what_becomes_of_it_and_what_is_kept_back() {
        let change = ApprovalChange {
            path: "real\u{202e}.txt".to_owned(),
            named: Some("link.txt".to_owned()),
            copy: Some("/state/views/one".to_owned()),
            deletes: true,
            ..ApprovalChange::default()
        };
        let all = said(&change).join("\n");
        for words in [
            "own copy of the folder, /state/views/one",
            "names link.txt, which leads by a link to real\\u{202E}.txt",
            "takes real\\u{202E}.txt away",
        ] {
            assert!(all.contains(words), "{words}\nin {all}");
        }
        let secret = ApprovalChange {
            path: ".env".to_owned(),
            secret: true,
            ..ApprovalChange::default()
        };
        assert!(said(&secret)[0].contains("looks like it holds a secret"));
        assert!(is_untold(&secret) && !is_untold(&change));
        let refused = ApprovalChange {
            path: "b.txt".to_owned(),
            refused: Some("the destination already exists.".to_owned()),
            ..ApprovalChange::default()
        };
        assert!(
            said(&refused)[0].ends_with("it would not be done: the destination already exists.")
        );
        let same = ApprovalChange {
            path: "c.txt".to_owned(),
            ..ApprovalChange::default()
        };
        assert_eq!(said(&same), ["It leaves c.txt as it is."]);
        let unkept = ApprovalChange {
            unkept: true,
            ..same
        };
        assert!(said(&unkept)[0].starts_with("What it changes in c.txt could not be kept"));
        assert!(is_untold(&unkept));
    }
}
