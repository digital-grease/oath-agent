//! `oath instructions show`: a held-back instruction file as the host read
//! it, before a person accepts it. Its content is printed revealed, every
//! character no person can see written as its escape and named by its code point,
//! then its difference from the version last accepted, then the exact command
//! that accepts it at the digest of what was shown.

use oath_core::text::reveal_keeping_lines;
use oath_protocol::command::InstructionsShowResult;

/// What a line of the content is printed behind, as an approval's call is.
const GUTTER: &str = "  │ ";

/// The most line pairs the difference compares; past it the whole of each
/// side is shown removed and added. **Provisional**: an instruction file is
/// shown whole up to 32 KiB, and a comparison of every line with every other
/// costs their product, so a bound keeps a file of many short lines from making
/// `show` slow; four million pairs is two thousand lines a side, far more than
/// an instruction file holds.
pub(crate) const MAX_DIFF_PAIRS: usize = 4_000_000;

/// One line of a difference: kept, removed or added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change<'a> {
    /// In both.
    Kept(&'a str),
    /// Only in the version accepted before.
    Removed(&'a str),
    /// Only in the version shown.
    Added(&'a str),
}

/// The lines that differ between `before` and `after`, a longest common
/// subsequence of their lines kept, in order. Past [`MAX_DIFF_PAIRS`],
/// every line of `before` removed and every line of `after` added: whole,
/// never a difference that hides a line.
pub(crate) fn line_diff<'a>(before: &'a str, after: &'a str) -> Vec<Change<'a>> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    if old.len().saturating_mul(new.len()) > MAX_DIFF_PAIRS {
        return old
            .iter()
            .map(|l| Change::Removed(l))
            .chain(new.iter().map(|l| Change::Added(l)))
            .collect();
    }
    // lengths[i][j]: the common subsequence of old[i..] and new[j..].
    let width = new.len() + 1;
    let mut lengths = vec![0u32; (old.len() + 1) * width];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            lengths[i * width + j] = if old[i] == new[j] {
                lengths[(i + 1) * width + j + 1] + 1
            } else {
                lengths[(i + 1) * width + j].max(lengths[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < old.len() && j < new.len() {
        if old[i] == new[j] {
            out.push(Change::Kept(old[i]));
            i += 1;
            j += 1;
        } else if lengths[(i + 1) * width + j] >= lengths[i * width + j + 1] {
            out.push(Change::Removed(old[i]));
            i += 1;
        } else {
            out.push(Change::Added(new[j]));
            j += 1;
        }
    }
    out.extend(old[i..].iter().map(|l| Change::Removed(l)));
    out.extend(new[j..].iter().map(|l| Change::Added(l)));
    out
}

/// Print `shown`, the file of the folder at `folder`, as a person reads it
/// before accepting it.
pub(crate) fn print_shown(shown: &InstructionsShowResult, folder: &str) {
    use oath_core::text::reveal;
    let path = reveal(&shown.path);
    println!(
        "{path} ({}), {}",
        shown.digest,
        if shown.accepted {
            "accepted, and followed"
        } else {
            "changed while an agent could have written it, and not followed"
        }
    );
    let Some(content) = &shown.content else {
        println!(
            "its content as the host read it was not kept, and the file no longer holds it: it \
             is read again at the next turn, and shown then"
        );
        return;
    };
    println!("as the host read it:");
    for line in reveal_keeping_lines(content).lines() {
        println!("{GUTTER}{line}");
    }
    if !shown.invisible.is_empty() {
        println!(
            "it holds characters you cannot see: {}; above, each is written as its escape, and \
             none reaches a model",
            crate::named_code_points(&shown.invisible)
        );
    }
    if shown.accepted {
        return;
    }
    match &shown.accepted_content {
        Some(before) => {
            println!("its difference from the version last accepted (- removed, + added):");
            let revealed_before = reveal_keeping_lines(before);
            let revealed_after = reveal_keeping_lines(content);
            let changes = line_diff(&revealed_before, &revealed_after);
            if changes.iter().all(|c| matches!(c, Change::Kept(_))) {
                println!("{GUTTER}(no line differs)");
            }
            for change in changes {
                match change {
                    Change::Kept(_) => {}
                    Change::Removed(line) => println!("{GUTTER}- {line}"),
                    Change::Added(line) => println!("{GUTTER}+ {line}"),
                }
            }
        }
        None => println!("no version of it accepted before was kept to compare with"),
    }
    println!(
        "accept it with `oath instructions accept {path} --digest {} --folder {}`",
        shown.digest,
        reveal(folder)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // The difference keeps what both share and names each line removed and
    // added, in order.
    #[test]
    fn a_difference_names_each_line_removed_and_added_in_order() {
        let before = "# Rules\nbe brief\nrun the tests\n";
        let after = "# Rules\nrun the tests\nnever push\n";
        assert_eq!(
            line_diff(before, after),
            [
                Change::Kept("# Rules"),
                Change::Removed("be brief"),
                Change::Kept("run the tests"),
                Change::Added("never push"),
            ]
        );
        assert!(
            line_diff("same\n", "same\n")
                .iter()
                .all(|c| matches!(c, Change::Kept(_)))
        );
    }

    // Provisional: past its bound the difference is whole, every line removed
    // and added, never one that hides a line.
    #[test]
    fn a_difference_past_its_bound_is_shown_whole() {
        // Two thousand and one lines a side, one of them changed: within
        // the bound only the one would differ.
        let before: String = (0..2_001).map(|n| format!("line {n}\n")).collect();
        let after = before.replace("line 7\n", "line seven\n");
        let changes = line_diff(&before, &after);
        assert_eq!(changes.len(), 4_002);
        assert!(changes.iter().all(|c| !matches!(c, Change::Kept(_))));
        assert!(matches!(changes[0], Change::Removed("line 0")));
        assert!(matches!(changes[2_001], Change::Added("line 0")));
        let near: String = (0..100).map(|n| format!("line {n}\n")).collect();
        let edited = near.replace("line 7\n", "line seven\n");
        let changed = line_diff(&near, &edited);
        assert_eq!(
            changed
                .iter()
                .filter(|c| !matches!(c, Change::Kept(_)))
                .count(),
            2
        );
    }
}
