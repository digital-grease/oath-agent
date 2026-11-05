//! `oath instructions show`: a held-back instruction file as the host read
//! it, before a person accepts it. Its content is printed revealed, every
//! character no person can see written as its escape and named by its code point,
//! then its difference from the version last accepted, then the exact command
//! that accepts it at the digest of what was shown.

use oath_protocol::command::InstructionsShowResult;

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
    if shown.content.is_none() {
        println!(
            "its content as the host read it was not kept, and the file no longer holds it: it \
             is read again at the next turn, and shown then"
        );
        return;
    }
    // The content, its hidden characters named and its difference from
    // the version last accepted, as the shell's `:show` prints them.
    for line in oath_tui::render::instruction_review(shown) {
        println!("{line}");
    }
    if shown.accepted {
        return;
    }
    println!(
        "accept it with `oath instructions accept {path} --digest {} --folder {}`",
        shown.digest,
        reveal(folder)
    );
}
