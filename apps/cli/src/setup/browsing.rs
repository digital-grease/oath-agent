//! Setup's word about the browser agents have: that there is one, or how to have one or to let the
//! one there is start, and the sites its person would have it signed in to.

use super::Asker;
use crate::CliError;

/// Offered at the end of `oath setup`: a site to sign in to for the browser agents have, where one
/// is there and is signed in nowhere yet.
pub(super) fn offer_after_setup(asker: &Asker) -> Result<(), CliError> {
    let settings = &crate::config_in_effect().settings.browser;
    if settings.max == 0 {
        return Ok(());
    }
    let browser = match oath_runtime::browsers::found(settings) {
        Ok(browser) => browser,
        Err(why) => {
            println!();
            println!(
                "Your agents have no browser: {why}. With Chromium from your system's packages \
                 they open the pages they build, and sites you let them go to."
            );
            return Ok(());
        }
    };
    let held = crate::block_on_multi(async {
        Ok(oath_runtime::doctor::environment::browser_held(settings).await)
    })?;
    if let Some(held) = held {
        println!();
        println!("Your agents have no browser yet. {}.", held.detail);
        if let Some(fix) = held.fix {
            println!("{fix}.");
        }
        return Ok(());
    }
    let signed_in = oath_runtime::browsers::Sites::installed()
        .and_then(|sites| sites.list().ok())
        .is_some_and(|sites| !sites.is_empty());
    if signed_in {
        return Ok(());
    }
    println!();
    println!(
        "Your agents have a browser of their own, a {} with nothing of yours in it. You can sign \
         in to a site for it, such as your issue tracker: you are asked each session before an \
         agent goes there as you, and before each change it would send.",
        browser.label
    );
    // Setup is done by now: nobody there to answer is no failure of it.
    let site = asker
        .line(
            "A site to sign in to now, or Enter for none",
            "`oath browser sign-in`",
        )
        .unwrap_or_default();
    if site.is_empty() {
        println!("`oath browser sign-in example.com` does it whenever you like.");
        return Ok(());
    }
    crate::browser::sign_in_now(&site)
}
