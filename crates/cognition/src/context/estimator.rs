//! Token estimation.
//!
//! The design says final compilation receives a "tokenizer/estimator" from the
//! selected route, why: tokenizer differences matter to the compiler, so
//! estimation is the adapter's job rather than a shared guess.
//!
//! This trait is the seam. The compiler holds one; the runtime builds it from
//! whichever adapter the route selected. Putting the trait here rather than in
//! `oath-inference` is the same placement decision as
//! [`oath_core::inference::ModelConstraints`]: the compiler must not depend on
//! the inference crate.

use std::fmt;

/// Estimates how many tokens a piece of rendered text will cost.
pub trait TokenEstimator: Send + Sync + fmt::Debug {
    /// The estimated token cost of `text`.
    fn estimate(&self, text: &str) -> u64;

    /// The estimated token cost of `attachment`, an image shown beside a
    /// tool's result (lists images among what an adapter estimates). By default
    /// [`oath_core::image::ESTIMATED_IMAGE_TOKENS`] for an image, the most a
    /// provider charges one it takes unscaled (**Provisional**, as that
    /// constant says), and as much for any other kind, which no route is sent
    /// yet.
    fn estimate_attachment(&self, attachment: &oath_core::context::Attachment) -> u64 {
        let _ = attachment;
        oath_core::image::ESTIMATED_IMAGE_TOKENS
    }

    /// The estimated token cost of `rendering`: its text and what goes
    /// with it.
    fn estimate_rendering(&self, rendering: &super::fragment::Rendering) -> u64 {
        rendering
            .attachments
            .iter()
            .map(|attachment| self.estimate_attachment(attachment))
            .fold(self.estimate(&rendering.text), u64::saturating_add)
    }
}

/// An estimator that divides characters by a fixed factor.
///
/// **Provisional**, and provisional in a specific way: it is not a tokenizer and
/// does not claim to be. Where estimation is uncertain the compiler should
/// reserve more headroom, which is why [`super::compile::TokenBudget`] holds an
/// explicit overhead reserve rather than trusting this number.
///
/// Used when the selected route's adapter offers nothing better. An adapter that
/// knows its tokenizer supplies its own implementation, and the compiler cannot
/// tell the difference.
#[derive(Debug, Clone, Copy)]
pub struct CharDivisorEstimator {
    chars_per_token: u64,
}

impl CharDivisorEstimator {
    /// An estimator with `chars_per_token` characters to a token.
    ///
    /// # Panics
    ///
    /// Panics if `chars_per_token` is zero, which would make every estimate
    /// infinite rather than merely wrong.
    #[must_use]
    pub const fn new(chars_per_token: u64) -> Self {
        assert!(chars_per_token > 0, "a token cannot be zero characters");
        Self { chars_per_token }
    }
}

impl Default for CharDivisorEstimator {
    /// Four characters to a token.
    ///
    /// **Provisional.** A commonly cited ratio for English text, and the same
    /// number `oath_inference::ScriptedModel` uses, so a budgeting test asserts
    /// on one figure rather than on two that happen to agree.
    fn default() -> Self {
        Self::new(4)
    }
}

impl TokenEstimator for CharDivisorEstimator {
    fn estimate(&self, text: &str) -> u64 {
        // Counting characters rather than bytes: a multi-byte character is one
        // character to a tokenizer, and counting bytes would over-estimate
        // non-Latin text by a factor that grows with how far it is from ASCII.
        let characters = text.chars().count() as u64;
        characters.div_ceil(self.chars_per_token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimation_rounds_up_so_nothing_is_free() {
        let estimator = CharDivisorEstimator::new(4);
        assert_eq!(estimator.estimate(""), 0);
        assert_eq!(estimator.estimate("a"), 1, "one character still costs");
        assert_eq!(estimator.estimate("abcd"), 1);
        assert_eq!(estimator.estimate("abcde"), 2);
    }

    #[test]
    fn multibyte_text_is_counted_in_characters_not_bytes() {
        // "日本語" is nine bytes and three characters. Counting bytes would
        // triple the estimate and evict material that would have fit.
        let estimator = CharDivisorEstimator::new(4);
        assert_eq!(estimator.estimate("日本語"), 1);
        assert_eq!("日本語".len(), 9);
    }

    #[test]
    fn the_default_matches_the_scripted_model() {
        // A budgeting test that asserts on a number wants one number, not two
        // that agree by coincidence.
        assert_eq!(CharDivisorEstimator::default().estimate("abcdefgh"), 2);
    }
}
