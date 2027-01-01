//! A thing a host holds and may change while it runs.

use std::sync::{Arc, PoisonError, RwLock};

/// One place for a `T` that several parts of a host read each time they use it, so that a change
/// of it holds everywhere at once. Its clones are the same place.
#[derive(Debug, Default)]
pub struct Held<T>(Arc<RwLock<T>>);

impl<T> Clone for Held<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: Clone> Held<T> {
    /// A place that holds `this`.
    pub fn new(this: T) -> Self {
        Self(Arc::new(RwLock::new(this)))
    }

    /// What it holds now.
    #[must_use]
    pub fn now(&self) -> T {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Hold `this` from now on.
    pub fn take(&self, this: T) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = this;
    }
}
