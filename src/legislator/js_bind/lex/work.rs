//! A ceiling on the bytes the lexer helpers walk during one analysis.
//!
//! Most helpers look ahead for a closer, and callers retry them at every
//! candidate position. On well-formed code each look-ahead is short. On
//! `function a(function a(…` each one runs to the end of the file, so the
//! total is quadratic. Charging at the callers has missed such paths before;
//! here every helper that can walk an input-sized span reports it.
//!
//! The counter is thread-local because the helpers are free functions called
//! from every depth of the binder, and because a scan that forgets to pass a
//! budget along must still be counted. Without a [`WorkLimit`] in scope
//! nothing is limited.

use std::cell::Cell;

thread_local! {
    /// Bytes left. `None` while no limit is in scope.
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Limits the lexer helpers on this thread until dropped.
pub(crate) struct WorkLimit {
    outer: Option<usize>,
}

impl WorkLimit {
    pub(crate) fn start(bytes: usize) -> Self {
        Self {
            outer: LEFT.replace(Some(bytes)),
        }
    }

    /// The limit was reached: helpers have been answering "end of input", so
    /// nothing read from this source is proven.
    pub(crate) fn reached(&self) -> bool {
        exhausted()
    }
}

impl Drop for WorkLimit {
    fn drop(&mut self) {
        LEFT.set(self.outer);
    }
}

pub(in crate::legislator::js_bind) fn exhausted() -> bool {
    LEFT.get() == Some(0)
}

/// Run a helper that starts at `from` and returns where it stopped. Once the
/// limit is reached the answer is the end of `source`, so callers' loops end.
pub(in crate::legislator::js_bind) fn walk(
    source: &str,
    from: usize,
    helper: impl FnOnce() -> usize,
) -> usize {
    if exhausted() {
        return source.len();
    }
    let end = helper();
    charge(end.saturating_sub(from));
    end
}

pub(in crate::legislator::js_bind) fn charge(bytes: usize) {
    if let Some(left) = LEFT.get() {
        LEFT.set(Some(left.saturating_sub(bytes)));
    }
}
