mod bind;
mod lex;
mod refs;
mod scan;

pub(crate) use bind::bind_js;
pub(crate) use lex::spend_scan_work;
pub(crate) use lex::work::WorkLimit;
pub(crate) use refs::{js_scope, js_unit_refs};
pub(crate) use scan::{AMBIGUOUS_NOTE, JsFile};

#[cfg(test)]
mod tests;
