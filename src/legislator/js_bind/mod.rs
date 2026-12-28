mod bind;
mod child_process;
mod lex;
mod refs;
mod scan;

pub(crate) use bind::bind_js;
pub use child_process::ChildProcessBindings;
#[cfg(test)]
pub(crate) use child_process::{body_has_child_process_exec, child_process_bindings};
pub(crate) use child_process::{child_process_bindings_with_work, js_scan_cp_usage_with_function};
pub(crate) use lex::spend_scan_work;
pub(crate) use lex::work::WorkLimit;
pub(crate) use refs::{js_scope, js_unit_refs};
pub(crate) use scan::JsFile;

#[cfg(test)]
mod tests;
