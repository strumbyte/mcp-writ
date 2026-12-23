mod bind;
mod child_process;
mod lex;

pub(crate) use bind::bind_js_with_functions;
pub use bind::{bind_js, extract_functions};
pub(crate) use child_process::js_scan_cp_usage_with_function;
pub use child_process::{
    ChildProcessBindings, body_has_child_process_exec, child_process_bindings,
};
pub(crate) use lex::read_ident as read_js_ident;

#[cfg(test)]
mod tests;
