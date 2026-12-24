mod budget;
mod child_process_bindings;
mod cp_scan;
mod extraction;
mod registration;

use super::*;

fn bound_names(src: &str) -> Vec<String> {
    bind_js(src)
        .into_iter()
        .filter(|b| b.bound)
        .map(|b| b.tool_name)
        .collect()
}

fn compact_ws(src: &str) -> String {
    src.split_whitespace().collect::<Vec<_>>().join(" ")
}
