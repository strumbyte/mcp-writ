mod budget;
mod child_process_bindings;
mod cp_scan;
mod extraction;
mod registration;

use super::JsFile;
use crate::legislator::source_bind::{SourceFunction, ToolBinding};

/// A binding or function with the text its body range stands for.
#[derive(Debug)]
pub(super) struct WithBody<T> {
    item: T,
    pub(super) body: String,
}

impl<T> std::ops::Deref for WithBody<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.item
    }
}

pub(super) fn bind_js(source: &str) -> Vec<WithBody<ToolBinding>> {
    let with_body = |item: ToolBinding| WithBody {
        body: source[item.body.clone()].to_string(),
        item,
    };
    super::bind_js(&JsFile::new(source))
        .0
        .into_iter()
        .map(with_body)
        .collect()
}

pub(super) fn extract_functions(source: &str) -> Vec<WithBody<SourceFunction>> {
    let with_body = |item: SourceFunction| WithBody {
        body: source[item.body.clone()].to_string(),
        item,
    };
    super::bind_js(&JsFile::new(source))
        .1
        .into_iter()
        .map(with_body)
        .collect()
}

fn bound_names(src: &str) -> Vec<String> {
    bind_js(src)
        .into_iter()
        .filter(|b| b.bound)
        .map(|b| b.tool_name.clone())
        .collect()
}

fn compact_ws(src: &str) -> String {
    src.split_whitespace().collect::<Vec<_>>().join(" ")
}
