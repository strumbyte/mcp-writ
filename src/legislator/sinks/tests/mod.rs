mod child_process;
mod javascript;
mod python;
mod reach;
mod scan_budget;

use super::*;
use crate::legislator::source_bind::{InterpreterKind, analyze_source};
use std::path::Path;

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/py_mcp")
        .join(name)
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_path(name)).unwrap()
}

fn caps_for(name: &str) -> Vec<ToolCapability> {
    caps_of(&fixture(name))
}

fn caps_of(src: &str) -> Vec<ToolCapability> {
    analyze_source(Path::new("server.py"), InterpreterKind::Python, src).tools
}

fn js_fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/js_mcp")
        .join(name)
}

fn js_caps_for(name: &str) -> Vec<ToolCapability> {
    let path = js_fixture_path(name);
    let src = std::fs::read_to_string(&path).unwrap();
    let analysis = analyze_source(&path, InterpreterKind::Node, &src);
    analysis.tools
}

fn read_file_cap(name: &str) -> ToolCapability {
    js_caps_for(name)
        .into_iter()
        .find(|c| c.tool_name == "read_file")
        .unwrap()
}
