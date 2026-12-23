mod javascript;
mod python;
mod scan_budget;

use super::*;
use crate::legislator::py_bind::{bind_python, extract_functions};
use crate::legislator::source_bind::analyze_source;
use std::path::Path;

impl ScanCache {
    fn with_budget(bytes: u64) -> Self {
        Self {
            work_left: bytes,
            ..Self::new()
        }
    }
}

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/py_mcp")
        .join(name)
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_path(name)).unwrap()
}

fn caps_for(name: &str) -> Vec<ToolCapability> {
    let src = fixture(name);
    let bindings = bind_python(&src);
    let fns = extract_functions(&src);
    capabilities_from_bindings(&bindings, &fns, InterpreterKind::Python, &src)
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
