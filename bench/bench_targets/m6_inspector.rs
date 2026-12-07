//! RF10 inspector measurement: fixed ELF/Mach-O inputs, output hash,
//! ELF parse count, wall time, and allocator traffic.

use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::Instant;

use mcp_writ_bench::counting::{self, COUNTING, PEAK};
use mcp_writ_bench::{
    Args, emit, fixture_root, json_str, measure_json, parse_args, quantiles, sha256_hex,
};

#[global_allocator]
static ALLOC: counting::Counting = counting::Counting;

fn main() {
    let Args {
        iterations,
        warmup,
        fixture,
        out,
        seed,
        ..
    } = parse_args("m6_inspector", 50);
    let root = fixture_root().join("../inspector");
    let inputs: Vec<(String, std::path::PathBuf)> = if let Some(path) = fixture {
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "custom".to_string());
        vec![(name, path)]
    } else {
        vec![
            (
                "x86_64-linux".to_string(),
                root.join("x86_64_linux_syscalls.elf"),
            ),
            (
                "aarch64-linux".to_string(),
                root.join("aarch64_linux_syscalls.elf"),
            ),
            (
                "aarch64-macos".to_string(),
                root.join("aarch64_macos_syscalls.macho"),
            ),
        ]
    };
    let mut case_json = Vec::new();
    for (name, path) in inputs {
        let data = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        for _ in 0..warmup {
            black_box(mcp_writ::inspector::profile::analyze(black_box(&data)).expect("analyze"));
        }
        mcp_writ::measure::reset();
        let mut wall = Vec::with_capacity(iterations);
        let mut last = None;
        for _ in 0..iterations {
            let t = Instant::now();
            let profile = mcp_writ::inspector::profile::analyze(black_box(&data)).expect("analyze");
            wall.push(t.elapsed().as_nanos() as u64);
            last = Some(profile);
        }
        let measure = measure_json("inspect.");
        let profile = last.expect("at least one iteration");
        let output = mcp_writ::inspector::profile::format_json(&profile);
        let output_sha = sha256_hex(output.as_bytes());

        COUNTING.store(true, Ordering::Relaxed);
        let base = counting::outstanding();
        PEAK.store(base, Ordering::Relaxed);
        counting::reset_requests();
        {
            let counted = mcp_writ::inspector::profile::analyze(black_box(&data)).expect("analyze");
            black_box(&counted);
        }
        let (alloc_events, alloc_bytes) = counting::requests();
        let peak_bytes = counting::peak().saturating_sub(base);
        COUNTING.store(false, Ordering::Relaxed);

        case_json.push(format!(
            "{{\"name\":{},\"input_bytes\":{},\"output_sha256\":{},\"syscalls\":{},\"urls\":{},\"paths\":{},\"env_vars\":{},\"wall_ns\":{},\"alloc_events\":{},\"alloc_bytes\":{},\"peak_bytes\":{},\"measure\":{}}}",
            json_str(&name),
            data.len(),
            json_str(&output_sha),
            profile.syscalls.len(),
            profile.strings.urls.len(),
            profile.strings.paths.len(),
            profile.strings.env_vars.len(),
            quantiles(&wall).to_json(),
            alloc_events,
            alloc_bytes,
            peak_bytes,
            measure
        ));
    }
    let report = format!(
        "{{\"target\":\"m6_inspector\",\"seed\":{seed},\"iterations\":{iterations},\"warmup\":{warmup},\"os\":{},\"profile\":{},\"cases\":[{}]}}",
        json_str(std::env::consts::OS),
        json_str(if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }),
        case_json.join(",")
    );
    emit(&out, &report).expect("write report");
}
