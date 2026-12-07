//! RF10 framing measurement: bounded-read wall time and allocator
//! traffic for valid UTF-8 frames, independent of the checker pipeline.

use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::Instant;

use mcp_writ_bench::counting::{self, COUNTING, PEAK};
use mcp_writ_bench::{Args, emit, json_str, parse_args, quantiles};

#[global_allocator]
static ALLOC: counting::Counting = counting::Counting;

fn repeated_line(byte_len: usize, fill: u8, lines: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity((byte_len + 1) * lines);
    for _ in 0..lines {
        out.resize(out.len() + byte_len, fill);
        out.push(b'\n');
    }
    out
}

fn cases() -> Vec<(&'static str, Vec<u8>)> {
    let mut japanese = Vec::new();
    for _ in 0..21_000 {
        japanese.extend_from_slice("あ".as_bytes());
    }
    japanese.push(b'\n');
    vec![
        ("ascii-1k-x128", repeated_line(1024, b'a', 128)),
        ("ascii-64k-x4", repeated_line(64 * 1024, b'b', 4)),
        ("ascii-1m", repeated_line(1024 * 1024, b'c', 1)),
        ("utf8-japanese-63k", japanese),
    ]
}

fn main() {
    let Args {
        iterations,
        warmup,
        out,
        seed,
        ..
    } = parse_args("m1_framing", 30);
    let mut case_json = Vec::new();
    for (name, input) in cases() {
        for _ in 0..warmup {
            black_box(mcp_writ::fuzz::drain_frames(
                black_box(&input),
                2 * 1024 * 1024,
                0,
            ));
        }
        let mut wall = Vec::with_capacity(iterations);
        let mut stats = None;
        for _ in 0..iterations {
            let t = Instant::now();
            let st = mcp_writ::fuzz::drain_frames(black_box(&input), 2 * 1024 * 1024, 0);
            wall.push(t.elapsed().as_nanos() as u64);
            stats = Some(st);
        }
        let stats = stats.expect("at least one iteration");

        COUNTING.store(true, Ordering::Relaxed);
        let base = counting::outstanding();
        PEAK.store(base, Ordering::Relaxed);
        counting::reset_requests();
        let counted = mcp_writ::fuzz::drain_frames(black_box(&input), 2 * 1024 * 1024, 0);
        let (alloc_events, alloc_bytes) = counting::requests();
        let peak_bytes = counting::peak().saturating_sub(base);
        COUNTING.store(false, Ordering::Relaxed);
        assert_eq!(counted.lines, stats.lines);

        case_json.push(format!(
            "{{\"name\":{},\"input_bytes\":{},\"lines\":{},\"longest_line\":{},\
             \"wall_ns\":{},\"alloc_events\":{},\"alloc_bytes\":{},\"peak_bytes\":{}}}",
            json_str(name),
            input.len(),
            stats.lines,
            stats.longest_line,
            quantiles(&wall).to_json(),
            alloc_events,
            alloc_bytes,
            peak_bytes
        ));
    }
    let report = format!(
        "{{\"target\":\"m1_framing\",\"seed\":{seed},\"iterations\":{iterations},\"warmup\":{warmup},\"os\":{},\"profile\":{},\"cases\":[{}]}}",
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
