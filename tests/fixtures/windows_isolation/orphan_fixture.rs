//! RF09 orphan-cleanup fixture: parent spawns one descendant, proves the
//! descendant started, records its PID, and exits while the descendant is
//! still asleep. The descendant writes `survived.txt` only if it lives long
//! enough — product job teardown must prevent that file from appearing.
//!
//! Modes:
//!   orphan_fixture parent <pid-file> <started-file> <survived-file> <sleep-ms> <parent-done-file>
//!   orphan_fixture child  <started-file> <survived-file> <sleep-ms>

use std::process::Stdio;
use std::time::{Duration, Instant};

fn write(path: &str, text: &str) {
    if let Err(e) = std::fs::write(path, text) {
        eprintln!("orphan-fixture write {path}: {e}");
        std::process::exit(2);
    }
}

fn parent(args: &[String]) {
    if args.len() != 5 {
        eprintln!("usage: parent <pid-file> <started-file> <survived-file> <sleep-ms> <parent-done-file>");
        std::process::exit(2);
    }
    let exe = std::env::current_exe().expect("current exe");
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("child")
        .arg(&args[1])
        .arg(&args[2])
        .arg(&args[3])
        // Pipes avoid the NUL device (denied under some AppContainer
        // profiles). The child writes nothing to them; dropping the parent
        // process closes the parent's ends without waiting on the child.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("orphan-fixture spawn: {e}");
            std::process::exit(2);
        }
    };
    write(&args[0], &child.id().to_string());

    // Do not exit merely because CreateProcess succeeded: the descendant
    // must have reached user mode and written its started marker. Only then
    // is the parent-exits-first ordering real evidence.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&args[1]).exists() {
        if Instant::now() >= deadline {
            eprintln!("orphan-fixture child never wrote started marker");
            std::process::exit(3);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    write(&args[4], "parent-exit");
    // Deliberately return without waiting. `std::process::Child` drop does
    // not kill the process, so the descendant is now an orphan.
}

fn child(args: &[String]) {
    if args.len() != 3 {
        std::process::exit(2);
    }
    write(&args[0], "started");
    let ms: u64 = args[2].parse().unwrap_or(20_000);
    std::thread::sleep(Duration::from_millis(ms));
    write(&args[1], "survived");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("parent") => parent(&args[1..]),
        Some("child") => child(&args[1..]),
        _ => {
            eprintln!("usage: orphan_fixture parent|child ...");
            std::process::exit(2);
        }
    }
}
