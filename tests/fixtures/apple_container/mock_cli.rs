//! File-backed stand-in for Apple's create, inspect, start and rm commands.
use std::{env, fs, io::Write, path::Path, process, thread, time::Duration};

fn pause_if_requested(dir: &Path, stage: &str) {
    let pause = dir.join("pause");
    if fs::read_to_string(&pause).as_deref().ok() == Some(stage) {
        fs::write(dir.join("paused"), stage).unwrap();
        for _ in 0..1000 {
            if !pause.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("test did not release mock {stage}");
    }
}

fn main() {
    let exe = env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    let unit = dir.join("unit");
    let args: Vec<_> = env::args().skip(1).collect();
    match args[0].as_str() {
        "create" => {
            assert!(
                !args.iter().any(|arg| arg == "--rm"),
                "start evidence must survive exit"
            );
            let name = args.windows(2).find(|pair| pair[0] == "--name").unwrap();
            assert_eq!(name[1], "owned-unit");
            for marker in ["started", "removed", "absence-confirmed"] {
                let _ = fs::remove_file(dir.join(marker));
            }
            fs::write(&unit, &name[1]).unwrap();
            pause_if_requested(dir, "create");
            println!("{}", name[1]);
        }
        "inspect" if unit.exists() && args[1] == "owned-unit" => {
            pause_if_requested(dir, "inspect");
            if dir.join("inspect-unavailable").exists() {
                eprintln!("service temporarily unavailable");
                process::exit(1);
            }
            if dir.join("started").exists() {
                if fs::remove_file(dir.join("first-inspect-error")).is_ok() {
                    eprintln!("service temporarily unavailable");
                    process::exit(1);
                }
                if fs::remove_file(dir.join("second-inspect-error")).is_ok() {
                    println!("[{{}}]");
                    return;
                }
            }
            let digest = "a".repeat(64);
            let status = if dir.join("started").exists()
                && fs::read_to_string(dir.join("pause")).as_deref().ok() == Some("start")
            {
                r#"{"state":"running"}"#
            } else if dir.join("started").exists() && !dir.join("reloaded").exists() {
                r#"{"state":"stopped","startedDate":"2026-01-01T00:00:00Z"}"#
            } else {
                r#"{"state":"stopped"}"#
            };
            println!(
                r#"[{{"configuration":{{"image":{{"descriptor":{{"digest":"sha256:{digest}"}}}}}},"status":{status}}}]"#
            );
        }
        "inspect" => {
            fs::write(dir.join("absence-confirmed"), []).unwrap();
            eprintln!("no such container");
            process::exit(1);
        }
        "start" => {
            assert_eq!(args[1..], ["-a", "-i", "owned-unit"]);
            if dir.join("start-error").exists() {
                process::exit(1);
            }
            fs::write(dir.join("started"), []).unwrap();
            if !dir.join("silent").exists() {
                println!("workload output");
                std::io::stdout().flush().unwrap();
            }
            pause_if_requested(dir, "start");
            let code = fs::read_to_string(dir.join("exit-code")).unwrap();
            process::exit(code.parse().unwrap());
        }
        "rm" => {
            assert_eq!(args[1..], ["-f", "owned-unit"]);
            if fs::remove_file(dir.join("rm-error-once")).is_ok() {
                process::exit(1);
            }
            if fs::remove_file(dir.join("rm-error-twice")).is_ok() {
                fs::write(dir.join("inspect-unavailable"), []).unwrap();
                process::exit(1);
            }
            let _ = fs::remove_file(dir.join("inspect-unavailable"));
            pause_if_requested(dir, "rm");
            if unit.exists() {
                fs::remove_file(unit).unwrap();
            }
            fs::write(dir.join("removed"), []).unwrap();
        }
        other => panic!("unexpected mock command {other}"),
    }
}
