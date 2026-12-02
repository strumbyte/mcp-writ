//! Test management adapter. The real CLI stops the owned VM and releases
//! the guest audit handle. The host cannot collect until this call returns.
use std::{env, fs, path::PathBuf, process::Command};
mod owned_job;

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    owned_job::contain_current_process().expect("contain the management CLI before launch");
    let status = Command::new(env::var_os("WSB_FIXTURE_REAL_CLI").unwrap())
        .args(&args)
        .status()
        .unwrap();
    if status.success() && args.first().is_some_and(|a| a == "stop") {
        let id = args.windows(2).find(|a| a[0] == "--id").unwrap()[1].clone();
        let state = PathBuf::from(env::var_os("WSB_FIXTURE_SESSION_ROOT").unwrap());
        let dir = fs::read_dir(state)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                fs::read_to_string(p.join("unit-id"))
                    .is_ok_and(|s| s.trim() == id.to_string_lossy())
            })
            .expect("the stopped VM belongs to this test");
        let audit = dir.join("rw/logs/audit.jsonl");
        fs::rename(&audit, audit.with_extension("moved")).unwrap();
    }
    std::process::exit(status.code().unwrap_or(1));
}
