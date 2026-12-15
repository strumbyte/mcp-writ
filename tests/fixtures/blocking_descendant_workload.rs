use std::env;
use std::path::PathBuf;
#[cfg(not(unix))]
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

fn sleep_bounded() {
    for _ in 0..2_400 {
        sleep(Duration::from_millis(50));
    }
}

fn self_pid_path(pidfile: &std::path::Path) -> PathBuf {
    let name = pidfile
        .file_name()
        .expect("fixture pidfile name")
        .to_string_lossy();
    pidfile.with_file_name(format!("{name}.self"))
}

fn main() {
    let mut args = env::args_os();
    let _program = args.next();
    let Some(mode) = args.next() else {
        return;
    };
    if mode == "--leaf" {
        sleep_bounded();
        return;
    }

    let pidfile = PathBuf::from(mode);
    #[cfg(unix)]
    let leaf_pid = {
        extern "C" {
            fn fork() -> i32;
        }
        // SAFETY: the fixture is still single-threaded here; the child only
        // sleeps and then exits, so it does not touch std synchronization.
        let pid = unsafe { fork() };
        if pid == 0 {
            sleep_bounded();
            std::process::exit(0);
        }
        assert!(pid > 0, "spawn the fixture leaf: fork failed");
        pid as u32
    };
    #[cfg(not(unix))]
    let (leaf_pid, mut leaf) = {
        let exe = env::current_exe().expect("blocking descendant fixture executable");
        let mut command = Command::new(exe);
        command.arg("--leaf");
        let leaf = command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn the fixture leaf");
        (leaf.id(), leaf)
    };
    std::fs::write(&pidfile, leaf_pid.to_string()).expect("publish the leaf pid");
    std::fs::write(self_pid_path(&pidfile), std::process::id().to_string())
        .expect("publish the workload pid");
    sleep_bounded();
    #[cfg(not(unix))]
    {
        let _ = leaf.kill();
        let _ = leaf.wait();
    }
}
