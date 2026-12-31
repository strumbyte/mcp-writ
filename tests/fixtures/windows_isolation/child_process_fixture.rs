//! A server that reports whether it can use threads and start processes, one
//! line each: `thread=ok`, then `child=ok` or `child=fail:<error>`.
//! With the argument `child` it is the process it starts itself.

use std::process::{Command, Stdio};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("child") {
        return;
    }
    assert_eq!(std::thread::spawn(|| 7).join().expect("join"), 7);
    println!("thread=ok");
    let started = Command::new(std::env::current_exe().expect("own path"))
        .arg("child")
        // Pipes, not NUL: a container cannot open that device everywhere.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    match started {
        Ok(output) if output.status.success() => println!("child=ok"),
        Ok(output) => println!("child=fail:{}", output.status),
        Err(error) => println!("child=fail:{error}"),
    }
}
