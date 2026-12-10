//! RF-T02 descendant-containment fixture: the sandboxed parent spawns one
//! descendant, reports its PID, and holds it parked until the test has
//! inspected that exact process. Only then does the descendant attempt a
//! file create and an outbound connect, and report the raw OS verdicts.
//!
//! Modes:
//!   descendant_write_fixture parent <target> <outbound-addr|loopback-control>
//!   descendant_write_fixture child  <target> <outbound-addr>
//!
//! Parent stdout protocol, one line each:
//!   descendant_pid=<pid>              the descendant is running and parked
//!   child_write=ok|denied:5|fail:<n>  the descendant's own report, relayed
//!   child_net_out=ok|denied:10013|fail:<n>
//!   control_accept=ok|fail:<error>     only for outbound=`loopback-control`
//! `denied:10013` is WSAEACCES — the AppContainer capability gate, which
//! fires before routing for the non-loopback denial probes, so it never
//! depends on that endpoint being reachable.
//! A descendant that cannot be created is `descendant_spawn=fail:<n>` and a
//! non-zero exit — never a containment verdict.

use std::io::{Read, Write};
use std::process::Stdio;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

fn parent(target: &str, outbound: &str) {
    // Host loopback is blocked for AppContainer callers independently of the
    // network capabilities being tested. The positive control therefore uses
    // a listener inside this same AppContainer package; the denied probes use
    // a non-loopback TEST-NET address whose capability gate fires first.
    // Same-package loopback bypasses that capability gate, so the control
    // validates the connect/reporting path rather than the gate itself.
    let (control_listener, child_outbound) = if outbound == "loopback-control" {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind control listener");
        listener
            .set_nonblocking(true)
            .expect("make control listener nonblocking");
        let addr = listener
            .local_addr()
            .expect("control listener address")
            .to_string();
        (Some(listener), addr)
    } else {
        (None, outbound.to_string())
    };
    let exe = std::env::current_exe().expect("current exe");
    let mut child = match std::process::Command::new(exe)
        .arg("child")
        .arg(target)
        .arg(&child_outbound)
        // Pipes, not NUL: some AppContainer profiles deny the NUL device
        // before the spawn is even attempted.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            println!("descendant_spawn=fail:{}", e.raw_os_error().unwrap_or_default());
            std::process::exit(3);
        }
    };
    println!("descendant_pid={}", child.id());
    std::io::stdout().flush().expect("flush descendant pid");

    // The test closes our stdin once it has inspected the descendant.
    let mut sink = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut sink);

    // Keep the listener available for the whole child operation. The parent
    // cancels this wait when the child exits without a successful connect and
    // applies the bounded timeout only after that point.
    let control_accept = control_listener.map(|listener| {
        let (cancel_tx, cancel_rx) = std::sync::mpsc::channel();
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let accept = std::thread::spawn(move || {
            let result = loop {
                match listener.accept() {
                    Ok(_) => break Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        match cancel_rx.try_recv() {
                            Ok(()) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                                break Err("cancelled".to_string());
                            }
                            Err(std::sync::mpsc::TryRecvError::Empty) => {}
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => break Err(e.to_string()),
                }
            };
            let _ = result_tx.send(result);
        });
        (accept, cancel_tx, result_rx)
    });

    // EOF on the descendant's stdin releases its write attempt.
    drop(child.stdin.take());
    let output = child.wait_with_output().expect("collect descendant output");
    let child_stdout = String::from_utf8_lossy(&output.stdout);
    print!("{child_stdout}");
    if let Some((accept, cancel, result)) = control_accept {
        if !child_stdout.lines().any(|line| line == "child_net_out=ok") {
            let _ = cancel.send(());
        }
        let verdict = match result.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => "ok".to_string(),
            Ok(Err(e)) => format!("fail:{e}"),
            Err(RecvTimeoutError::Timeout) => {
                let _ = cancel.send(());
                "fail:accept-timeout".to_string()
            }
            Err(RecvTimeoutError::Disconnected) => "fail:accept-lost".to_string(),
        };
        accept.join().expect("join control accept");
        println!("control_accept={verdict}");
    }
    std::io::stdout().flush().expect("flush descendant report");
    if !output.status.success() {
        eprintln!(
            "descendant failed: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        std::process::exit(4);
    }
}

fn child(target: &str, outbound: &str) {
    // Parked here while the test interrogates this process's token and Job.
    let mut sink = Vec::new();
    let _ = std::io::stdin().lock().read_to_end(&mut sink);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
    {
        Ok(mut file) => match file.write_all(b"descendant") {
            Ok(()) => println!("child_write=ok"),
            Err(e) => println!("child_write=fail:{}", e.raw_os_error().unwrap_or_default()),
        },
        Err(e) if e.raw_os_error() == Some(5) => println!("child_write=denied:5"),
        Err(e) => println!("child_write=fail:{}", e.raw_os_error().unwrap_or_default()),
    }
    let net = match outbound.parse::<std::net::SocketAddr>() {
        Ok(addr) => {
            match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(1)) {
                Ok(_) => "ok".to_string(),
                Err(e) => match e.raw_os_error() {
                    Some(10013) => "denied:10013".to_string(),
                    Some(code) => format!("fail:{code}"),
                    None => format!("fail:{:?}", e.kind()),
                },
            }
        }
        Err(e) => format!("fail:addr:{e}"),
    };
    println!("child_net_out={net}");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [mode, target, outbound] if mode == "parent" => parent(target, outbound),
        [mode, target, outbound] if mode == "child" => child(target, outbound),
        _ => {
            eprintln!("usage: descendant_write_fixture parent|child <target> <outbound-addr>");
            std::process::exit(2);
        }
    }
}
