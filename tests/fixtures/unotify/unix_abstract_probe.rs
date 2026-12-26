//! `unotify-run` e2e workload — one connect to the abstract AF_UNIX
//! listener named by argv[1]. Prints its own pid first, so the harness can
//! compare it with the peer pid the listener observes.
//!
//! Compiled with plain `rustc` by `tests/unotify_e2e.rs` (no crate deps).

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};

fn main() {
    let name = std::env::args().nth(1).expect("abstract socket name");
    let addr = SocketAddr::from_abstract_name(name).expect("abstract address");
    println!("pid={}", std::process::id());
    match UnixStream::connect_addr(&addr) {
        Ok(_) => println!("connected"),
        Err(e) => {
            println!("connect-error errno={}", e.raw_os_error().unwrap_or(-1));
            std::process::exit(1);
        }
    }
}
