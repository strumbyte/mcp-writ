// The PR-23 harness exercises the shipped relay implementation.
#[path = "../../../src/container/backends/windows_sandbox/agent.rs"]
mod agent;
mod container {
    pub(crate) mod engine;

    // Std-only stand-in for the two guest-report contract items the
    // agent uses. The integration test stages and validates through the
    // real `mcp-writ` constants, so a divergence fails the relay leg.
    pub(crate) mod guest_report {
        use std::path::{Path, PathBuf};

        pub(crate) const REPORT_OUT_ENV: &str = "MCP_WRIT_REPORT_OUT";

        pub(crate) fn report_key_path(dir: &Path) -> PathBuf {
            dir.join("report.key")
        }
    }
}
mod fspriv;
mod owned_job;
mod relay_protocol;
mod trusted_path;

// The reference agent is compiled with plain rustc. Apply the same
// port and peer restrictions through the disposable guest's netsh CLI.
mod firewall {
    pub(super) fn allow(port: u16, peers: &[String]) -> Result<(), String> {
        crate::relay_protocol::validate_firewall_peers(port, peers)?;
        let netsh = crate::trusted_path::system32_exe("netsh.exe").ok_or("netsh.exe missing")?;
        let out = crate::container::engine::bounded_driver_output(
            &netsh,
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=mcp-writ wsb relay",
                "dir=in",
                "action=allow",
                "protocol=TCP",
                &format!("localport={port}"),
                &format!("remoteip={}", peers.join(",")),
            ],
        )
        .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("netsh exited with {}", out.status))
        }
    }
}

fn main() {
    agent::main();
}
