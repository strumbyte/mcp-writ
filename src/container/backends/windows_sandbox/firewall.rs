//! Firewall configuration for the Windows Sandbox guest's relay listener.
#[cfg(not(windows))]
pub(super) fn allow(_port: u16, _peers: &[String]) -> Result<(), String> {
    Err("Windows Firewall is available only inside a Windows guest".into())
}

#[cfg(windows)]
pub(super) fn allow(port: u16, peers: &[String]) -> Result<(), String> {
    native::allow(port, peers).map_err(|error| format!("guest relay firewall rule: {error}"))
}

#[cfg(windows)]
mod native {
    use std::net::IpAddr;

    use windows::Win32::Foundation::{E_INVALIDARG, RPC_E_CHANGED_MODE, VARIANT_TRUE};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_IP_PROTOCOL_TCP,
        NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NetFwPolicy2, NetFwRule,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows::core::{BSTR, Error, Result};

    // Balance successful initialization (including S_FALSE) after releasing
    // the rule and policy objects. An existing STA can use these APIs too.
    struct Apartment(bool);

    impl Apartment {
        fn enter() -> Result<Self> {
            // SAFETY: the reserved pointer must be null.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let status = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if status == RPC_E_CHANGED_MODE {
                return Ok(Self(false));
            }
            status.ok()?;
            Ok(Self(true))
        }
    }

    impl Drop for Apartment {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: this guard stays on the thread that initialized COM.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { CoUninitialize() }
            }
        }
    }

    pub(super) fn allow(port: u16, peers: &[String]) -> Result<()> {
        let _apartment = Apartment::enter()?;
        let rule = rule(port, peers)?;
        // SAFETY: both objects use their OS-defined interfaces in this apartment.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let policy: INetFwPolicy2 =
                CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
            policy.Rules()?.Add(&rule)
        }
    }

    fn rule(port: u16, peers: &[String]) -> Result<INetFwRule> {
        if port == 0 || peers.is_empty() {
            return Err(Error::new(
                E_INVALIDARG,
                "missing relay port or host addresses",
            ));
        }
        for peer in peers {
            peer.parse::<IpAddr>()
                .map_err(|_| Error::new(E_INVALIDARG, "relay peer must be a single IP address"))?;
        }
        // SAFETY: COM is initialized and each BSTR is valid for its setter call.
        // Configure an unattached rule completely before it can affect traffic.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from("mcp-writ wsb relay"))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_TCP.0)?;
            rule.SetLocalPorts(&BSTR::from(port.to_string()))?;
            rule.SetRemoteAddresses(&BSTR::from(peers.join(",")))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetAction(NET_FW_ACTION_ALLOW)?;
            rule.SetEnabled(VARIANT_TRUE)?;
            Ok(rule)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn configures_only_the_relay_port_and_explicit_host_peer() {
            let _apartment = Apartment::enter().unwrap();
            assert!(rule(0, &["192.0.2.1".into()]).is_err());
            assert!(rule(49152, &[]).is_err());
            assert!(rule(49152, &["*".into()]).is_err());
            let rule = rule(49152, &["192.0.2.1".into()]).unwrap();
            // SAFETY: this test reads the properties of its own unattached
            // rule in the creating apartment. No firewall policy is modified.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                assert_eq!(rule.Protocol().unwrap(), NET_FW_IP_PROTOCOL_TCP.0);
                assert_eq!(rule.Direction().unwrap(), NET_FW_RULE_DIR_IN);
                assert_eq!(rule.Action().unwrap(), NET_FW_ACTION_ALLOW);
                assert_eq!(rule.Enabled().unwrap(), VARIANT_TRUE);
                assert_eq!(rule.Profiles().unwrap(), NET_FW_PROFILE2_ALL.0);
                assert_eq!(rule.LocalPorts().unwrap().to_string(), "49152");
                let hosts = rule.RemoteAddresses().unwrap().to_string();
                assert!(
                    matches!(
                        hosts.as_str(),
                        "192.0.2.1" | "192.0.2.1/255.255.255.255" | "192.0.2.1/32"
                    ),
                    "{hosts}"
                );
            }
        }
    }
}
