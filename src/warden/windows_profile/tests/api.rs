use super::super::capabilities::*;
use super::super::*;
use super::support::*;
use crate::policy::default_policy;

#[test]
fn test_lookup_known_capabilities() {
    assert!(lookup_capability("internetClient").is_some());
    assert!(lookup_capability("internetClientServer").is_some());
    assert!(lookup_capability("privateNetworkClientServer").is_some());
}

#[test]
fn test_lookup_unknown_capability() {
    assert!(lookup_capability("unknownCap").is_none());
    assert!(lookup_capability("").is_none());
}

#[test]
fn test_create_and_drop_sandbox() {
    let sandbox = AppContainerSandbox::new("test-create-drop");
    assert!(sandbox.is_ok(), "should create sandbox profile");
    // Drop cleans up automatically
}

#[test]
fn test_create_duplicate_name_recovers() {
    let s1 = AppContainerSandbox::new("test-dup").expect("first create");
    let s1_package = profile_package_dir(&s1.profile_name);
    assert!(
        s1_package.is_dir(),
        "first profile storage must exist before the duplicate creation"
    );
    let s2 = AppContainerSandbox::new("test-dup");
    let s2 = s2.expect("reusing the requested name must still create a distinct profile");
    assert_ne!(
        s1.profile_name, s2.profile_name,
        "reusing the requested name must not reuse the generated profile identifier"
    );
    // The first profile stays present and owned by its live sandbox; cleanup
    // is still Drop ordering rather than deletion by the second creator.
    assert!(
        s1_package.is_dir(),
        "first profile storage must survive the second profile creation"
    );
    assert!(!s1.profile_deleted);
}

#[test]
fn test_add_well_known_capabilities() {
    let mut sandbox = AppContainerSandbox::new("test-caps").expect("create");
    assert!(sandbox.add_capability("internetClient").is_ok());
    assert!(sandbox.add_capability("internetClientServer").is_ok());
    assert_eq!(sandbox.capability_sids.len(), 2);
}

#[test]
fn test_add_unknown_capability_fails() {
    let mut sandbox = AppContainerSandbox::new("test-badcap").expect("create");
    assert!(sandbox.add_capability("nonExistent").is_err());
}

#[test]
fn test_grant_path_nonexistent_fails() {
    let fixture = tempfile::Builder::new()
        .prefix("mcp-writ-api-missing-grant-")
        .tempdir()
        .expect("create fresh tempdir");
    let missing = fixture.path().join("missing-grant-target");
    assert!(
        !missing.exists(),
        "the target child must be absent on the test host"
    );
    let mut sandbox = AppContainerSandbox::new("test-badpath").expect("create");
    let result = sandbox.grant_path(&missing, false);
    assert!(result.is_err());
}

#[test]
fn test_grant_path_temp_dir() {
    let fixture = tempfile::Builder::new()
        .prefix("mcp-writ-api-grant-path-")
        .tempdir()
        .expect("create fresh tempdir");
    let dir = fixture.path().join("fresh-grant-target");
    assert!(
        !dir.exists(),
        "the target child must be absent at fixture setup"
    );
    // `grant_path` is an ACL operation on an existing object, not a
    // directory-creation API (`test_grant_path_nonexistent_fails` pins that
    // contract). Create the fresh child after proving it was not pre-existing.
    std::fs::create_dir(&dir).expect("create fresh grant target");
    let mut sandbox = AppContainerSandbox::new("test-tmpgrant").expect("create");
    let result = sandbox.grant_path(&dir, true);
    // Release the grant before the TempDir fixture removes the tree.
    drop(sandbox);
    assert!(result.is_ok(), "should grant read access to temp dir");
}

#[test]
fn test_enable_loopback() {
    let sandbox = AppContainerSandbox::new("test-loopback").expect("create");
    // enable_loopback uses CheckNetIsolation.exe — may warn but shouldn't error
    let result = sandbox.enable_loopback();
    assert!(result.is_ok());
}

#[test]
fn test_capabilities_for_policy_deny_all_empty() {
    let policy = default_policy();
    // deny_all_others = true, allowed = [] → no capabilities
    let caps = capabilities_for_policy(&policy);
    assert!(caps.is_empty(), "fully isolated policy should have no caps");
}

#[test]
fn test_capabilities_for_policy_deny_all_with_allowed() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = true;
    policy.network.outbound.allowed = vec!["*:443".to_string()];
    let caps = capabilities_for_policy(&policy);
    assert!(
        caps.is_empty(),
        "fine-grained allowlists must not grant internetClient"
    );
}

#[test]
fn test_capabilities_for_policy_open_network() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = false;
    let caps = capabilities_for_policy(&policy);
    assert_eq!(caps.len(), 2);
    assert!(caps.contains(&"internetClient"));
    assert!(!caps.contains(&"internetClientServer"));
    assert!(
        caps.contains(&"privateNetworkClientServer"),
        "capability selection keeps the only private-network egress capability; \
         this is not an enforceable inbound firewall gate — spawn_sandboxed \
         rejects unrestricted egress with inbound.allow_listen=false because \
         privateNetworkClientServer is bidirectional"
    );
}

#[test]
fn test_capabilities_for_policy_open_network_with_inbound() {
    let mut policy = default_policy();
    policy.network.outbound.deny_all_others = false;
    policy.network.inbound.allow_listen = true;
    let caps = capabilities_for_policy(&policy);
    assert_eq!(caps.len(), 3);
    assert!(caps.contains(&"internetClient"));
    assert!(caps.contains(&"internetClientServer"));
    assert!(caps.contains(&"privateNetworkClientServer"));
}
