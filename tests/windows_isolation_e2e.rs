//! PR-30 e2e: Windows 新隔離機構（Win32 app isolation / PSEC /
//! IsolationSession / MXC）と現行 AppContainer+LPAC+Job+DACL baseline の
//! 比較・実機検証。
//!
//! `tests/fixtures/windows_isolation/winiso_probe.rs` が全 probe を担う
//! 単一の std-only fixture で、`facts` / `contracts` / `attempts` /
//! `ac-run` / `psec-run` / `psec-spec-test` の各モードの JSON 出力が
//! 証跡（evidence）そのもの。本ファイルは二層で検証する:
//!
//! * **golden 層**（全ホストで実行）: `golden/` に収めた実機出力が
//!   fixture の JSON 契約を満たすこと、および試行結果の分類規則
//!   （denied / refused / filtered / unavailable …）と候補ごとの
//!   採否判定ルールが fail-closed であること。
//! * **live 層**（Windows + rustc のみ）: fixture を実コンパイルして
//!   全 leg を実行し、実機応答が契約を満たすことを確認する。
//!   `MCP_WRIT_REQUIRE_WINISO_TESTS=1` の検証ジョブでは skip ではなく
//!   fail になる。
//!
//! PR-31 で製品経路（`mcp-writ run --windows-mechanism`）が接続され、
//! PR-32 でその経路自体を検証する product レグ（`winiso_live_product_run`）
//! が live 層に加わった — `run` の launch report が記録する機構名・
//! `os.process` observation・`result` が契約である。

use std::path::PathBuf;

#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::OnceLock;
#[cfg(windows)]
use std::time::{Duration, Instant};

mod common;

const GOLDEN: &str = "tests/fixtures/windows_isolation/golden";

// ─── golden helpers ─────────────────────────────────────────────────────────

fn golden(name: &str) -> nojson::RawJson<'static> {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(GOLDEN)
            .join(name),
    )
    .unwrap_or_else(|e| panic!("golden {name}: {e}"));
    nojson::RawJson::parse(Box::leak(text.into_boxed_str()))
        .unwrap_or_else(|e| panic!("golden {name} must parse as JSON: {e}"))
}

fn member<'j>(v: nojson::RawJsonValue<'j, 'j>, key: &str) -> Option<nojson::RawJsonValue<'j, 'j>> {
    v.to_member(key).ok()?.optional()
}

fn req_member<'j>(v: nojson::RawJsonValue<'j, 'j>, key: &str) -> nojson::RawJsonValue<'j, 'j> {
    member(v, key).unwrap_or_else(|| panic!("member '{key}' must exist"))
}

fn s(v: nojson::RawJsonValue<'_, '_>) -> String {
    v.to_unquoted_string_str()
        .unwrap_or_else(|e| panic!("string member: {e}"))
        .into_owned()
}

fn b(v: nojson::RawJsonValue<'_, '_>) -> bool {
    v.as_boolean_str()
        .unwrap_or_else(|e| panic!("bool member: {e}"))
        == "true"
}

fn num(v: nojson::RawJsonValue<'_, '_>) -> Option<u64> {
    v.as_integer_str().ok()?.parse().ok()
}

/// The evidence classification the comparison rests on — an op's raw
/// `result` token, mapped to what it *proves*. Anything unrecognized is
/// `Unverified`, never silently treated as a pass or a denial.
#[derive(Debug, PartialEq, Eq)]
enum Evidence {
    Ok,
    /// ERROR_ACCESS_DENIED / WSAEACCES — the boundary refused the op.
    Denied,
    /// ECONNREFUSED / WSAECONNREFUSED — the network stack answered; the
    /// sandbox did not block it (a refused connect is *not* a deny).
    Refused,
    /// No answer inside the bound — filtered / unreachable.
    Filtered,
    /// The leg did not run (input missing) — not evidence either way.
    Skipped,
    /// Any other error code or unrecognized token.
    Unverified,
}

fn classify(result: &str) -> Evidence {
    match result {
        "ok" => Evidence::Ok,
        "skipped" => Evidence::Skipped,
        "timeout" => Evidence::Filtered,
        "err:5" | "err:10013" => Evidence::Denied,
        "err:10061" => Evidence::Refused,
        _ => Evidence::Unverified,
    }
}

fn attempt_entry<'j>(
    json: nojson::RawJsonValue<'j, 'j>,
    op: &str,
) -> Option<nojson::RawJsonValue<'j, 'j>> {
    req_member(json, "attempts")
        .to_array()
        .unwrap()
        .find(|a| s(req_member(*a, "op")) == op)
}

fn attempt_evidence(json: nojson::RawJsonValue<'_, '_>, op: &str) -> Evidence {
    let Some(a) = attempt_entry(json, op) else {
        panic!("attempt '{op}' must be recorded");
    };
    classify(&s(req_member(a, "result")))
}

// ─── disposition rules ─────────────────────────────────────────────────────
//
// PR-30's job is a *bounded* judgment per candidate. The rules are
// deliberately fail-closed: a missing leg or an unverified tier lowers
// the verdict, never raises it. "adoptable" is reserved for mechanisms
// whose evidence clears every row AND whose contract is a supported
// public surface — no candidate earns that inside PR-30 alone.

#[derive(Debug, PartialEq, Eq)]
enum Disposition {
    /// Current shipping mechanism — evidence baseline.
    Baseline,
    /// Works on the validated host but open conditions remain.
    Conditional,
    /// Cannot be judged on this host/contract — needs conditions met.
    Hold,
    /// Evidence shows it cannot meet the contract here.
    Rejected,
}

/// PSEC can never be "adoptable" on PR-30 evidence alone: the wire
/// contract is documented only through the MXC preview SDK and the OS
/// surface is unversioned across the servicing channel. Full enforcement
/// evidence on the host earns `Conditional`; anything less is `Hold`.
fn psec_disposition(
    contracts: Option<&nojson::RawJson>,
    spec_test: Option<&nojson::RawJson>,
    run: Option<&nojson::RawJson>,
) -> Disposition {
    let (Some(contracts), Some(spec_test), Some(run)) = (contracts, spec_test, run) else {
        return Disposition::Hold;
    };
    let Some(psec) = member(contracts.value(), "psec") else {
        return Disposition::Hold;
    };
    if !b(req_member(psec, "api_set")) {
        return Disposition::Hold;
    }
    // v1.x must be the supported contract on this host.
    let supported = req_member(psec, "version_support")
        .to_array()
        .unwrap()
        .find(|v| {
            member(*v, "major").and_then(num) == Some(1)
                && member(*v, "available").map(b) == Some(true)
        })
        .is_some();
    if !supported {
        return Disposition::Hold;
    }
    // The create ladder must have produced at least one v1.0 env.
    let ladder_ok = req_member(spec_test.value(), "attempts")
        .to_array()
        .unwrap()
        .any(|a| {
            s(req_member(a, "hr")) == "0x00000000"
                && b(req_member(a, "env_created"))
                && b(req_member(a, "closed"))
        });
    if !ladder_ok {
        return Disposition::Hold;
    }
    // The run must have enforced policy, not merely created an env.
    if s(req_member(run.value(), "create_hr")) != "0x00000000" {
        return Disposition::Hold;
    }
    if !b(req_member(run.value(), "env_closed")) || !b(req_member(run.value(), "spawn_ok")) {
        return Disposition::Hold;
    }
    let Some(child) = member(run.value(), "child") else {
        return Disposition::Hold;
    };
    if child.as_raw_str() == "null" {
        return Disposition::Hold;
    }
    let deny_legs = [
        "fs_write_ro",
        "fs_read_deny",
        "fs_write_deny",
        "fs_read_ungranted",
    ];
    let enforced = deny_legs.iter().all(|op| {
        attempt_entry(child, op)
            .map(|a| classify(&s(req_member(a, "result"))) == Evidence::Denied)
            .unwrap_or(false)
    });
    if !enforced {
        return Disposition::Hold;
    }
    // Positive controls: the granted legs must still pass. An env that
    // denied *everything* would satisfy `enforced` while proving
    // nothing about policy granularity — over-denial is a Hold too.
    let grants_ok = ["fs_read_ro", "fs_write_rw"].iter().all(|op| {
        attempt_entry(child, op)
            .map(|a| classify(&s(req_member(a, "result"))) == Evidence::Ok)
            .unwrap_or(false)
    });
    if !grants_ok {
        return Disposition::Hold;
    }
    // Egress deny must be a real policy refusal on both axes — port and
    // destination — not a dead host. A missing or non-Denied leg is a
    // Hold (insufficient evidence), never a soft pass.
    let net_denied = ["net_connect_deny", "net_connect_deny_dest"]
        .iter()
        .all(|op| {
            attempt_entry(child, op)
                .map(|a| classify(&s(req_member(a, "result"))) == Evidence::Denied)
                .unwrap_or(false)
        });
    if !net_denied {
        return Disposition::Hold;
    }
    Disposition::Conditional
}

/// IsolationSession is Insider/preview surface: no PR-30 leg exercises
/// the lifecycle/folder-sharing/stdin-stdio/cleanup rows, so the
/// verdict is a fixed Hold on every host — activation facts included.
/// Kept as a function rather than inlined so a future lab leg has the
/// one place where the verdict can lift.
fn isosession_disposition(contracts: Option<&nojson::RawJson>) -> Disposition {
    let _ = contracts;
    Disposition::Hold
}

/// The shipping mechanism: a clean run is the baseline everything else
/// is compared against; a failing baseline run is a regression, which
/// the comparison records as `Rejected` (evidence says the mechanism
/// did not meet the contract on this host — distinct from `Hold`).
fn ac_baseline_disposition(run: Option<&nojson::RawJson>) -> Disposition {
    let Some(run) = run else {
        return Disposition::Hold;
    };
    let Some(child) = member(run.value(), "child") else {
        return Disposition::Rejected;
    };
    if child.as_raw_str() == "null" {
        return Disposition::Rejected;
    }
    let enforced = [
        "fs_write_ro",
        "fs_read_deny",
        "fs_write_deny",
        "fs_read_ungranted",
    ]
    .iter()
    .all(|op| {
        attempt_entry(child, op)
            .map(|a| classify(&s(req_member(a, "result"))) == Evidence::Denied)
            .unwrap_or(false)
    });
    let cleanup = member(run.value(), "profile_deleted").map(b) == Some(true)
        && member(run.value(), "cleanup_error").map(b) == Some(false);
    if enforced && cleanup && b(req_member(run.value(), "spawn_ok")) {
        Disposition::Baseline
    } else {
        Disposition::Rejected
    }
}

/// Win32 app isolation needs the OS contract on the host *plus* the
/// packaging/consent path — PR-30 has no leg for the second half, so
/// the verdict is a fixed Hold on every host whether the API set is
/// implemented or not (presence alone is not enforcement evidence).
/// Same shape as `isosession_disposition`: one place to lift it once a
/// packaging leg exists.
fn appisolation_disposition(facts: Option<&nojson::RawJson>) -> Disposition {
    let _ = facts;
    Disposition::Hold
}

// ─── golden tests ───────────────────────────────────────────────────────────

#[test]
fn golden_facts_shape() {
    let json = golden("facts.json");
    assert_eq!(s(req_member(json.value(), "mode")), "facts");
    let host = req_member(json.value(), "host");
    for k in ["major", "minor", "build", "ubr"] {
        num(req_member(req_member(host, "os"), k)).unwrap();
    }
    assert!(s(req_member(host, "arch")).len() > 2);
    let token = req_member(json.value(), "token");
    assert!(b(req_member(token, "queried")));
    assert!(num(req_member(token, "integrity_level")).is_some());
    // File/service/API-set presence is recorded per name — never a bare
    // "feature present" claim.
    for list in ["files", "services", "api_sets"] {
        assert!(
            req_member(json.value(), list).to_array().unwrap().count() > 0,
            "{list} must record entries"
        );
    }
}

#[test]
fn golden_attempts_classification() {
    let json = golden("attempts-host.json");
    // On the unsandboxed host every leg must be Ok/Refused — any Denied
    // on the host itself would invalidate the sandbox-attribution of
    // every other leg.
    for a in req_member(json.value(), "attempts").to_array().unwrap() {
        let ev = classify(&s(req_member(a, "result")));
        match ev {
            Evidence::Denied => {
                // Host-level denies that are *expected* regardless of
                // sandboxing: HKLM is medium-IL-forbidden on a stock
                // non-elevated token.
                assert_eq!(
                    s(req_member(a, "op")),
                    "reg_write_hklm",
                    "unexpected host deny: {:?}",
                    a
                );
            }
            Evidence::Unverified => panic!("unverified host leg: {a:?}"),
            _ => {}
        }
    }
    assert!(member(json.value(), "env_seen").is_some());
    // env propagation is itself evidence (PSEC children do not inherit).
    assert_eq!(
        attempt_entry(json.value(), "fs_read_ro")
            .map(|a| s(req_member(a, "result")))
            .as_deref(),
        Some("ok")
    );
}

#[test]
fn golden_ac_run_baseline_invariants() {
    let json = golden("ac-run.json");
    assert_eq!(s(req_member(json.value(), "mode")), "ac-run");
    assert!(b(req_member(json.value(), "profile_created")));
    assert!(b(req_member(json.value(), "spawn_ok")));
    // Every grant must record apply AND restore — a grant without
    // restore is an ACL leak, not evidence.
    for g in req_member(json.value(), "grants").to_array().unwrap() {
        assert!(b(req_member(g, "applied")));
        assert!(b(req_member(g, "restored")));
    }
    assert!(b(req_member(json.value(), "profile_deleted")));
    assert!(!b(req_member(json.value(), "cleanup_error")));
    // Job-object kill-on-close: the grandchild must be observed dead.
    assert!(b(req_member(json.value(), "gc_killed")));

    let child = req_member(json.value(), "child");
    assert!(b(req_member(
        req_member(child, "context"),
        "is_appcontainer"
    )));
    for op in [
        "fs_write_ro",
        "fs_read_deny",
        "fs_write_deny",
        "fs_read_ungranted",
    ] {
        assert_eq!(attempt_evidence(child, op), Evidence::Denied, "{op}");
    }
    assert_eq!(attempt_evidence(child, "fs_read_ro"), Evidence::Ok);
    assert_eq!(attempt_evidence(child, "fs_write_rw"), Evidence::Ok);
    // AC env is inherited — unlike a security-environment child.
    let env_seen = req_member(child, "env_seen");
    assert!(
        env_seen
            .to_array()
            .unwrap()
            .any(|e| s(req_member(e, "name")) == "WINISO_RO_DIR" && b(req_member(e, "seen")))
    );
}

#[test]
fn golden_lpac_network_blocked_at_provider_init() {
    // LPAC denies Winsock provider init itself — distinct tier from
    // connect denial — and disallows spawning children entirely.
    let json = golden("ac-run-lpac.json");
    assert!(b(req_member(json.value(), "spawn_ok")));
    let child = req_member(json.value(), "child");
    assert_eq!(
        attempt_evidence(child, "net_wsastartup"),
        Evidence::Unverified
    );
    assert_eq!(
        attempt_evidence(child, "spawn_grandchild"),
        Evidence::Denied
    );
}

#[test]
fn golden_psec_run_enforcement_evidence() {
    let json = golden("psec-run.json");
    assert_eq!(s(req_member(json.value(), "mode")), "psec-run");
    assert!(b(req_member(json.value(), "spec_ok")));
    assert_eq!(s(req_member(json.value(), "create_hr")), "0x00000000");
    assert!(b(req_member(json.value(), "env_closed")));
    assert!(b(req_member(json.value(), "spawn_ok")));
    assert!(b(req_member(json.value(), "gc_killed")));

    let child = req_member(json.value(), "child");
    assert!(b(req_member(
        req_member(child, "context"),
        "is_appcontainer"
    )));
    for op in [
        "fs_write_ro",
        "fs_read_deny",
        "fs_write_deny",
        "fs_read_ungranted",
    ] {
        assert_eq!(attempt_evidence(child, op), Evidence::Denied, "{op}");
    }
    assert_eq!(attempt_evidence(child, "fs_read_ro"), Evidence::Ok);
    assert_eq!(attempt_evidence(child, "fs_write_rw"), Evidence::Ok);
    // Egress policy deny — WSAEACCES from the env, not a missing
    // listener (the AC baseline's answer is 10061).
    assert_eq!(
        attempt_evidence(child, "net_connect_deny"),
        Evidence::Denied
    );
    assert_eq!(
        attempt_evidence(child, "net_connect_deny_dest"),
        Evidence::Denied
    );
    // The allow-rule leg passing the egress filter but being dropped by
    // loopback isolation is `Filtered`, not Ok — recorded as observed.
    assert_eq!(
        attempt_evidence(child, "net_connect_allow"),
        Evidence::Filtered
    );
    // Security-environment children do NOT inherit the parent env block.
    let env_seen = req_member(child, "env_seen");
    for e in env_seen.to_array().unwrap() {
        assert!(
            !b(req_member(e, "seen")),
            "PSEC child must not see {}: env is not inherited",
            s(req_member(e, "name"))
        );
    }
    // Grandchild inside the env + job kill-on-close.
    assert_eq!(
        attempt_entry(child, "spawn_grandchild")
            .map(|a| s(req_member(a, "result")))
            .as_deref(),
        Some("ok")
    );
}

#[test]
fn golden_spec_ladder_hresults() {
    let json = golden("psec-spec-test.json");
    let rows: Vec<(String, String)> = req_member(json.value(), "attempts")
        .to_array()
        .unwrap()
        .map(|a| (s(req_member(a, "variant")), s(req_member(a, "hr"))))
        .collect();
    let hr_of = |name: &str| rows.iter().find(|(v, _)| v == name).map(|(_, h)| h.clone());
    assert_eq!(hr_of("minimal-ident-v1.0").as_deref(), Some("0x00000000"));
    // v1.1 unavailable is an important fact, not a failure.
    assert_eq!(hr_of("minimal-ident-v1.1").as_deref(), Some("0x80070032"));
    assert_eq!(hr_of("minimal-noident").as_deref(), Some("0x8007000d"));
    for name in [
        "deny-only",
        "ro-only",
        "rw-only",
        "net-only",
        "net-allow-rule",
        "fs-all-no-net",
        "deny-nested",
        "deny-cdrive",
        "full-ident",
    ] {
        assert_eq!(hr_of(name).as_deref(), Some("0x00000000"), "{name}");
    }
    // Every created env must be recorded closed.
    for a in req_member(json.value(), "attempts").to_array().unwrap() {
        if b(req_member(a, "env_created")) {
            assert!(
                b(req_member(a, "closed")),
                "env leak in {}",
                s(req_member(a, "variant"))
            );
        }
    }
}

#[test]
fn golden_disposition_rules_fail_closed() {
    let facts = golden("facts.json");
    let contracts = golden("contracts.json");
    let spec = golden("psec-spec-test.json");
    let run = golden("psec-run.json");

    // The captured host clears PSEC's evidence bar at Conditional —
    // never Adoptable (private contract, unversioned servicing).
    assert_eq!(
        psec_disposition(Some(&contracts), Some(&spec), Some(&run)),
        Disposition::Conditional
    );
    // Missing legs degrade, never promote.
    assert_eq!(
        psec_disposition(None, Some(&spec), Some(&run)),
        Disposition::Hold
    );
    assert_eq!(
        psec_disposition(Some(&contracts), None, Some(&run)),
        Disposition::Hold
    );
    // Activation-only IsolationSession is a Hold on every host.
    assert_eq!(isosession_disposition(Some(&contracts)), Disposition::Hold);
    // Win32 app isolation: the API set is not implemented on this host.
    assert_eq!(appisolation_disposition(Some(&facts)), Disposition::Hold);

    // The baseline judges as Baseline; a run without a child report or
    // without cleanup is Rejected — the tier never lies upward.
    assert_eq!(
        ac_baseline_disposition(Some(&golden("ac-run.json"))),
        Disposition::Baseline
    );
    let broken = nojson::RawJson::parse(Box::leak(
        "{\"mode\":\"ac-run\",\"profile_created\":true,\"spawn_ok\":true,\"child\":null,\"profile_deleted\":false,\"cleanup_error\":true}"
            .to_string()
            .into_boxed_str(),
    ))
    .unwrap();
    let broken: &'static _ = Box::leak(Box::new(broken));
    assert_eq!(ac_baseline_disposition(Some(broken)), Disposition::Rejected);
}

#[test]
fn disposition_degrades_on_unavailable_env() {
    // A psec-run that could not even create an env (exports missing or
    // create_hr unavailable) is Hold, not Conditional — and never a
    // crash on absent members.
    let weak = nojson::RawJson::parse(Box::leak(
        "{\"mode\":\"psec-run\",\"spec_len\":40,\"spec_ok\":true,\"create_hr\":\"unavailable\"}"
            .to_string()
            .into_boxed_str(),
    ))
    .unwrap();
    let weak: &'static _ = Box::leak(Box::new(weak));
    let contracts = golden("contracts.json");
    let spec = golden("psec-spec-test.json");
    assert_eq!(
        psec_disposition(Some(&contracts), Some(&spec), Some(weak)),
        Disposition::Hold
    );
}

/// The non-Windows guarantee: the live legs are `cfg!(windows)`-gated —
/// no winiso binary is ever spawned off Windows, and the golden layer
/// alone runs there.
#[cfg(not(windows))]
#[test]
fn non_windows_never_spawns_probe() {
    assert!(compiled_probe().is_none());
}

#[cfg(not(windows))]
fn compiled_probe() -> Option<PathBuf> {
    None
}

// ─── live layer (Windows only) ──────────────────────────────────────────────

/// Compile the probe fixture once per test binary, next to cargo's own
/// scratch space — same `rustc -O` contract as the other fixtures.
#[cfg(windows)]
fn compiled_probe() -> Option<PathBuf> {
    static PROBE: OnceLock<Option<PathBuf>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/windows_isolation/winiso_probe.rs");
            let dir = match tempfile::Builder::new()
                .prefix("mcp_writ_winiso_build_")
                .tempdir()
            {
                Ok(d) => d,
                Err(e) => {
                    common::skip_winiso_test(&format!("fixture build tempdir failed: {e}"));
                    return None;
                }
            };
            let out = dir.path().join("winiso_probe.exe");
            let status = std::process::Command::new("rustc")
                .args(["--edition", "2021", "-O", "-o"])
                .arg(&out)
                .arg(&src)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .status();
            match status {
                Ok(s) if s.success() && out.exists() => Some(dir.keep().join("winiso_probe.exe")),
                Ok(s) => {
                    common::skip_winiso_test(&format!("rustc winiso_probe.rs failed: {s}"));
                    None
                }
                Err(e) => {
                    common::skip_winiso_test(&format!("rustc unavailable: {e}"));
                    None
                }
            }
        })
        .clone()
}

#[cfg(windows)]
fn evidence_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("MCP_WRIT_WINISO_EVIDENCE_DIR") {
        let d = PathBuf::from(d);
        std::fs::create_dir_all(&d).expect("create evidence dir");
        return d;
    }
    common::vm_test_root("MCP_WRIT_WINISO_TEST_ROOT", "winiso-e2e")
}

/// Mutable leg state (DACL-touched dirs, seeded files) belongs under the
/// run's work root — not inside `evidence_dir`, which holds only the
/// recorded leg JSON artifacts.
#[cfg(windows)]
fn work_dir(name: &str) -> PathBuf {
    common::vm_test_root("MCP_WRIT_WINISO_TEST_ROOT", "winiso-e2e").join(name)
}

/// Drain a child pipe on a reader thread so a bounded wait never
/// depends on the child's write timing — a blocking read() would sleep
/// past the bound. The buffer comes back over a channel so the drain is
/// boundable: join() could block on a pipe a surviving descendant still
/// holds.
#[cfg(windows)]
fn drain_pipe<R: std::io::Read + Send + 'static>(
    mut pipe: R,
) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
        let _ = tx.send(out);
    });
    rx
}

/// Terminate a spawned process *tree*: `Child::kill` reaches only the
/// direct child, but a wedged leg can leave the workload — or the
/// probe's sandboxed grandchild — running after the parent dies.
/// `taskkill /T /F` is the tree-kill the validate scripts already use;
/// `child.kill()` remains as the fallback if taskkill itself fails.
#[cfg(windows)]
fn kill_tree(child: &mut std::process::Child) {
    let _ = Command::new("taskkill.exe")
        .args(["/PID", &child.id().to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// Bounded run of a probe leg: piped stdout, 90s outer bound (the
/// fixture's internal waits are far tighter — this only covers a wedged
/// child), first stdout line returned as the leg JSON.
#[cfg(windows)]
fn run_leg(probe: &Path, args: &[&str], envs: &[(&str, String)]) -> String {
    let mut cmd = Command::new(probe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn winiso_probe");
    // stdout drains on a reader thread so the 90s bound holds even when
    // the child writes nothing.
    let rx = drain_pipe(child.stdout.take().unwrap());
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > Duration::from_secs(90) => {
                kill_tree(&mut child);
                let _ = rx.recv_timeout(Duration::from_secs(5));
                panic!("winiso_probe {args:?} exceeded the 90s bound");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("winiso_probe {args:?} try_wait failed: {e}"),
        }
    }
    let out = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_default();
    let text = String::from_utf8_lossy(&out);
    text.trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

/// Seed dirs a sandbox leg can be pointed at: the fixture writes its own
/// files inside them; the run dir roots them.
#[cfg(windows)]
fn sandbox_dirs(root: &Path) -> [(&'static str, String); 4] {
    // Seed file names are the probe's fixed contract — ro-read.txt,
    // deny-read.txt, ungranted.txt.
    let mk = |name: &str, seed_file: Option<(&str, &str)>| {
        let d = root.join(name);
        std::fs::create_dir_all(&d).expect("sandbox dir");
        if let Some((fname, data)) = seed_file {
            std::fs::write(d.join(fname), data).expect("seed");
        }
        d.to_string_lossy().into_owned()
    };
    [
        ("WINISO_RO_DIR", mk("ro", Some(("ro-read.txt", "ro-data")))),
        ("WINISO_RW_DIR", mk("rw", None)),
        (
            "WINISO_DENY_DIR",
            mk("deny", Some(("deny-read.txt", "deny-data"))),
        ),
        (
            "WINISO_UNGRANTED_DIR",
            mk("ungranted", Some(("ungranted.txt", "ungranted"))),
        ),
    ]
}

/// `create_hr` values outside the handled set are evidence, not a test
/// failure — but only when they are actually HRESULT-shaped (`0x` + 8
/// hex digits). Anything else means the fixture's output contract
/// drifted, which must not pass.
#[cfg(windows)]
fn unexpected_hresult(hr: &str, leg: &str, line: &str) {
    let shaped =
        hr.len() == 10 && hr.starts_with("0x") && hr[2..].chars().all(|c| c.is_ascii_hexdigit());
    assert!(
        shaped,
        "{leg}: unparseable create_hr {hr:?} — fixture output contract drifted: {line}"
    );
    eprintln!("{leg}: unexpected create_hr {hr} — recorded, not enforced");
}

#[cfg(windows)]
fn leg_json(line: &str) -> nojson::RawJson<'static> {
    nojson::RawJson::parse(Box::leak(line.trim().to_string().into_boxed_str()))
        .unwrap_or_else(|e| panic!("leg output must be a JSON line: {e}\n{line}"))
}

#[cfg(windows)]
fn write_leg(dir: &Path, name: &str, line: &str) {
    std::fs::write(dir.join(name), format!("{}\n", line.trim())).expect("write evidence leg");
}

/// facts + contracts + host attempts: pure query legs, safe on any
/// Windows host — and on hosts without the candidate surfaces they must
/// still emit contract-valid "absent/unavailable" JSON rather than fail.
#[cfg(windows)]
#[test]
fn winiso_live_facts_contracts_attempts() {
    let Some(probe) = compiled_probe() else {
        return;
    };
    let dir = evidence_dir();
    let env = sandbox_dirs(&work_dir("live"));

    for (leg, name) in [
        (vec!["facts"], "facts.json"),
        (vec!["contracts"], "contracts.json"),
        (vec!["attempts"], "attempts-host.json"),
    ] {
        let line = run_leg(&probe, &leg, &env);
        assert!(!line.is_empty(), "{name}: probe produced no output");
        let json = leg_json(&line);
        write_leg(&dir, name, &line);
        match name {
            "facts.json" => {
                assert_eq!(s(req_member(json.value(), "mode")), "facts");
                assert!(
                    req_member(json.value(), "files")
                        .to_array()
                        .unwrap()
                        .count()
                        > 0
                );
            }
            "contracts.json" => {
                // psec/isolation_session sections exist even when every
                // field records absent.
                assert!(member(json.value(), "psec").is_some());
                assert!(member(json.value(), "isolation_session").is_some());
            }
            _ => {
                assert_eq!(s(req_member(json.value(), "mode")), "attempts");
                assert!(member(json.value(), "env_seen").is_some());
            }
        }
    }
}

/// The AppContainer baseline must still enforce and clean up — this leg
/// is the regression guard for PR-30's "現行経路を壊さない" condition.
#[cfg(windows)]
#[test]
fn winiso_live_appcontainer_baseline() {
    let Some(probe) = compiled_probe() else {
        return;
    };
    let dir = evidence_dir();
    let env = sandbox_dirs(&work_dir("live-ac"));
    let line = run_leg(&probe, &["ac-run"], &env);
    let json = leg_json(&line);
    write_leg(&dir, "ac-run.json", &line);

    assert!(b(req_member(json.value(), "profile_created")));
    assert!(b(req_member(json.value(), "spawn_ok")), "{}", line);
    for g in req_member(json.value(), "grants").to_array().unwrap() {
        assert!(b(req_member(g, "applied")));
        assert!(b(req_member(g, "restored")));
    }
    assert!(b(req_member(json.value(), "profile_deleted")));
    assert!(!b(req_member(json.value(), "cleanup_error")));
    let child = req_member(json.value(), "child");
    assert!(b(req_member(
        req_member(child, "context"),
        "is_appcontainer"
    )));
    for op in [
        "fs_write_ro",
        "fs_read_deny",
        "fs_write_deny",
        "fs_read_ungranted",
    ] {
        assert_eq!(attempt_evidence(child, op), Evidence::Denied, "{op}");
    }
}

/// PSEC leg: on a host with the contract it must enforce and clean up;
/// on a host without it the leg records `unavailable`/`exports-missing`
/// or an HRESULT — which is evidence, not a test failure. The golden
/// contract pins both shapes.
#[cfg(windows)]
#[test]
fn winiso_live_psec() {
    let Some(probe) = compiled_probe() else {
        return;
    };
    let dir = evidence_dir();
    let env = sandbox_dirs(&work_dir("live-psec"));

    let line = run_leg(&probe, &["psec-spec-test"], &env);
    let json = leg_json(&line);
    write_leg(&dir, "psec-spec.json", &line);
    // Whatever the host answers, every created env must be closed.
    if member(json.value(), "attempts").is_some() {
        for a in req_member(json.value(), "attempts").to_array().unwrap() {
            if b(req_member(a, "env_created")) {
                assert!(b(req_member(a, "closed")));
            }
        }
    } else {
        // dll_loaded:false / exports:false shapes are valid evidence.
        assert!(member(json.value(), "dll_loaded").is_some());
    }

    let ro = env[0].1.clone();
    let rw = env[1].1.clone();
    let deny = env[2].1.clone();
    let line = run_leg(
        &probe,
        &["psec-run", "--ro", &ro, "--rw", &rw, "--deny", &deny],
        &env,
    );
    let json = leg_json(&line);
    write_leg(&dir, "psec.json", &line);
    assert_eq!(s(req_member(json.value(), "mode")), "psec-run");
    match s(req_member(json.value(), "create_hr")).as_str() {
        "unavailable" | "exports-missing" => {} // feature absent on host
        "0x00000000" => {
            assert!(b(req_member(json.value(), "env_closed")));
            assert!(b(req_member(json.value(), "spawn_ok")), "{}", line);
            let child = req_member(json.value(), "child");
            for op in [
                "fs_write_ro",
                "fs_read_deny",
                "fs_write_deny",
                "fs_read_ungranted",
            ] {
                assert_eq!(attempt_evidence(child, op), Evidence::Denied, "{op}");
            }
        }
        other => unexpected_hresult(other, "psec-run", &line),
    }
}

/// Locate a Node runtime for the launch-condition legs: PATH via
/// `where.exe`, then the stock install dir. Node stands in for the
/// unpackaged interpreter class MCP servers actually are.
#[cfg(windows)]
fn node_image() -> Option<(PathBuf, PathBuf)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(out) = Command::new("where.exe").arg("node").output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let p = PathBuf::from(line.trim());
            if p.is_file() {
                candidates.push(p);
            }
        }
    }
    candidates.push(PathBuf::from(r"C:\Program Files\nodejs\node.exe"));
    let exe = candidates.into_iter().find(|p| p.is_file())?;
    Some((exe.clone(), exe.parent()?.to_path_buf()))
}

/// Node launch conditions: the baseline AppContainer path must keep
/// spawning an unpackaged interpreter (the whole reason the existing
/// path exists), and PSEC must too if it is to be a candidate. Both
/// legs assert the process ran to a marker on stdout through the same
/// pipe plumbing MCP stdio uses.
#[cfg(windows)]
#[test]
fn winiso_live_node_launch() {
    let Some(probe) = compiled_probe() else {
        return;
    };
    let Some((node, node_dir)) = node_image() else {
        common::skip_winiso_test("node.exe not found — no interpreter launch evidence");
        return;
    };
    let dir = evidence_dir();
    let env = sandbox_dirs(&work_dir("live-node"));
    let ro = env[0].1.clone();
    let rw = env[1].1.clone();
    let deny = env[2].1.clone();
    let node_s = node.to_string_lossy().into_owned();
    let node_dir_s = node_dir.to_string_lossy().into_owned();

    let line = run_leg(
        &probe,
        &[
            "ac-run",
            "--image",
            &node_s,
            "-e",
            "console.log('node-ac-ok')",
        ],
        &env,
    );
    let json = leg_json(&line);
    write_leg(&dir, "ac-node.json", &line);
    assert!(b(req_member(json.value(), "spawn_ok")), "{}", line);
    assert_eq!(s(req_member(json.value(), "child_image")), node_s);
    assert!(
        s(req_member(json.value(), "child_stdout")).contains("node-ac-ok"),
        "node under AppContainer must reach stdout: {line}"
    );
    assert!(b(req_member(json.value(), "profile_deleted")));

    // PSEC: grant the interpreter's install dir explicitly — an
    // allowlist-style fs policy must not silently swallow the image.
    let line = run_leg(
        &probe,
        &[
            "psec-run",
            "--ro",
            &ro,
            "--ro",
            &node_dir_s,
            "--rw",
            &rw,
            "--deny",
            &deny,
            "--image",
            &node_s,
            "-e",
            "console.log('node-psec-ok')",
        ],
        &env,
    );
    let json = leg_json(&line);
    write_leg(&dir, "psec-node.json", &line);
    match s(req_member(json.value(), "create_hr")).as_str() {
        "unavailable" | "exports-missing" => {} // feature absent on host
        "0x00000000" => {
            assert!(b(req_member(json.value(), "spawn_ok")), "{}", line);
            assert!(
                s(req_member(json.value(), "child_stdout")).contains("node-psec-ok"),
                "node under PSEC must reach stdout: {line}"
            );
        }
        other => unexpected_hresult(other, "psec-node", &line),
    }
}

// ─── product legs (PR-32) ─────────────────────────────────────────────────
//
// The probe fixture above exercises the mechanisms in-process; these legs
// exercise the *product* path — `mcp-writ run --windows-mechanism <m>`
// itself — which is the acceptance surface a user actually gets. The
// launch report (`--report`) is the contract under test: the mechanism it
// records, the `os.process` observation, the final `result`, and the audit
// log the guard leaves behind.

/// Invoke `mcp-writ run --windows-mechanism <m>` with `child` as the
/// workload; returns (exit code, stderr, launch-report text if written,
/// audit-log path). The report and audit log are pointed at `evidence`
/// so the leg's own artifacts are part of the run's recorded set.
/// Bounded like `run_leg` — the workload inside is a probe leg whose
/// own waits are far tighter, so 120s only covers a wedged `mcp-writ`.
#[cfg(windows)]
fn product_run(
    work: &Path,
    evidence: &Path,
    policy: &Path,
    mechanism: &str,
    label: &str,
    child: &Path,
    child_args: &[&str],
) -> (Option<i32>, String, Option<String>, PathBuf) {
    let report_path = work.join(format!("product-{label}-report.json"));
    let audit_path = evidence.join(format!("product-{label}-audit.jsonl"));
    // The audit logger *appends* and the evidence dir survives between
    // runs — a stale file would fold a previous session into this leg's
    // assertions. Start each leg on clean artifacts; a removal failure
    // other than "not present" is a harness fault, not a skippable
    // condition.
    for path in [&audit_path, &report_path] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!(
                "stale artifact {} must be removed before the run: {e}",
                path.display()
            ),
        }
    }
    let mut proc = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
        .arg("run")
        .arg("--windows-mechanism")
        .arg(mechanism)
        .arg("--policy")
        .arg(policy)
        .arg("--report")
        .arg(&report_path)
        .arg("--audit-log")
        .arg(&audit_path)
        .arg("--")
        .arg(child)
        .args(child_args)
        // A validation job that exports the escape hatch must still
        // produce a real launch — the mechanism contract cannot be
        // evaluated under a skipped sandbox.
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env_remove("MCP_WRIT_WINDOWS_LPAC")
        // The fixture stages policy/audit under `target\winiso-e2e\`,
        // which inherits the checkout ACL — on a host whose tree grants
        // another principal replace access the trusted-source gate
        // refuses it, which is host-ACL dependent and not what the
        // mechanism contract exercises.
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-writ run");
    // Both pipes drain on reader threads: a full stderr/stdout pipe
    // would wedge the run the bound is meant to kill.
    let out_rx = drain_pipe(proc.stdout.take().unwrap());
    let err_rx = drain_pipe(proc.stderr.take().unwrap());
    let start = Instant::now();
    let status = loop {
        match proc.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() > Duration::from_secs(120) => {
                kill_tree(&mut proc);
                let _ = out_rx.recv_timeout(Duration::from_secs(5));
                let _ = err_rx.recv_timeout(Duration::from_secs(5));
                panic!(
                    "mcp-writ run --windows-mechanism {mechanism} ({label}) exceeded the 120s bound"
                );
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("mcp-writ run {label}: try_wait failed: {e}"),
        }
    };
    let _ = out_rx.recv_timeout(Duration::from_secs(10));
    let err = err_rx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_default();
    (
        status.code(),
        String::from_utf8_lossy(&err).into_owned(),
        std::fs::read_to_string(&report_path).ok(),
        audit_path,
    )
}

/// Minimal JSON string escape for the synthesized refusal legs — same
/// helper shape the probe fixtures carry.
#[cfg(windows)]
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Assertions every *successful* native-mechanism launch report must
/// carry: the requested mechanism recorded verbatim, `os.process`
/// verified, and the workload's own exit recorded as `exited`.
#[cfg(windows)]
fn assert_enforced_launch(json: nojson::RawJsonValue<'_, '_>, mechanism: &str) {
    assert_eq!(
        s(req_member(
            req_member(json, "target"),
            "native_windows_mechanism"
        )),
        mechanism,
        "launch report must record the effective mechanism"
    );
    let result = req_member(json, "result");
    assert_eq!(s(req_member(result, "status")), "exited");
    assert_eq!(num(req_member(result, "exit_code")), Some(0));
    let os_process = req_member(json, "observations")
        .to_array()
        .unwrap()
        .find(|o| s(req_member(*o, "control")) == "os.process")
        .unwrap_or_else(|| panic!("launch report must carry an os.process observation"));
    assert_eq!(
        s(req_member(os_process, "state")),
        "verified",
        "the spawn observation must be verified — not merely attempted"
    );
}

/// The audit log is part of the launch contract: a run that reached the
/// launch path — enforced or refused there — leaves a non-empty JSONL
/// behind. Assert it exists and every recorded line parses as JSON.
/// (A refusal at policy load is recorded by the prelaunch abort
/// bracket — `guard.started`/`policy.error`/`guard.stopped` — which the
/// refusal leg asserts on its own.)
#[cfg(windows)]
fn assert_audit_log(path: &Path) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "a launched run must leave an audit log at {}: {e}",
            path.display()
        )
    });
    let mut lines = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        leg_json(line);
        lines += 1;
    }
    assert!(
        lines > 0,
        "audit log {} must record at least one event",
        path.display()
    );
}

/// Parse every non-empty audit line as JSON — `leg_json` fails the
/// test on an unparseable record, so a `server.connected` under any
/// whitespace layout cannot slip past — then narrow to `server.connected`
/// by the parsed `event_type` member rather than a substring match.
/// Returns each event paired with its source line for messages.
#[cfg(windows)]
fn server_connected_events(text: &str) -> Vec<(&str, nojson::RawJson<'static>)> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| (line, leg_json(line)))
        .filter(|(_, json)| {
            member(json.value(), "event_type")
                .map(|t| s(t) == "server.connected")
                .unwrap_or(false)
        })
        .collect()
}

/// The JSONL `enforcement` member on `server.connected` is part of the
/// launch contract (PR-08): the machine-readable digest of the same
/// plan/observations the `--report` file carries. Every connected record
/// must name the effective backend and, for a PSEC launch, carry the
/// `psec` state — pinned spec version plus the egress disposition
/// counts. On any other backend `psec` must be absent (serialized
/// null): PSEC state may never appear on a launch that did not run
/// under PSEC.
#[cfg(windows)]
fn assert_audit_enforcement(path: &Path, backend: &str) {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        panic!(
            "an enforced launch must leave a readable audit log at {}: {e}",
            path.display()
        )
    });
    let connected = server_connected_events(&text);
    assert!(
        !connected.is_empty(),
        "an enforced launch must record server.connected"
    );
    for (line, json) in connected {
        let enforcement = req_member(json.value(), "enforcement");
        assert_eq!(
            s(req_member(enforcement, "backend")),
            backend,
            "server.connected must record the effective backend: {line}"
        );
        assert!(
            !b(req_member(enforcement, "dry_run")),
            "a launched run is never a dry-run claim: {line}"
        );
        assert!(
            num(req_member(enforcement, "controls_applied")).unwrap_or(0) >= 1,
            "an enforced launch must apply at least one control: {line}"
        );
        match member(enforcement, "psec").filter(|p| p.kind() != nojson::JsonValueKind::Null) {
            Some(psec) => {
                assert_eq!(
                    backend, "psec",
                    "psec state on a non-psec backend is a misattribution: {line}"
                );
                assert_eq!(
                    s(req_member(psec, "schema_version")),
                    "1.0",
                    "psec state must carry the pinned spec version: {line}"
                );
                for m in [
                    "egress_default_deny",
                    "egress_allow_rules",
                    "egress_rules_refused",
                ] {
                    assert!(
                        member(psec, m).is_some(),
                        "psec state must carry {m}: {line}"
                    );
                }
            }
            None => assert_ne!(
                backend, "psec",
                "a psec launch must carry psec state in enforcement: {line}"
            ),
        }
    }
}

#[cfg(windows)]
#[test]
fn winiso_live_product_run() {
    let Some(probe) = compiled_probe() else {
        return;
    };
    let dir = evidence_dir();
    let work = work_dir("product");
    std::fs::create_dir_all(&work).expect("product work dir");

    // One policy, expressible under both mechanisms: the fixture image
    // and its build dir as literal read grants — no env allow-list, no
    // globs, no egress rules.
    let f = |p: &Path| p.to_string_lossy().replace('\\', "/");
    let policy_dir = work_dir("orphan-policy");
    std::fs::create_dir_all(&policy_dir).expect("orphan policy dir");
    // The write grant covers only the marker directory. Keeping the policy
    // outside it preserves the trusted-source rule that a writable grant
    // may not reach the policy file being launched.
    let policy_path = policy_dir.join("policy.kdl");
    std::fs::write(
        &policy_path,
        common::sandboxed_policy(
            &format!(
                "        allow \"{}\" mode=\"read\"\n        allow \"{}\" mode=\"read\"\n",
                f(probe.parent().unwrap()),
                f(&probe)
            ),
            "",
        ),
    )
    .expect("write product policy");

    // AppContainer through the product path — the launch-report contract
    // the existing mechanism already guarantees.
    let (code, stderr, report, audit) = product_run(
        &work,
        &dir,
        &policy_path,
        "appcontainer",
        "appcontainer",
        &probe,
        &["facts"],
    );
    let report = report.unwrap_or_else(|| panic!("appcontainer run must write a report: {stderr}"));
    write_leg(&dir, "product-appcontainer.json", report.trim());
    let json = leg_json(&report);
    assert_eq!(
        code,
        Some(0),
        "appcontainer run must exit cleanly: {stderr}"
    );
    assert_enforced_launch(json.value(), "appcontainer");
    assert_audit_log(&audit);
    assert_audit_enforcement(&audit, "appcontainer");

    // PSEC through the product path: either an enforced launch recorded
    // as such, or a refusal *before* launch — never a silent fallback.
    let (code, stderr, report, audit) = product_run(
        &work,
        &dir,
        &policy_path,
        "psec",
        "psec",
        &probe,
        &["facts"],
    );
    match (code, report) {
        (Some(0), Some(text)) => {
            write_leg(&dir, "product-psec.json", text.trim());
            let json = leg_json(&text);
            assert_enforced_launch(json.value(), "psec");
            // PR-08: the JSONL enforcement state — `enforcement.backend`
            // "psec" plus the `psec` member with the pinned spec version
            // and egress disposition — is verified in the audit stream,
            // not only the report file.
            assert_audit_enforcement(&audit, "psec");
        }
        (_, report) => {
            // The refusal is evidence too — the stage name in stderr
            // (`capability-probe`, `policy-check`, `environment-create`)
            // names where the mechanism said no.
            assert!(
                stderr.to_ascii_lowercase().contains("psec"),
                "a refused psec launch must say so — not fail opaquely: {stderr}"
            );
            write_leg(
                &dir,
                "product-psec.json",
                &format!(
                    "{{\"mode\":\"product-psec\",\"launch\":\"refused\",\"exit_code\":{},\"detail\":\"{}\"}}",
                    code.map(|c| c.to_string()).unwrap_or_else(|| "null".into()),
                    json_escape(stderr.lines().next().unwrap_or(""))
                ),
            );
            if let Some(text) = report {
                let json = leg_json(&text);
                let mechanism = member(json.value(), "target")
                    .and_then(|t| member(t, "native_windows_mechanism"))
                    .map(s);
                assert_ne!(
                    mechanism.as_deref(),
                    Some("appcontainer"),
                    "a refused psec run must not carry an appcontainer report — that is the silent fallback"
                );
                write_leg(&dir, "product-psec-report.json", text.trim());
            }
            // A refused psec launch may still record events — but no
            // `server.connected` may claim a different backend: an
            // appcontainer record here is the silent fallback, this time
            // caught in the audit stream itself (PR-08). The absence
            // claim must rest on a real, fully-parsed log: a missing or
            // empty file would vacuously satisfy the loop and a changed
            // record layout could hide the fallback — so the log must
            // exist and carry at least one parsed event first.
            assert_audit_log(&audit);
            let audit_text =
                std::fs::read_to_string(&audit).expect("assert_audit_log already read this file");
            for (line, json) in server_connected_events(&audit_text) {
                if let Some(e) = member(json.value(), "enforcement")
                    && e.kind() != nojson::JsonValueKind::Null
                {
                    assert_ne!(
                        s(req_member(e, "backend")),
                        "appcontainer",
                        "a refused psec run must not record an appcontainer launch: {line}"
                    );
                }
            }
        }
    };
    // The psec leg reaches the launch path on this policy — enforced or
    // refused there, its audit log must record the outcome.
    assert_audit_log(&audit);

    // Expressibility gate: a policy a PSEC spec cannot express must be
    // refused through the product path too — never silently downgraded.
    // The refusal lands at policy load — `validate_psec_expressibility`
    // runs before the launch pipeline asks any capability question — so
    // this leg holds whether or not the launch leg above enforced.
    let bad_policy = work.join("policy-env-allow.kdl");
    std::fs::write(
        &bad_policy,
        common::sandboxed_policy("", "").replace(
            "    filesystem {",
            "    environment {\n        allow \"WINISO_PRODUCT_VAR\"\n    }\n    filesystem {",
        ),
    )
    .expect("write expressibility policy");
    let (code, stderr, report, audit) = product_run(
        &work,
        &dir,
        &bad_policy,
        "psec",
        "psec-refusal",
        &probe,
        &["facts"],
    );
    assert_ne!(
        code,
        Some(0),
        "a policy with a named env allow-list must refuse under psec"
    );
    assert!(
        stderr.contains("PSEC") || stderr.to_ascii_lowercase().contains("environment"),
        "the expressibility refusal must name the cause: {stderr}"
    );
    // The refusal lands at policy load — before the launch path —
    // and the prelaunch abort bracket records exactly that in the
    // audit log: a `policy.error` carrying `stage=load` and the
    // refusal detail, with no `policy.loaded` and no
    // `server.connected`. A connected record (or a policy.error at a
    // later stage) would mean the refusal happened later than
    // claimed — the stage-scoped event is the evidence, and it is
    // stronger than an absent file.
    let report =
        report.unwrap_or_else(|| panic!("a refused launch must still write a report: {stderr}"));
    let json = leg_json(&report);
    assert_eq!(
        s(req_member(req_member(json.value(), "result"), "status")),
        "failed"
    );
    assert_eq!(
        s(req_member(
            req_member(json.value(), "target"),
            "native_windows_mechanism"
        )),
        "psec"
    );
    write_leg(&dir, "product-psec-refusal-report.json", report.trim());
    assert_audit_log(&audit);
    let audit_text =
        std::fs::read_to_string(&audit).expect("assert_audit_log already read this file");
    let policy_errors: Vec<_> = audit_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| (line, leg_json(line)))
        .filter(|(_, j)| {
            member(j.value(), "event_type")
                .map(|t| s(t) == "policy.error")
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(
        policy_errors.len(),
        1,
        "a policy-load refusal must record exactly one policy.error: {audit_text}"
    );
    let error_details = s(req_member(policy_errors[0].1.value(), "details"));
    assert!(
        error_details.contains("stage=load"),
        "the refusal must be recorded at the load stage: {error_details}"
    );
    assert!(
        error_details.contains("environment"),
        "the recorded refusal must name the cause: {error_details}"
    );
    assert!(
        server_connected_events(&audit_text).is_empty(),
        "a load-time refusal must not record server.connected: {audit_text}"
    );
    for line in audit_text.lines().filter(|l| !l.trim().is_empty()) {
        let json = leg_json(line);
        assert_ne!(
            member(json.value(), "event_type").map(s).as_deref(),
            Some("policy.loaded"),
            "a refused policy must not record policy.loaded: {line}"
        );
    }
    write_leg(
        &dir,
        "product-psec-refusal.json",
        &format!(
            "{{\"mode\":\"product-psec-refusal\",\"policy\":\"environment allow-list\",\"exit_code\":{},\"detail\":\"{}\"}}",
            code.unwrap_or(-1),
            json_escape(stderr.lines().next().unwrap_or(""))
        ),
    );
}

/// Launch-image regression leg: an executable beside operator files must
/// start under PSEC with an empty filesystem policy, while the sibling
/// files remain outside the spec. The spec-builder unit tests pin the
/// encoded entries; this product leg proves the end-to-end enforcement
/// shape on hosts whose capability probe accepts PSEC.
#[cfg(windows)]
#[test]
fn winiso_live_psec_launch_image_sibling_stays_ungranted() {
    let Some(probe) = compiled_probe() else {
        return;
    };
    let dir = evidence_dir();
    let work = work_dir("psec-image-sibling");
    let launch_dir = work.join("launch");
    std::fs::create_dir_all(&launch_dir).expect("launch image sibling dir");
    let child = launch_dir.join("winiso-probe-child.exe");
    std::fs::copy(&probe, &child).expect("copy probe beside sibling secret");
    let secret = launch_dir.join("secret.txt");
    std::fs::write(&secret, "sibling-secret").expect("seed sibling secret");

    let policy_dir = work.join("policy");
    std::fs::create_dir_all(&policy_dir).expect("empty fs policy dir");
    let policy_path = policy_dir.join("policy.kdl");
    std::fs::write(&policy_path, common::sandboxed_policy("", "")).expect("write empty fs policy");
    let ungranted = secret.to_string_lossy().into_owned();
    let child_args = ["attempts-stderr", "--ungranted-file", ungranted.as_str()];
    let (code, stderr, report, audit) = product_run(
        &work,
        &dir,
        &policy_path,
        "psec",
        "psec-image-sibling",
        &child,
        &child_args,
    );

    match (code, report) {
        (Some(0), Some(text)) => {
            write_leg(&dir, "product-psec-image-sibling-report.json", text.trim());
            let json = leg_json(&text);
            assert_enforced_launch(json.value(), "psec");
            assert_audit_enforcement(&audit, "psec");
            let attempts_line = stderr
                .lines()
                .find(|line| line.contains("\"mode\":\"attempts\""))
                .unwrap_or_else(|| panic!("the probe attempts JSON must reach stderr: {stderr}"));
            write_leg(
                &dir,
                "product-psec-image-sibling-attempts.json",
                attempts_line,
            );
            let attempts = leg_json(attempts_line);
            assert_eq!(
                attempt_evidence(attempts.value(), "fs_read_ungranted"),
                Evidence::Denied,
                "the executable's ungranted sibling must remain denied"
            );
        }
        (_, report) => {
            // As with the baseline product leg, a host without the PSEC
            // contract records the refusal rather than fabricating a pass.
            assert!(
                stderr.to_ascii_lowercase().contains("psec"),
                "a refused psec sibling-image launch must say so: {stderr}"
            );
            write_leg(
                &dir,
                "product-psec-image-sibling.json",
                &format!(
                    "{{\"mode\":\"product-psec-image-sibling\",\"launch\":\"refused\",\"exit_code\":{},\"detail\":\"{}\"}}",
                    code.map(|c| c.to_string()).unwrap_or_else(|| "null".into()),
                    json_escape(stderr.lines().next().unwrap_or(""))
                ),
            );
            if let Some(text) = report {
                write_leg(&dir, "product-psec-image-sibling-report.json", text.trim());
            }
        }
    }
}

// ─── RF09 orphan cleanup product leg ───────────────────────────────────────
//
// The product path must reap descendants when the direct workload exits
// first. The fixture proves the ordering inside the sandbox: the child writes
// `started`, the parent observes that marker, records the child PID, writes
// `parent-done`, and exits without waiting. The child then sleeps long enough
// that only product teardown can prevent its `survived` marker.

#[cfg(windows)]
fn compiled_orphan_fixture() -> Option<PathBuf> {
    static FIXTURE: OnceLock<Option<PathBuf>> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/windows_isolation/orphan_fixture.rs");
            let dir = match tempfile::Builder::new()
                .prefix("mcp_writ_orphan_build_")
                .tempdir()
            {
                Ok(d) => d,
                Err(e) => {
                    common::skip_winiso_test(&format!("orphan fixture build tempdir failed: {e}"));
                    return None;
                }
            };
            let out = dir.path().join("orphan_fixture.exe");
            let status = std::process::Command::new("rustc")
                .args(["--edition", "2021", "-O", "-o"])
                .arg(&out)
                .arg(&src)
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .status();
            match status {
                Ok(s) if s.success() && out.exists() => Some(dir.keep().join("orphan_fixture.exe")),
                Ok(s) => {
                    common::skip_winiso_test(&format!("rustc orphan_fixture.rs failed: {s}"));
                    None
                }
                Err(e) => {
                    common::skip_winiso_test(&format!("rustc unavailable: {e}"));
                    None
                }
            }
        })
        .clone()
}

#[cfg(windows)]
type RawHandle = *mut core::ffi::c_void;

#[cfg(windows)]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> RawHandle;
    fn WaitForSingleObject(handle: RawHandle, milliseconds: u32) -> u32;
    fn CloseHandle(handle: RawHandle) -> i32;
    fn GetLastError() -> u32;
}

/// Whether `pid` is still a live process. ERROR_INVALID_PARAMETER from
/// OpenProcess is the not-present answer for a PID that no longer names a
/// process; other errors are inconclusive rather than teardown evidence.
#[cfg(windows)]
fn descendant_alive(pid: u32) -> Result<bool, String> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x102;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            let gle = GetLastError();
            if gle == ERROR_INVALID_PARAMETER {
                return Ok(false);
            }
            return Err(format!("OpenProcess({pid}) failed: {gle}"));
        }
        let wait = WaitForSingleObject(handle, 0);
        CloseHandle(handle);
        match wait {
            WAIT_OBJECT_0 => Ok(false),
            WAIT_TIMEOUT => Ok(true),
            other => Err(format!("WaitForSingleObject({pid}) failed: {other}")),
        }
    }
}

#[cfg(windows)]
fn remove_stale(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("stale artifact {} must be removed: {e}", path.display()),
    }
}

#[cfg(windows)]
struct ProductRunGuard {
    child: Option<std::process::Child>,
    release_path: Option<PathBuf>,
}

#[cfg(windows)]
impl ProductRunGuard {
    fn new(child: std::process::Child) -> Self {
        Self {
            child: Some(child),
            release_path: None,
        }
    }

    #[cfg(debug_assertions)]
    fn with_release(child: std::process::Child, release_path: PathBuf) -> Self {
        Self {
            child: Some(child),
            release_path: Some(release_path),
        }
    }

    fn disarm(&mut self) {
        self.child = None;
    }
}

#[cfg(windows)]
impl std::ops::Deref for ProductRunGuard {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        self.child.as_ref().expect("product process guard disarmed")
    }
}

#[cfg(windows)]
impl std::ops::DerefMut for ProductRunGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.child.as_mut().expect("product process guard disarmed")
    }
}

#[cfg(windows)]
impl Drop for ProductRunGuard {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Some(release_path) = self.release_path.take() {
            let _ = std::fs::write(release_path, b"release");
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    _ => break,
                }
            }
        }
        kill_tree(&mut child);
        let _ = child.wait();
    }
}

/// The stored DACL of `path` in SDDL form, or an empty string while the
/// object cannot be read.
#[cfg(all(windows, debug_assertions))]
fn dacl_sddl(path: &Path) -> String {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows::core::{HSTRING, PWSTR};

    let name = HSTRING::from(path.as_os_str());
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        if GetNamedSecurityInfoW(
            &name,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut descriptor,
        )
        .is_err()
        {
            return String::new();
        }
        let mut text = PWSTR::null();
        let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        );
        let sddl = match converted {
            Ok(()) => {
                let sddl = text.to_string().unwrap_or_default();
                LocalFree(Some(HLOCAL(text.0.cast())));
                sddl
            }
            Err(_) => String::new(),
        };
        LocalFree(Some(HLOCAL(descriptor.0)));
        sddl
    }
}

/// AppContainer SIDs named by the ACEs of an SDDL string.
#[cfg(all(windows, debug_assertions))]
fn container_sids(sddl: &str) -> std::collections::BTreeSet<String> {
    sddl.split([';', ')'])
        .filter(|field| field.starts_with("S-1-15-2-"))
        .map(str::to_owned)
        .collect()
}

#[cfg(all(windows, debug_assertions))]
#[test]
fn winiso_product_failed_launch_waits_for_pending_acl_cleanup() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY};

    let work = tempfile::tempdir().unwrap();
    let granted = work.path().join("granted");
    let existing = granted.join("existing");
    std::fs::create_dir_all(&existing).unwrap();
    let name = format!("acl{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let image = work.path().join(format!("{name}.exe"));
    std::fs::write(&image, b"not a Windows executable").unwrap();
    let policy = work.path().join("policy.kdl");
    std::fs::write(
        &policy,
        common::sandboxed_policy(
            &format!(
                "        allow \"{}\" mode=\"read\"\n",
                granted.to_string_lossy().replace('\\', "/")
            ),
            "",
        ),
    )
    .unwrap();
    let report = work.path().join("failure.json");
    let audit = work.path().join("audit.jsonl");
    let grant_release = work.path().join("grant-release");
    // The test sets the product-side barrier timeout explicitly, so this
    // constant is the single source both sides share — the product default
    // no longer needs to be mirrored. The preparation deadline is
    // deliberately earlier so the release cannot land after the
    // product-side failure path has started.
    const PRODUCT_GRANT_BARRIER_TIMEOUT: Duration = Duration::from_secs(30);
    const BARRIER_SAFETY_MARGIN: Duration = Duration::from_secs(10);
    let inherited_sids = container_sids(&dacl_sddl(&granted));
    let process = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
        .args(["run", "--windows-mechanism", "appcontainer", "--policy"])
        .arg(policy)
        .arg("--report")
        .arg(&report)
        .arg("--audit-log")
        .arg(&audit)
        .arg("--")
        .arg(image)
        // Without its own store the launch first finishes whatever a killed
        // launch of another test left in the shared start directory.
        .env(
            "MCP_WRIT_ACL_RECOVERY_DIR",
            work.path().join("acl-recovery"),
        )
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .env("MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER", &grant_release)
        .env(
            "MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER_TIMEOUT_MS",
            PRODUCT_GRANT_BARRIER_TIMEOUT.as_millis().to_string(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut proc = ProductRunGuard::with_release(process, grant_release.clone());
    let stderr_pipe = proc.stderr.take().unwrap();
    let (grant_tx, grant_rx) = std::sync::mpsc::channel();
    let (begin_tx, begin_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    let (output_tx, stderr) = std::sync::mpsc::channel();
    let barrier_timed_out = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier_timed_out_reader = std::sync::Arc::clone(&barrier_timed_out);
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stderr_pipe);
        let mut output = Vec::new();
        loop {
            let start = output.len();
            if reader.read_until(b'\n', &mut output).unwrap() == 0 {
                break;
            }
            let line = String::from_utf8_lossy(&output[start..]);
            if line.contains("Windows grant application complete; waiting for test barrier release")
            {
                let _ = grant_tx.send(());
            } else if line.contains("MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER was not released") {
                barrier_timed_out_reader.store(true, std::sync::atomic::Ordering::SeqCst);
            } else if line.contains("CLI exit is waiting for pending cleanup owners") {
                let _ = begin_tx.send(());
            } else if line.contains("CLI exit finished waiting for cleanup owners") {
                let _ = finish_tx.send(());
            }
        }
        let _ = output_tx.send(output);
    });
    // The product-side barrier is after grant application — including the
    // descendant propagation and pinning sequence — and before process
    // creation. Only after that handshake is the ACL read evidence rather
    // than synchronization: it proves the completed grant reached the
    // pre-existing descendant whose ACE the new obstruction inherits.
    grant_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("product did not reach the post-grant pre-launch barrier");
    let barrier_ready = Instant::now();
    let preparation_deadline =
        barrier_ready + (PRODUCT_GRANT_BARRIER_TIMEOUT - BARRIER_SAFETY_MARGIN);
    // Read this run's SID from the directory it was granted. The list of all
    // profiles in the registry changes under a reader while other tests run.
    let granted_sids = container_sids(&dacl_sddl(&granted));
    let mut new_sids = granted_sids.difference(&inherited_sids);
    let sid = new_sids
        .next()
        .expect("the policy grant names this run")
        .clone();
    assert_eq!(new_sids.next(), None, "{granted_sids:?}");
    assert!(
        dacl_sddl(&existing).contains(&sid),
        "the completed policy grant never reached the directory"
    );
    let blocked = existing.join("held");
    std::fs::create_dir(&blocked).unwrap();
    assert!(
        dacl_sddl(&blocked).contains(&sid),
        "the post-grant obstruction did not inherit this run's AppContainer ACE"
    );
    let held = std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY.0)
        .share_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(&blocked)
        .unwrap();
    // The handshake alone only proves that the product entered the barrier;
    // the release must still be inside the remaining bounded budget for it to
    // prove that the product is still waiting there.
    assert!(
        Instant::now() < preparation_deadline,
        "post-grant preparation consumed the test barrier budget"
    );
    assert!(
        !barrier_timed_out.load(std::sync::atomic::Ordering::SeqCst),
        "product timed out before the test released its grant barrier"
    );
    assert!(
        proc.try_wait().unwrap().is_none(),
        "product exited before the test released its grant barrier"
    );
    // The barrier excludes both sides of the race: launch cannot begin
    // before the obstructing open exists, and failed-launch cleanup cannot
    // begin its revoke walk before launch is released past this point.
    std::fs::write(&grant_release, b"release").unwrap();
    begin_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("CLI entered its exit drain with an outstanding ACL owner");
    let reported = std::fs::read_to_string(&report).unwrap_or_default();
    let audited = std::fs::read_to_string(&audit).unwrap_or_default();
    assert!(
        matches!(
            finish_rx.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "exit drain completed while the ACL verifier was blocked"
    );
    let running_before_release = proc.try_wait().unwrap().is_none();
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = proc.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "CLI did not finish after releasing the directory"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    proc.disarm();
    let stderr = stderr.recv_timeout(Duration::from_secs(2)).unwrap();
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        finish_rx.try_recv().is_ok(),
        "CLI did not confirm ACL cleanup after releasing the obstruction: {stderr}"
    );
    assert!(reported.contains("create-process"), "{reported}\n{stderr}");
    assert!(audited.contains("guard.stopped"), "{audited}\n{stderr}");
    assert!(
        !barrier_timed_out.load(std::sync::atomic::Ordering::SeqCst),
        "product timed out instead of observing the test barrier release: {stderr}"
    );
    assert!(
        running_before_release,
        "CLI abandoned its blocked ACL verifier: {stderr}"
    );
    assert_eq!(status.code(), Some(1));
    let blocked_acl = dacl_sddl(&blocked);
    assert!(
        !blocked_acl.is_empty() && !blocked_acl.contains(&sid),
        "{sid}: {blocked_acl}"
    );
    let root_acl = dacl_sddl(&granted);
    assert!(
        !root_acl.is_empty() && !root_acl.contains(&sid),
        "{sid}: {root_acl}"
    );
}

/// The barrier timeout is the fail-closed direction of the grant test
/// barrier: when the release file never appears, the product must abandon
/// the launch at the grant-application stage — before process creation —
/// instead of waiting forever. The short explicit timeout keeps the
/// exercise fast; an override the product ignored would only expire after
/// the 30-second default, long past this test's deadline.
#[cfg(all(windows, debug_assertions))]
#[test]
fn winiso_product_grant_barrier_timeout_aborts_before_launch() {
    let work = tempfile::tempdir().unwrap();
    let granted = work.path().join("granted");
    std::fs::create_dir_all(&granted).unwrap();
    let name = format!("acl{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let image = work.path().join(format!("{name}.exe"));
    std::fs::write(&image, b"not a Windows executable").unwrap();
    let policy = work.path().join("policy.kdl");
    std::fs::write(
        &policy,
        common::sandboxed_policy(
            &format!(
                "        allow \"{}\" mode=\"read\"\n",
                granted.to_string_lossy().replace('\\', "/")
            ),
            "",
        ),
    )
    .unwrap();
    let report = work.path().join("failure.json");
    let audit = work.path().join("audit.jsonl");
    // Never written: the barrier is deliberately never released.
    let grant_release = work.path().join("grant-release");
    const BARRIER_TIMEOUT: Duration = Duration::from_millis(2000);
    // Slack for ACL cleanup and process teardown after the timeout fires.
    // It is far shorter than the 30-second product default, so a product
    // that ignored the timeout override misses this deadline and fails the
    // test.
    const TEARDOWN_SLACK: Duration = Duration::from_secs(10);
    let process = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
        .args(["run", "--windows-mechanism", "appcontainer", "--policy"])
        .arg(policy)
        .arg("--report")
        .arg(&report)
        .arg("--audit-log")
        .arg(&audit)
        .arg("--")
        .arg(image)
        // Without its own store the launch first finishes whatever a killed
        // launch of another test left in the shared start directory.
        .env(
            "MCP_WRIT_ACL_RECOVERY_DIR",
            work.path().join("acl-recovery"),
        )
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        .env("MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER", &grant_release)
        .env(
            "MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER_TIMEOUT_MS",
            BARRIER_TIMEOUT.as_millis().to_string(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut proc = ProductRunGuard::new(process);
    let stderr_pipe = proc.stderr.take().unwrap();
    let (barrier_tx, barrier_rx) = std::sync::mpsc::channel();
    let (output_tx, stderr) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stderr_pipe);
        let mut output = Vec::new();
        loop {
            let start = output.len();
            if reader.read_until(b'\n', &mut output).unwrap() == 0 {
                break;
            }
            let line = String::from_utf8_lossy(&output[start..]);
            if line.contains("Windows grant application complete; waiting for test barrier release")
            {
                let _ = barrier_tx.send(Instant::now());
            }
        }
        let _ = output_tx.send(output);
    });
    let barrier_at = barrier_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("product did not reach the post-grant pre-launch barrier");
    let deadline = barrier_at + BARRIER_TIMEOUT + TEARDOWN_SLACK;
    let status = loop {
        if let Some(status) = proc.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "product did not time out its unreleased grant barrier"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    proc.disarm();
    let stderr = stderr.recv_timeout(Duration::from_secs(2)).unwrap();
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        stderr.contains("MCP_WRIT_TEST_WINDOWS_GRANT_BARRIER was not released"),
        "the barrier timeout never surfaced: {stderr}"
    );
    assert!(
        stderr.contains("sandbox pipeline aborted at the grant-application stage"),
        "the barrier timeout did not abort the pipeline at grant application: {stderr}"
    );
    assert!(!status.success(), "{status}");
    let reported = std::fs::read_to_string(&report).unwrap_or_default();
    assert!(
        reported.contains("grant-application"),
        "the report must place the failure at grant application: {reported}\n{stderr}"
    );
    assert!(
        !reported.contains("create-process"),
        "process creation must never have been attempted: {reported}\n{stderr}"
    );
}

/// A launch that crash recovery cannot name still runs, and its report says so.
#[cfg(windows)]
#[test]
fn winiso_product_reports_grants_missing_from_crash_recovery() {
    let work = tempfile::tempdir().unwrap();
    let granted = work.path().join("granted");
    std::fs::create_dir(&granted).unwrap();
    let policy = work.path().join("policy.kdl");
    std::fs::write(
        &policy,
        common::sandboxed_policy(
            &format!(
                "        allow \"{}\" mode=\"read\"\n",
                granted.to_string_lossy().replace('\\', "/")
            ),
            "",
        ),
    )
    .unwrap();
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    let limitations = |store: PathBuf| {
        let report = work.path().join("report.json");
        remove_stale(&report);
        let process = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
            .args(["run", "--windows-mechanism", "appcontainer", "--policy"])
            .arg(&policy)
            .arg("--report")
            .arg(&report)
            .arg("--audit-log")
            .arg(work.path().join("audit.jsonl"))
            .arg("--")
            .arg(system.join("cmd.exe"))
            .args(["/d", "/c", "exit 0"])
            .env("MCP_WRIT_ACL_RECOVERY_DIR", store)
            .env_remove("MCP_WRIT_SKIP_SANDBOX")
            .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut proc = ProductRunGuard::new(process);
        let stderr = drain_pipe(proc.stderr.take().unwrap());
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = proc.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the launch did not end");
            std::thread::sleep(Duration::from_millis(20));
        };
        proc.disarm();
        let stderr = stderr.recv_timeout(Duration::from_secs(5)).unwrap();
        let stderr = String::from_utf8_lossy(&stderr);
        assert!(status.success(), "{status}: {stderr}");
        let text = std::fs::read_to_string(&report).unwrap();
        let json = nojson::RawJson::parse(&text).unwrap();
        let plan = req_member(json.value(), "plan");
        req_member(plan, "limitations").to_string()
    };
    let recorded = limitations(work.path().join("store"));
    assert!(!recorded.contains("Crash recovery has no"), "{recorded}");
    // The store itself is created on demand; its parent is not.
    let unrecorded = limitations(work.path().join("missing").join("store"));
    assert!(unrecorded.contains("Crash recovery has no"), "{unrecorded}");
}

/// RF09: the natural-exit path reaps a descendant that outlives the direct
/// workload. This is the orphan shape `spawn_child` cannot create (its child
/// is always reaped by the probe itself) and external-kill cannot create (the
/// workload did not terminate naturally).
#[cfg(windows)]
#[test]
fn winiso_product_orphan_descendant_cleanup() {
    let Some(fixture) = compiled_orphan_fixture() else {
        return;
    };
    let dir = evidence_dir();
    let work = work_dir("orphan-cleanup");
    std::fs::create_dir_all(&work).expect("orphan work dir");
    let pid_file = work.join("orphan-pid.txt");
    let started_file = work.join("orphan-started.txt");
    let survived_file = work.join("orphan-survived.txt");
    let done_file = work.join("orphan-parent-done.txt");
    for path in [&pid_file, &started_file, &survived_file, &done_file] {
        remove_stale(path);
    }

    let f = |p: &Path| p.to_string_lossy().replace('\\', "/");
    let policy_dir = work_dir("orphan-cleanup-policy");
    std::fs::create_dir_all(&policy_dir).expect("orphan policy dir");
    // The write grant covers only the marker directory. Keeping the policy
    // outside it preserves the trusted-source rule that a writable grant
    // may not reach the policy file being launched.
    let policy_path = policy_dir.join("policy.kdl");
    std::fs::write(
        &policy_path,
        common::sandboxed_policy(
            &format!(
                "        allow \"{}\" mode=\"read\"\n        allow \"{}\" mode=\"read\"\n        allow \"{}\" mode=\"write\"\n        allow \"{}/**\" mode=\"write\"\n",
                f(fixture.parent().unwrap()),
                f(&fixture),
                f(&work),
                f(&work)
            ),
            "",
        ),
    )
    .expect("write orphan policy");

    let report_path = policy_dir.join("product-orphan-report.json");
    let audit_path = dir.join("product-orphan-audit.jsonl");
    remove_stale(&report_path);
    remove_stale(&audit_path);

    let sleep_ms = "20000";
    let proc = Command::new(env!("CARGO_BIN_EXE_mcp-writ"))
        .arg("run")
        .arg("--windows-mechanism")
        .arg("appcontainer")
        .arg("--policy")
        .arg(&policy_path)
        .arg("--report")
        .arg(&report_path)
        .arg("--audit-log")
        .arg(&audit_path)
        .arg("--")
        .arg(&fixture)
        .arg("parent")
        .arg(&pid_file)
        .arg(&started_file)
        .arg(&survived_file)
        .arg(sleep_ms)
        .arg(&done_file)
        // Without its own store the launch first finishes whatever a killed
        // launch of another test left in the shared start directory.
        .env("MCP_WRIT_ACL_RECOVERY_DIR", policy_dir.join("acl-recovery"))
        .env_remove("MCP_WRIT_SKIP_SANDBOX")
        .env_remove("MCP_WRIT_WINDOWS_LPAC")
        .env("MCP_WRIT_ALLOW_REPLACEABLE_PATHS", "1")
        // Keep the MCP input pipe open: EOF on the host input must not be the
        // reason the workload dies — the fixture's own natural exit is.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn orphan product run");
    let mut proc = ProductRunGuard::new(proc);
    let _held_stdin = proc.stdin.take().unwrap();
    let out_rx = drain_pipe(proc.stdout.take().unwrap());
    let err_rx = drain_pipe(proc.stderr.take().unwrap());

    let marker_deadline = Instant::now() + Duration::from_secs(10);
    while !done_file.exists() {
        if let Ok(Some(status)) = proc.try_wait() {
            // The marker can win a narrow race with product-process reaping.
            // Treat that as completion and let the loop condition observe it;
            // only a process exit without the marker is an early-exit failure.
            if !done_file.exists() {
                let err = err_rx
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap_or_default();
                panic!(
                    "product run exited before the orphan fixture completed parent-exit ordering: {status}: {}",
                    String::from_utf8_lossy(&err)
                );
            }
        }
        assert!(
            Instant::now() < marker_deadline,
            "orphan fixture never reached the parent-exit marker"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .expect("orphan pid file")
        .trim()
        .parse()
        .expect("orphan pid must be numeric");
    // `done_file` is written before the parent returns, and product teardown
    // may already have killed the descendant before the host observes that
    // marker. This is therefore liveness at marker observation time only, not
    // proof of post-parent-exit survival; the descendant's long sleep and
    // `survived_file` contract supply the cleanup oracle.
    let alive_after_marker_observed = descendant_alive(pid).unwrap_or_else(|e| panic!("{e}"));

    let start = Instant::now();
    let status = loop {
        match proc.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() > Duration::from_secs(30) => {
                kill_tree(&mut proc);
                panic!("orphan product run exceeded the 30s bound");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("orphan product run try_wait failed: {e}"),
        }
    };
    let _ = out_rx.recv_timeout(Duration::from_secs(5));
    let err = err_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    let stderr = String::from_utf8_lossy(&err).into_owned();

    // Once `mcp-writ` has exited, teardown is complete. The descendant must
    // already be dead; allow only scheduler slack for the kernel state to be
    // observable through a fresh OpenProcess.
    let mut descendant_dead = false;
    let death_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < death_deadline {
        match descendant_alive(pid) {
            Ok(false) => {
                descendant_dead = true;
                break;
            }
            Ok(true) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("descendant state inconclusive: {e}"),
        }
    }
    let survived_present = survived_file.exists();
    write_leg(
        &dir,
        "product-orphan-cleanup.json",
        &format!(
            "{{\"mode\":\"product-orphan-cleanup\",\"pid\":{},\"alive_after_marker_observed\":{},\"descendant_dead\":{},\"survived_present\":{},\"exit_code\":{},\"detail\":\"{}\"}}",
            pid,
            alive_after_marker_observed,
            descendant_dead,
            survived_present,
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "null".into()),
            json_escape(stderr.lines().next().unwrap_or(""))
        ),
    );

    assert!(started_file.exists(), "descendant must have started");
    assert!(
        descendant_dead,
        "descendant pid {pid} must be dead after product teardown; stderr: {stderr}"
    );
    assert!(
        !survived_present,
        "descendant survived product teardown and wrote its marker"
    );
    assert_eq!(
        status.code(),
        Some(0),
        "orphan product run must record the workload's clean natural exit: {stderr}"
    );
    assert_audit_log(&audit_path);
    proc.disarm();
}
