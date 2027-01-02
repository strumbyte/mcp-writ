use super::*;
use crate::execution::{IsolationKind, TargetArch, TargetOs};
use std::path::PathBuf;

const MODEL: &str =
    include_str!("../../../../../tests/fixtures/hyperv/guarded_owner_transport.ps1");

fn spec() -> LaunchSpec {
    LaunchSpec {
        isolation: IsolationKind::HyperV,
        image: Some(format!("sha256:{}", "a".repeat(64))),
        authorized_image_digest: None,
        command: None,
        guest_os: TargetOs::Windows,
        guest_arch: TargetArch::X86_64,
        image_os_version: Some("10.0.26100".into()),
        shares: Vec::new(),
        env: Vec::new(),
        unit_id_file: None,
        unit_name: None,
        allow_ptrace: false,
    }
}

struct Fixture {
    owner: GuardedOwner,
    root: tempfile::TempDir,
    locked: PathBuf,
}

impl Fixture {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("origin"), "A").unwrap();
        let locked = root.path().join("lock");
        std::fs::write(&locked, []).unwrap();
        let guard = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&locked)
            .unwrap();
        let driver = crate::trusted_path::system32_exe("cmd.exe").unwrap();
        let owner = GuardedOwner::start(
            driver.path().as_os_str(),
            (root.path().to_str().unwrap(), "A"),
            ("mcp-writ-guard-test", "test-token"),
            &[guard],
            MODEL,
            OwnerScope::Model,
        )
        .await
        .unwrap();
        Self {
            owner,
            root,
            locked,
        }
    }
    fn mark(&self, name: &str) {
        std::fs::write(self.root.path().join(name), []).unwrap();
    }
    async fn observed(&self, name: &str) {
        let file = self.root.path().join(name);
        tokio::time::timeout(Duration::from_secs(10), async {
            while !file.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
    fn check_locked(&self) {
        assert_eq!(
            OpenOptions::new()
                .write(true)
                .open(&self.locked)
                .unwrap_err()
                .raw_os_error(),
            Some(32)
        );
    }
    fn calls(&self) -> String {
        std::fs::read_to_string(self.root.path().join("calls")).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        // Unwinding must release a pending modeled creation first, and keep its
        // directory available until the independent owner no longer needs it.
        let _ = std::fs::write(self.root.path().join("origin"), "A");
        let _ = std::fs::remove_file(self.root.path().join("other-label"));
        let _ = std::fs::write(self.root.path().join("published"), []);
        let _ = std::fs::write(self.root.path().join("release-reply"), []);
        drop(self.owner.channel.take());
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while !matches!(self.owner.child.try_wait(), Ok(Some(_))) {
            if std::time::Instant::now() >= end {
                let _ = self.owner.child.start_kill();
                let until = std::time::Instant::now() + Duration::from_secs(5);
                while !matches!(self.owner.child.try_wait(), Ok(Some(_))) {
                    if std::time::Instant::now() >= until {
                        self.root.disable_cleanup(true);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[tokio::test]
async fn failed_owner_start_cannot_submit_a_create() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("pin");
    std::fs::write(&path, []).unwrap();
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(&path)
        .unwrap();
    let driver = crate::trusted_path::system32_exe("cmd.exe").unwrap();
    let start = GuardedOwner::start(
        driver.path().as_os_str(),
        ("never-opened", "A"),
        ("mcp-writ-unit", "token"),
        &[guard],
        "exit 11",
        OwnerScope::Model,
    )
    .await;
    assert!(start.is_err());
    assert!(OpenOptions::new().write(true).open(path).is_ok());
}

#[tokio::test]
async fn non_breakaway_enclosing_job_refuses_before_submitting_any_request() {
    const MODE: &str = "MCP_WRIT_TEST_NON_BREAKAWAY_OWNER";
    if let Some(root) = std::env::var_os(MODE) {
        crate::container::backends::windows_sandbox::contain_current_process().unwrap();
        let driver = crate::trusted_path::system32_exe("cmd.exe").unwrap();
        let result = GuardedOwner::start(
            driver.path().as_os_str(),
            (root.to_str().unwrap(), "A"),
            ("mcp-writ-job", "token"),
            &[],
            MODEL,
            OwnerScope::Independent,
        )
        .await;
        assert!(result.is_err());
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let exe = crate::testutil::current_test_exe();
    let output = tokio::time::timeout(Duration::from_secs(15),tokio::process::Command::new(exe)
        .args(["--exact","container::backends::oci::guarded_cleanup::tests::non_breakaway_enclosing_job_refuses_before_submitting_any_request"])
        .env(MODE,root.path()).kill_on_drop(true).output()).await.unwrap().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!root.path().join("calls").exists());
}

#[tokio::test]
async fn live_owner_does_not_hold_the_captured_frontend_streams_or_ambient_handles() {
    use tokio::io::AsyncReadExt;
    use windows::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

    const MODE: &str = "MCP_WRIT_TEST_OWNER_CAPTURE_DIR";
    if let Some(dir) = std::env::var_os(MODE) {
        let dir = PathBuf::from(dir);
        let ambient = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(dir.join("ambient"))
            .unwrap();
        // SAFETY: this dedicated frontend owns the file and intentionally
        // makes the handle inheritable to exercise the native spawn boundary.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            SetHandleInformation(
                HANDLE(ambient.as_raw_handle()),
                HANDLE_FLAG_INHERIT.0,
                HANDLE_FLAG_INHERIT,
            )
        }
        .unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(dir.join("lock"))
            .unwrap();
        let driver = crate::trusted_path::system32_exe("cmd.exe").unwrap();
        let mut owner = GuardedOwner::start(
            driver.path().as_os_str(),
            (dir.to_str().unwrap(), "A"),
            ("mcp-writ-guard-test", "test-token"),
            &[lock],
            MODEL,
            OwnerScope::Model,
        )
        .await
        .unwrap();
        assert!(matches!(
            owner.create(&spec(), "test-token").await,
            Err(BackendError::CleanupFailed(_))
        ));
        return;
    }

    // Release the modeled registration even if an assertion unwinds while
    // the owner is still reconciling. Preserve its directory until it drains.
    struct Pending(tempfile::TempDir);
    impl Drop for Pending {
        fn drop(&mut self) {
            let dir = self.0.path();
            let _ = std::fs::write(dir.join("published"), []);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while OpenOptions::new()
                .write(true)
                .open(dir.join("lock"))
                .is_err()
            {
                if std::time::Instant::now() >= deadline {
                    self.0.disable_cleanup(true);
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
    let pending = Pending(tempfile::tempdir().unwrap());
    let dir = pending.0.path();
    std::fs::write(dir.join("origin"), "A").unwrap();
    for file in ["lock", "ambient", "lost-reply"] {
        std::fs::write(dir.join(file), []).unwrap();
    }
    let mut cli = tokio::process::Command::new(crate::testutil::current_test_exe());
    cli.args([
        "--exact",
        concat!(
            "container::backends::oci::guarded_cleanup::tests::",
            "live_owner_does_not_hold_the_captured_frontend_streams_or_ambient_handles"
        ),
    ])
    .env(MODE, dir)
    .kill_on_drop(true);
    let mut cli = cli
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = cli.stdin.take().unwrap();
    let mut output = cli.stdout.take().unwrap();
    let mut error = cli.stderr.take().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(15), cli.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert_eq!(
        OpenOptions::new()
            .write(true)
            .open(dir.join("lock"))
            .unwrap_err()
            .raw_os_error(),
        Some(32)
    );
    assert!(
        OpenOptions::new()
            .write(true)
            .open(dir.join("ambient"))
            .is_ok()
    );
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    tokio::time::timeout(Duration::from_secs(3), async {
        let wrote = input.write_all(b"closed").await;
        assert!(wrote.is_err() || input.flush().await.is_err());
        output.read_to_end(&mut stdout).await.unwrap();
        error.read_to_end(&mut stderr).await.unwrap();
    })
    .await
    .expect("live owner retained the frontend stdio");
    std::fs::write(dir.join("published"), []).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !dir.join("removed").is_file() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unwinding_the_model_drains_its_owner_before_removing_the_directory() {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut f = Fixture::new().await;
        f.mark("lost-reply");
        assert!(f.owner.create(&spec(), "test-token").await.is_err());
        f.observed("inspected").await;
        sender.send(f.root.path().to_owned()).unwrap();
        panic!("intentional fixture unwind");
    });
    let dir = receiver.await.unwrap();
    assert!(task.await.unwrap_err().is_panic());
    assert!(!dir.exists(), "independent fixture owner did not finish");
}

#[tokio::test]
async fn owner_lease_closes_without_a_request_or_with_a_different_daemon() {
    for submit in [false, true] {
        let mut f = Fixture::new().await;
        f.check_locked();
        if submit {
            std::fs::write(f.root.path().join("origin"), "B").unwrap();
            assert!(matches!(
                f.owner.create(&spec(), "test-token").await,
                Err(BackendError::LaunchFailed(_))
            ));
            assert!(!f.calls().contains(" POST "));
        }
        f.owner.cleanup().await.unwrap();
        assert!(OpenOptions::new().write(true).open(&f.locked).is_ok());
    }
}

#[tokio::test]
async fn cleanup_uses_one_verified_connection_and_removes_only_its_immutable_id() {
    let mut f = Fixture::new().await;
    let id = f.owner.create(&spec(), "test-token").await.unwrap();
    let calls = f.calls();
    let connection = calls
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(
        calls.lines().all(|line| line.starts_with(connection)),
        "{calls}"
    );
    assert!(
        calls.contains(" GET /info")
            && calls.contains(" GET /images/")
            && calls.contains(" POST /containers/create")
    );
    // On the next connection the other daemon would answer 404 even though A
    // still has the container. No container operation should be sent to B.
    std::fs::write(f.root.path().join("origin"), "B").unwrap();
    drop(f.owner.channel.take());
    f.observed("saw-B").await;
    f.check_locked();
    assert!(
        f.calls()
            .lines()
            .filter(|line| line.contains(" B "))
            .all(|line| line.ends_with(" GET /info"))
    );
    f.mark("renamed");
    std::fs::write(f.root.path().join("origin"), "A").unwrap();
    f.owner.cleanup().await.unwrap();
    assert!(
        f.calls()
            .contains(&format!(" DELETE /containers/{id}?force=1&v=1"))
    );
    assert!(OpenOptions::new().write(true).open(&f.locked).is_ok());
}

#[tokio::test]
async fn lost_create_reply_without_a_cid_keeps_the_owner_until_owned_registration() {
    let mut f = Fixture::new().await;
    f.mark("lost-reply");
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        f.owner.create(&spec(), "test-token"),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(BackendError::CleanupFailed(_))));
    drop(f.owner.channel.take());
    f.observed("inspected").await;
    assert!(!f.root.path().join("cid").exists());
    f.check_locked();
    f.mark("other-label");
    f.mark("published");
    f.observed("saw-other-label").await;
    assert!(!f.root.path().join("removed").exists());
    f.check_locked();
    std::fs::remove_file(f.root.path().join("other-label")).unwrap();
    f.owner.cleanup().await.unwrap();
    assert!(f.root.path().join("removed").is_file());
}

#[tokio::test]
async fn cancelling_the_caller_while_create_is_pending_leaves_the_live_owner() {
    let mut f = Fixture::new().await;
    f.mark("held-reply");
    let entered = f.root.path().join("submitted");
    let launch = spec();
    let mut request = Box::pin(f.owner.create(&launch, "test-token"));
    tokio::select! {
        result = &mut request => panic!("unexpected create reply: {result:?}"),
        () = async {
            tokio::time::timeout(Duration::from_secs(5),async {
                while !entered.exists() { tokio::time::sleep(Duration::from_millis(10)).await; }
            }).await.unwrap()
        } => {}
    }
    drop(request);
    // The actual stop path must return even while the submitted create has
    // no CID or reply. The same independent owner keeps its locks afterwards.
    let stop = tokio::time::timeout(Duration::from_secs(25), f.owner.cleanup())
        .await
        .expect("foreground Docker cleanup exceeded its 20-second budget");
    assert!(matches!(stop, Err(BackendError::CleanupFailed(_))));
    assert!(f.owner.child.try_wait().unwrap().is_none());
    f.check_locked();
    f.mark("release-reply");
    f.owner.cleanup().await.unwrap();
    assert!(f.root.path().join("removed").is_file());
}
