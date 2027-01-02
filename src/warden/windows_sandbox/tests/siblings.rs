//! Several containers of one server: what each can reach of the others.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::policy::{Policy, default_policy};
use crate::warden::SpawnOptions;

use super::super::super::windows_profile::{SharedGrants, capability_sid_string};
use super::super::{Session, WinSpawnError, WindowsChild, siblings_refusal, spawn_sandboxed_in};
use super::launch::stored_dacl_sddl;
use super::require_appcontainer;

struct Files {
    _dir: tempfile::TempDir,
    root: PathBuf,
    /// What the permissions named before any launch.
    inherited: String,
}

impl Files {
    /// Folders with a `file` each.
    fn new(names: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for name in names {
            std::fs::create_dir(root.join(name)).unwrap();
            std::fs::write(root.join(name).join("file"), *name).unwrap();
        }
        let inherited = stored_dacl_sddl(&root);
        Self {
            _dir: dir,
            root,
            inherited,
        }
    }

    fn policy(&self, read_write: &[&str], read_only: &[&str]) -> Policy {
        let paths = |names: &[&str]| {
            let path = |name: &&str| self.root.join(name).to_string_lossy().into_owned();
            names.iter().map(path).collect()
        };
        let mut policy = default_policy();
        policy.version = 4;
        policy.fs.read_write = paths(read_write);
        policy.fs.read_only = paths(read_only);
        policy.fs.executable = paths(&["server.exe"]);
        policy
    }

    fn path(&self, name: &str) -> String {
        self.root.join(name).to_string_lossy().into_owned()
    }

    fn server(&self) -> PathBuf {
        let image = self.root.join("server.exe");
        crate::testutil::compile_windows_fixture("windows_isolation/worker_server.rs", &image);
        image
    }

    /// The SIDs made for shared grants, and those of containers, that may use
    /// this place.
    fn sids(&self, name: &str) -> (BTreeSet<String>, BTreeSet<String>) {
        let sddl = stored_dacl_sddl(&self.root.join(name));
        let starting = |head: &str| {
            let fields = sddl.split([';', ')']).filter(|f| f.starts_with(head));
            let new = fields.filter(|sid| !self.inherited.contains(sid));
            new.map(str::to_owned).collect()
        };
        (starting("S-1-15-3-1024-"), starting("S-1-15-2-"))
    }
}

struct Server {
    child: WindowsChild,
    input: Box<dyn std::io::Write>,
    output: Box<dyn std::io::BufRead>,
}

impl Server {
    fn start(files: &Files, policy: &Policy, siblings: &Arc<SharedGrants>) -> Self {
        let image = files.root.join("server.exe");
        let mut session = Session {
            siblings: Some(siblings.clone()),
            ..Session::default()
        };
        // Not the `\\?\` form: a program may not take it as its directory.
        let root = files.root.display().to_string().replace(r"\\?\", "");
        let mut child = spawn_sandboxed_in(
            policy,
            Some(&image),
            &image.to_string_lossy(),
            &[root],
            &SpawnOptions::default(),
            &mut Vec::new(),
            &mut session,
        )
        .map_err(WinSpawnError::into_warden_error)
        .expect("start the server");
        Self {
            input: Box::new(child.stdin.take().unwrap()),
            output: Box::new(BufReader::new(child.stdout.take().unwrap())),
            child,
        }
    }

    fn ask(&mut self, line: &str) -> String {
        writeln!(self.input, "{line}").unwrap();
        self.input.flush().unwrap();
        let mut answer = String::new();
        self.output.read_line(&mut answer).unwrap();
        answer.trim_end().to_string()
    }

    fn end(self) {
        let Self {
            child,
            input,
            output,
        } = self;
        drop(input);
        assert!(child.wait().unwrap().success());
        drop(output);
        child.finish_sandbox().unwrap();
    }
}

const REFUSED: &str = "PermissionError";

#[test]
fn each_container_reaches_only_what_its_own_policy_allows() {
    if !require_appcontainer() {
        return;
    }
    let names = ["shared", "both", "a", "b"];
    let files = Files::new(&names);
    files.server();
    let policies = [
        files.policy(&["shared", "both", "a"], &[]),
        files.policy(&["shared", "b"], &["both"]),
    ];
    let refusal = siblings_refusal(&[("a", &policies[0]), ("b", &policies[1])]);
    assert_eq!(refusal, None);
    let grants = Arc::new(SharedGrants::default());
    let mut a = Server::start(&files, &policies[0], &grants);
    let before = stored_dacl_sddl(&files.root.join("shared"));
    let mut b = Server::start(&files, &policies[1], &grants);
    // Written once, for both.
    assert_eq!(stored_dacl_sddl(&files.root.join("shared")), before);
    for (name, expected) in [("shared", 1), ("both", 2), ("a", 1), ("b", 1)] {
        let (made, containers) = files.sids(name);
        assert_eq!(made.len(), expected, "{name}: {made:?}");
        assert!(containers.is_empty(), "{name}: {containers:?}");
    }

    let ask = |server: &mut Server, expected: &[(&str, &str)]| {
        for (line, answer) in expected {
            assert_eq!(server.ask(line), *answer, "{line}");
        }
    };
    ask(
        &mut a,
        &[
            ("read shared", "ok"),
            ("write shared", "ok"),
            ("list shared", "ok"),
            ("write both", "ok"),
            ("write a", "ok"),
            ("read b", REFUSED),
            ("list b", REFUSED),
            ("write b", REFUSED),
        ],
    );
    ask(
        &mut b,
        &[
            ("write shared", "ok"),
            ("read both", "ok"),
            ("list both", "ok"),
            ("write both", REFUSED),
            ("write b", "ok"),
            ("read a", REFUSED),
            ("write a", REFUSED),
        ],
    );

    let private = a.ask("temp");
    assert!(Path::new(&private).is_absolute(), "{private}");
    assert_eq!(a.ask(&format!("open {private}")), "ok");
    assert_ne!(b.ask(&format!("open {private}")), "ok", "{private}");
    assert_ne!(b.ask("temp"), private);

    let (one, other) = (a.ask("pid"), b.ask("pid"));
    assert_eq!(a.ask(&format!("kill {other}")), REFUSED);
    assert_eq!(b.ask(&format!("kill {one}")), REFUSED);

    // What the guide says about files moved between folders. Not a condition.
    let moved = a.ask("move shared");
    let path = files.root.join("shared\\moved").display().to_string();
    let read = b.ask(&format!("open {}", path.replace(r"\\?\", "")));
    eprintln!("RECORD: moved into the shared folder: {moved}; the other reads it: {read}");

    a.end();
    assert!(files.sids("a").0.is_empty());
    assert_eq!(files.sids("both").0.len(), 1);
    ask(
        &mut b,
        &[
            ("read shared", "ok"),
            ("write shared", "ok"),
            ("read both", "ok"),
        ],
    );
    // A process that starts later uses what is there, or writes it again.
    let mut a = Server::start(&files, &policies[0], &grants);
    ask(
        &mut a,
        &[
            ("read shared", "ok"),
            ("write a", "ok"),
            ("read b", REFUSED),
        ],
    );
    b.end();
    ask(&mut a, &[("write shared", "ok"), ("write both", "ok")]);
    a.end();
    for name in names.iter().chain(&["server.exe", ""]) {
        let (made, containers) = files.sids(name);
        assert!(made.is_empty(), "{name}: {made:?}");
        assert!(containers.is_empty(), "{name}: {containers:?}");
    }
}

/// Processes share a grant only while it gives exactly the same.
#[test]
fn a_grant_is_not_reused_for_another_range() {
    if !require_appcontainer() {
        return;
    }
    for all_first in [true, false] {
        let files = Files::new(&["shared"]);
        files.server();
        let all = files.policy(&["shared"], &[]);
        let mut some = all.clone();
        // It does not exist yet, so nothing in the folder tells them apart.
        some.fs.denied_paths = vec![files.path("shared\\later")];
        assert_eq!(siblings_refusal(&[("a", &all), ("b", &some)]), None);
        let grants = Arc::new(SharedGrants::default());
        let start = |policy: &Policy| Server::start(&files, policy, &grants);
        let (mut with_all, mut with_some);
        if all_first {
            with_all = start(&all);
            with_some = start(&some);
        } else {
            with_some = start(&some);
            with_all = start(&all);
        }
        for name in ["later", "new"] {
            let folder = files.root.join("shared").join(name);
            std::fs::create_dir(&folder).unwrap();
            std::fs::write(folder.join("file"), name).unwrap();
        }
        let mut late = start(&some);
        for (server, [later, new]) in [
            (&mut with_all, ["ok", "ok"]),
            (&mut with_some, [REFUSED, REFUSED]),
            // It looked into the folder later.
            (&mut late, [REFUSED, "ok"]),
        ] {
            assert_eq!(server.ask("read shared"), "ok", "{all_first}");
            assert_eq!(server.ask("read shared\\later"), later, "{all_first}");
            assert_eq!(server.ask("read shared\\new"), new, "{all_first}");
        }
        for server in [with_all, with_some, late] {
            server.end();
        }
        let left = files.sids("shared").0;
        assert!(left.is_empty(), "{all_first}: {left:?}");
    }
}

#[test]
fn a_program_without_exec_neither_starts_nor_loads() {
    if !require_appcontainer() {
        return;
    }
    let files = Files::new(&["work", "work\\nested", "read", "tools"]);
    let image = files.server();
    for name in ["work", "read", "tools"] {
        std::fs::copy(&image, files.root.join(name).join("program.exe")).unwrap();
    }
    let mut policy = files.policy(&["work"], &["read"]);
    let tools = files.root.join("tools").to_string_lossy().into_owned();
    policy.fs.executable.push(tools);
    // Child processes as such are allowed.
    policy.runtime_process = Some(true);
    let mut server = Server::start(&files, &policy, &Default::default());
    for op in ["start", "load"] {
        for (name, expected) in [("work", REFUSED), ("read", REFUSED), ("tools", "ok")] {
            assert_eq!(server.ask(&format!("{op} {name}")), expected, "{op} {name}");
        }
    }
    for line in ["read work\\nested", "list work\\nested", "read work"] {
        assert_eq!(server.ask(line), "ok", "{line}");
    }
    server.end();
}

#[test]
fn what_every_container_may_use_cannot_belong_to_one() {
    let files = Files::new(&["work", "other"]);
    std::fs::write(files.root.join("server.exe"), "inert").unwrap();
    let write = files.policy(&["work"], &[]);
    let read = files.policy(&[], &["work"]);
    let none = files.policy(&["other"], &[]);
    let mut run = none.clone();
    run.fs.executable.push(files.path("work"));
    let refused = |a: &Policy, b: &Policy| {
        let one = siblings_refusal(&[("one", a), ("two", b)]);
        let other = siblings_refusal(&[("two", b), ("one", a)]);
        assert_eq!(one.is_some(), other.is_some(), "{one:?} {other:?}");
        if let Some(text) = &one {
            assert!(text.contains("worker 'one'"), "{text}");
            assert!(text.contains("ALL APPLICATION PACKAGES"), "{text}");
        }
        one.is_some()
    };
    let file = files.root.join("work\\file");
    for (sddl, [read_none, write_none, write_read, run_read]) in [
        ("D:P(A;;FA;;;OW)", [false; 4]),
        ("D:P(A;;FA;;;OW)(A;;FR;;;AC)", [true, true, false, false]),
        // Read and run it, as programs usually allow.
        (
            "D:P(A;;FA;;;OW)(A;;0x1200A9;;;AC)",
            [true, true, false, true],
        ),
        ("D:P(A;;FA;;;OW)(A;;FA;;;AC)", [true; 4]),
        // Read it and change its permissions, and so all the rest.
        ("D:P(A;;FA;;;OW)(A;;FR;;;AC)(A;;WD;;;AC)", [true; 4]),
        // Read it if a condition is met.
        (
            "D:P(A;;FA;;;OW)(XA;;FR;;;AC;(Member_of {SID(BA)}))",
            [true, true, false, false],
        ),
    ] {
        crate::testutil::set_dacl_from_sddl(&file, sddl);
        assert_eq!(refused(&read, &none), read_none, "{sddl}");
        assert_eq!(refused(&write, &none), write_none, "{sddl}");
        assert_eq!(refused(&write, &read), write_read, "{sddl}");
        assert_eq!(refused(&run, &read), run_read, "{sddl}");
        assert!(!refused(&write, &write), "{sddl}");
    }

    // Open to whoever may use the network without the CONNECT proxy, which
    // takes that permission away.
    let sid = capability_sid_string("internetClient").unwrap();
    crate::testutil::set_dacl_from_sddl(&file, &format!("D:P(A;;FA;;;OW)(A;;FR;;;{sid})"));
    for (online, listens) in [(false, false), (true, false), (true, true)] {
        let [read, none] = [&read, &none].map(|policy| {
            let mut policy = policy.clone();
            policy.network.outbound.deny_all_others = !online;
            policy.network.inbound.allow_listen = listens;
            policy
        });
        assert_eq!(refused(&read, &none), listens, "{online} {listens}");
    }
}

/// A folder that one process gets nothing in, as it cannot be searched for
/// what is denied to it, is not one that it may use.
#[test]
fn a_folder_left_out_for_one_process_does_not_hide_an_open_file() {
    let files = Files::new(&["held"]);
    std::fs::write(files.root.join("server.exe"), "inert").unwrap();
    let one = files.policy(&[], &["held\\file"]);
    let mut two = files.policy(&[], &["held"]);
    two.fs.denied_paths = vec![files.path("held\\f*")];
    let held = files.root.join("held");
    let results = [("", false), ("(A;;FR;;;AC)", true)].map(|(open, refused)| {
        let sddl = format!("D:P(A;;FA;;;OW){open}");
        crate::testutil::set_dacl_from_sddl(&held.join("file"), &sddl);
        // Everything but listing it.
        crate::testutil::set_dacl_from_sddl(&held, "D:P(D;;0x1;;;WD)(A;;FA;;;WD)");
        let found = siblings_refusal(&[("one", &one), ("two", &two)]);
        crate::testutil::set_dacl_from_sddl(&held, "D:P(A;OICI;FA;;;WD)");
        (found, refused)
    });
    for (found, refused) in results {
        let named = found.as_deref().is_some_and(|text| {
            text.contains("worker 'one'") && text.contains("ALL APPLICATION PACKAGES")
        });
        assert_eq!(named, refused, "{found:?}");
        assert_eq!(found.is_some(), refused, "{found:?}");
    }
}
