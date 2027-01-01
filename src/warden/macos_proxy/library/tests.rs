use super::handoff::{FILE, VARIABLE, fit_of, keep_library};
use super::*;
use std::os::unix::fs::PermissionsExt;

/// Programs on a `PATH` of their own, beside the system's shells.
struct Programs {
    dir: tempfile::TempDir,
}

const LIBRARY: &str = "/private/it's/libmcp-writ-dialer.dylib";

impl Programs {
    fn new() -> Self {
        let dir = crate::testutil::real_tempdir().unwrap();
        let programs = Self { dir };
        for (name, text) in [
            ("node", "\x7fELF"),
            ("npx", "#!/usr/bin/env node\n"),
            ("split", "#! /usr/bin/env -S node --flag\n"),
            ("odd", "#!/usr/bin/env -i node\n"),
            ("own", "#!/opt/x/bin/python\n"),
            ("script", "#!/bin/sh -e\nexec node \"$0\"\n"),
            ("quoted", "#!/usr/bin/env 'node'\n"),
            ("echo", "\x7fELF"),
            ("text", "exit 5\n"),
        ] {
            let path = programs.dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(programs.dir.path().join("data"), "no program").unwrap();
        programs
    }

    /// `DIR` stands for the folder of the programs.
    fn text(&self, text: &str) -> String {
        text.replace("DIR", self.dir.path().to_str().unwrap())
    }

    fn launch(&self, program: &str, args: &[&str]) -> Launch {
        Launch {
            program: self.text(program).into(),
            args: args.iter().map(|arg| self.text(arg).into()).collect(),
        }
    }

    fn kept(&self, launch: &Launch, shell_file: bool, same_folder: bool) -> Option<Launch> {
        let path = self.text("/nowhere:DIR:/usr/bin:/bin");
        let around = Around {
            libraries: LIBRARY.as_ref(),
            path: Some(path.as_ref()),
            shell_file,
            same_folder,
        };
        keep_library(launch, &around)
    }

    fn check(&self, program: &str, args: &[&str], expected: Option<(&str, &[&str])>) {
        let kept = self.kept(&self.launch(program, args), false, false);
        let expected = expected.map(|(program, args)| self.launch(program, args));
        assert_eq!(kept, expected, "{program} {args:?}");
    }
}

fn export() -> String {
    format!("export {VARIABLE}='/private/it'\\''s/{FILE}'; ")
}

#[test]
fn a_script_is_started_without_env() {
    let programs = Programs::new();
    let node: &str = "DIR/node";
    programs.check("DIR/node", &["node", "a"], None);
    programs.check(
        "DIR/npx",
        &["npx", "-y", "a b"],
        Some((node, &["node", "DIR/npx", "-y", "a b"])),
    );
    programs.check(
        "DIR/split",
        &["split", "x"],
        Some((node, &["node", "--flag", "DIR/split", "x"])),
    );
    programs.check(
        "/usr/bin/env",
        &["env", "node", "a"],
        Some((node, &["node", "a"])),
    );
    programs.check(
        "/usr/bin/env",
        &["env", "-S", "node a", "b"],
        Some((node, &["node", "a", "b"])),
    );
    for args in [
        &["env", "A=b", "node"][..],
        &["env", "-u", "A"],
        &["env", "data"],
        &["env", "text"],
        &["env"],
    ] {
        programs.check("/usr/bin/env", args, None);
    }
    // Its own interpreter loads the library by itself.
    programs.check("DIR/own", &["own"], None);
    programs.check("DIR/quoted", &["quoted"], None);
    programs.check(
        "DIR/odd",
        &["odd"],
        Some(("/usr/bin/env", &["/usr/bin/env", "-i", "node", "DIR/odd"])),
    );
}

/// As `npx` and `npm run` start a server.
#[test]
fn a_shell_that_starts_one_program_is_left_out() {
    let programs = Programs::new();
    for (command, args) in [
        ("node a.js", &["node", "a.js"][..]),
        ("exec node a.js ", &["node", "a.js"]),
        (r"npx 'it'\''s' a\ b", &["node", "DIR/npx", "it's", "a b"]),
        (r#"node "a;b"'c' "" -x=1"#, &["node", "a;bc", "", "-x=1"]),
        ("env node a", &["node", "a"]),
        ("sh -c 'node a'", &["node", "a"]),
    ] {
        programs.check("/bin/sh", &["sh", "-c", command], Some(("DIR/node", args)));
    }
}

#[test]
fn a_shell_with_more_to_do_sets_the_variable_again() {
    let programs = Programs::new();
    for command in [
        "node a && node b",
        "node $HOME",
        "node \"$HOME\"",
        "node a > b",
        "A=b node",
        "echo a",
        "cd a",
        "node a\nnode b",
        "node ~/a",
        "node *",
        "node 'a",
        "missing",
        "data",
        // Only a shell runs a text that does not say what runs it.
        "text",
        "DIR/text a",
        "./node",
        "",
    ] {
        let then = export() + command;
        programs.check(
            "/bin/sh",
            &["sh", "-c", command, "x"],
            Some(("/bin/sh", &["sh", "-c", &then, "x"])),
        );
        // Only once.
        programs.check("/bin/sh", &["sh", "-c", &then, "x"], None);
    }
    let then = export() + "node";
    programs.check(
        "/bin/zsh",
        &["zsh", "-c", "node"],
        Some(("/bin/zsh", &["zsh", "-c", &then])),
    );
    programs.check(
        "/bin/bash",
        &["bash", "-lc", "node"],
        Some(("/bin/bash", &["bash", "-lc", &then])),
    );
    let launch = programs.launch("/bin/bash", &["bash", "-c", "node"]);
    let kept = programs.kept(&launch, true, true);
    assert_eq!(
        kept,
        Some(programs.launch("/bin/bash", &["bash", "-c", &then]))
    );
    // Without a command it reads what it gets.
    for args in [
        &["sh"][..],
        &["sh", "-s", "a"],
        &["sh", "-c"],
        &["sh", "a"],
        &["sh", "-o", "x"],
    ] {
        programs.check("/bin/sh", args, None);
    }
}

#[test]
fn a_shell_script_sets_the_variable_first() {
    let programs = Programs::new();
    let then = export() + ". \"$0\"";
    programs.check(
        "DIR/script",
        &["script", "a"],
        Some((
            "/bin/sh",
            &["/bin/sh", "-e", "-c", &then, "DIR/script", "a"],
        )),
    );
    programs.check(
        "/bin/sh",
        &["sh", "./a", "b"],
        Some(("/bin/sh", &["sh", "-c", &then, "./a", "b"])),
    );
}

/// A relative path is followed only from the folder that it is meant for.
#[test]
fn a_relative_path_needs_the_same_folder() {
    let programs = Programs::new();
    let around = |same_folder| Around {
        libraries: LIBRARY.as_ref(),
        path: Some(OsStr::new("src:/bin")),
        shell_file: false,
        same_folder,
    };
    assert_eq!(handoff::find("sh".as_ref(), &around(false)), None);
    assert_eq!(
        handoff::find("sh".as_ref(), &around(true)),
        Some("/bin/sh".into())
    );
    assert_eq!(handoff::find("./Cargo.toml".as_ref(), &around(true)), None);
    drop(programs);
}

/// A shell finds what it would without the change: the arguments, its own
/// name and the exit status.
#[test]
fn a_changed_shell_does_the_same() {
    let programs = Programs::new();
    let script = programs.dir.path().join("says");
    std::fs::write(&script, "#!/bin/sh\necho \"$0|$#|$1|$2\"\nexit 3\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    for launch in [
        programs.launch("DIR/says", &["says", "a b", "'c"]),
        programs.launch(
            "/bin/sh",
            &["sh", "-c", "echo \"$0|$#|$1|$2\"; exit 3", "x", "a b", "'c"],
        ),
    ] {
        let run = |launch: &Launch| {
            let mut command = std::process::Command::new(&launch.program);
            std::os::unix::process::CommandExt::arg0(&mut command, &launch.args[0]);
            let output = command.args(&launch.args[1..]).output().unwrap();
            (
                String::from_utf8(output.stdout).unwrap(),
                output.status.code(),
            )
        };
        let kept = programs.kept(&launch, false, false).unwrap();
        let said = run(&kept);
        assert!(said.0.contains("|2|a b|'c"), "{said:?}");
        assert_eq!(said, run(&launch));
    }
}

fn a_program(path: &Path, text: &str) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A name leads to the program that it led to before.
#[test]
fn a_relay_stands_for_the_first_program_of_its_name() {
    let dir = crate::testutil::real_tempdir().unwrap();
    let place = |name: &str| dir.path().join(name);
    for folder in ["a", "b", "c"] {
        std::fs::create_dir(place(folder)).unwrap();
    }
    for name in [
        "a/one", "b/one", "b/two", "b/sh", "b/other", "c/other", "c/x",
    ] {
        a_program(&place(name), "");
    }
    std::fs::write(place("a/two"), "no program").unwrap();
    let on = |path: &str| {
        let path = path.replace("DIR", dir.path().to_str().unwrap());
        let loads = |program: &Path| !program.ends_with("b/other");
        let mut found = programs_on(path.as_ref(), loads);
        found.retain(|(name, _)| name != "python3");
        found.sort();
        found
    };
    let named = |name: &str, program: &str| (OsString::from(name), place(program));
    assert_eq!(
        on("DIR/a:/bin:/nowhere:DIR/b:DIR/c"),
        [
            named("one", "a/one"),
            named("two", "b/two"),
            named("x", "c/x")
        ]
    );
    // What comes after a relative folder may be found in that one first.
    assert_eq!(on("DIR/a::DIR/b"), [named("one", "a/one")]);
    assert_eq!(on("DIR/c:b:DIR/b").len(), 2);
}

/// As in a shell with several commands, where `env` has lost the library and
/// looks for the program of a script.
#[test]
fn a_relay_hands_the_library_on() {
    let dir = crate::testutil::real_tempdir().unwrap();
    let place = |name: &str| dir.path().join(name);
    for folder in ["real", "it's"] {
        std::fs::create_dir(place(folder)).unwrap();
    }
    let program = place("real/says");
    a_program(
        &program,
        &format!("#!/bin/sh\necho \"${VARIABLE}|$0|$#|$1|$2\"\nexit 3\n"),
    );
    let path = format!("{}:/usr/bin:/bin", place("real").display());
    let mut programs = programs_on(path.as_ref(), |program| program.ends_with("says"));
    // As on a disk that ignores case, with another program of that name.
    programs.push(("says".into(), "/nowhere".into()));
    // The system would try to load it.
    let library = place("it's").join(FILE);
    let search = write_relays(&library, path.as_ref(), &programs).unwrap();
    let search = search.unwrap();
    let output = std::process::Command::new("/usr/bin/env")
        .args(["says", "a b", "'c"])
        .env("PATH", &search)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    #[cfg(target_os = "linux")]
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{}|{}|2|a b|'c\n", library.display(), program.display())
    );

    // The library goes to the program at once.
    let around = Around {
        libraries: library.as_os_str(),
        path: Some(&search),
        shell_file: false,
        same_folder: false,
    };
    assert_eq!(
        handoff::find("says".as_ref(), &around),
        Some(program.clone())
    );
    let launch = Launch {
        program: place("it's/bin/says"),
        args: vec!["says".into(), "a".into()],
    };
    let kept = keep_library(&launch, &around).unwrap();
    // This one is itself a script for the shell.
    assert_eq!(kept.program, Path::new("/bin/sh"));
    assert!(kept.args.contains(&program.into()), "{kept:?}");

    assert_eq!(write_relays(&library, path.as_ref(), &[]).unwrap(), None);
}

const ARM64: u32 = 0x0100_000c;
const X86_64: u32 = 0x0100_0007;

/// A program of one kind, with a signature if `flags` are given.
fn program(kind: u32, signed: Option<(u32, &[&str])>) -> Vec<u8> {
    let mut out = Vec::new();
    let commands = signed.map_or(0, |_| 16_u32);
    for field in [
        0xfeed_facf,
        kind,
        0,
        2,
        commands / 16 + 1,
        commands + 24,
        0,
        0,
    ] {
        out.extend(u32::to_le_bytes(field));
    }
    // Some other command comes first.
    for field in [0x1b, 24, 0, 0, 0, 0] {
        out.extend(u32::to_le_bytes(field));
    }
    if let Some((flags, entitlements)) = signed {
        for field in [0x1d, 16, out.len() as u32 + 16, 0] {
            out.extend(u32::to_le_bytes(field));
        }
        let keys = entitlements.iter();
        let keys = keys.map(|key| format!("<key>com.apple.security.{key}</key>\n\t<true/>"));
        let text = keys.collect::<String>() + "<key>com.apple.security.cs.other</key><true/>";
        for field in [
            0xfade_0cc0,
            0,
            2,
            0,
            28,
            5,
            44,
            0xfade_0c02,
            16,
            0,
            flags,
            0xfade_7171,
        ] {
            out.extend(u32::to_be_bytes(field));
        }
        out.extend(u32::to_be_bytes(8 + text.len() as u32));
        out.extend(text.as_bytes());
    }
    out
}

/// A program for several kinds of processors.
fn several(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::from(0xcafe_babe_u32.to_be_bytes());
    out.extend(u32::to_be_bytes(parts.len() as u32));
    let mut at = 8 + 20 * parts.len() as u32;
    for part in parts {
        let size = part.len() as u32;
        for field in [0, 0, at, size, 0] {
            out.extend(u32::to_be_bytes(field));
        }
        at += size;
    }
    out.extend(parts.concat());
    out
}

#[test]
fn only_a_program_that_can_load_the_library_is_given_it() {
    const ALLOW: &str = "cs.allow-dyld-environment-variables";
    const ANY_SIGNER: &str = "cs.disable-library-validation";
    const HARDENED: u32 = 0x1_0000;
    let fit = |image: Vec<u8>| fit_of(&mut std::io::Cursor::new(image), ARM64);
    for (signed, expected) in [
        (None, Fit::Loads),
        (Some((0x2, &[][..])), Fit::Loads),
        (Some((HARDENED, &[])), Fit::Ignores),
        (Some((HARDENED, &[ANY_SIGNER])), Fit::Ignores),
        (Some((HARDENED, &[ALLOW])), Fit::Dies),
        (Some((HARDENED, &[ALLOW, ANY_SIGNER])), Fit::Loads),
        (Some((0x2000, &[])), Fit::Dies),
    ] {
        let image = program(ARM64, signed);
        assert_eq!(fit(image.clone()), Some(expected), "{signed:?}");
        let both = several(&[program(X86_64, None), image]);
        assert_eq!(fit(both), Some(expected), "{signed:?}");
    }
    // One that signs pointers (arm64e) ends, whatever its signature allows, and
    // is the part that the system starts.
    for (signed, expected) in [
        (None, Fit::Dies),
        (Some((0, &[][..])), Fit::Dies),
        (Some((0, &[ANY_SIGNER])), Fit::Dies),
        (Some((HARDENED, &[ALLOW, ANY_SIGNER])), Fit::Dies),
        (Some((HARDENED, &[ANY_SIGNER])), Fit::Ignores),
    ] {
        let mut image = program(ARM64, signed);
        image[8..12].copy_from_slice(&0x8000_0002_u32.to_le_bytes());
        assert_eq!(fit(image.clone()), Some(expected), "{signed:?}");
        let plain = program(ARM64, None);
        for both in [[image.clone(), plain.clone()], [plain, image]] {
            assert_eq!(fit(several(&both)), Some(expected), "{signed:?}");
        }
    }
    assert_eq!(fit(program(X86_64, None)), Some(Fit::Dies));
    assert_eq!(fit(several(&[program(X86_64, None)])), Some(Fit::Dies));
    for other in [
        &b""[..],
        b"#!/bin/sh\n",
        b"\x7fELF, and more",
        b"\xca\xfe\xba\xbe\0\0\0\x41",
    ] {
        assert_eq!(fit(other.to_vec()), None);
    }
    let image = program(ARM64, Some((HARDENED, &[ALLOW])));
    for length in 0..image.len() {
        fit(image[..length].to_vec());
    }
}

/// The library itself in a program that starts others, in each way there is:
/// `bash` would say that it was there.
#[cfg(target_os = "linux")]
#[test]
fn a_program_that_starts_others_hands_the_library_on() {
    let dir = crate::testutil::real_tempdir().unwrap();
    let library = build_for_tests(dir.path());
    let source = dir.path().join("says.rs");
    let text = r#"fn main() {
        let there = |name| std::env::var_os(name).is_some();
        let args: Vec<_> = std::env::args().collect();
        println!("{args:?} bash:{} library:{}", there("SHLVL"), there("LD_PRELOAD"));
    }"#;
    std::fs::write(&source, text).unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let built = std::process::Command::new(rustc)
        .args(["--edition=2024", "-o"])
        .args([&dir.path().join("says"), &source])
        .status();
    assert!(built.unwrap().success());
    let script = r#"
import os, subprocess, sys
env = dict(os.environ)
def forked(start):
    pid = os.fork()
    if pid == 0:
        start()
    os.waitpid(pid, 0)
for command in sys.argv[1:]:
    args = ["bash", "-c", command]
    subprocess.run(args, executable="/bin/bash", env=env)
    subprocess.run(args, executable="/bin/bash", env=env, close_fds=False)
    subprocess.run(args, executable="/bin/bash", env=env, cwd="/")
    os.waitpid(os.posix_spawnp("bash", args, env), 0)
    forked(lambda: os.execv("/bin/bash", args))
    forked(lambda: os.execvp("bash", args))
    forked(lambda: os.execvpe("bash", args, env))
subprocess.run(["says", "last"], env={"PATH": env["PATH"]})
"#;
    let path = format!("{}:/usr/bin:/bin", dir.path().display());
    let run = |library: Option<&Path>| {
        let mut program = std::process::Command::new("python3");
        program
            .args(["-I", "-c", script, "says 'a b'", "says c; :"])
            .env_clear()
            .env("PATH", &path);
        if let Some(library) = library {
            program.env("LD_PRELOAD", library);
        }
        let output = program.output().ok()?;
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{errors}");
        Some(String::from_utf8(output.stdout).unwrap())
    };
    let Some(without) = run(None) else {
        return crate::testutil::skip_unless_required("python3 is needed");
    };
    let said = |with: bool| {
        let first = format!("[\"says\", \"a b\"] bash:{} library:{with}\n", !with);
        let second = format!("[\"says\", \"c\"] bash:true library:{with}\n");
        let last = "[\"says\", \"last\"] bash:false library:false\n";
        first.repeat(7) + &second.repeat(7) + last
    };
    assert_eq!(without, said(false));
    assert_eq!(run(Some(&library)).unwrap(), said(true));
}

/// What is said of a program holds for this system: one that is given the
/// library runs, and has it where that is said.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn the_system_starts_what_is_given_the_library() {
    const PROGRAM: &str = r#"
#include <mach-o/dyld.h>
#include <string.h>
int main(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++)
        if (strstr(_dyld_get_image_name(i), "libmcp-writ-dialer")) return 7;
    return 0;
}"#;
    let dir = crate::testutil::real_tempdir().unwrap();
    let place = |name: &str| dir.path().join(name);
    std::fs::write(place("program.c"), PROGRAM).unwrap();
    let library = Library::write(None).unwrap().unwrap();
    let done = |command: &mut std::process::Command| {
        let output = command.output().unwrap();
        assert!(output.status.success(), "{command:?}: {output:?}");
    };
    const ALLOW: &str = "allow-dyld-environment-variables";
    const ANY_SIGNER: &str = "disable-library-validation";
    for (name, kinds, options, entitlements, expected) in [
        ("plain", &["arm64"][..], "", &[][..], Fit::Loads),
        ("hardened", &["arm64"], "runtime", &[], Fit::Ignores),
        (
            "open",
            &["arm64"],
            "runtime",
            &[ALLOW, ANY_SIGNER],
            Fit::Loads,
        ),
        ("arm64e", &["arm64e"], "", &[ANY_SIGNER], Fit::Dies),
        ("both", &["arm64", "arm64e"], "", &[ANY_SIGNER], Fit::Dies),
    ] {
        let program = place(name);
        let mut compiler = std::process::Command::new("/usr/bin/cc");
        compiler.args(kinds.iter().flat_map(|kind| ["-arch", kind]));
        done(compiler.arg("-o").args([&program, &place("program.c")]));
        let keys = entitlements.iter();
        let keys = keys.map(|key| format!("<key>com.apple.security.cs.{key}</key><true/>"));
        let keys = keys.collect::<String>();
        let text = format!("<plist version=\"1.0\"><dict>{keys}</dict></plist>");
        std::fs::write(place("entitlements"), text).unwrap();
        let mut signer = std::process::Command::new("/usr/bin/codesign");
        signer.args(["-f", "-s", "-", "--entitlements"]);
        signer.arg(place("entitlements"));
        if !options.is_empty() {
            signer.args(["-o", options]);
        }
        done(signer.arg(&program));

        assert_eq!(handoff::fit_of_program(&program), expected, "{name}");
        let mut command = std::process::Command::new(&program);
        if expected == Fit::Dies {
            // Older systems start no program of this kind at all.
            continue;
        }
        let status = command.env(VARIABLE, library.path()).status().unwrap();
        let there = if expected == Fit::Loads { 7 } else { 0 };
        assert_eq!(status.code(), Some(there), "{name}: {status}");
    }
}

/// What lies here says nothing of the program of that name in the folder where
/// the child is started. Python cannot ask for that, so its C library is.
#[cfg(target_os = "linux")]
#[test]
fn a_program_in_another_folder_is_started_as_it_is() {
    let dir = crate::testutil::real_tempdir().unwrap();
    let library = build_for_tests(dir.path());
    let place = |name: &str| dir.path().join(name);
    std::fs::create_dir(place("there")).unwrap();
    a_program(&place("task"), "#!/bin/sh\necho here\n");
    a_program(
        &place("there/task"),
        "#!/usr/bin/env python3\nprint('there', end='')\n",
    );
    let script = r#"
import ctypes, os
c = ctypes.CDLL(None)
actions = ctypes.create_string_buffer(1024)
assert c.posix_spawn_file_actions_init(actions) == 0
assert c.posix_spawn_file_actions_addchdir_np(actions, b"there") == 0
strings = lambda of: (ctypes.c_char_p * (len(of) + 1))(*of, None)
env = strings([b"=".join(pair) for pair in os.environb.items()])
pid = ctypes.c_int()
assert c.posix_spawn(ctypes.byref(pid), b"./task", actions, None, strings([b"task"]), env) == 0
assert os.waitpid(pid.value, 0)[1] == 0
"#;
    let output = std::process::Command::new("python3")
        .args(["-I", "-c", script])
        .current_dir(dir.path())
        .env("LD_PRELOAD", &library)
        .output();
    let Ok(output) = output else {
        return crate::testutil::skip_unless_required("python3 is needed");
    };
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, b"there");
}
