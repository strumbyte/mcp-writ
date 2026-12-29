//! The cleanup owner: a copy of `mcp-writ` that does what its guard left
//! undone when the guard ended without cleaning up, as after a SIGKILL.
//! macOS has no parent-death signal, so nothing else would end a server
//! that ignores the end of its input, or remove the container of a
//! `run-image` launch.
//!
//! A guard starts one on its first [`after_guard`] record and keeps the
//! write end of a pipe that the owner reads. Each record names something
//! to clean up; the end of the pipe is the end of the guard, however it
//! ended, since no other process holds the write end. The owner then acts
//! on every record, and each kind checks first that the guard did not
//! clean up after itself: its own cleanup leaves nothing to find.

use std::io::{self, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// The internal command of the cleanup owner. `main` dispatches it before
/// the command line is parsed, so it is not part of the CLI.
pub const SUBCOMMAND: &str = "cleanup-owner";

static ALLOWED: AtomicBool = AtomicBool::new(false);

static OWNER: Mutex<Option<io::PipeWriter>> = Mutex::new(None);

/// Let this process start a cleanup owner. Only `main` of `mcp-writ`
/// serves [`SUBCOMMAND`], so a test binary, or another program built on
/// this crate, records nothing.
pub fn allow() {
    ALLOWED.store(true, Ordering::Relaxed);
}

/// Have the cleanup owner act on `record`, a kind and its fields, should
/// this process end without cleaning up. No field may contain a tab or a
/// line break, and the whole record must fit in one atomic pipe write, so
/// that a guard ending mid-write leaves no part of one.
pub fn after_guard(record: &[&str]) -> io::Result<()> {
    let line = format_record(record)?;
    if !ALLOWED.load(Ordering::Relaxed) {
        return Ok(());
    }
    let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
    let writer = match &mut *owner {
        Some(writer) => writer,
        None => owner.insert(start()?),
    };
    writer.write_all(line.as_bytes())
}

fn format_record(record: &[&str]) -> io::Result<String> {
    if record.is_empty() || record.iter().any(|field| field.contains(['\t', '\n'])) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a cleanup owner record is a kind and fields without tabs or line breaks",
        ));
    }
    let mut line = record.join("\t");
    line.push('\n');
    if line.len() > libc::PIPE_BUF {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a cleanup owner record must fit in one pipe write",
        ));
    }
    Ok(line)
}

fn start() -> io::Result<io::PipeWriter> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    // The write end is close-on-exec, so the owner and every other child
    // of this process lack it, and the pipe ends with this process.
    let (reader, writer) = io::pipe()?;
    let exe = std::env::current_exe()?.canonicalize()?; // nosemgrep: rust.lang.security.current-exe.current-exe
    std::process::Command::new(exe)
        .arg(SUBCOMMAND)
        .stdin(reader)
        // It must not keep the client's streams open after the guard.
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // A signal to the group of the guard, as a terminal sends, must
        // not end it too.
        .process_group(0)
        .spawn()?;
    // It ends after this process, so nothing waits for it.
    Ok(writer)
}

/// The owner's side: the records its guard made, read until the guard
/// ended. A record the guard was still writing when it ended is left out.
pub fn records_left() -> Vec<Vec<String>> {
    let mut input = Vec::new();
    // A read error says, like the end of the pipe, that the guard is gone.
    let _ = io::stdin().lock().read_to_end(&mut input);
    parse_records(&input)
}

fn parse_records(input: &[u8]) -> Vec<Vec<String>> {
    let complete = match input.iter().rposition(|&byte| byte == b'\n') {
        Some(end) => &input[..end],
        None => &[],
    };
    complete
        .split(|&byte| byte == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .filter(|line| !line.is_empty())
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_one_line_of_tab_separated_fields() {
        assert_eq!(
            format_record(&["process", "41", "7"]).unwrap(),
            "process\t41\t7\n"
        );
        let parsed = parse_records(b"process\t41\t7\nlaunch\tdocker\tdir\n");
        assert_eq!(
            parsed,
            [vec!["process", "41", "7"], vec!["launch", "docker", "dir"]]
        );
    }

    #[test]
    fn a_field_that_would_split_its_record_is_refused() {
        for record in [&["process", "4\t1"][..], &["launch", "a\nb"], &[]] {
            let error = format_record(record).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{record:?}");
        }
        // Refused whether or not this process may start an owner.
        assert!(after_guard(&["process", "4\n1"]).is_err());
        let long = "x".repeat(libc::PIPE_BUF);
        assert!(format_record(&["launch", &long]).is_err());
    }

    #[test]
    fn a_record_cut_off_by_the_end_of_its_guard_is_left_out() {
        assert_eq!(
            parse_records(b"process\t41\t7\nlaunch\tdock"),
            [vec!["process", "41", "7"]]
        );
        assert!(parse_records(b"process\t41").is_empty());
        assert!(parse_records(b"").is_empty());
        assert_eq!(
            parse_records(b"\xff\t1\nprocess\t2\t3\n"),
            [vec!["process", "2", "3"]]
        );
    }
}
