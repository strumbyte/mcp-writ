use super::*;
use crate::execution::TargetOs;
use crate::fspriv::ScratchDir;
use crate::policy::isolation::carve::{ScanLimits, scan};

fn deny(pattern: &str) -> DenyPattern {
    DenyPattern::new(pattern, pattern, TargetOs::MacOs).unwrap()
}

/// The rules for `denies` in a folder that holds `files`. `$` stands for
/// the folder.
fn rules(files: &[&str], denies: &[&str], writable: &[&str]) -> Vec<String> {
    let root = ScratchDir::create("sbpl-deny").unwrap();
    let path = root.path().canonicalize().unwrap();
    for name in files {
        let file = path.join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, name).unwrap();
    }
    let text = path.display().to_string();
    let denies = denies.iter().map(|d| deny(&d.replace('$', &text)));
    let scan = scan(
        std::slice::from_ref(&path),
        denies.collect(),
        ScanLimits::default(),
    )
    .unwrap();
    let writable: Vec<PathBuf> = writable
        .iter()
        .map(|w| PathBuf::from(w.replace('$', &text)))
        .collect();
    let rules = deny_rules(&scan, &writable).unwrap();
    rules.lines().map(|l| l.replace(&text, "$")).collect()
}

fn kept(name: &str) -> String {
    format!("(deny file-write-unlink (literal \"{name}\"))")
}

#[test]
fn wildcards_become_expressions_that_ignore_case() {
    for (pattern, expected) in [
        ("/**/.env", r"^/(.*/)?\.[eE][nN][vV](/.*)?$"),
        ("/srv/*/k-1", r"^/[sS][rR][vV]/[^/]+/[kK]-1(/.*)?$"),
        ("/a/**/b/**", r"^/[aA]/(.*/)?[bB](/.*)?$"),
        (r"/a+(b)[c]\d", r"^/[aA]\+\([bB]\)\[[cC]\]\\[dD](/.*)?$"),
        ("/データ/_", r"^/データ/_(/.*)?$"),
        ("/**/*.pem", r"^/(.*/)?[^/]*\.[pP][eE][mM](/.*)?$"),
        ("/a/k?", r"^/[aA]/[kK][^/][^ -~]*(/.*)?$"),
        ("/a/i*_?/b", r"^/[aA]/[iI][^/]*_[^/][^ -~]*/[bB](/.*)?$"),
    ] {
        assert_eq!(regex(&deny(pattern)), expected);
    }
}

#[test]
fn every_kind_of_access_is_closed() {
    let rules = rules(&["app/.env"], &["/**/.env", "$/secret"], &[]);
    assert_eq!(rules.len(), 2, "{rules:?}");
    for rule in &rules {
        assert!(
            rule.starts_with("(deny file-read* file-write* file-map-executable process-exec (")
        );
    }
    // A backslash is written twice in a string.
    assert!(rules[0].ends_with(r#" (regex "^/(.*/)?\\.[eE][nN][vV](/.*)?$"))"#));
    assert!(rules[1].contains(r#" (subpath "$/secret") (regex "^/"#));
}

#[test]
fn folders_a_deny_depends_on_keep_their_names() {
    let files = ["w/a/k", "w/x/secrets/one", "w/y/.env", "r/a/k"];
    let kept_by = |deny: &str, writable: &[&str]| -> Vec<String> {
        rules(&files, &[deny], writable).split_off(1)
    };
    // The start of the writable range too: its parent may be writable for
    // the user, and the temporary folder is a place to move it to.
    let all = [kept("$/w"), kept("$/w/a")];
    assert_eq!(kept_by("$/w/a/k", &["$/w"]), all);
    assert_eq!(kept_by("$/w/a/k/later", &["$/w"])[..2], all);
    assert_eq!(kept_by("$/w/a/*", &["$/w"]), all);
    assert_eq!(kept_by("$/w/a/k*", &["$/w"]), all);
    assert_eq!(kept_by("$/w/a/k", &["$/w/a"]), [kept("$/w/a")]);
    assert!(kept_by("$/r/a/k", &["$/w"]).is_empty());
    // The name alone decides, wherever the file goes.
    assert!(kept_by("/**/.env", &["$/w"]).is_empty());
    // What exists when the server starts.
    assert_eq!(
        kept_by("/**/secrets/*", &["$/w"]),
        [kept("$/w"), kept("$/w/x"), kept("$/w/x/secrets")]
    );
}
