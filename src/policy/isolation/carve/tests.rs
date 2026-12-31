use super::*;
use crate::fspriv::ScratchDir;

fn deny(pattern: &str) -> DenyPattern {
    DenyPattern::new(pattern, pattern, TargetOs::Linux).unwrap()
}

#[test]
fn patterns_match_components() {
    for (pattern, path, expected) in [
        ("/srv/secret", "/srv/secret", true),
        ("/srv/secret", "/srv/secret/a/b", true),
        ("/srv/secret", "/srv/secrets", false),
        ("/srv/secret", "/srv", false),
        ("/srv/secret/**", "/srv/secret", true),
        ("/srv/secret/*", "/srv/secret", false),
        ("/srv/secret/*", "/srv/secret/a/b", true),
        ("/**/.env", "/.env", true),
        ("/**/.env", "/a/b/.env", true),
        ("/**/.env", "/a/b/.env/c", true),
        ("/**/.env", "/a/b/x.env", false),
        ("/**/secrets/*", "/a/secrets", false),
        ("/**/secrets/*", "/a/secrets/secrets/k", true),
        ("/a/*/c", "/a/b/c", true),
        ("/a/*/c", "/a/c", false),
        ("/**/**/k", "/k", true),
        ("/**", "/", true),
        ("/**/*.pem", "/a/b/k.pem", true),
        ("/**/*.pem", "/a/x.pem/inside", true),
        ("/**/*.pem", "/a/k.pem.txt", false),
        ("/srv/*.pem", "/srv/sub/k.pem", false),
        ("/srv/id_*/key?", "/srv/id_a/key1", true),
        ("/srv/id_*/key?", "/srv/id_a/key", false),
    ] {
        assert_eq!(deny(pattern).covers(path), expected, "{pattern} on {path}");
    }
    let mac = DenyPattern::new("/A/.Env", "/A/.Env", TargetOs::MacOs).unwrap();
    assert!(mac.covers("/a/.ENV"));
    assert!(!deny("/A/.Env").covers("/a/.env"));
    let mac = DenyPattern::new("/**/*.pem", "/**/*.pem", TargetOs::MacOs).unwrap();
    assert!(mac.covers("/a/K.PEM"));
    // A name that exists is no pattern.
    let literal = DenyPattern::literal("/a/k*", TargetOs::Linux).unwrap();
    assert!(literal.covers("/a/k*") && !literal.covers("/a/key"));
    assert_eq!(literal.shape(), DenyShape::Literal);
}

#[test]
fn shapes_say_which_denies_hold_later() {
    for (pattern, expected) in [
        ("/srv/secret", DenyShape::Literal),
        ("/srv/secret/**", DenyShape::Literal),
        ("/srv/*", DenyShape::LastName),
        ("/**/.env", DenyShape::LastName),
        ("/srv/**/.env", DenyShape::LastName),
        ("/**/secrets/**", DenyShape::LastName),
        ("/**/secrets/*", DenyShape::MiddleName),
        ("/srv/*/key", DenyShape::MiddleName),
        ("/srv/*.pem", DenyShape::LastName),
        ("/**/*.pem", DenyShape::LastName),
        ("/srv/id_*/key", DenyShape::MiddleName),
        ("/**/id_*/*", DenyShape::MiddleName),
    ] {
        assert_eq!(deny(pattern).shape(), expected, "{pattern}");
    }
}

use pattern::DenyShape;

#[test]
fn overlong_patterns_are_refused() {
    let long = "/a".repeat(80);
    assert!(DenyPattern::new(&long, &long, TargetOs::Linux).is_err());
}

struct Tree {
    dir: ScratchDir,
}

impl Tree {
    fn new(files: &[&str]) -> Self {
        let tree = Self {
            dir: ScratchDir::create("carve").unwrap(),
        };
        for file in files {
            tree.write(file);
        }
        tree
    }

    fn root(&self) -> PathBuf {
        std::fs::canonicalize(self.dir.path()).unwrap()
    }

    fn at(&self, path: &str) -> PathBuf {
        if path.is_empty() {
            return self.root();
        }
        self.root().join(path)
    }

    fn write(&self, path: &str) {
        let path = self.at(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "x").unwrap();
    }

    fn deny(&self, pattern: &str) -> DenyPattern {
        let spelling = format!("{}/{pattern}", self.root().display());
        DenyPattern::resolve(&spelling).unwrap()
    }

    fn scan(&self, denies: &[&str]) -> Result<Scan, ScanError> {
        self.scan_from(&[""], denies)
    }

    fn scan_from(&self, grants: &[&str], denies: &[&str]) -> Result<Scan, ScanError> {
        let grants: Vec<PathBuf> = grants.iter().map(|g| self.at(g)).collect();
        let denies = denies.iter().map(|d| self.deny(d)).collect();
        scan(&grants, denies, ScanLimits::default())
    }

    /// `L`ist, `T`ree and `F`ile pieces, relative to the root.
    fn pieces(&self, scan: &Scan, grant: &str) -> Vec<String> {
        let Coverage::Pieces(pieces) = scan.coverage(&self.at(grant)) else {
            return Vec::new();
        };
        let root = self.root();
        let mut out: Vec<String> = pieces
            .iter()
            .map(|piece| {
                let kind = match piece.kind {
                    PieceKind::List => "L",
                    PieceKind::Tree => "T",
                    PieceKind::File => "F",
                };
                let path = piece.path.strip_prefix(&root).unwrap();
                format!("{kind} {}", crate::pathutil::to_match_string(path))
                    .trim_end()
                    .to_string()
            })
            .collect();
        out.sort();
        out
    }
}

#[test]
fn only_the_way_to_a_denied_place_is_split() {
    let tree = Tree::new(&["app/.env", "app/main.js", "app/lib/x", "docs/a", "top"]);
    for denies in [vec!["app/.env"], vec!["**/.env"]] {
        let scan = tree.scan(&denies).unwrap();
        assert_eq!(
            tree.pieces(&scan, ""),
            [
                "F app/main.js",
                "F top",
                "L",
                "L app",
                "T app/lib",
                "T docs"
            ],
            "{denies:?}"
        );
        assert_eq!(scan.denied.len(), 1);
        assert_eq!(scan.split_folders().len(), 2);
    }
}

#[test]
fn a_missing_literal_deny_splits_its_nearest_folder() {
    let tree = Tree::new(&["app/a", "b"]);
    let scan = tree.scan(&["app/later/secret"]).unwrap();
    assert_eq!(tree.pieces(&scan, ""), ["F app/a", "F b", "L", "L app"]);
    // A wildcard deny that matches nothing yet leaves the grant whole.
    let scan = tree.scan(&["**/.env"]).unwrap();
    assert!(matches!(scan.coverage(&tree.root()), Coverage::Whole));
}

#[test]
fn an_emptied_folder_grants_nothing_that_comes_later() {
    let tree = Tree::new(&["keep"]);
    std::fs::create_dir(tree.at("drop")).unwrap();
    let scan = tree.scan(&["drop/*"]).unwrap();
    assert_eq!(tree.pieces(&scan, ""), ["F keep", "L", "L drop"]);
}

#[test]
fn nested_grants_share_one_scan() {
    let tree = Tree::new(&["a/b/.env", "a/b/c", "a/d/e", "z"]);
    let scan = tree.scan_from(&["", "a/b", "a/d"], &["**/.env"]).unwrap();
    assert_eq!(tree.pieces(&scan, "a/b"), ["F a/b/c", "L a/b"]);
    assert!(matches!(scan.coverage(&tree.at("a/d")), Coverage::Whole));
    assert!(matches!(
        scan.coverage(&tree.at("a/b/.env")),
        Coverage::Nothing
    ));
    assert_eq!(scan.entries, 7);
}

#[test]
fn the_entry_limit_names_the_busiest_folder() {
    let tree = Tree::new(&["many/1", "many/2", "many/3", "many/4", "few/1"]);
    let limits = ScanLimits {
        entries: 6,
        ..ScanLimits::default()
    };
    let err = scan(&[tree.root()], vec![tree.deny("**/.env")], limits).unwrap_err();
    assert!(matches!(err, ScanError::TooMany { limit: 6, .. }));
    assert!(err.to_string().contains("many"), "{err}");
    let limits = ScanLimits {
        time: Duration::ZERO,
        ..ScanLimits::default()
    };
    // The clock is read every 256 entries.
    for i in 0..300 {
        tree.write(&format!("many/n{i}"));
    }
    let err = scan(&[tree.root()], vec![tree.deny("**/.env")], limits).unwrap_err();
    assert!(matches!(err, ScanError::TooSlow { .. }), "{err}");
}

#[test]
fn hard_links_out_of_a_denied_place_are_refused() {
    let tree = Tree::new(&["app/a", "secret/deep/key", "outside/x"]);
    std::fs::hard_link(tree.at("secret/deep/key"), tree.at("outside/alias")).unwrap();
    let grants = &["app"];
    // The alias lies where nothing is allowed.
    assert!(tree.scan_from(grants, &["secret"]).is_ok());
    std::fs::hard_link(tree.at("secret/deep/key"), tree.at("app/alias")).unwrap();
    // The deny reaches no allowed range, and still counts.
    let err = tree.scan_from(grants, &["secret"]).unwrap_err();
    let ScanError::HardLink { denied, alias } = &err else {
        panic!("{err}");
    };
    assert_eq!(denied, &tree.at("secret/deep/key"));
    assert_eq!(alias, &tree.at("app/alias"));
    // Denying the other name as well settles it.
    assert!(tree.scan_from(grants, &["secret", "app/alias"]).is_ok());
}

#[test]
fn a_part_of_a_name_selects_the_entries() {
    let tree = Tree::new(&["a/k.pem", "a/ok", "b/x", "id_1/key", "k.pem.d/x", "top.pem"]);
    let scan = tree.scan(&["**/*.pem", "id_?/key"]).unwrap();
    assert_eq!(
        tree.pieces(&scan, ""),
        ["F a/ok", "L", "L a", "L id_1", "T b", "T k.pem.d"]
    );
    let denied: std::collections::BTreeSet<_> =
        scan.denied.iter().map(|place| place.path.clone()).collect();
    assert_eq!(
        denied,
        ["a/k.pem", "id_1/key", "top.pem"]
            .map(|p| tree.at(p))
            .into()
    );
}

/// An allowed path that a deny covers gets no grant, but is still a denied
/// place: its other names and its own permissions count.
#[test]
fn an_allowed_path_that_a_deny_covers_is_a_denied_place() {
    let tree = Tree::new(&["a/x.env", "a/keys.env/k", "b/y"]);
    let grants = &["a/x.env", "a/keys.env", "a/gone.env", "b"];
    let scan = tree.scan_from(grants, &["**/*.env"]).unwrap();
    let denied: Vec<_> = scan.denied.iter().map(|p| (&p.path, p.is_dir)).collect();
    let (file, folder) = (tree.at("a/x.env"), tree.at("a/keys.env"));
    assert_eq!(denied, [(&folder, true), (&file, false)]);
    for grant in ["a/x.env", "a/keys.env"] {
        let coverage = scan.coverage(&tree.at(grant));
        assert!(matches!(coverage, Coverage::Nothing), "{grant}");
    }
    for name in ["a/x.env", "a/keys.env/k"] {
        std::fs::hard_link(tree.at(name), tree.at("b/alias")).unwrap();
        let error = tree.scan_from(grants, &["**/*.env"]).unwrap_err();
        assert!(matches!(error, ScanError::HardLink { .. }), "{error}");
        std::fs::remove_file(tree.at("b/alias")).unwrap();
    }
}

/// The folder is found through its link, and an entry that is really called
/// `*.pem` does not turn the pattern into that one name.
#[cfg(unix)]
#[test]
fn a_part_of_a_name_is_looked_for_behind_a_link() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new(&["real/k.pem", "real/ok"]);
    symlink("real", tree.at("alias")).unwrap();
    symlink("ok", tree.at("real/*.pem")).unwrap();
    let deny = tree.deny("alias/*.pem");
    assert_eq!(deny.pattern, format!("{}/*.pem", tree.at("real").display()));
    assert!(deny.covers(tree.at("real/k.pem").to_str().unwrap()));
}

#[cfg(unix)]
#[test]
fn links_get_no_grant_and_a_denied_link_denies_its_target() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new(&["app/real", "app/other", "conf/prod"]);
    symlink("real", tree.at("app/plain")).unwrap();
    symlink("../conf/prod", tree.at("app/.env")).unwrap();
    let scan = tree.scan(&["**/.env"]).unwrap();
    assert_eq!(
        tree.pieces(&scan, ""),
        ["F app/other", "F app/real", "L", "L app", "L conf"]
    );
    assert_eq!(
        scan.link_targets,
        [(tree.at("app/.env"), tree.at("conf/prod"))]
    );
    // An emptied name does not deny the device it points at.
    std::fs::remove_file(tree.at("app/.env")).unwrap();
    symlink("/dev/null", tree.at("app/.env")).unwrap();
    let scan = tree.scan(&["**/.env"]).unwrap();
    assert!(scan.link_targets.is_empty());
}

#[cfg(unix)]
#[test]
fn closed_folders_leave_the_range() {
    use std::os::unix::fs::PermissionsExt;
    if crate::fspriv::running_as_root() {
        return;
    }
    let tree = Tree::new(&["shut/.env", "blind/.env", "open/a"]);
    let mode = |path: &str, mode| {
        std::fs::set_permissions(tree.at(path), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode("shut", 0o000);
    mode("blind", 0o100);
    let scan = tree.scan(&["**/.env"]);
    mode("shut", 0o700);
    mode("blind", 0o700);
    let scan = scan.unwrap();
    assert_eq!(tree.pieces(&scan, ""), ["L", "T open"]);
    assert_eq!(scan.excluded.len(), 2);
    // Nor does the grant count as one for what lies in them.
    let root = tree.at("");
    for (path, reached) in [("open/a", true), ("shut/a", false), ("blind", false)] {
        assert_eq!(scan.reaches(&root, &tree.at(path)), reached, "{path}");
    }
    assert!(scan.reaches(&tree.at("blind/a"), &tree.at("blind/a/b")));
    assert!(!scan.reaches(&tree.at("open"), &root));
}

#[cfg(unix)]
#[test]
fn a_second_name_in_a_folder_without_a_listing_stops_the_launch() {
    use std::os::unix::fs::PermissionsExt;
    if crate::fspriv::running_as_root() {
        return;
    }
    let tree = Tree::new(&["secret", "sub/.env", "blind/a", "open/a"]);
    let scan = |grants: &[&str], denies: &[&str]| {
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(tree.at("blind"), mode).unwrap();
        };
        mode(0o111);
        let found = tree.scan_from(grants, denies);
        mode(0o755);
        found
    };
    // Nothing denied has a second name.
    assert!(scan(&[""], &["secret"]).is_ok());

    std::fs::hard_link(tree.at("secret"), tree.at("blind/public")).unwrap();
    let err = scan(&[""], &["secret"]).unwrap_err();
    let ScanError::HiddenNames { folder, .. } = &err else {
        panic!("{err}");
    };
    assert_eq!(folder, &tree.at("blind"));
    assert!(scan(&["open"], &["secret"]).is_ok());
    assert!(scan(&[""], &["secret", "blind"]).is_ok());

    // A wildcard takes the folder out of the range, but not what another
    // allow names in it.
    std::fs::hard_link(tree.at("sub/.env"), tree.at("blind/env")).unwrap();
    assert!(scan(&[""], &["**/.env"]).is_ok());
    let err = scan(&["", "blind/env"], &["**/.env"]).unwrap_err();
    assert!(matches!(err, ScanError::HardLink { .. }), "{err}");
}

/// Prints what a scan of `CARVE_ROOT` costs. Run by hand:
/// `CARVE_ROOT=/usr CARVE_DENY='/**/.env' cargo test --release carve_cost -- --ignored --nocapture`
#[test]
#[ignore = "a measurement, not a check"]
fn carve_cost() {
    let root = PathBuf::from(std::env::var("CARVE_ROOT").unwrap());
    let denies: Vec<DenyPattern> = std::env::var("CARVE_DENY")
        .unwrap()
        .split(',')
        .map(|d| DenyPattern::resolve(d).unwrap())
        .collect();
    let limits = ScanLimits {
        entries: usize::MAX,
        time: Duration::from_secs(600),
    };
    let started = Instant::now();
    let scan = scan(std::slice::from_ref(&root), denies, limits).unwrap();
    let took = started.elapsed();
    let started = Instant::now();
    let pieces = match scan.coverage(&root) {
        Coverage::Pieces(pieces) => pieces.len(),
        _ => 1,
    };
    println!(
        "entries={} denied={} split_folders={} pieces={pieces} excluded={} foreign={} scan={took:?} expand={:?}",
        scan.entries,
        scan.denied.len(),
        scan.split_folders().len(),
        scan.excluded.len(),
        scan.foreign.len(),
        started.elapsed()
    );
}
