use super::*;

const SYSTEM: &[&str] = &["/bin", "/usr/bin", "/usr/lib"];

fn texts(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|path| path.to_string()).collect()
}

fn closed(
    elsewhere: &str,
    own: &[&str],
    added: &[&str],
    server: &[&str],
) -> Result<Vec<String>, String> {
    let ranges = Ranges {
        own: &texts(own),
        system: SYSTEM,
        added: &texts(added),
        server: &texts(server),
    };
    let elsewhere = BTreeMap::from([("spelled".to_string(), elsewhere.to_string())]);
    match closed_places(&elsewhere, &ranges) {
        Ok(places) => Ok(places.into_iter().map(|place| place.path).collect()),
        Err(e) => Err(e.to_string()),
    }
}

#[test]
fn a_place_is_closed_only_inside_a_range_nobody_asked_for() {
    let server = ["/p/dist/index.js", "/p"];
    for (place, own, expected) in [
        ("/p/data", &[][..], true),
        // The file system of a Mac ignores the case of names.
        ("/P/Data", &[], true),
        ("/usr/lib/secret", &[], true),
        ("/data", &[], false),
        ("/p2", &[], false),
        ("/p/data", &["/p/data"], false),
        ("/p/data/b", &["/p/data"], false),
        ("/p/data", &["/p/data/b"], true),
    ] {
        let found = closed(place, own, &["/p"], &server).unwrap();
        assert_eq!(!found.is_empty(), expected, "{place} beside {own:?}");
    }
}

#[test]
fn a_place_with_the_code_of_the_server_stops_the_launch() {
    let server = ["/p/dist/index.js", "/p"];
    for place in ["/p", "/p/dist", "/p/dist/index.js", "/"] {
        let err = closed(place, &[], &["/p"], &server).unwrap_err();
        assert!(err.contains("'spelled'"), "{err}");
        assert!(err.contains("mode=\"exec\""), "{err}");
    }
    // 'runtime' gives it to every process.
    for (place, own) in [("/p/dist", "/p/dist"), ("/", "/p"), ("/p", "/p")] {
        closed(place, &[own], &["/p"], &server).unwrap();
    }
}

#[test]
fn the_folders_of_the_system_stay_open() {
    for place in ["/", "/usr", "/usr/bin", "/usr/lib"] {
        let found = closed(place, &[], &[], &["/usr/bin/python3"]).unwrap();
        assert_eq!(found, [""; 0], "{place}");
    }
    closed("/usr/bin/python3", &[], &[], &["/usr/bin/python3"]).unwrap_err();
}

#[test]
fn what_a_process_may_use_in_a_closed_place_is_allowed_again() {
    let place = |path: &str| ClosedPlace {
        spelling: path.into(),
        path: path.into(),
    };
    let allowed = [("/p/data/own", "A\n"), ("/q", "B\n"), ("/p/data2", "C\n")]
        .map(|(path, rule)| (path.to_string(), rule.to_string()));
    let rules = rules(&[place("/p/data")], &allowed).unwrap();
    let (deny, rest) = rules.split_once('\n').unwrap();
    assert!(deny.starts_with(&format!("(deny {CLOSED} (subpath \"/p/data\") (regex ")));
    assert_eq!(rest, "A\n");
}
