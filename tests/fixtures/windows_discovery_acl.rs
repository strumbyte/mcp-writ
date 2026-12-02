use std::io::Read;
use std::path::PathBuf;

fn main() {
    let allowed = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let root = allowed.parent().unwrap();
    std::io::stdin().read_exact(&mut [0]).unwrap();
    let entries: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(entries.iter().any(|name| name == "allowed.txt"));
    assert!(entries.iter().any(|name| name == ".env"));
    assert_eq!(std::fs::read(&allowed).unwrap(), b"allowed");
    let error = std::fs::read(root.join(".env")).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(5));
    println!("listed directory, read scanned file, denied later file");
}
