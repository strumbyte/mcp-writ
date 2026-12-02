//! A discovery child that never answers: it drains stdin and exits once the
//! pipe closes.

fn main() {
    let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
}
