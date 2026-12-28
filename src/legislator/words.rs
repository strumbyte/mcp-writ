//! Fixed sets of words.

/// Words separated by single blanks, each optionally followed by `=value`, and
/// a hash index over them built at compile time. Only offsets are stored:
/// unlike a slice of strings, a table needs no relocations when the program
/// starts.
pub(crate) struct Words<const SLOTS: usize> {
    text: &'static str,
    /// Offset of a word plus one; 0 is an empty slot.
    index: [u16; SLOTS],
}

impl<const SLOTS: usize> Words<SLOTS> {
    /// `SLOTS` is a power of two, at least twice the number of words.
    pub(crate) const fn new(text: &'static str) -> Self {
        assert!(SLOTS.is_power_of_two() && text.len() < u16::MAX as usize);
        let bytes = text.as_bytes();
        let mut index = [0u16; SLOTS];
        let mut count = 0;
        let mut at = 0;
        while at < bytes.len() {
            let start = at;
            let mut hash = SEED;
            while at < bytes.len() && bytes[at] != b' ' && bytes[at] != b'=' {
                hash = step(hash, bytes[at]);
                at += 1;
            }
            assert!(at > start, "words are separated by single blanks");
            let mut slot = finish(hash) % SLOTS;
            while index[slot] != 0 {
                slot = (slot + 1) % SLOTS;
            }
            index[slot] = start as u16 + 1;
            count += 1;
            while at < bytes.len() && bytes[at] != b' ' {
                at += 1;
            }
            at += 1;
        }
        assert!(count * 2 <= SLOTS, "too many words for the index");
        Self { text, index }
    }

    /// The value of `word`, empty if it has none, or `None` if it is not here.
    pub(crate) fn get(&self, word: &str) -> Option<&'static str> {
        find(self.text, &self.index, word)
    }

    pub(crate) fn contains(&self, word: &str) -> bool {
        self.get(word).is_some()
    }
}

/// One function for all sizes of table.
fn find(text: &'static str, index: &[u16], word: &str) -> Option<&'static str> {
    // The length is a power of two.
    let mask = index.len() - 1;
    let mut slot = finish(word.bytes().fold(SEED, step)) & mask;
    while index[slot] != 0 {
        let entry = &text[usize::from(index[slot]) - 1..];
        if let Some(rest) = entry.strip_prefix(word)
            && matches!(rest.as_bytes().first(), None | Some(b' ' | b'='))
        {
            let rest = rest.split(' ').next().unwrap_or("");
            return Some(rest.strip_prefix('=').unwrap_or(""));
        }
        slot = (slot + 1) & mask;
    }
    None
}

/// FNV-1a. The tables are constants, so no input can make a chain longer.
const SEED: u32 = 0x811c_9dc5;

const fn step(hash: u32, byte: u8) -> u32 {
    (hash ^ byte as u32).wrapping_mul(0x0100_0193)
}

const fn finish(hash: u32) -> usize {
    (hash ^ (hash >> 15)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_found_whole_and_with_their_values() {
        static WORDS: Words<16> = Words::new("os os.path=r os.system=x x");
        assert_eq!(WORDS.get("os"), Some(""));
        assert_eq!(WORDS.get("os.path"), Some("r"));
        assert_eq!(WORDS.get("os.system"), Some("x"));
        assert_eq!(WORDS.get("x"), Some(""));
        for missing in ["", " ", "o", "os.pat", "os.path=r", "r", "os os.path"] {
            assert!(!WORDS.contains(missing), "{missing:?}");
        }
    }
}
