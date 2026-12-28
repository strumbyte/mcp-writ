use super::*;
#[test]
fn ecmascript_identifier_properties_include_id_only_codepoints() {
    assert!(is_ident_start('\u{037a}'));
    assert!(is_ident_continue_char('\u{037a}'));
    assert!(!is_ident_start('\u{200c}'));
    assert!(!is_ident_start('\u{200d}'));
    assert!(is_ident_continue_char('\u{200c}'));
    assert!(is_ident_continue_char('\u{200d}'));
}
