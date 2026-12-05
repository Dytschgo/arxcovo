use super::ALPHABET;

#[test]
fn base64_alphabet_has_sixty_four_symbols() {
    assert_eq!(ALPHABET.len(), 64);
}
