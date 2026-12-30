//! TTown::ReadFrom and WriteTo copy a 16-byte char array, not an MFC string.
//! The English Windows edition uses a single byte for each Western character.

pub const TOWN_NAME_LENGTH: usize = 16;

// Windows-1252 differs from Latin-1 only in this range. Keep unassigned
// bytes reversible when importing a town, but reject controls in the editor.
const HIGH: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

fn byte_for(ch: char) -> Option<u8> {
    match ch {
        '\0'..='\u{7f}' | '\u{a0}'..='ÿ' => Some(ch as u8),
        _ => HIGH
            .iter()
            .position(|&value| value == ch)
            .map(|i| 0x80 + i as u8),
    }
}

pub fn is_town_name_character(ch: char) -> bool {
    !ch.is_control() && byte_for(ch).is_some()
}

pub fn normalize_town_name(name: &str) -> String {
    name.chars()
        .filter(|&ch| is_town_name_character(ch))
        .take(TOWN_NAME_LENGTH)
        .collect()
}

pub(super) fn encode(name: &str) -> [u8; TOWN_NAME_LENGTH] {
    let mut bytes = [0; TOWN_NAME_LENGTH];
    for (out, ch) in bytes.iter_mut().zip(name.chars()) {
        *out = byte_for(ch).unwrap_or(b'?');
    }
    bytes
}

pub(super) fn decode(bytes: [u8; TOWN_NAME_LENGTH]) -> String {
    bytes
        .into_iter()
        .take_while(|&b| b != 0)
        .map(|b| match b {
            0x80..=0x9f => HIGH[usize::from(b - 0x80)],
            _ => char::from(b),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_accepts_only_printable_characters_that_fit_the_town_record() {
        let input = "L’Haÿ-\n\0🚀les-Roses sur Seine";
        let normalized = normalize_town_name(input);
        assert_eq!(normalized, "L’Haÿ-les-Roses ");
        assert_eq!(decode(encode(&normalized)), normalized);
        assert_eq!(&encode("Œdé")[..4], &[0x8c, b'd', 0xe9, 0]);
        for byte in 1..=255 {
            assert_eq!(
                encode(&decode([byte; TOWN_NAME_LENGTH])),
                [byte; TOWN_NAME_LENGTH]
            );
        }
    }
}
