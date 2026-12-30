//! TTown::ReadFrom and WriteTo copy a 16-byte char array, not an MFC string.
//! The English Windows edition uses a single byte for each Western character.

pub const TOWN_NAME_LENGTH: usize = 16;

pub fn is_town_name_character(ch: char) -> bool {
    !ch.is_control() && crate::windows_1252::byte_for(ch).is_some()
}

pub fn normalize_town_name(name: &str) -> String {
    name.chars()
        .filter(|&ch| is_town_name_character(ch))
        .take(TOWN_NAME_LENGTH)
        .collect()
}

pub(super) fn encode(name: &str) -> [u8; TOWN_NAME_LENGTH] {
    let mut bytes = [0; TOWN_NAME_LENGTH];
    for (out, byte) in bytes.iter_mut().zip(crate::windows_1252::encode(name)) {
        *out = byte;
    }
    bytes
}

pub(super) fn decode(bytes: [u8; TOWN_NAME_LENGTH]) -> String {
    crate::windows_1252::decode_fixed(&bytes)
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
