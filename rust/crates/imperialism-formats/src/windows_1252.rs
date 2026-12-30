// Windows-1252 differs from Latin-1 only in this range. Keep unassigned
// bytes reversible when importing retail text.
const HIGH: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

pub(crate) fn byte_for(ch: char) -> Option<u8> {
    match ch {
        '\0'..='\u{7f}' | '\u{a0}'..='ÿ' => Some(ch as u8),
        _ => HIGH
            .iter()
            .position(|&value| value == ch)
            .map(|i| 0x80 + i as u8),
    }
}

pub(crate) fn encode(text: &str) -> impl Iterator<Item = u8> + '_ {
    text.chars().map(|ch| byte_for(ch).unwrap_or(b'?'))
}

pub(crate) fn decode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0x9f => HIGH[usize::from(b - 0x80)],
            _ => char::from(b),
        })
        .collect()
}

pub(crate) fn decode_fixed(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    decode(&bytes[..len])
}
