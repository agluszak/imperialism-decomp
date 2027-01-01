/// Hashes the scenario/tuning bytes exactly as VC5 did before seeding the map
/// or zone LCG. Retail `char` is signed, and every arithmetic operation wraps
/// in the recovered 32-bit machine code.
pub fn hash_retail_scenario_tag(bytes: &[u8]) -> i32 {
    const NADA_TAG: i32 = 0x6e61_6461;

    bytes
        .iter()
        .take_while(|byte| **byte != 0)
        .fold(NADA_TAG, |seed, byte| {
            let signed_byte = i32::from(*byte as i8);
            (seed >> 16)
                .wrapping_add(seed.wrapping_mul(2))
                .wrapping_add(signed_byte)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scenario_tag_hash_uses_arithmetic_shift_and_signed_bytes() {
        assert_eq!(hash_retail_scenario_tag(b""), 0x6e61_6461);
        assert_eq!(hash_retail_scenario_tag(b"earth"), -869_132_543);
        assert_eq!(hash_retail_scenario_tag(b"earth\0ignored"), -869_132_543);
        assert_eq!(hash_retail_scenario_tag(&[0x80]), -591_186_269);
        assert_eq!(hash_retail_scenario_tag(&[0xff, b'A']), -1_182_381_240);
    }
}
