use bevy_ecs::prelude::Resource;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

const VC5_CRT_RAND_MULTIPLIER: u32 = 214_013;
const VC5_CRT_RAND_ADDEND: u32 = 2_531_011;
const RETAIL_MAP_LCG_MULTIPLIER: u32 = 0x015a_4e35;
const RETAIL_MAP_LCG_ADDEND: u32 = 1;

/// The VC5 C runtime random stream used by setup and gameplay code.
///
/// Retail seeds this independently from the map-generation LCG. In
/// particular, the random-game setup screen chooses its initial major nation
/// with one `rand() % 7` draw from this stream.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct RetailCrtRng(u32);

impl RetailCrtRng {
    pub const fn from_state(state: u32) -> Self {
        Self(state)
    }

    pub const fn state(self) -> u32 {
        self.0
    }

    /// Advances exactly as VC5 libcmt's `rand.obj` and returns its 15-bit
    /// result.
    pub fn next_rand(&mut self) -> i32 {
        self.0 = self
            .0
            .wrapping_mul(VC5_CRT_RAND_MULTIPLIER)
            .wrapping_add(VC5_CRT_RAND_ADDEND);
        ((self.0 >> 16) & 0x7fff) as i32
    }

    /// TSortedList::QuickSort chooses a pivot excluding the last item and
    /// visits the left partition first. Both tie order and the CRT draws
    /// affect subsequent deployment, initiative and mission assignment.
    pub(crate) fn sort_by<T: Copy + Eq>(
        &mut self,
        ids: &mut [T],
        compare: impl Fn(T, T) -> Ordering + Copy,
    ) {
        if ids.len() < 2 {
            return;
        }
        let mut left = 0;
        let mut right = ids.len() - 1;
        ids.swap(0, self.next_rand() as usize % right);
        let pivot = ids[0];
        // The pivot always compares equal to itself, even when two distinct
        // units with identical initiative rolls would not compare equal.
        loop {
            while ids[right] != pivot && compare(pivot, ids[right]).is_lt() {
                right -= 1;
            }
            while ids[left] != pivot && compare(pivot, ids[left]).is_gt() {
                left += 1;
            }
            if right <= left {
                break;
            }
            ids.swap(left, right);
            left += 1;
            right -= 1;
        }
        let (before, after) = ids.split_at_mut(right + 1);
        self.sort_by(before, compare);
        self.sort_by(after, compare);
    }
}

/// The map-generation and zone-status generator used by retail. Each domain
/// owns an independent state even though both use this transition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct RetailLcg(u32);

impl RetailLcg {
    pub const fn from_state(state: u32) -> Self {
        Self(state)
    }

    pub const fn state(self) -> u32 {
        self.0
    }

    /// Advances exactly once and returns the new full 32-bit state.
    pub fn advance(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(RETAIL_MAP_LCG_MULTIPLIER)
            .wrapping_add(RETAIL_MAP_LCG_ADDEND);
        self.0
    }

    /// Extracts the retail 15-bit sample without consuming another draw.
    pub const fn current_sample_15(self) -> u32 {
        (self.0 >> 12) & 0x7fff
    }

    /// Advances exactly once, then extracts bits 12..26 of that new state.
    pub fn next_sample_15(&mut self) -> u32 {
        self.advance();
        self.current_sample_15()
    }
}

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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Resource, Serialize)]
pub struct RngState {
    pub crt_rand: RetailCrtRng,
    pub map_generation: RetailLcg,
    pub zone_status: RetailLcg,
}

impl RngState {
    /// Mirrors VC5 libcmt's `srand`: the supplied value becomes the complete
    /// thread-local CRT random state without an eager transition.
    pub fn seed_crt(&mut self, seed: u32) {
        self.crt_rand = RetailCrtRng::from_state(seed);
    }

    /// Mirrors the `rand.obj` shipped with VC5 libcmt. The object updates a
    /// 32-bit LCG state and returns bits 16..30 of the new state.
    pub fn next_crt_rand(&mut self) -> i32 {
        self.crt_rand.next_rand()
    }

    /// Consumes one draw from only the authoritative map-generation stream.
    pub fn next_map_generation_sample_15(&mut self) -> u32 {
        self.map_generation.next_sample_15()
    }

    /// Consumes one draw from only the authoritative zone-status stream.
    pub fn next_zone_status_sample_15(&mut self) -> u32 {
        self.zone_status.next_sample_15()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(crt_rand: u32) -> RngState {
        RngState {
            crt_rand: RetailCrtRng::from_state(crt_rand),
            map_generation: RetailLcg::from_state(0x1122_3344),
            zone_status: RetailLcg::from_state(0x5566_7788),
        }
    }

    #[test]
    fn list_sort_preserves_retail_tie_order_and_pivot_draws() {
        let mut rng = RetailCrtRng::from_state(1);
        let mut ids = [0_u8, 1, 2, 3, 4, 5, 6, 7, 8];
        rng.sort_by(&mut ids, |a, b| (a % 3).cmp(&(b % 3)));
        assert_eq!(ids, [0, 6, 3, 4, 7, 1, 8, 2, 5]);
        assert_eq!(rng.state(), 1_924_036_713);
    }

    #[test]
    fn reproduces_the_vc5_seed_one_sequence() {
        let mut rng = state(0);
        rng.seed_crt(1);
        let actual: Vec<i32> = (0..8).map(|_| rng.next_crt_rand()).collect();
        assert_eq!(
            actual,
            vec![41, 18_467, 6_334, 26_500, 19_169, 15_724, 11_478, 29_358]
        );
        assert_eq!(actual[0] % 7, 6, "setup nation draw is rand() % 7");
        assert_eq!(rng.crt_rand, RetailCrtRng::from_state(1_924_036_713));
        assert_eq!(rng.map_generation, RetailLcg::from_state(0x1122_3344));
        assert_eq!(rng.zone_status, RetailLcg::from_state(0x5566_7788));
    }

    #[test]
    fn retail_lcg_advances_before_extracting_bits_12_through_26() {
        let mut rng = RetailLcg::from_state(0x1122_3344);
        assert_eq!(rng.next_sample_15(), 6_581);
        assert_eq!(rng.state(), 0x419b_5515);
        assert_eq!(rng.next_sample_15(), 30_576);
        assert_eq!(rng.state(), 0xe777_035a);
    }

    #[test]
    fn map_and_zone_draws_do_not_consume_each_others_streams() {
        let mut rng = state(0xaabb_ccdd);
        let original_crt = rng.crt_rand;
        let original_zone = rng.zone_status;
        assert_eq!(rng.next_map_generation_sample_15(), 6_581);
        assert_eq!(rng.crt_rand, original_crt);
        assert_eq!(rng.zone_status, original_zone);

        assert_eq!(rng.next_zone_status_sample_15(), 18_210);
        assert_eq!(rng.crt_rand, original_crt);
        assert_eq!(rng.map_generation, RetailLcg::from_state(0x419b_5515));
    }

    #[test]
    fn scenario_tag_hash_uses_arithmetic_shift_and_signed_bytes() {
        assert_eq!(hash_retail_scenario_tag(b""), 0x6e61_6461);
        assert_eq!(hash_retail_scenario_tag(b"earth"), -869_132_543);
        assert_eq!(hash_retail_scenario_tag(b"earth\0ignored"), -869_132_543);
        assert_eq!(hash_retail_scenario_tag(&[0x80]), -591_186_269);
        assert_eq!(hash_retail_scenario_tag(&[0xff, b'A']), -1_182_381_240);
    }
}
