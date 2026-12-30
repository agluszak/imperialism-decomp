//! TTacticalBattle uses the same movement budget, path search and opportunity
//! fire sequence on both grids. Each battle supplies its own legal steps.

use crate::{BattleSide, HexDirection, HexDirectionTable, RetailCrtRng, TacticalHex};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub(crate) struct MoveMap<const WIDTH: i32, const N: usize> {
    #[serde(with = "fixed_grid")]
    costs: [i16; N],
}

impl<const WIDTH: i32, const N: usize> Default for MoveMap<WIDTH, N> {
    fn default() -> Self {
        Self { costs: [-1; N] }
    }
}

impl<const WIDTH: i32, const N: usize> MoveMap<WIDTH, N> {
    pub fn neighbors(tile: i32) -> HexDirectionTable<i32> {
        HexDirectionTable::from_array(crate::map_geometry::battle_neighbors(tile, WIDTH, N))
    }

    pub fn cost(&self, tile: i32) -> i16 {
        self.costs.get(tile as usize).copied().unwrap_or(-1)
    }

    pub fn calculate(
        start: i32,
        points: i32,
        step: impl Fn(i32, HexDirection, &HexDirectionTable<i32>) -> Option<i16>,
    ) -> Self {
        let mut map = Self::default();
        if !(0..N as i32).contains(&start) {
            return map;
        }
        map.costs[start as usize] = 0;
        // Retail rescans in tile order, including costs above the current band.
        for band in (0..=points).step_by(10) {
            for tile in 0..N as i32 {
                let cost = map.cost(tile);
                if i32::from(cost) < band {
                    continue;
                }
                let neighbors = Self::neighbors(tile);
                for (direction, &next) in &neighbors {
                    if next < 0 {
                        continue;
                    }
                    if let Some(distance) = step(tile, direction, &neighbors) {
                        let total = cost + distance;
                        let old = &mut map.costs[next as usize];
                        if i32::from(total) <= points && (*old == -1 || total < *old) {
                            *old = total;
                        }
                    }
                }
            }
        }
        map
    }

    pub fn can_step(&self, tile: i32, points: i32) -> bool {
        tile >= 0
            && Self::neighbors(tile)
                .values()
                .any(|&neighbor| (0..=points).contains(&i32::from(self.cost(neighbor))))
    }

    pub fn path(&self, from: i32, to: i32, threat: &[i8], rng: &mut RetailCrtRng) -> Option<Path> {
        let mut tiles = [0; 12];
        let steps = self.seek(to, from, threat, rng, &mut tiles)?;
        Some(Path { tiles, steps })
    }

    fn seek(
        &self,
        tile: i32,
        origin: i32,
        threat: &[i8],
        rng: &mut RetailCrtRng,
        path: &mut [i32],
    ) -> Option<usize> {
        let (current, rest) = path.split_first_mut()?;
        *current = tile;
        if tile == origin {
            return Some(0);
        }

        let mut candidates = [0; 6];
        let mut count = 0;
        for &neighbor in Self::neighbors(tile).values() {
            if (0..self.cost(tile)).contains(&self.cost(neighbor)) {
                candidates[count] = neighbor;
                count += 1;
            }
        }
        let candidates = &mut candidates[..count];
        let rank = |tile| {
            (
                self.cost(tile),
                threat.get(tile as usize).is_some_and(|&v| v != 0),
            )
        };
        // SeekPath restarts at slot one even when comparing a tile to itself.
        // Tied comparisons each consume a draw, including those self-comparisons.
        for outer in 0..count.saturating_sub(1) {
            for inner in 1..count {
                let next = rank(candidates[inner]);
                let current = rank(candidates[outer]);
                if next < current || (next == current && rng.next_rand() & 1 != 0) {
                    candidates.swap(outer, inner);
                }
            }
        }
        candidates
            .iter()
            .find_map(|&candidate| self.seek(candidate, origin, threat, rng, rest))
            .map(|steps| steps + 1)
    }
}

/// SeekPath works backwards. Only charge the unit for the tile it actually
/// reaches, even when opportunity fire removes the unit from the board.
pub(crate) struct Path {
    tiles: [i32; 12],
    steps: usize,
}

impl Path {
    pub fn follow(self, mut move_and_check_fire: impl FnMut(i32, i32) -> bool) -> i32 {
        let mut from = self.tiles[self.steps];
        for &to in self.tiles[..self.steps].iter().rev() {
            if move_and_check_fire(from, to) {
                return to;
            }
            from = to;
        }
        from
    }
}

impl BattleSide {
    pub(crate) fn at_exit(self, tile: i32, columns: i32) -> bool {
        // Both exit checks use the 29-column grid, even for naval movement.
        let column = tile % TacticalHex::COLUMNS;
        match self {
            Self::Attacker => column == 0,
            Self::Defender => column >= columns - 1,
        }
    }
}

pub(crate) mod fixed_grid {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    pub fn serialize<T: Serialize, S: Serializer, const N: usize>(
        tiles: &[T; N],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        tiles.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<[T; N], D::Error> {
        Vec::<T>::deserialize(deserializer)?
            .try_into()
            .map_err(|_: Vec<T>| D::Error::custom("battle grid is not retail-sized"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threat_breaks_a_tie_before_random_draws_and_fire_can_stop_the_first_step() {
        let map = MoveMap::<6, 30>::calculate(7, 20, |_, _, _| Some(10));
        let mut rng = RetailCrtRng::from_state(1);
        let mut threat = [0; 30];
        threat[13] = 1;
        let path = map.path(7, 19, &threat, &mut rng).unwrap();
        assert_eq!(path.follow(|_, _| true), 14);
        assert_eq!(rng.state(), 1);

        let path = map.path(7, 19, &[], &mut rng).unwrap();
        let mut steps = Vec::new();
        assert_eq!(
            path.follow(|from, to| {
                steps.push((from, to));
                false
            }),
            19
        );
        assert_eq!(steps, [(7, 13), (13, 19)]);
        assert_eq!(rng.state(), 2_745_024);
    }
}
