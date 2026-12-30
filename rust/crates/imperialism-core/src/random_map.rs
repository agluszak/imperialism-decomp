use crate::{
    GeneratedProvince, GeneratedTerrainTile, HexDirection, HexDirectionTable, NationId, ProvinceId,
    RetailLcg, TerrainKind, TileOwnerTag,
};
use serde::{Deserialize, Serialize};

pub const COARSE_MAP_WIDTH: usize = 27;
pub const COARSE_MAP_HEIGHT: usize = 15;
pub const COARSE_MAP_CELL_COUNT: usize = COARSE_MAP_WIDTH * COARSE_MAP_HEIGHT;
pub const RANDOM_MAP_CLASS_COUNT: usize = 23;
pub const EXPANDED_MAP_WIDTH: usize = 108;
pub const EXPANDED_MAP_HEIGHT: usize = 60;

const UNASSIGNED: i8 = -1;
const DISCONNECTED_OCEAN: i8 = 100;
const COLUMN_OFFSETS_EVEN: HexDirectionTable<i32> =
    HexDirectionTable::from_array([1, 1, 1, 0, -1, 0]);
const COLUMN_OFFSETS_ODD: HexDirectionTable<i32> =
    HexDirectionTable::from_array([0, 1, 0, -1, -1, -1]);
const ROW_OFFSETS: HexDirectionTable<i32> = HexDirectionTable::from_array([-1, 0, 1, 1, 0, -1]);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CoarseMapGrid {
    cells: [[i8; COARSE_MAP_WIDTH]; COARSE_MAP_HEIGHT],
}

impl CoarseMapGrid {
    pub(crate) fn cell(&self, index: i32) -> i8 {
        self.cells.as_flattened()[index as usize]
    }

    #[cfg(any(test, feature = "oracle"))]
    pub fn fnv1a_hash(&self) -> u32 {
        self.cells
            .as_flattened()
            .iter()
            .fold(0x811c_9dc5, |hash, &value| {
                (hash ^ u32::from(value as u8)).wrapping_mul(0x0100_0193)
            })
    }
}

#[cfg(feature = "oracle")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ExpandedMapSeedTile {
    #[serde(deserialize_with = "deserialize_retail_terrain_kind")]
    terrain_kind: TerrainKind,
    owner_nation: i8,
    province_index: i16,
}

#[cfg(feature = "oracle")]
fn deserialize_retail_terrain_kind<'de, D>(deserializer: D) -> Result<TerrainKind, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum TerrainKindCapture {
        Named(TerrainKind),
        Retail(i8),
    }

    match TerrainKindCapture::deserialize(deserializer)? {
        TerrainKindCapture::Named(kind) => Ok(kind),
        TerrainKindCapture::Retail(value) => TerrainKind::from_retail(value).ok_or_else(|| {
            serde::de::Error::custom(format!("invalid retail terrain kind {value}"))
        }),
    }
}

#[cfg(feature = "oracle")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ExpandedProvinceSeed {
    owner_nation: i8,
    region_class: i8,
}

/// One expansion supplies both terrain generation and the optional oracle record.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ExpandedMap {
    pub grid: CoarseMapGrid,
    pub tiles: Vec<GeneratedTerrainTile>,
    pub provinces: Vec<GeneratedProvince>,
    #[cfg(feature = "oracle")]
    pub trace: Option<CoarseMapTrace>,
}

impl GeneratorScratch {
    fn expand(&self) -> (Vec<GeneratedTerrainTile>, Vec<GeneratedProvince>) {
        let water = GeneratedTerrainTile {
            terrain: TerrainKind::Water,
            owner: None,
            province: None,
            gate: None,
            river: None,
        };
        let mut tiles = Vec::with_capacity(EXPANDED_MAP_WIDTH * EXPANDED_MAP_HEIGHT);
        let mut provinces = Vec::new();
        for (row, cells) in self.grid.cells.iter().enumerate() {
            let mut strip = [water; EXPANDED_MAP_WIDTH];
            for (block, &class) in strip.as_chunks_mut::<4>().0.iter_mut().zip(cells) {
                if matches!(class, UNASSIGNED | DISCONNECTED_OCEAN) {
                    continue;
                }
                let owner = NationId::new(class as u8);
                block.fill(GeneratedTerrainTile {
                    terrain: TerrainKind::Plains,
                    owner: Some(TileOwnerTag::from_nation(owner)),
                    province: Some(ProvinceId::new(provinces.len() as u16)),
                    ..water
                });
                provinces.push(GeneratedProvince {
                    owner,
                    region_class: u8::try_from(self.city_region_ids[class as usize])
                        .expect("accepted province region class is nonnegative"),
                });
            }
            // Odd coarse rows wrap half a block to the west.
            if row & 1 != 0 {
                strip.rotate_left(2);
            }
            for _ in 0..4 {
                tiles.extend_from_slice(&strip);
            }
        }
        (tiles, provinces)
    }
}

#[cfg(feature = "oracle")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CoarseMapAttempt {
    pub draw_count: u32,
    pub map_lcg_after_seeding: u32,
    pub pre_validation_grid: CoarseMapGrid,
    pub city_region_next_id: i32,
    pub city_region_ids: [i32; RANDOM_MAP_CLASS_COUNT],
    pub group_members: [[i32; 3]; 7],
    pub post_validation_grid: CoarseMapGrid,
    pub error_check_failed: bool,
    pub has_continuous_ocean_column: Option<bool>,
    pub frontier_mask_complete: Option<bool>,
    pub accepted: bool,
    pub map_lcg_after_validation: u32,
}

/// Test-only record of the rejected coarse-generation attempts emitted by the
/// native differential harness.
#[cfg(feature = "oracle")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CoarseMapTrace {
    pub initial_map_lcg: u32,
    pub attempts: Vec<CoarseMapAttempt>,
    pub accepted_map_lcg: u32,
    pub accepted_grid: CoarseMapGrid,
    pub city_region_next_id: i32,
    pub city_region_ids: [i32; RANDOM_MAP_CLASS_COUNT],
    pub group_members: [[i32; 3]; 7],
    expanded_tiles: Vec<ExpandedMapSeedTile>,
    expanded_provinces: Vec<ExpandedProvinceSeed>,
}

#[cfg(feature = "oracle")]
impl CoarseMapTrace {
    pub fn expanded_tile_count(&self) -> usize {
        self.expanded_tiles.len()
    }

    pub fn expanded_province_count(&self) -> usize {
        self.expanded_provinces.len()
    }
}

struct GeneratorScratch {
    grid: CoarseMapGrid,
    group_members: [[i32; 3]; 7],
    city_region_next_id: i32,
    city_region_ids: [i32; RANDOM_MAP_CLASS_COUNT],
    draw_count: u32,
}

impl GeneratorScratch {
    fn new() -> Self {
        Self {
            grid: CoarseMapGrid {
                cells: [[UNASSIGNED; COARSE_MAP_WIDTH]; COARSE_MAP_HEIGHT],
            },
            group_members: [[-1; 3]; 7],
            city_region_next_id: -1,
            city_region_ids: [-1; RANDOM_MAP_CLASS_COUNT],
            draw_count: 0,
        }
    }

    fn draw(&mut self, rng: &mut RetailLcg) -> u32 {
        self.draw_count += 1;
        rng.next_sample_15()
    }

    fn run_attempt(&mut self, rng: &mut RetailLcg) {
        for class in 0..RANDOM_MAP_CLASS_COUNT {
            let size = if class < 7 { 8 } else { 4 };
            loop {
                self.cleanup_class(class);
                let cell = self.seed_cell(class, rng);
                if self.assign(cell, size, class, HexDirection::NorthWest, rng) == size {
                    break;
                }
            }
        }
    }

    fn seed_cell(&mut self, class: usize, rng: &mut RetailLcg) -> i32 {
        if class < 7 {
            loop {
                let cell = (self.draw(rng) % COARSE_MAP_CELL_COUNT as u32) as i32;
                if self.grid.cell(cell) == UNASSIGNED {
                    return cell;
                }
            }
        }

        // Each group of four minors tries its quadrant up to four times.
        // The last draw stands even without an assigned neighbor.
        let quadrant = (class - 7) as i32 / 4;
        let mut cell = 0;
        for _ in 0..4 {
            let column =
                (self.draw(rng) % COARSE_MAP_WIDTH as u32) as i32 / 2 + (quadrant % 2) * 13;
            let row = (self.draw(rng) % COARSE_MAP_HEIGHT as u32) as i32 / 2 + (quadrant / 2) * 7;
            cell = row * COARSE_MAP_WIDTH as i32 + column;
            if adjacent_cells(cell).any(|neighbor| self.grid.cell(neighbor) != UNASSIGNED) {
                break;
            }
        }
        cell
    }

    fn cleanup_class(&mut self, class_index: usize) {
        self.city_region_ids[class_index] = -1;
        for cell in self.grid.cells.as_flattened_mut() {
            if *cell == class_index as i8 {
                *cell = UNASSIGNED;
            }
        }
        for member in self.group_members.as_flattened_mut() {
            if *member == class_index as i32 {
                *member = -1;
            }
        }
    }

    fn assign(
        &mut self,
        cell_index: i32,
        size: i32,
        class_index: usize,
        excluded_direction: HexDirection,
        rng: &mut RetailLcg,
    ) -> i32 {
        let row = cell_index / COARSE_MAP_WIDTH as i32;
        if size == 0 || row <= 0 || row >= 14 || self.grid.cell(cell_index) != UNASSIGNED {
            return 0;
        }
        if !self.merge_neighbors(cell_index, class_index) {
            return 0;
        }

        self.grid.cells.as_flattened_mut()[cell_index as usize] = class_index as i8;
        let mut remaining = size - 1;
        let mut excluded = HexDirectionTable::default();
        // The row guard leaves six valid neighbors. A zero roll can pick an
        // excluded direction and still consumes one of the five attempts.
        excluded[excluded_direction] = true;
        let mut last_cell = cell_index;
        for _ in 0..5 {
            if remaining == 0 {
                break;
            }
            let mut weights = HexDirectionTable::default();
            let mut total_weight = 0;
            for direction in HexDirection::ALL {
                if !excluded[direction] {
                    let neighbor = adjacent_cell(last_cell, direction);
                    let same_class = adjacent_cells(neighbor)
                        .filter(|&cell| self.grid.cell(cell) == class_index as i8)
                        .count();
                    weights[direction] = 10 * (1 + same_class as i32);
                }
                total_weight += weights[direction];
            }

            let roll = (self.draw(rng) % total_weight as u32) as i32;
            let mut cumulative = 0;
            let selected_direction = HexDirection::ALL
                .into_iter()
                .find(|&direction| {
                    cumulative += weights[direction];
                    cumulative >= roll
                })
                .expect("positive direction weights select a neighbor");

            let neighbor = adjacent_cell(last_cell, selected_direction);
            let assigned = self.assign(neighbor, remaining, class_index, selected_direction, rng);
            remaining -= assigned;
            excluded[selected_direction] = true;
            last_cell = neighbor;
        }
        size - remaining
    }

    fn merge_neighbors(&mut self, cell: i32, class: usize) -> bool {
        let major = class < 7;
        for neighbor in adjacent_cells(cell) {
            let other = self.grid.cell(neighbor);
            if other == UNASSIGNED || other == class as i8 {
                continue;
            }
            let other = other as usize;
            // Each merge takes effect immediately, even if a later neighbor
            // rejects the cell. Only majors occupy the three group slots.
            let (group, joining) = match (self.city_region_ids[class], self.city_region_ids[other])
            {
                (-1, -1) => {
                    self.city_region_next_id += 1;
                    let group = self.city_region_next_id;
                    self.city_region_ids[class] = group;
                    if major {
                        self.group_members[group as usize][0] = class as i32;
                    }
                    (group, other)
                }
                (-1, group) => (group, class),
                (group, -1) if major => (group, other),
                (group, neighbor_group) if group == neighbor_group => continue,
                _ => return false,
            };
            if major {
                let Some(slot) = self.group_members[group as usize]
                    .iter_mut()
                    .find(|member| **member == -1)
                else {
                    return false;
                };
                *slot = joining as i32;
            }
            self.city_region_ids[joining] = group;
        }
        true
    }

    fn error_check(&mut self) -> bool {
        self.erase_ocean(0);
        let mut failed = false;
        for cell in self.grid.cells.as_flattened_mut() {
            if *cell == UNASSIGNED {
                *cell = DISCONNECTED_OCEAN;
                failed = true;
            } else if *cell == -9 {
                *cell = UNASSIGNED;
            }
        }
        failed
    }

    fn erase_ocean(&mut self, cell_index: i32) {
        self.grid.cells.as_flattened_mut()[cell_index as usize] = -9;
        for neighbor in adjacent_cells(cell_index) {
            if self.grid.cell(neighbor) == UNASSIGNED {
                self.erase_ocean(neighbor);
            }
        }
    }

    fn has_continuous_ocean_column(&self) -> bool {
        (0..COARSE_MAP_WIDTH).any(|column| {
            (0..COARSE_MAP_HEIGHT).all(|row| self.grid.cells[row][column] == UNASSIGNED)
        })
    }

    fn frontier_mask_complete(&self) -> bool {
        let mut mask = 0_u32;
        for cell_index in COARSE_MAP_WIDTH as i32..(14 * COARSE_MAP_WIDTH) as i32 {
            let class = self.grid.cell(cell_index);
            if class != UNASSIGNED
                && adjacent_cells(cell_index).any(|n| self.grid.cell(n) == UNASSIGNED)
            {
                mask |= 1 << class;
            }
        }
        mask == 0x7f_ffff
    }

    fn backfill_city_region_ids(&mut self) {
        for id in &mut self.city_region_ids {
            if *id == -1 {
                self.city_region_next_id += 1;
                *id = self.city_region_next_id;
            }
        }
    }
}

/// Runs the recovered 27x15 seeding and rejection pass.
///
/// Retail's coarse neighbor routine always wraps its 27 columns and does not read
/// the map topology byte. The bounded/wrapping topology choice first affects later
/// full-resolution passes, so it is intentionally not an input to this function.
pub(crate) fn expand_random_map(
    rng: &mut RetailLcg,
    #[cfg(feature = "oracle")] capture: bool,
) -> ExpandedMap {
    #[cfg(feature = "oracle")]
    let initial_map_lcg = rng.state();
    #[cfg(feature = "oracle")]
    let mut attempts = capture.then(Vec::new);
    let result = generate_coarse_random_map(
        rng,
        #[cfg(feature = "oracle")]
        attempts.as_mut(),
    );
    let (tiles, provinces) = result.expand();
    #[cfg(feature = "oracle")]
    let trace = attempts.map(|attempts| CoarseMapTrace {
        initial_map_lcg,
        attempts,
        accepted_map_lcg: rng.state(),
        accepted_grid: result.grid.clone(),
        city_region_next_id: result.city_region_next_id,
        city_region_ids: result.city_region_ids,
        group_members: result.group_members,
        expanded_tiles: tiles
            .iter()
            .map(|tile| ExpandedMapSeedTile {
                terrain_kind: tile.terrain,
                owner_nation: tile.owner.map_or(-1, |owner| owner.get() as i8),
                province_index: tile.province.map_or(-1, |province| province.get() as i16),
            })
            .collect(),
        expanded_provinces: provinces
            .iter()
            .map(|province| ExpandedProvinceSeed {
                owner_nation: province.owner.get() as i8,
                region_class: province.region_class as i8,
            })
            .collect(),
    });
    ExpandedMap {
        grid: result.grid,
        tiles,
        provinces,
        #[cfg(feature = "oracle")]
        trace,
    }
}

#[cfg(feature = "oracle")]
pub fn trace_coarse_random_map(rng: &mut RetailLcg) -> CoarseMapTrace {
    expand_random_map(rng, true).trace.expect("capture enabled")
}

fn generate_coarse_random_map(
    rng: &mut RetailLcg,
    #[cfg(feature = "oracle")] mut attempts: Option<&mut Vec<CoarseMapAttempt>>,
) -> GeneratorScratch {
    loop {
        let mut scratch = GeneratorScratch::new();
        scratch.run_attempt(rng);
        #[cfg(feature = "oracle")]
        let before = attempts
            .as_ref()
            .map(|_| (rng.state(), scratch.grid.clone()));
        let error_check_failed = scratch.error_check();
        let has_continuous_ocean_column =
            (!error_check_failed).then(|| scratch.has_continuous_ocean_column());
        let frontier_mask_complete =
            (has_continuous_ocean_column == Some(true)).then(|| scratch.frontier_mask_complete());
        let accepted = frontier_mask_complete == Some(true);
        #[cfg(feature = "oracle")]
        if let (Some(attempts), Some((map_lcg_after_seeding, pre_validation_grid))) =
            (&mut attempts, before)
        {
            attempts.push(CoarseMapAttempt {
                draw_count: scratch.draw_count,
                map_lcg_after_seeding,
                pre_validation_grid,
                city_region_next_id: scratch.city_region_next_id,
                city_region_ids: scratch.city_region_ids,
                group_members: scratch.group_members,
                post_validation_grid: scratch.grid.clone(),
                error_check_failed,
                has_continuous_ocean_column,
                frontier_mask_complete,
                accepted,
                map_lcg_after_validation: rng.state(),
            });
        }
        if accepted {
            scratch.backfill_city_region_ids();
            return scratch;
        }
    }
}

fn adjacent_cells(cell: i32) -> impl Iterator<Item = i32> {
    HexDirection::ALL
        .into_iter()
        .map(move |direction| adjacent_cell(cell, direction))
        .filter(|&neighbor| neighbor != -1)
}

pub(crate) fn adjacent_cell(cell: i32, direction: HexDirection) -> i32 {
    let width = COARSE_MAP_WIDTH as i32;
    let row = cell / width;
    let column = cell % width
        + if row & 1 == 0 {
            COLUMN_OFFSETS_EVEN[direction]
        } else {
            COLUMN_OFFSETS_ODD[direction]
        };
    let row = row + ROW_OFFSETS[direction];
    if (0..COARSE_MAP_HEIGHT as i32).contains(&row) {
        row * width + column.rem_euclid(width)
    } else {
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_is_deterministic_and_preserves_retail_class_sizes() {
        let mut first_rng = RetailLcg::from_state(0x1234_5678);
        let first = expand_random_map(
            &mut first_rng,
            #[cfg(feature = "oracle")]
            false,
        );
        let mut second_rng = RetailLcg::from_state(0x1234_5678);
        let second = expand_random_map(
            &mut second_rng,
            #[cfg(feature = "oracle")]
            false,
        );
        assert_eq!(first, second);
        assert_eq!(first_rng, second_rng);

        let mut counts = [0; RANDOM_MAP_CLASS_COUNT];
        for &class in first.grid.cells.as_flattened() {
            if class >= 0 {
                counts[class as usize] += 1;
            }
        }
        assert_eq!(&counts[..7], &[8; 7]);
        assert_eq!(&counts[7..], &[4; 16]);
        assert_eq!(first.provinces.len(), 120);
        assert_eq!(first.tiles.len(), 108 * 60);
    }

    #[test]
    fn seed_one_returns_the_retail_final_map_and_rng_state() {
        let mut rng = RetailLcg::from_state(0x15a6_cd28);
        let map = generate_coarse_random_map(
            &mut rng,
            #[cfg(feature = "oracle")]
            None,
        );

        assert_eq!(rng.state(), 259_883_818);
        assert_eq!(map.grid.fnv1a_hash(), 0x5c1e_ab12);
        assert_eq!(
            map.city_region_ids,
            [
                4, 0, 0, 0, 5, 3, 1, 1, 1, 1, 1, 0, 2, 1, 1, 4, 4, 0, 4, 0, 0, 0, 5
            ]
        );
    }

    #[cfg(feature = "oracle")]
    #[test]
    fn trace_matches_retail_oracle_seed_one_attempt_stream() {
        let mut rng = RetailLcg::from_state(0x15a6_cd28);
        let trace = trace_coarse_random_map(&mut rng);
        let attempts = trace
            .attempts
            .iter()
            .map(|attempt| {
                (
                    attempt.pre_validation_grid.fnv1a_hash(),
                    attempt.draw_count,
                    attempt.map_lcg_after_seeding,
                    attempt.error_check_failed,
                    attempt.has_continuous_ocean_column,
                    attempt.frontier_mask_complete,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            attempts,
            vec![
                (0xf7c1_cf72, 403, 3_390_400_103, true, None, None),
                (0x5c1e_ab12, 451, 259_883_818, false, Some(true), Some(true)),
            ]
        );
        assert_eq!(trace.accepted_map_lcg, 259_883_818);
        assert_eq!(trace.accepted_grid.fnv1a_hash(), 0x5c1e_ab12);
        assert_eq!(trace.city_region_next_id, 5);
        assert_eq!(trace.expanded_province_count(), 120);
    }

    #[cfg(feature = "oracle")]
    #[test]
    fn trace_matches_retail_oracle_seed_two_rejection_stream() {
        let mut rng = RetailLcg::from_state(0x51b2_c045);
        let trace = trace_coarse_random_map(&mut rng);
        let attempts = trace
            .attempts
            .iter()
            .map(|attempt| {
                (
                    attempt.pre_validation_grid.fnv1a_hash(),
                    attempt.draw_count,
                    attempt.map_lcg_after_seeding,
                    attempt.error_check_failed,
                    attempt.has_continuous_ocean_column,
                    attempt.frontier_mask_complete,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            attempts,
            vec![
                (0x699b_52ca, 464, 3_888_987_573, true, None, None),
                (0x1f0c_d646, 438, 748_813_343, true, None, None),
                (0x0471_457c, 446, 3_585_573_809, false, Some(false), None),
                (
                    0xd2a6_ff22,
                    460,
                    3_712_210_293,
                    false,
                    Some(true),
                    Some(true)
                ),
            ]
        );
        assert_eq!(trace.accepted_map_lcg, 3_712_210_293);
        assert_eq!(trace.accepted_grid.fnv1a_hash(), 0xd2a6_ff22);
        assert_eq!(trace.city_region_next_id, 5);
        assert_eq!(trace.expanded_province_count(), 120);
    }

    #[test]
    fn coarse_adjacency_always_wraps_without_a_topology_input() {
        // TMapMaker::GetAdjacentRegionGridCell (retail 0x00528ce0) wraps the
        // 27-column coarse grid unconditionally in both row parities.
        assert_eq!(adjacent_cell(27, HexDirection::West), 53);
        assert_eq!(adjacent_cell(80, HexDirection::East), 54);
    }
}
