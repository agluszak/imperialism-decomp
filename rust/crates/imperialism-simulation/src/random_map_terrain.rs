use imperialism_model::{
    HexDirection, HexDirectionTable, MapGeometry, MapTopology, NATION_COUNT, NationId, ProvinceId,
    RetailCrtRng, RetailLcg, RiverSegment, TerrainKind, TileId, TileOwnerTag,
};

use crate::random_map::{CoarseMapGrid, adjacent_cell, expand_random_map};
use crate::{
    COARSE_MAP_CELL_COUNT, COARSE_MAP_WIDTH, EXPANDED_MAP_HEIGHT, EXPANDED_MAP_WIDTH,
    RANDOM_MAP_CLASS_COUNT, hash_retail_scenario_tag,
};
use serde::{Deserialize, Serialize};

const TILE_COUNT: usize = EXPANDED_MAP_WIDTH * EXPANDED_MAP_HEIGHT;

use imperialism_model::TerrainKind::{
    Desert as DESERT, Farmland as FARMLAND, Forest as FOREST, Hills as HILLS, Mountain as MOUNTAIN,
    Plains as PLAINS, Swamp as SWAMP, Water as WATER,
};

const RIVER_CONNECTION: HexDirectionTable<HexDirectionTable<u8>> = HexDirectionTable::from_array([
    HexDirectionTable::from_array([0, 0, 1, 2, 3, 0]),
    HexDirectionTable::from_array([0, 0, 0, 4, 5, 6]),
    HexDirectionTable::from_array([1, 0, 0, 0, 7, 8]),
    HexDirectionTable::from_array([2, 4, 0, 0, 0, 9]),
    HexDirectionTable::from_array([3, 5, 7, 0, 0, 0]),
    HexDirectionTable::from_array([0, 6, 8, 9, 0, 0]),
]);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RandomMapTuning {
    pub desert_quota: i32,
    pub mountain_quota: i32,
    pub hills_quota: i32,
    pub forest_quota: i32,
    pub swamp_quota: i32,
    pub river_count: i32,
    pub region_seed_rows: i32,
    pub region_seed_columns: i32,
}

impl RandomMapTuning {
    pub fn from_scenario_tag(tag: &[u8]) -> Self {
        let mut result = Self {
            desert_quota: 200,
            mountain_quota: 150,
            hills_quota: 250,
            forest_quota: 250,
            swamp_quota: 150,
            river_count: 10,
            region_seed_rows: 14,
            region_seed_columns: 8,
        };
        let mut budget = 1_000;
        let mut armed = false;
        let mut index = 0;
        while let Some(&byte) = tag.get(index) {
            if byte == 0 {
                break;
            }
            if !armed && byte == b'@' {
                index += 1;
                let Some(&after_at) = tag.get(index) else {
                    break;
                };
                if after_at == b'^' {
                    index += 1;
                    let Some(&after_caret) = tag.get(index) else {
                        break;
                    };
                    armed = after_caret == b'>';
                }
            }
            if armed {
                match tag[index] {
                    b'D' => result.desert_quota = 300,
                    b'd' => result.desert_quota = 100,
                    b'M' => result.mountain_quota = 300,
                    b'm' => result.mountain_quota = 100,
                    b'H' => result.hills_quota = 500,
                    b'h' => result.hills_quota = 100,
                    b'F' => result.forest_quota = 500,
                    b'f' => result.forest_quota = 100,
                    b'S' => result.swamp_quota = 300,
                    b's' => result.swamp_quota = 100,
                    b'P' => budget = 750,
                    b'p' => budget = 1_500,
                    b'R' => result.river_count = 20,
                    b'r' => result.river_count = 5,
                    b'c' => {
                        result.region_seed_rows = 18;
                        result.region_seed_columns = 10;
                    }
                    b'C' => {
                        result.region_seed_rows = 10;
                        result.region_seed_columns = 6;
                    }
                    _ => {}
                }
            }
            index += 1;
        }
        let sum = result.swamp_quota
            + result.hills_quota
            + result.forest_quota
            + result.desert_quota
            + result.mountain_quota;
        if sum != budget {
            result.desert_quota = budget * result.desert_quota / sum;
            result.mountain_quota = budget * result.mountain_quota / sum;
            result.hills_quota = budget * result.hills_quota / sum;
            result.forest_quota = budget * result.forest_quota / sum;
            result.swamp_quota = budget * result.swamp_quota / sum;
        }
        result
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneratedTerrainTile {
    pub terrain: TerrainKind,
    pub river: Option<RiverSegment>,
    pub owner: Option<TileOwnerTag>,
    pub gate: Option<GenerationGate>,
    pub province: Option<ProvinceId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationGate(i8);

impl GenerationGate {
    /// Recovered generation subtype code used only by the random-game post-pass.
    pub(crate) const fn code(self) -> i8 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GeneratedProvince {
    pub owner: NationId,
    pub region_class: u8,
}

/// The final terrain map used to create a game. The supplied [`RetailLcg`] has
/// advanced through every rejected attempt when this value is returned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedMap {
    tiles: Box<[GeneratedTerrainTile; TILE_COUNT]>,
    provinces: Box<[GeneratedProvince]>,
    seed_candidate_tiles: [TileId; RANDOM_MAP_CLASS_COUNT],
    pub(crate) borders: Vec<crate::random_map_water_merge::WaterBorder>,
}

impl GeneratedMap {
    pub fn tile(&self, tile: TileId) -> GeneratedTerrainTile {
        self.tiles[usize::from(tile.get())]
    }

    pub fn tiles(&self) -> &[GeneratedTerrainTile] {
        &self.tiles[..]
    }

    pub fn provinces(&self) -> &[GeneratedProvince] {
        &self.provinces
    }

    pub const fn seed_candidate_tiles(&self) -> &[TileId; RANDOM_MAP_CLASS_COUNT] {
        &self.seed_candidate_tiles
    }
}

/// The generated map preview retained by the random-game setup screen.
///
/// `final_map_lcg` is the state after every rejected and accepted map-generation
/// attempt. `sea_zone_marker_crt` is the separate CRT stream at the point where
/// that retained map assigns its sea-zone markers. Accepting the setup can
/// therefore preserve both retail RNG results without regenerating the preview.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RandomSetupPreview {
    /// Retail `TMapMgr::scenarioTagText`, retained exactly from the accepted setup seed.
    pub(crate) scenario_tag: String,
    pub(crate) topology: MapTopology,
    pub(crate) map: GeneratedMap,
    pub(crate) final_map_lcg: RetailLcg,
    pub(crate) sea_zone_marker_crt: RetailCrtRng,
}

impl RandomSetupPreview {
    /// Exact planet seed entered or generated on the setup screen.
    pub fn scenario_tag(&self) -> &str {
        &self.scenario_tag
    }

    pub fn owner(&self, tile: TileId) -> Option<TileOwnerTag> {
        self.map.tile(tile).owner
    }
}

/// A retail setup seed needs the original clock-derived fallback when its
/// signed-byte hash is zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RandomSetupPreviewError {
    #[error("the retail random-map seed hash is zero and requires a clock-derived fallback")]
    ClockSeedRequired,
}

#[cfg(feature = "oracle")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RandomMapTerrainAttemptTrace {
    pub coarse_generation: crate::random_map::CoarseMapTrace,
    pub after_expansion: RandomMapTerrainStageTrace,
    pub after_templates: RandomMapTerrainStageTrace,
    pub after_features: RandomMapTerrainStageTrace,
    pub after_rotation: RandomMapTerrainStageTrace,
    pub after_water_regions: RandomMapTerrainStageTrace,
    pub after_keyword: RandomMapTerrainStageTrace,
    pub map_lcg_after_validation: u32,
    pub rotation_column: usize,
    pub seed_candidate_tiles: [i32; RANDOM_MAP_CLASS_COUNT],
    pub accepted: bool,
}

#[cfg(feature = "oracle")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RandomMapTerrainStageTrace {
    pub map_lcg: u32,
    pub tile_hash: u32,
    pub terrain_counts: [u32; 8],
    pub river_tile_count: u32,
}

/// Test-only stage record emitted by the native differential harness. Normal
/// generation returns [`GeneratedMap`] instead.
#[cfg(feature = "oracle")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RandomMapTerrainTrace {
    pub tuning: RandomMapTuning,
    pub initial_map_lcg: u32,
    pub attempts: Vec<RandomMapTerrainAttemptTrace>,
    pub final_map_lcg: u32,
}

pub fn generate_random_map(
    scenario_tag: &[u8],
    topology: MapTopology,
    rng: &mut RetailLcg,
) -> GeneratedMap {
    let tuning = RandomMapTuning::from_scenario_tag(scenario_tag);
    generate_random_map_impl(
        scenario_tag,
        topology,
        tuning,
        rng,
        #[cfg(feature = "oracle")]
        None,
    )
}

/// Generates the random-map setup preview from an explicit retail seed.
///
/// Retail hashes the seed text, then advances its map-generation LCG once
/// before the first generation attempt. A zero hash takes the retail
/// clock-derived fallback path, which this deterministic API intentionally
/// requires its caller to handle explicitly.
pub fn generate_random_setup_preview(
    seed: &[u8],
    topology: MapTopology,
    sea_zone_marker_crt: RetailCrtRng,
) -> Result<RandomSetupPreview, RandomSetupPreviewError> {
    let rng = setup_rng(hash_retail_scenario_tag(seed), None)?;
    Ok(build_preview(seed, topology, rng, sea_zone_marker_crt))
}

/// The setup screen supplies the clock fallback for a zero seed hash.
pub fn generate_random_setup_preview_with_clock_seed(
    seed: &[u8],
    topology: MapTopology,
    clock_seed: u32,
    sea_zone_marker_crt: RetailCrtRng,
) -> RandomSetupPreview {
    let rng = setup_rng(hash_retail_scenario_tag(seed), Some(clock_seed))
        .expect("clock fallback supplied");
    build_preview(seed, topology, rng, sea_zone_marker_crt)
}

fn setup_rng(hash: i32, clock_seed: Option<u32>) -> Result<RetailLcg, RandomSetupPreviewError> {
    let seed = match hash {
        0 => clock_seed.ok_or(RandomSetupPreviewError::ClockSeedRequired)?,
        _ => hash as u32,
    };
    let mut rng = RetailLcg::from_state(seed);
    rng.advance();
    Ok(rng)
}

fn build_preview(
    seed: &[u8],
    topology: MapTopology,
    mut rng: RetailLcg,
    sea_zone_marker_crt: RetailCrtRng,
) -> RandomSetupPreview {
    let map = generate_random_map(seed, topology, &mut rng);
    RandomSetupPreview {
        scenario_tag: String::from_utf8(seed.to_vec())
            .expect("random setup seed text is valid UTF-8"),
        topology,
        map,
        final_map_lcg: rng,
        sea_zone_marker_crt,
    }
}

#[cfg(feature = "oracle")]
pub fn trace_random_map_terrain(
    scenario_tag: &[u8],
    topology: MapTopology,
    rng: &mut RetailLcg,
) -> RandomMapTerrainTrace {
    let tuning = RandomMapTuning::from_scenario_tag(scenario_tag);
    let initial_map_lcg = rng.state();
    let mut attempts = Vec::new();
    let _map = generate_random_map_impl(scenario_tag, topology, tuning, rng, Some(&mut attempts));
    RandomMapTerrainTrace {
        tuning,
        initial_map_lcg,
        attempts,
        final_map_lcg: rng.state(),
    }
}

fn generate_random_map_impl(
    scenario_tag: &[u8],
    topology: MapTopology,
    tuning: RandomMapTuning,
    rng: &mut RetailLcg,
    #[cfg(feature = "oracle")] mut attempts: Option<&mut Vec<RandomMapTerrainAttemptTrace>>,
) -> GeneratedMap {
    let geometry = MapGeometry::new(topology);
    loop {
        let expanded = expand_random_map(
            rng,
            #[cfg(feature = "oracle")]
            attempts.is_some(),
        );
        let mut tiles = expanded.tiles;
        #[cfg(feature = "oracle")]
        let capture = |tiles: &[GeneratedTerrainTile], rng: &RetailLcg, water: Option<&[i32]>| {
            attempts
                .as_ref()
                .map(|_| summarize_stage(tiles, rng.state(), water))
        };
        #[cfg(feature = "oracle")]
        let after_expansion = capture(&tiles, rng, None);
        randomize_templates_and_smooth(&mut tiles, &expanded.grid, geometry, rng);
        #[cfg(feature = "oracle")]
        let after_templates = capture(&tiles, rng, None);
        place_terrain_features(&mut tiles, geometry, tuning, rng);
        #[cfg(feature = "oracle")]
        let after_features = capture(&tiles, rng, None);
        #[allow(unused_variables)]
        let rotation_column = rotate_map_columns(&mut tiles);
        #[cfg(feature = "oracle")]
        let after_rotation = capture(&tiles, rng, None);

        let mut regions = generate_water_region_ids(&tiles, geometry, tuning, rng);
        #[cfg(feature = "oracle")]
        let after_water_regions = capture(&tiles, rng, Some(&regions));
        let borders = crate::random_map_water_merge::merge_regions(&mut regions, geometry);
        apply_scenario_keyword_override(&mut tiles, scenario_tag, rng);
        #[cfg(feature = "oracle")]
        let after_keyword = capture(&tiles, rng, None);

        // Only the water-region trace sees the temporary labels. Validation
        // reads compacted owners as signed bytes, with negative values unowned.
        for (tile, region) in tiles.iter_mut().zip(regions) {
            if region >= 0 {
                tile.owner = i8::try_from(region + NATION_COUNT as i32)
                    .ok()
                    .map(|tag| TileOwnerTag::new(tag as u8));
            }
        }
        let (accepted, seed_candidate_tiles) = validate_seed_candidates(&tiles, geometry, rng);
        #[cfg(feature = "oracle")]
        if let Some(attempts) = &mut attempts {
            attempts.push(RandomMapTerrainAttemptTrace {
                coarse_generation: expanded
                    .trace
                    .expect("trace collection selects a coarse trace"),
                after_expansion: after_expansion.expect("trace collection summarizes expansion"),
                after_templates: after_templates.expect("trace collection summarizes templates"),
                after_features: after_features.expect("trace collection summarizes features"),
                after_rotation: after_rotation.expect("trace collection summarizes rotation"),
                after_water_regions: after_water_regions
                    .expect("trace collection summarizes water regions"),
                after_keyword: after_keyword.expect("trace collection summarizes scenario keyword"),
                map_lcg_after_validation: rng.state(),
                rotation_column,
                seed_candidate_tiles: seed_candidate_tiles.map(|tile| i32::from(tile.get())),
                accepted,
            });
        }
        if accepted {
            return GeneratedMap {
                tiles: tiles
                    .into_boxed_slice()
                    .try_into()
                    .expect("coarse expansion fills the strategic map"),
                provinces: expanded.provinces.into_boxed_slice(),
                seed_candidate_tiles,
                borders,
            };
        }
    }
}

#[cfg(feature = "oracle")]
fn summarize_stage(
    tiles: &[GeneratedTerrainTile],
    map_lcg: u32,
    water: Option<&[i32]>,
) -> RandomMapTerrainStageTrace {
    let mut tile_hash = 0x811c_9dc5_u32;
    let mut terrain_counts = imperialism_model::TerrainKindTable::default();
    let mut river_tile_count = 0;
    for (index, tile) in tiles.iter().enumerate() {
        let owner = match water {
            Some(regions) if tile.terrain == WATER => (regions[index] + NATION_COUNT as i32) as u8,
            _ => tile.owner.map_or(u8::MAX, TileOwnerTag::get),
        };
        let province = tile
            .province
            .map_or(u16::MAX, ProvinceId::get)
            .to_le_bytes();
        for byte in [
            tile.terrain.retail() as u8,
            tile.river.map_or(0, RiverSegment::connection_code),
            owner,
            tile.gate.map_or(-1, GenerationGate::code) as u8,
            province[0],
            province[1],
        ] {
            tile_hash = (tile_hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
        }
        terrain_counts[tile.terrain] += 1;
        if tile.river.is_some() {
            river_tile_count += 1;
        }
    }
    RandomMapTerrainStageTrace {
        map_lcg,
        tile_hash,
        terrain_counts: terrain_counts.into_array(),
        river_tile_count,
    }
}

fn randomize_templates_and_smooth(
    tiles: &mut [GeneratedTerrainTile],
    coarse: &CoarseMapGrid,
    geometry: MapGeometry,
    rng: &mut RetailLcg,
) {
    for index in 0..COARSE_MAP_CELL_COUNT - COARSE_MAP_WIDTH {
        let row = index / COARSE_MAP_WIDTH;
        let column = index % COARSE_MAP_WIDTH;
        let base = 4 * (row * EXPANDED_MAP_WIDTH + column) - 2 * (row & 1);
        let class = coarse.cell(index as i32);
        let differs = |direction| coarse.cell(adjacent_cell(index as i32, direction)) != class;

        if differs(HexDirection::East) {
            for y in [1, 2] {
                let left = base + y * EXPANDED_MAP_WIDTH + 3;
                match rng.next_sample_15() % 5 {
                    1 => tiles[left] = tiles[left + 1],
                    2 => tiles[left + 1] = tiles[left],
                    _ => {}
                }
            }
        }
        for (direction, dx) in [(HexDirection::SouthWest, 0), (HexDirection::SouthEast, 2)] {
            if differs(direction) {
                let upper =
                    base + 3 * EXPANDED_MAP_WIDTH + dx + ((rng.advance() >> 12) & 1) as usize;
                let lower = upper + EXPANDED_MAP_WIDTH;
                if matches!(rng.next_sample_15() % 7, 0 | 1 | 3 | 5) {
                    tiles[upper] = tiles[lower];
                } else {
                    tiles[lower] = tiles[upper];
                }
            }
        }
    }
    smooth_ownership(tiles, geometry, rng);
}

fn smooth_ownership(
    tiles: &mut [GeneratedTerrainTile],
    geometry: MapGeometry,
    rng: &mut RetailLcg,
) {
    for tile_index in 108..TILE_COUNT - 108 {
        let owner = tiles[tile_index].owner;
        let mut same_owner_count = 0;
        let mut differing_neighbor = None;
        for direction in HexDirection::ALL {
            let neighbor = full_neighbor(geometry, tile_index, direction);
            let neighbor_owner = neighbor.and_then(|index| tiles[index].owner);
            if neighbor_owner == owner {
                same_owner_count += 1;
            } else if neighbor_owner.is_some() {
                differing_neighbor = neighbor;
            }
        }
        let replace = match same_owner_count {
            0 => true,
            1 => rng.next_sample_15() & 1 != 0,
            2 => rng.next_sample_15() & 4 == 0,
            _ => false,
        };
        if replace && let Some(neighbor) = differing_neighbor {
            tiles[tile_index] = tiles[neighbor];
        }
    }
    for tile_index in 108..TILE_COUNT - 108 {
        let owner = tiles[tile_index].owner;
        let has_same_owner = HexDirection::ALL.into_iter().any(|direction| {
            full_neighbor(geometry, tile_index, direction)
                .is_some_and(|neighbor| tiles[neighbor].owner == owner)
        });
        if !has_same_owner {
            let direction = sampled_hex_direction(rng);
            if let Some(neighbor) = full_neighbor(geometry, tile_index, direction) {
                tiles[tile_index] = tiles[neighbor];
            }
        }
    }
}

fn place_terrain_features(
    tiles: &mut [GeneratedTerrainTile],
    geometry: MapGeometry,
    tuning: RandomMapTuning,
    rng: &mut RetailLcg,
) {
    let mut mountains = tuning.mountain_quota;
    while mountains > 0 {
        let retry_budget = (rng.next_sample_15() % 12) as i32 + 3;
        let tile = loop {
            let candidate = (rng.next_sample_15() % TILE_COUNT as u32) as usize;
            if tiles[candidate].terrain == PLAINS {
                break candidate;
            }
        };
        let direction = sampled_hex_direction(rng);
        mountains -= seed_mountain_range(tiles, geometry, tile, retry_budget, direction, rng);
    }

    let mut hills = tuning.hills_quota;
    for source in 0..TILE_COUNT {
        if tiles[source].terrain != MOUNTAIN {
            continue;
        }
        for direction in HexDirection::ALL {
            if let Some(neighbor) = full_neighbor(geometry, source, direction)
                && tiles[neighbor].terrain == PLAINS
                && rng.next_sample_15() % 100 < 40
            {
                tiles[neighbor].terrain = HILLS;
                hills -= 1;
            }
        }
    }
    while hills > 0 {
        let tile = (rng.next_sample_15() % TILE_COUNT as u32) as usize;
        if tiles[tile].terrain == PLAINS {
            tiles[tile].terrain = HILLS;
            hills -= 1;
        }
    }

    create_deserts(tiles, geometry, rng);

    let original_forest_quota = tuning.forest_quota;
    let mut forest = original_forest_quota;
    let mut urgent = false;
    while forest > 0 {
        let tile = (rng.next_sample_15() % TILE_COUNT as u32) as usize;
        forest -= place_forest(tiles, geometry, tile, 7, urgent, rng);
        if forest < original_forest_quota * 2 / 3 {
            urgent = true;
        }
    }

    let mut swamp = tuning.swamp_quota;
    while swamp > 0 {
        let tile = loop {
            let candidate = (rng.next_sample_15() % TILE_COUNT as u32) as usize;
            if tiles[candidate].terrain == PLAINS {
                break candidate;
            }
        };
        let clear = HexDirection::ALL.into_iter().all(|direction| {
            full_neighbor(geometry, tile, direction)
                .is_none_or(|neighbor| tiles[neighbor].terrain != DESERT)
        });
        if clear {
            tiles[tile].terrain = SWAMP;
            swamp -= 1;
        }
    }

    for tile in tiles.iter_mut() {
        if tile.terrain == PLAINS && rng.next_sample_15() % 100 < 45 {
            tile.terrain = FARMLAND;
        }
    }
    create_rivers(tiles, geometry, tuning.river_count, rng);
}

fn seed_mountain_range(
    tiles: &mut [GeneratedTerrainTile],
    geometry: MapGeometry,
    mut tile: usize,
    retry_budget: i32,
    direction: HexDirection,
    rng: &mut RetailLcg,
) -> i32 {
    let (straight, turn) = match direction {
        HexDirection::East | HexDirection::West => (40, 70),
        _ => (60, 80),
    };
    let mut placed = 0;
    for _ in 0..retry_budget {
        if tiles[tile].terrain != PLAINS
            || HexDirection::ALL.into_iter().any(|dir| {
                full_neighbor(geometry, tile, dir)
                    .is_some_and(|neighbor| tiles[neighbor].terrain == WATER)
            })
        {
            break;
        }
        tiles[tile].terrain = MOUNTAIN;
        placed += 1;
        // Every step, including the last, rolls relative to the original heading.
        let roll = rng.next_sample_15() % 100;
        let next = if roll < straight {
            direction
        } else if roll < turn {
            direction.previous_clockwise()
        } else {
            direction.next_clockwise()
        };
        let Some(neighbor) = full_neighbor(geometry, tile, next) else {
            break;
        };
        tile = neighbor;
    }
    placed
}

fn create_deserts(tiles: &mut [GeneratedTerrainTile], geometry: MapGeometry, rng: &mut RetailLcg) {
    let mut remaining = 250;
    for row in 0..6 {
        let chance = 120 - row as u32 * 5;
        remaining -= desert_ring(tiles, geometry, row, chance, false, rng);
        remaining -= desert_ring(
            tiles,
            geometry,
            EXPANDED_MAP_HEIGHT - 1 - row,
            chance,
            false,
            rng,
        );
        if remaining <= 0 {
            return;
        }
    }
    for offset in (5_usize..=25).step_by(2) {
        let chance = (offset.abs_diff(7) as u32 + 12) * 5;
        remaining -= desert_ring(tiles, geometry, 30 - offset, chance, true, rng);
        remaining -= desert_ring(tiles, geometry, 30 + offset, chance, true, rng);
        if remaining <= 0 {
            return;
        }
    }
}

fn desert_ring(
    tiles: &mut [GeneratedTerrainTile],
    geometry: MapGeometry,
    row: usize,
    chance: u32,
    spreads: bool,
    rng: &mut RetailLcg,
) -> i32 {
    let row_start = row * EXPANDED_MAP_WIDTH;
    let Some(first_water) =
        (0..EXPANDED_MAP_WIDTH).find(|column| tiles[row_start + column].terrain == WATER)
    else {
        return 0;
    };
    let mut marked = 0;
    for offset in 1..EXPANDED_MAP_WIDTH {
        // Retail walks tile records linearly, but wraps the logical column for neighbors.
        let column = first_water + offset;
        let tile = row_start + column;
        if tiles[tile].terrain != PLAINS || rng.next_sample_15() % 100 >= chance {
            continue;
        }
        tiles[tile].terrain = DESERT;
        tiles[tile].gate = Some(GenerationGate(if spreads { 11 } else { 12 }));
        marked += 1;
        if spreads {
            let logical_tile = row_start + column % EXPANDED_MAP_WIDTH;
            for direction in [HexDirection::NorthWest, HexDirection::SouthWest] {
                if let Some(neighbor) = full_neighbor(geometry, logical_tile, direction)
                    && tiles[neighbor].terrain == PLAINS
                    && rng.next_sample_15() % 100 < chance
                {
                    // Only the source gets a gate.
                    tiles[neighbor].terrain = DESERT;
                    marked += 1;
                }
            }
        }
    }
    marked
}

fn place_forest(
    tiles: &mut [GeneratedTerrainTile],
    geometry: MapGeometry,
    tile: usize,
    retry_budget: i32,
    urgent: bool,
    rng: &mut RetailLcg,
) -> i32 {
    if tiles[tile].terrain != PLAINS
        || HexDirection::ALL.into_iter().any(|direction| {
            full_neighbor(geometry, tile, direction)
                .is_some_and(|neighbor| tiles[neighbor].terrain == DESERT)
        })
    {
        return 0;
    }
    tiles[tile].terrain = FOREST;
    tiles[tile].gate = Some(GenerationGate(if urgent { 15 } else { 13 }));
    let mut remaining = retry_budget - 1;
    for direction in HexDirection::ALL {
        let neighbor = full_neighbor(geometry, tile, direction);
        // Retail always draws, then spreads when the roll hits, even if the hex
        // neighbor is off the north or south edge.
        if rng.next_sample_15() % 100 < 70
            && remaining != 0
            && let Some(neighbor) = neighbor
        {
            remaining -= place_forest(tiles, geometry, neighbor, 1, urgent, rng);
        }
    }
    retry_budget - remaining
}

fn create_rivers(
    tiles: &mut [GeneratedTerrainTile],
    geometry: MapGeometry,
    river_count: i32,
    rng: &mut RetailLcg,
) {
    let mut remaining = river_count;
    let mut path = Vec::new();
    let mut attempts = 5_000_000;
    while remaining > 0 {
        let source = (rng.next_sample_15() % TILE_COUNT as u32) as usize;
        attempts -= 1;
        if attempts == 0 {
            return;
        }
        if tiles[source].terrain != MOUNTAIN {
            continue;
        }
        let first = HexDirection::ALL[rng.next_sample_15() as usize % 5];
        if tiles[source].river.is_some() {
            continue;
        }
        let mut heading = first.next_clockwise();
        while heading != first
            && full_neighbor(geometry, source, heading)
                .is_some_and(|neighbor| tiles[neighbor].terrain == MOUNTAIN)
        {
            heading = heading.next_clockwise();
        }
        if heading == first {
            continue;
        }

        // Keep a tentative path until a river reaches the sea at sufficient depth.
        path.clear();
        path.push((source, heading.retail() + 10));
        let mut tile = source;
        let mut direction = heading;
        while let Some(next) = full_neighbor(geometry, tile, direction) {
            tile = next;
            if tiles[tile].river.is_some() || matches!(tiles[tile].terrain, MOUNTAIN | HILLS) {
                break;
            }
            if tiles[tile].terrain == WATER {
                if path.len() >= 5 {
                    path.push((tile, direction.retail() + 0x10));
                    for &(index, code) in path.iter().rev() {
                        tiles[index].river = RiverSegment::from_connection_code(code);
                    }
                    remaining -= 1;
                }
                break;
            }
            let entry = direction.opposite();
            loop {
                direction = match rng.next_sample_15() % 3 {
                    0 => heading.next_clockwise(),
                    1 => heading,
                    _ => heading.previous_clockwise(),
                };
                let code = RIVER_CONNECTION[direction][entry];
                if code != 0 {
                    path.push((tile, code));
                    break;
                }
            }
        }
    }
}

fn rotate_map_columns(tiles: &mut [GeneratedTerrainTile]) -> usize {
    let counts: [usize; EXPANDED_MAP_WIDTH] = std::array::from_fn(|column| {
        (0..EXPANDED_MAP_HEIGHT)
            .filter(|row| tiles[row * EXPANDED_MAP_WIDTH + column].terrain == WATER)
            .count()
    });
    let mut window = [
        counts[EXPANDED_MAP_WIDTH - 3],
        counts[EXPANDED_MAP_WIDTH - 2],
        counts[EXPANDED_MAP_WIDTH - 1],
    ];
    let mut total = window.iter().sum::<usize>();
    let mut position = 0;
    let mut best_density = 0;
    let mut best_column = 0;
    for (column, count) in counts.iter().copied().enumerate() {
        total += count;
        if best_density < total {
            best_column = column;
            best_density = total;
        }
        total -= window[position];
        window[position] = count;
        position = (position + 1) % 3;
    }
    if counts[best_column] == 0 {
        let mut left = (best_column + EXPANDED_MAP_WIDTH - 1) % EXPANDED_MAP_WIDTH;
        let mut right = (best_column + 1) % EXPANDED_MAP_WIDTH;
        while counts[left] == 0 {
            left = (left + EXPANDED_MAP_WIDTH - 1) % EXPANDED_MAP_WIDTH;
        }
        while counts[right] == 0 {
            right = (right + 1) % EXPANDED_MAP_WIDTH;
        }
        left = (left + 1) % EXPANDED_MAP_WIDTH;
        right = (right + EXPANDED_MAP_WIDTH - 1) % EXPANDED_MAP_WIDTH;
        best_column = if right < left {
            ((left + EXPANDED_MAP_WIDTH + right) / 2) % EXPANDED_MAP_WIDTH
        } else {
            (right + left) / 2
        };
    }
    for row in tiles.as_chunks_mut::<EXPANDED_MAP_WIDTH>().0 {
        row.rotate_left((best_column + EXPANDED_MAP_WIDTH - 1) % EXPANDED_MAP_WIDTH);
    }
    best_column
}

fn generate_water_region_ids(
    tiles: &[GeneratedTerrainTile],
    geometry: MapGeometry,
    tuning: RandomMapTuning,
    rng: &mut RetailLcg,
) -> Vec<i32> {
    let mut regions = vec![-1; tiles.len()];
    let mut region_count = 0;
    let width = EXPANDED_MAP_WIDTH as i32;
    let rows = tuning.region_seed_rows;
    let columns = tuning.region_seed_columns;
    for r in 0..rows {
        for c in 0..columns {
            // Retail scales both coordinates by the map width.
            let mut column = r * width / rows + 2 + (rng.next_sample_15() % 5) as i32;
            let row = c * width / columns + 2 + (rng.next_sample_15() % 5) as i32;
            if c & 1 != 0 {
                column = (column + rows / 2) % width;
            }
            let mut position = (row, column);
            'rings: for radius in 1..=2 {
                position = step_water_seed(geometry, position, HexDirection::West);
                for direction in HexDirection::ALL {
                    for _ in 0..radius {
                        position = step_water_seed(geometry, position, direction);
                        let Some(id) = geometry.tile_at(position) else {
                            continue;
                        };
                        let index = usize::from(id.get());
                        if tiles[index].terrain == WATER && regions[index] == -1 {
                            regions[index] = region_count;
                            region_count += 1;
                            break 'rings;
                        }
                    }
                }
            }
        }
    }

    // Each wave sees only the previous wave. The last matching direction wins ties.
    let mut wave = Vec::new();
    loop {
        for (index, tile) in tiles.iter().enumerate() {
            if tile.terrain != WATER || regions[index] >= 0 {
                continue;
            }
            let tile_id = TileId::new(index as u16);
            if let Some(region) = geometry
                .neighbors(tile_id)
                .into_iter()
                .rev()
                .flatten()
                .map(|neighbor| regions[usize::from(neighbor.get())])
                .find(|&region| region >= 0)
            {
                wave.push((index, region));
            }
        }
        if wave.is_empty() {
            break;
        }
        for (index, region) in wave.drain(..) {
            regions[index] = region;
        }
    }
    // Border construction reads an isolated sea's unclaimed owner byte as 255.
    for (tile, region) in tiles.iter().zip(&mut regions) {
        if tile.terrain == WATER && *region == -1 {
            *region = i32::from(u8::MAX) - NATION_COUNT as i32;
        }
    }
    regions
}

fn step_water_seed(
    geometry: MapGeometry,
    (row, column): (i32, i32),
    direction: HexDirection,
) -> (i32, i32) {
    let (y, x) = geometry.step((row, column), direction);
    // On a bounded map a step further out past either edge skips the row change.
    if (x < 0 && x < column) || (x >= EXPANDED_MAP_WIDTH as i32 && x > column) {
        (row, x)
    } else {
        (y, x)
    }
}

fn scenario_keyword(tag: &[u8]) -> &[u8] {
    tag.split(|&byte| matches!(byte, 0 | b' '))
        .next()
        .unwrap_or_default()
}

fn apply_scenario_keyword_override(
    tiles: &mut [GeneratedTerrainTile],
    tag: &[u8],
    rng: &mut RetailLcg,
) {
    enum Override {
        Uniform(TerrainKind, Option<i8>),
        Mirkwood,
        Eclectia,
    }
    use Override::*;
    let (divisor, mode) = match scenario_keyword(tag) {
        b"Dune" => (10, Uniform(DESERT, None)),
        b"Congo" => (10, Uniform(FOREST, Some(13))),
        b"Mirkwood" => (10, Mirkwood),
        b"Yucatan" | b"Siberia" => (10, Uniform(FOREST, Some(15))),
        b"Antarctica" => (10, Uniform(DESERT, Some(12))),
        b"Kansas" => (10, Uniform(PLAINS, None)),
        b"Eden" => (10, Uniform(FARMLAND, None)),
        b"Everglades" => (5, Uniform(SWAMP, None)),
        b"Nepal" => (5, Uniform(MOUNTAIN, None)),
        b"Scotland" => (5, Uniform(HILLS, None)),
        b"Eclectia" => (5, Eclectia),
        _ => return,
    };
    for tile in tiles {
        if tile.terrain == WATER || rng.next_sample_15().is_multiple_of(divisor) {
            continue;
        }
        let (terrain, gate) = match mode {
            Uniform(terrain, gate) => (terrain, gate),
            Mirkwood => (
                FOREST,
                Some(if rng.next_sample_15() & 1 == 0 {
                    15
                } else {
                    13
                }),
            ),
            Eclectia => {
                let owner = tile.owner.expect("land has a nation").get();
                let terrain = [PLAINS, FOREST, HILLS, MOUNTAIN, SWAMP, DESERT, FARMLAND]
                    [usize::from(owner % 7)];
                (terrain, (terrain == FOREST).then_some(15))
            }
        };
        tile.terrain = terrain;
        if let Some(code) = gate {
            tile.gate = Some(GenerationGate(code));
        }
    }
}

fn validate_seed_candidates(
    tiles: &[GeneratedTerrainTile],
    geometry: MapGeometry,
    rng: &mut RetailLcg,
) -> (bool, [TileId; RANDOM_MAP_CLASS_COUNT]) {
    let mut found = [false; RANDOM_MAP_CLASS_COUNT];
    let mut candidates = [TileId::new(0); RANDOM_MAP_CLASS_COUNT];
    for (index, tile) in tiles.iter().enumerate() {
        let Some(nation) = tile.owner.and_then(TileOwnerTag::nation) else {
            continue;
        };
        let slot = usize::from(nation.get());
        if found[slot] {
            continue;
        }
        let neighbors = geometry.neighbors(TileId::new(index as u16));
        let Some(sea) = neighbors.into_iter().flatten().find(|&sea| {
            tiles[usize::from(sea.get())].terrain == WATER
                && geometry.neighbors(sea).into_iter().flatten().all(|other| {
                    !crate::city_site::home_site_neighbor_conflicts(
                        tiles[usize::from(other.get())].owner,
                        tile.owner,
                    )
                })
        }) else {
            continue;
        };
        // Even unsuitable land can replace the seed before the terrain check.
        if candidates[slot].get() == 0 || rng.next_sample_15() % 5 == 3 {
            candidates[slot] = sea;
        }
        found[slot] = crate::city_site::supports_city_site_terrain(tile.terrain);
    }
    (found.into_iter().all(|value| value), candidates)
}

fn full_neighbor(geometry: MapGeometry, tile: usize, direction: HexDirection) -> Option<usize> {
    geometry
        .neighbor(TileId::new(tile as u16), direction)
        .map(|tile| usize::from(tile.get()))
}

fn sampled_hex_direction(rng: &mut RetailLcg) -> HexDirection {
    HexDirection::ALL[rng.next_sample_15() as usize % 6]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn final_tile_hash(tiles: &[GeneratedTerrainTile]) -> u32 {
        tiles.iter().fold(0x811c_9dc5, |hash, tile| {
            let province = tile
                .province
                .map_or(-1, |province| province.get() as i16)
                .to_le_bytes();
            [
                tile.terrain.retail() as u8,
                tile.river.map_or(0, RiverSegment::connection_code),
                tile.owner.map_or(-1, |owner| owner.get() as i8) as u8,
                tile.gate.map_or(-1, GenerationGate::code) as u8,
                province[0],
                province[1],
            ]
            .into_iter()
            .fold(hash, |hash, byte| {
                (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
            })
        })
    }

    #[test]
    fn parses_retail_defaults_and_case_sensitive_option_modifiers() {
        assert_eq!(
            RandomMapTuning::from_scenario_tag(b"earth"),
            RandomMapTuning {
                desert_quota: 200,
                mountain_quota: 150,
                hills_quota: 250,
                forest_quota: 250,
                swamp_quota: 150,
                river_count: 10,
                region_seed_rows: 14,
                region_seed_columns: 8,
            }
        );
        assert_eq!(
            RandomMapTuning::from_scenario_tag(b"@^>DMHFS PRc"),
            RandomMapTuning {
                desert_quota: 118,
                mountain_quota: 118,
                hills_quota: 197,
                forest_quota: 197,
                swamp_quota: 118,
                river_count: 20,
                region_seed_rows: 18,
                region_seed_columns: 10,
            }
        );
        assert_eq!(
            RandomMapTuning::from_scenario_tag(b"prefix @^>dmhfs prC"),
            RandomMapTuning {
                desert_quota: 300,
                mountain_quota: 300,
                hills_quota: 300,
                forest_quota: 300,
                swamp_quota: 300,
                river_count: 5,
                region_seed_rows: 10,
                region_seed_columns: 6,
            }
        );
        assert_eq!(
            RandomMapTuning::from_scenario_tag(b"@@^>D"),
            RandomMapTuning::from_scenario_tag(b"earth")
        );
    }

    #[test]
    fn keyword_matching_requires_exact_case_and_a_retail_boundary() {
        assert_eq!(scenario_keyword(b"Dune"), b"Dune");
        assert_eq!(scenario_keyword(b"Dune @^>d"), b"Dune");
        assert_eq!(scenario_keyword(b"Dune\0s"), b"Dune");
        assert_ne!(scenario_keyword(b"dune"), b"Dune");
        assert_ne!(scenario_keyword(b"Dunes"), b"Dune");
        assert_ne!(scenario_keyword(b"prefix Dune"), b"Dune");
    }

    fn plain(owner: u8, province: u16) -> GeneratedTerrainTile {
        GeneratedTerrainTile {
            terrain: PLAINS,
            owner: Some(TileOwnerTag::new(owner)),
            province: Some(ProvinceId::new(province)),
            river: None,
            gate: None,
        }
    }

    #[test]
    fn keyword_overrides_preserve_conditional_draw_order() {
        let original = [
            plain(0, 0),
            plain(1, 1),
            plain(6, 2),
            GeneratedTerrainTile {
                terrain: WATER,
                owner: Some(TileOwnerTag::new(23)),
                province: None,
                river: None,
                gate: None,
            },
        ];

        let mut dune_tiles = original;
        let mut dune_rng = RetailLcg::from_state(2);
        apply_scenario_keyword_override(&mut dune_tiles, b"Dune", &mut dune_rng);
        assert_eq!(
            dune_tiles.map(|tile| tile.terrain),
            [DESERT, DESERT, PLAINS, WATER]
        );
        assert_eq!(dune_rng.state(), 0xd54a_6449);

        let mut mirkwood_tiles = original;
        let mut mirkwood_rng = RetailLcg::from_state(2);
        apply_scenario_keyword_override(&mut mirkwood_tiles, b"Mirkwood", &mut mirkwood_rng);
        assert_eq!(
            mirkwood_tiles.map(|tile| (tile.terrain, tile.gate.map_or(-1, GenerationGate::code))),
            [(FOREST, 13), (PLAINS, -1), (FOREST, 13), (WATER, -1)]
        );
        assert_eq!(mirkwood_rng.state(), 0x56ce_5f37);

        let mut eclectia_tiles = original;
        let mut eclectia_rng = RetailLcg::from_state(2);
        apply_scenario_keyword_override(&mut eclectia_tiles, b"Eclectia", &mut eclectia_rng);
        assert_eq!(
            eclectia_tiles.map(|tile| (tile.terrain, tile.gate.map_or(-1, GenerationGate::code))),
            [(PLAINS, -1), (FOREST, 15), (PLAINS, -1), (WATER, -1)]
        );
        assert_eq!(eclectia_rng.state(), 0xd54a_6449);
    }

    #[test]
    fn north_edge_forest_spread_still_draws_for_off_map_neighbors() {
        let geometry = MapGeometry::new(MapTopology::Wrapping);
        let mut tiles = vec![plain(0, 0); TILE_COUNT];
        let mut rng = RetailLcg::from_state(1);
        assert_eq!(place_forest(&mut tiles, geometry, 0, 1, false, &mut rng), 1);
        let mut expected = RetailLcg::from_state(1);
        for _ in 0..6 {
            let _ = expected.next_sample_15();
        }
        assert_eq!(rng, expected);
        assert_eq!(tiles[0].terrain, FOREST);
    }

    #[test]
    fn unseeded_inland_water_uses_the_unsigned_owner_sentinel() {
        let mut tiles = vec![plain(0, 0); TILE_COUNT];
        tiles[0] = GeneratedTerrainTile {
            terrain: WATER,
            owner: None,
            province: None,
            ..tiles[0]
        };
        let mut tuning = RandomMapTuning::from_scenario_tag(b"ordinary");
        tuning.region_seed_rows = 1;
        tuning.region_seed_columns = 1;
        let regions = generate_water_region_ids(
            &tiles,
            MapGeometry::new(MapTopology::Bounded),
            tuning,
            &mut RetailLcg::from_state(1),
        );
        assert_eq!(regions[0], 232);
        assert!(regions[1..].iter().all(|&id| id == -1));
    }

    #[test]
    fn wrapping_and_bounded_maps_preserve_coastal_seeds_and_province_owners() {
        for topology in [MapTopology::Wrapping, MapTopology::Bounded] {
            for seed in [1_u32, 2, 9] {
                let mut rng = RetailLcg::from_state(seed);
                let generated = generate_random_map(b"ordinary", topology, &mut rng);
                assert_eq!(generated.tiles().len(), TILE_COUNT);
                assert_eq!(generated.provinces().len(), 120);
                let geometry = MapGeometry::new(topology);
                for (nation, &tile) in generated.seed_candidate_tiles().iter().enumerate() {
                    assert_eq!(generated.tile(tile).terrain, TerrainKind::Water);
                    let owner = Some(TileOwnerTag::new(nation as u8));
                    assert!(
                        geometry
                            .neighbors(tile)
                            .into_iter()
                            .flatten()
                            .any(|neighbor| generated.tile(neighbor).owner == owner),
                        "{topology:?} seed {seed}, tile {tile:?} must border nation {nation}"
                    );
                }
                for tile in generated.tiles() {
                    if tile.terrain == WATER {
                        assert!(tile.province.is_none());
                        assert!(tile.owner.and_then(TileOwnerTag::ocean_zone).is_some());
                    } else {
                        let id = tile.province.expect("land tile has a province");
                        let province = generated.provinces()[usize::from(id.get())];
                        assert_eq!(tile.owner, Some(TileOwnerTag::from_nation(province.owner)));
                    }
                }
            }
        }
    }

    #[test]
    fn setup_preview_reproduces_the_retail_map_and_rng_state() {
        let topology = MapTopology::Wrapping;
        let mut rng = RetailLcg::from_state(3_122_877_655);
        let generated = generate_random_map(b"ordinary", topology, &mut rng);
        assert_eq!(generated.provinces().len(), 120);
        assert_eq!(generated.tiles().len(), TILE_COUNT);
        let mut terrain_counts = [0_u32; 8];
        for tile in generated.tiles() {
            terrain_counts[tile.terrain as usize] += 1;
        }
        assert_eq!(terrain_counts, [440, 252, 250, 156, 150, 4_538, 343, 351]);
        assert_eq!(
            generated.seed_candidate_tiles(),
            &[
                2_987, 4_153, 2_044, 1_666, 3_319, 284, 259, 1_162, 245, 1_529, 1_863, 1_994,
                1_698, 2_838, 2_013, 3_775, 4_732, 2_836, 2_680, 3_813, 3_833, 4_060, 4_608,
            ]
            .map(TileId::new)
        );
        // Includes post-merge water owner tags from AssignOrCompactCityRegionIdsAndRebuildBorders.
        assert_eq!(final_tile_hash(generated.tiles()), 0xdf9d_e868);
        assert!(!generated.borders.is_empty());
        assert!(generated.borders.iter().all(|border| {
            let route = border.route;
            route.start_column != route.end_column || route.start_row != route.end_row
        }));
        assert_eq!(rng.state(), 0x46a4_5026);

        assert_eq!(
            setup_rng(hash_retail_scenario_tag(b"ordinary"), None)
                .unwrap()
                .state(),
            3_122_877_655
        );
        let sea_zone_marker_crt = RetailCrtRng::from_state(1);
        let preview =
            generate_random_setup_preview(b"ordinary", topology, sea_zone_marker_crt).unwrap();
        assert_eq!(preview.map, generated);
        assert_eq!(preview.final_map_lcg, rng);
        assert_eq!(preview.sea_zone_marker_crt, sea_zone_marker_crt);
        assert_eq!(
            generate_random_setup_preview_with_clock_seed(
                b"ordinary",
                topology,
                1,
                sea_zone_marker_crt,
            ),
            preview
        );
    }

    #[test]
    fn generated_map_preserves_region_classes_outside_the_terrain_domain() {
        let mut rng = RetailLcg::from_state(9);
        let generated = generate_random_map(b"ordinary", MapTopology::Wrapping, &mut rng);
        assert!(
            generated
                .provinces()
                .iter()
                .any(|province| province.region_class > TerrainKind::Farmland as u8)
        );
    }

    #[test]
    fn setup_preview_requires_a_clock_seed_for_a_zero_hash() {
        assert_eq!(
            setup_rng(0, None),
            Err(RandomSetupPreviewError::ClockSeedRequired)
        );
        let mut fallback = RetailLcg::from_state(0x1234_5678);
        fallback.advance();
        assert_eq!(setup_rng(0, Some(0x1234_5678)), Ok(fallback));
        let mut nonzero = RetailLcg::from_state(u32::MAX);
        nonzero.advance();
        assert_eq!(setup_rng(-1, Some(0x1234_5678)), Ok(nonzero));
    }

    #[cfg(feature = "oracle")]
    #[test]
    fn trace_preserves_retail_stage_boundaries_when_requested() {
        let mut rng = RetailLcg::from_state(3_122_877_655);
        let trace = trace_random_map_terrain(b"ordinary", MapTopology::Wrapping, &mut rng);
        let final_attempt = trace.attempts.last().unwrap();
        assert_eq!(trace.initial_map_lcg, 0xba23_54d7);
        assert_eq!(trace.attempts.len(), 1);
        assert_eq!(
            final_attempt.after_keyword,
            RandomMapTerrainStageTrace {
                map_lcg: 0xd938_b2f4,
                tile_hash: 0x099d_e4c5,
                terrain_counts: [440, 252, 250, 156, 150, 4_538, 343, 351],
                river_tile_count: 72,
            }
        );
        assert!(final_attempt.accepted);
        assert_eq!(final_attempt.rotation_column, 26);
        assert_eq!(final_attempt.map_lcg_after_validation, 0x46a4_5026);
        assert_eq!(trace.final_map_lcg, 0x46a4_5026);
        assert_eq!(rng.state(), trace.final_map_lcg);
    }
}
