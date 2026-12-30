use super::model::{LegacyProvince, LegacyTerrainTile};
use super::project::province_table;
use imperialism_core::{
    MapGeometry, MapMgr, MapTopology, STRATEGIC_TILE_COUNT, TerrainKind, TileId, TileState,
};

// TSimMgr::LoadScenario sets the no-horizontal-wrap flag to 1 (0x57ca5d)
// before TMapMgr::GenerateMap rebuilds region borders and province links.
const SCENARIO_TOPOLOGY: MapTopology = MapTopology::Bounded;
const TILE_BYTES: usize = 0x24;
const PROVINCE_BYTES: usize = 0xa4;
const PROVINCE_NAME_HEADER_BYTES: usize = 2;
const PROVINCE_NAME_BYTES: usize = 0x20;
const PROVINCE_COUNT: usize = 0x180;
const EXPECTED_BYTES: usize = STRATEGIC_TILE_COUNT * TILE_BYTES
    + PROVINCE_COUNT * (PROVINCE_BYTES + PROVINCE_NAME_HEADER_BYTES + PROVINCE_NAME_BYTES);

pub(crate) fn decode_scenario_map(bytes: &[u8]) -> Result<MapMgr, String> {
    if bytes.len() != EXPECTED_BYTES {
        return Err(format!(
            "scenario map has {} bytes; expected {EXPECTED_BYTES}",
            bytes.len()
        ));
    }

    let (tile_bytes, mut province_bytes) = bytes.split_at(STRATEGIC_TILE_COUNT * TILE_BYTES);
    let (records, _) = tile_bytes.as_chunks::<TILE_BYTES>();
    let mut legacy_tiles = records.iter().map(scenario_tile).collect::<Vec<_>>();
    // TMapMgr::LoadScenarioMapStateFromTableResource clears stale wrap
    // art on water tiles at the left edge of the bounded scenario map.
    for tile in legacy_tiles
        .iter_mut()
        .step_by(imperialism_core::STRATEGIC_MAP_WIDTH as usize)
    {
        if tile.terrain_kind == TerrainKind::Water.retail() {
            tile.water_adjacency_mask = 0;
            tile.adjacency_mask_b = 0;
            tile.sprite_variant = 0;
        }
    }
    let tiles: Vec<TileState> = legacy_tiles
        .iter()
        .map(LegacyTerrainTile::tile_state)
        .collect::<super::LoadResult<_>>()
        .map_err(|error| error.to_string())?;
    let mut legacy_provinces = Vec::with_capacity(PROVINCE_COUNT);
    for _ in 0..PROVINCE_COUNT {
        let (record, rest) = province_bytes.split_at(PROVINCE_BYTES);
        let (_, rest) = rest.split_at(PROVINCE_NAME_HEADER_BYTES);
        let (name, rest) = rest.split_at(PROVINCE_NAME_BYTES);
        province_bytes = rest;
        legacy_provinces.push(scenario_province(
            record,
            crate::windows_1252::decode_fixed(name),
        ));
    }
    rebuild_loaded_provinces(&legacy_tiles, &mut legacy_provinces)?;
    let provinces = province_table(&legacy_provinces).map_err(|error| error.to_string())?;
    Ok(MapMgr::from_parts(SCENARIO_TOPOLOGY, tiles, provinces))
}

/// `TMapMgr::RebuildTileOwnerNeighborCachesAndFallbackAssignments` rebuilds the
/// transient province links discarded by fixed `.map` tables before class assignment.
#[allow(clippy::needless_range_loop)]
fn rebuild_loaded_provinces(
    tiles: &[LegacyTerrainTile],
    provinces: &mut [LegacyProvince],
) -> Result<(), String> {
    for province in provinces.iter_mut() {
        province.linked_region_count = 0;
        province.linked_tile_indices.fill(-1);
        province.adjacent_region_count = 0;
        province.adjacent_region_ids.fill(-1);
        province.adjacent_region_anchor_tiles.fill(-1);
        province.resource_presence_mask = 0;
    }

    for (tile_index, tile) in tiles.iter().enumerate() {
        if tile.terrain_kind == TerrainKind::Water.retail() {
            continue;
        }
        let province = provinces
            .get_mut(tile.city_record_index as usize)
            .ok_or("invalid scenario land tile province")?;
        let count = province.linked_region_count as usize;
        *province
            .linked_tile_indices
            .get_mut(count)
            .ok_or("too many linked tiles in scenario province")? = tile_index as i16;
        province.linked_region_count += 1;
    }

    let geometry = MapGeometry::new(SCENARIO_TOPOLOGY);
    for province_index in 0..provinces.len() {
        let linked_count = provinces[province_index].linked_region_count as usize;
        if linked_count == 0 {
            continue;
        }
        let linked_tiles = provinces[province_index].linked_tile_indices[..linked_count].to_vec();
        let owner = tiles[linked_tiles[0] as usize].owner_nation;
        provinces[province_index].owner_nation = owner;
        provinces[province_index].former_owner_nation = owner;

        for tile_index in linked_tiles {
            for neighbor in geometry
                .neighbors(TileId::new(tile_index as u16))
                .into_iter()
                .flatten()
            {
                let adjacent = tiles[usize::from(neighbor.get())].city_record_index;
                if adjacent == -1 || adjacent as usize == province_index {
                    continue;
                }
                if provinces[province_index]
                    .adjacent_region_ids
                    .contains(&adjacent)
                {
                    continue;
                }
                let count = provinces[province_index].adjacent_region_count as usize;
                if count < provinces[province_index].adjacent_region_ids.len() {
                    provinces[province_index].adjacent_region_ids[count] = adjacent;
                    provinces[province_index].adjacent_region_anchor_tiles[count] =
                        neighbor.get() as i16;
                    provinces[province_index].adjacent_region_count += 1;
                }
            }
            for resource in tiles[tile_index as usize].edge_resources {
                if resource >= 0 {
                    provinces[province_index].resource_presence_mask |=
                        1_i8.wrapping_shl(resource as u32);
                }
            }
        }
    }

    assign_sequential_region_classes(provinces);
    Ok(())
}

/// Loaded maps leave `regionClassA3` unset. `TMapMgr` assigns one sequential class to
/// each connected component of populated province records before nation setup reads it.
fn assign_sequential_region_classes(provinces: &mut [LegacyProvince]) {
    let mut next_class = 0_i8;
    for province in 0..provinces.len() {
        if provinces[province].linked_tile_indices[0] != -1
            && provinces[province].region_class == -1
        {
            assign_region_class(provinces, province, next_class);
            next_class += 1;
        }
    }
}

fn assign_region_class(provinces: &mut [LegacyProvince], province: usize, class: i8) {
    if provinces[province].region_class == class {
        return;
    }
    provinces[province].region_class = class;
    let count = usize::try_from(provinces[province].adjacent_region_count.max(0)).unwrap();
    let adjacent = provinces[province].adjacent_region_ids[..count].to_vec();
    for adjacent in adjacent {
        assign_region_class(provinces, adjacent as usize, class);
    }
}

fn scenario_tile(bytes: &[u8; TILE_BYTES]) -> LegacyTerrainTile {
    LegacyTerrainTile {
        terrain_kind: bytes[0] as i8,
        sprite_variant: bytes[1],
        river_sprite: bytes[2],
        former_owner_nation: bytes[3] as i8,
        owner_nation: bytes[4] as i8,
        secondary_owner_nation: bytes[0x18] as i8,
        owner_border_mask: bytes[7],
        city_border_mask: bytes[8],
        water_adjacency_mask: bytes[9],
        region: bytes[5] as i8,
        adjacency_bits: bytes[6],
        adjacency_mask_a: bytes[0x0a],
        adjacency_mask_b: bytes[0x0b],
        development_classes: bytes[0x0c] as i8,
        pending_development_visibility: bytes[0x0d],
        recruit_search_visited: bytes[0x0e],
        per_tile_visited: bytes[0x0f] as i8,
        marker_slot_index: bytes[0x10] as i8,
        edge_resources: [bytes[0x11] as i8, bytes[0x12] as i8],
        gate: bytes[0x13] as i8,
        city_record_index: be_i16_at(bytes, 0x14),
        action_state: bytes[0x16] as i8,
        rail_flags: bytes[0x17],
        tile_action_ordinal: be_i16_at(bytes, 0x1a),
        active_flags: be_u16_at(bytes, 0x1c),
    }
}

fn scenario_province(bytes: &[u8], name: String) -> LegacyProvince {
    LegacyProvince {
        owner_nation: bytes[0] as i8,
        former_owner_nation: bytes[1] as i8,
        development_stage: bytes[2] as i8,
        fort_level: bytes[3] as i8,
        city_tile: be_i16_at(bytes, 4),
        last_turn_tick: be_i16_at(bytes, 6),
        adjacent_region_count: bytes[8] as i8,
        adjacent_region_ids: std::array::from_fn(|index| be_i16_at(bytes, 0x0a + index * 2)),
        adjacent_region_anchor_tiles: std::array::from_fn(|index| {
            be_i16_at(bytes, 0x22 + index * 2)
        }),
        linked_region_count: bytes[0x3a] as i8,
        secondary_neighbor_tile: be_i16_at(bytes, 0x3e),
        primary_neighbor_tile: be_i16_at(bytes, 0x40),
        linked_tile_indices: std::array::from_fn(|index| be_i16_at(bytes, 0x42 + index * 2)),
        resource_development_by_type: std::array::from_fn(|index| {
            be_i16_at(bytes, 0x82 + index * 2)
        }),
        city_score: i32::from_be_bytes(bytes[0x9c..0xa0].try_into().unwrap()),
        navy_order_reachable: bytes[0xa0],
        explored_by_nation_mask: bytes[0xa1],
        resource_presence_mask: bytes[0xa2] as i8,
        region_class: bytes[0xa3] as i8,
        name,
    }
}

fn be_i16_at(bytes: &[u8], offset: usize) -> i16 {
    i16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn be_u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
