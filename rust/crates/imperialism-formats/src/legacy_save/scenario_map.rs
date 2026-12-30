use super::model::{LegacyProvince, LegacyTerrainTile};
use super::parse::MapFormat;
use super::project::province_table;
use super::{
    PROVINCE_COUNT, PROVINCE_FIXED_SERIALIZED_SIZE, SCENARIO_NAME_BYTES,
    SCENARIO_NAME_HEADER_BYTES, TERRAIN_TILE_SERIALIZED_SIZE,
};
use crate::legacy_stream::LegacyStream;
use imperialism_core::{
    MapGeometry, MapMgr, MapTopology, STRATEGIC_TILE_COUNT, TerrainKind, TileId, TileState,
};

// TSimMgr::LoadScenario sets the no-horizontal-wrap flag to 1 (0x57ca5d)
// before TMapMgr::GenerateMap rebuilds region borders and province links.
const SCENARIO_TOPOLOGY: MapTopology = MapTopology::Bounded;
const EXPECTED_BYTES: usize = STRATEGIC_TILE_COUNT * TERRAIN_TILE_SERIALIZED_SIZE
    + PROVINCE_COUNT
        * (PROVINCE_FIXED_SERIALIZED_SIZE + SCENARIO_NAME_HEADER_BYTES + SCENARIO_NAME_BYTES);

pub(crate) fn decode_scenario_map(bytes: &[u8]) -> Result<MapMgr, String> {
    if bytes.len() != EXPECTED_BYTES {
        return Err(format!(
            "scenario map has {} bytes; expected {EXPECTED_BYTES}",
            bytes.len()
        ));
    }

    let mut stream = LegacyStream::new(bytes);
    let mut legacy_tiles = (0..STRATEGIC_TILE_COUNT)
        .map(|_| MapFormat::Scenario.read_tile(&mut stream))
        .collect::<Option<Vec<_>>>()
        .ok_or("truncated scenario tile")?;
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
    let mut legacy_provinces = (0..PROVINCE_COUNT)
        .map(|_| MapFormat::Scenario.read_province(&mut stream))
        .collect::<Option<Vec<_>>>()
        .ok_or("truncated scenario province")?;
    rebuild_loaded_provinces(&legacy_tiles, &mut legacy_provinces)?;
    let provinces = province_table(&legacy_provinces).map_err(|error| error.to_string())?;
    Ok(MapMgr::from_parts(SCENARIO_TOPOLOGY, tiles, provinces))
}

/// `TMapMgr::RebuildTileOwnerNeighborCachesAndFallbackAssignments` rebuilds the
/// transient province links discarded by fixed `.map` tables before class assignment.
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
    for (province_index, province) in provinces.iter_mut().enumerate() {
        let linked_count = province.linked_region_count as usize;
        if linked_count == 0 {
            continue;
        }
        let linked_tiles = &province.linked_tile_indices[..linked_count];
        let owner = tiles[linked_tiles[0] as usize].owner_nation;
        province.owner_nation = owner;
        province.former_owner_nation = owner;

        for &tile_index in linked_tiles {
            for neighbor in geometry
                .neighbors(TileId::new(tile_index as u16))
                .into_iter()
                .flatten()
            {
                let adjacent = tiles[usize::from(neighbor.get())].city_record_index;
                if adjacent == -1
                    || adjacent as usize == province_index
                    || province.adjacent_region_ids.contains(&adjacent)
                {
                    continue;
                }
                let count = province.adjacent_region_count as usize;
                if count < province.adjacent_region_ids.len() {
                    province.adjacent_region_ids[count] = adjacent;
                    province.adjacent_region_anchor_tiles[count] = neighbor.get() as i16;
                    province.adjacent_region_count += 1;
                }
            }
            for resource in tiles[tile_index as usize].edge_resources {
                if resource >= 0 {
                    province.resource_presence_mask |= 1_i8.wrapping_shl(resource as u32);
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
