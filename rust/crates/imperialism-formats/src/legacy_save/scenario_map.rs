use super::conversions::{option_i8, optional_u8};
use super::parse::MapFormat;
use super::project::{province_land, province_record, province_table};
use super::{
    PROVINCE_COUNT, PROVINCE_FIXED_SERIALIZED_SIZE, SCENARIO_NAME_BYTES,
    SCENARIO_NAME_HEADER_BYTES, TERRAIN_TILE_SERIALIZED_SIZE,
};
use crate::legacy_stream::LegacyStream;
use imperialism_model::{
    MapMgr, MapTopology, ProvinceId, ProvinceRecords, STRATEGIC_MAP_WIDTH, STRATEGIC_TILE_COUNT,
    TerrainKind, TileId, TileOwnerTag,
};

// TSimMgr::LoadScenario sets the no-horizontal-wrap flag to 1 (0x57ca5d)
// before TMapMgr::GenerateMap rebuilds region borders and province links.
const SCENARIO_TOPOLOGY: MapTopology = MapTopology::Bounded;
const PROVINCE_BYTES: usize =
    PROVINCE_FIXED_SERIALIZED_SIZE + SCENARIO_NAME_HEADER_BYTES + SCENARIO_NAME_BYTES;
const EXPECTED_BYTES: usize =
    STRATEGIC_TILE_COUNT * TERRAIN_TILE_SERIALIZED_SIZE + PROVINCE_COUNT * PROVINCE_BYTES;

pub(crate) fn decode_scenario_map(bytes: &[u8]) -> Result<(MapMgr, ProvinceRecords), String> {
    if bytes.len() != EXPECTED_BYTES {
        return Err(format!(
            "scenario map has {} bytes; expected {EXPECTED_BYTES}",
            bytes.len()
        ));
    }

    let mut stream = LegacyStream::new(bytes);
    let mut tiles = Vec::with_capacity(STRATEGIC_TILE_COUNT);
    for id in TileId::all() {
        let mut tile = MapFormat::Scenario
            .read_tile(&mut stream)
            .ok_or("truncated scenario tile")?;
        // LoadScenarioMapStateFromTableResource clears stale wrap art on left-edge water.
        if id.get().is_multiple_of(STRATEGIC_MAP_WIDTH)
            && tile.terrain_kind == TerrainKind::Water.retail()
        {
            tile.water_adjacency_mask = 0;
            tile.adjacency_mask_b = 0;
            tile.sprite_variant = 0;
        }
        tiles.push(tile.tile_state().map_err(|error| error.to_string())?);
    }

    // Fixed .map files discard the transient links. Rebuild the populated prefixes
    // and both owner fields before validating the remaining province metadata.
    let mut records = (0..PROVINCE_COUNT)
        .map(|_| MapFormat::Scenario.read_province(&mut stream))
        .collect::<Option<Vec<_>>>()
        .ok_or("truncated scenario province")?;
    for record in &mut records {
        record.linked_region_count = 0;
        record.adjacent_region_count = 0;
        record.resource_presence_mask = 0;
    }
    for (id, tile) in TileId::all().zip(&tiles) {
        if tile.terrain == TerrainKind::Water {
            continue;
        }
        let province = tile.province.ok_or("invalid scenario land tile province")?;
        let record = &mut records[usize::from(province.get())];
        let count = record.linked_region_count as usize;
        if count == 0 {
            let owner = option_i8(tile.owner_nation.map(TileOwnerTag::get));
            record.owner_nation = owner;
            record.former_owner_nation = owner;
        }
        *record
            .linked_tile_indices
            .get_mut(count)
            .ok_or("too many linked tiles in scenario province")? = id.get() as i16;
        record.linked_region_count += 1;
        for resource in tile.edge_resources.into_iter().flatten() {
            record.resource_presence_mask |= 1_i8.wrapping_shl(u32::from(resource.retail()));
        }
    }

    let land = province_table(&records, province_land).map_err(|error| error.to_string())?;
    let provinces = province_table(&records, province_record).map_err(|error| error.to_string())?;
    let mut map = MapMgr::from_parts(SCENARIO_TOPOLOGY, tiles, land);
    map.index_province_neighbors(records[0].adjacent_region_ids.len());
    assign_sequential_region_classes(&mut map);
    Ok((map, provinces))
}

/// TMapMgr::GenerateMap numbers connected components in province order.
fn assign_sequential_region_classes(map: &mut MapMgr) {
    let mut next_class = 0;
    let mut pending = Vec::new();
    for id in ProvinceId::all() {
        let province = &map.provinces[id];
        if province.linked_tiles.is_empty() || province.region_class.is_some() {
            continue;
        }
        let class = optional_u8(next_class);
        next_class = next_class.wrapping_add(1);
        pending.push(id);
        while let Some(current) = pending.pop() {
            let record = &mut map.provinces[current];
            if record.region_class != class {
                record.region_class = class;
                pending.extend(record.adjacency.iter().rev());
            }
        }
    }
}

#[test]
fn scenario_links_replace_stale_records_before_projection() {
    use imperialism_model::{NationId, ResourceKind};

    let mut bytes = vec![0; EXPECTED_BYTES];
    let (tiles, records) = bytes.split_at_mut(STRATEGIC_TILE_COUNT * TERRAIN_TILE_SERIALIZED_SIZE);
    for (index, tile) in tiles
        .as_chunks_mut::<TERRAIN_TILE_SERIALIZED_SIZE>()
        .0
        .iter_mut()
        .enumerate()
    {
        let province = [0_i16, 0, 1, -1, 2].get(index).copied().unwrap_or(-1);
        if province == -1 {
            tile[0] = TerrainKind::Water.retail() as u8;
        }
        tile[0x14..0x16].copy_from_slice(&province.to_be_bytes());
        tile[0x11..0x13].fill(ResourceKind::Grain.retail());
    }
    tiles[4] = 3; // First tile's owner wins.
    for record in records
        .as_chunks_mut::<PROVINCE_BYTES>()
        .0
        .iter_mut()
        .take(3)
    {
        record[..2].fill(99);
        record[8] = 99;
        record[0x3a] = 99;
        record[0xa2..=0xa3].fill(0xff);
    }

    let (map, provinces) = decode_scenario_map(&bytes).unwrap();
    let owner = Some(NationId::new(3));
    assert_eq!(provinces[ProvinceId::new(0)].owner, owner);
    let first = &map.provinces[ProvinceId::new(0)];
    assert_eq!(first.former_owner, owner);
    assert_eq!(first.linked_tiles, [TileId::new(0), TileId::new(1)]);
    assert_eq!(first.adjacency, &[ProvinceId::new(1)]);
    assert_eq!(first.adjacency_anchor_tiles, [TileId::new(2)]);
    assert_eq!(first.resource_presence_mask, 2);
    assert_eq!(map.provinces[ProvinceId::new(1)].region_class, Some(0));
    assert_eq!(map.provinces[ProvinceId::new(2)].region_class, Some(1));
}
