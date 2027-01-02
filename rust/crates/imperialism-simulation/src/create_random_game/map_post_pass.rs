use super::*;
use imperialism_model::{
    BorderInfluenceMode, MajorNationId, MapGeometry, MapMgr, ProvinceId, ProvinceRecord,
    ProvinceRecords, ProvinceTable, RetailLcg, RiverSegment, TerrainKind, TileFlags, TileId,
    TileOwnerTag,
};

/// `ComputeRepresentativeTileIndexForNation(..., wrapBias = 1)` followed by the
/// `TCitySiteView` owned-territory clamp and the base `TMapDialog` viewport clamp.
/// At the Normal+ start boundary the human nation has no home tile, so retail includes
/// every tile it owns in both the representative and CitySite bounds.
pub fn capital_selection_view_origin(world: &MapMgr, human_nation: MajorNationId) -> TileId {
    const VIEWPORT_TILE_SPAN: i32 = 9;

    let owner = TileOwnerTag::from_nation(human_nation.nation());
    let geometry = world.geometry();
    let center = world
        .representative_tile_index_for_nation(human_nation.nation(), None, true)
        .expect("random-game human nation must own capital-selection territory");
    let mut min_column = i32::MAX;
    let mut max_column = i32::MIN;
    let mut min_row = i32::MAX;
    let mut max_row = i32::MIN;

    for tile in TileId::all() {
        if world[tile].owner_nation != Some(owner) {
            continue;
        }
        let (row, column) = geometry.row_column(tile);
        let row = i32::from(row);
        let column = i32::from(column);
        min_column = min_column.min(column);
        max_column = max_column.max(column);
        min_row = min_row.min(row);
        max_row = max_row.max(row);
    }

    // Retail applies the upper bound last even when the bounds cross.
    let (row, column) = geometry.row_column(center);
    world.viewport_origin_from_upper_left(
        i32::from(column)
            .max(min_column - 1)
            .min(max_column + 3 - VIEWPORT_TILE_SPAN),
        i32::from(row).max(min_row - 1).min(max_row - 5),
    )
}

/// Preview-time tile post-passes from `TMapMgr::BuildOrLoadGlobalMapStateForSession`.
pub(super) fn apply_tile_post_passes(
    preview: &RandomSetupPreview,
    map_lcg: &mut RetailLcg,
) -> MapMgr {
    let map = &preview.map;
    let geometry = MapGeometry::new(preview.topology);
    let tiles: Vec<_> = TileId::all()
        .map(|tile| tile_from_generated(map, geometry, tile, map_lcg))
        .collect();
    let mut world = MapMgr::new(preview.topology, tiles);
    world.scenario_tag = preview.scenario_tag.clone();
    for (index, generated) in map.provinces().iter().enumerate() {
        let province = &mut world.provinces[ProvinceId::new(index as u16)];
        province.former_owner = Some(generated.owner);
        province.region_class = Some(generated.region_class);
    }
    index_province_tiles(&mut world);
    world.index_province_neighbors(usize::MAX);
    assign_province_fallback_capitals(&mut world, map_lcg);

    guarantee_resources(&mut world.tiles[..], map_lcg);
    let rivers = map
        .tiles()
        .iter()
        .map(|tile| tile.river.map_or(0, RiverSegment::connection_code));
    world.pending_river_mouth_tile =
        assign_fresh_map_pictures(&mut world.tiles[..], rivers, geometry, map_lcg);
    world.map_data_ready = true;
    for tile in TileId::all() {
        world.update_tile_neighbor_border_influence_counters(tile, BorderInfluenceMode::FreshMap);
    }
    world
}

/// Snapshot the low resource bits before fallback capitals and `GuaranteeResources`
/// change the terrain. Linked tiles retain their original table order.
fn index_province_tiles(world: &mut MapMgr) {
    for tile in TileId::all() {
        let state = &world.tiles[usize::from(tile.get())];
        if state.terrain == TerrainKind::Water {
            continue;
        }
        let Some(id) = state.province else { continue };
        let province = &mut world.provinces[id];
        province.linked_tiles.push(tile);
        for resource in state.edge_resources.into_iter().flatten() {
            if resource.retail() < 8 {
                province.resource_presence_mask |= 1 << resource.retail();
            }
        }
    }
}

/// `TMapMgr::RebuildTileOwnerNeighborCachesAndFallbackAssignments` (0x0050f860).
/// Prefer flat interior tiles, then any interior tile, then any linked tile.
/// Each populated province consumes exactly one draw.
pub(super) fn assign_province_fallback_capitals(world: &mut MapMgr, map_lcg: &mut RetailLcg) {
    let geometry = world.geometry();
    for province in ProvinceId::all() {
        let linked = &world.provinces[province].linked_tiles;
        if linked.is_empty() {
            continue;
        }
        let mut interior: Vec<_> = linked
            .iter()
            .copied()
            .filter(|&tile| {
                geometry
                    .neighbors(tile)
                    .into_iter()
                    .flatten()
                    .all(|neighbor| {
                        world[neighbor]
                            .province
                            .is_none_or(|other| other == province)
                    })
            })
            .collect();
        let flat = |&tile: &TileId| {
            matches!(
                world[tile].terrain,
                TerrainKind::Plains | TerrainKind::Farmland
            )
        };
        if interior.iter().any(flat) {
            interior.retain(flat);
        }
        let candidates = if interior.is_empty() {
            linked
        } else {
            &interior
        };
        let chosen = candidates[map_lcg.next_sample_15() as usize % candidates.len()];
        initialize_tile_neighbor_connection_mask_if_needed(world, chosen);
        world[chosen].flags = TileFlags::PROVINCE_ANCHOR_STATE;
        world.provinces[province].city_tile = Some(chosen);
    }
}

/// The records of the provinces when the game starts on a finished random map.
pub(super) fn new_provinces(world: &MapMgr) -> ProvinceRecords {
    ProvinceTable::from_fn(|province| {
        let land = &world.provinces[province];
        let active = land.former_owner.is_some()
            && land.linked_tiles.iter().any(|&tile| {
                world[tile].flags.contains(TileFlags::PROVINCE_ANCHOR_STATE)
                    && world[tile].region.is_some()
            });
        let record = ProvinceRecord::default();
        ProvinceRecord {
            owner: land.former_owner,
            last_turn_tick: if active { 0 } else { record.last_turn_tick },
            ..record
        }
    })
}

/// Capital placement can move anchors and change neighboring terrain.
pub(super) fn finish_province_links(world: &mut MapMgr) {
    for province in ProvinceId::all() {
        let record = &world.provinces[province];
        if record.former_owner.is_none() {
            continue;
        }
        let capital = record
            .city_tile
            .expect("generated province has a fallback capital");
        let (primary, secondary) = world.province_neighbor_links(province, capital);
        let record = &mut world.provinces[province];
        record.primary_neighbor_tile = Some(primary);
        record.secondary_neighbor_tile = Some(secondary);
    }
}
