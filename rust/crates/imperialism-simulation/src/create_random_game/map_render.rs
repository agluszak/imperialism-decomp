use super::*;
use imperialism_model::{
    HexDirection, HexDirectionTable, MajorNationId, MapGeometry, ResourceKind, ResourceTable,
    RetailLcg, RiverSprite, STRATEGIC_MAP_WIDTH, TerrainKind, TileFlags, TileId, TileOwnerTag,
    TileRendering, TileState,
};

/// `TMapMgr::UpdateStrategicMapTileIconVariantState` (0x00511610).
/// Only the generated terrain is needed to detect coastal water, so resources
/// can be rolled in map order as each tile enters the game.
pub(super) fn tile_from_generated(
    map: &GeneratedMap,
    geometry: MapGeometry,
    id: TileId,
    map_lcg: &mut RetailLcg,
) -> TileState {
    use ResourceKind::*;
    use TerrainKind::*;

    let generated = map.tile(id);
    let major_owner = generated
        .owner
        .and_then(TileOwnerTag::nation)
        .and_then(MajorNationId::from_nation)
        .is_some();
    let mut roll = |chance: u32| map_lcg.next_sample_15() % 100 < chance;
    let first = match generated.terrain {
        Water => geometry
            .neighbors(id)
            .into_iter()
            .flatten()
            .any(|neighbor| map.tile(neighbor).terrain != Water)
            .then_some(Fish),
        Plains if roll(10) => Some(Cotton),
        // The horse roll is consumed even when the owner cannot receive horses.
        Plains if roll(5) && major_owner => Some(Horses),
        Plains => Some(if roll(36) { Livestock } else { Grain }),
        Farmland => Some(if roll(55) { Grain } else { Fruit }),
        Forest => Some(Timber),
        Swamp | Desert => roll(15).then_some(Oil),
        Hills if roll(12) => Some(Wool),
        Hills | Mountain => roll(20).then(|| if roll(50) { Coal } else { Iron }),
    };
    let mut edge_resources = [first, None];
    if generated.terrain == Mountain {
        // Only non-majors roll for gems before gold. Fill the first free edge.
        edge_resources[usize::from(first.is_some())] = if !major_owner && roll(10) {
            Some(Gems)
        } else {
            roll(15).then_some(Gold)
        };
    }

    let mut tile = TileState {
        terrain: generated.terrain,
        owner_nation: generated.owner,
        // Retail stamps former owners from the generation owners before Accept.
        former_owner_nation: generated.owner,
        province: generated.province,
        gate: generated.gate.map_or(-1, |gate| gate.code()),
        edge_resources,
        ..Default::default()
    };
    tile.gate = resolve_region_tile_subtype_code(&tile, usize::from(id.get()));
    tile
}

/// `TMapMgr::ResolveRegionTileSubtypeCodeForTileIndex` (0x00514210).
pub(super) fn resolve_region_tile_subtype_code(tile: &TileState, index: usize) -> i8 {
    let edge0 = tile.edge_resources[0];
    match tile.terrain {
        TerrainKind::Plains => match edge0 {
            Some(ResourceKind::Cotton) => 2,
            Some(ResourceKind::Horses) => 4,
            Some(ResourceKind::Livestock) => 3,
            _ if tile.flags.contains(TileFlags::RECRUITMENT_RESERVED) => 0xe,
            _ => 1,
        },
        TerrainKind::Forest => {
            if tile.gate == -1 {
                0xd
            } else {
                tile.gate
            }
        }
        TerrainKind::Hills => i8::from(edge0 != Some(ResourceKind::Wool)) + 7,
        TerrainKind::Mountain => 9,
        TerrainKind::Swamp => 0xa,
        TerrainKind::Desert => {
            if tile.gate != -1 {
                tile.gate
            } else {
                let row = index / usize::from(STRATEGIC_MAP_WIDTH);
                if !(0xf..=0x2d).contains(&row) {
                    0xc
                } else {
                    0xb
                }
            }
        }
        TerrainKind::Farmland => i8::from(edge0 != Some(ResourceKind::Grain)) + 5,
        TerrainKind::Water => 0,
    }
}

/// `TMapMgr::GuaranteeResources` (0x00511a70).
pub(super) fn guarantee_resources(tiles: &mut [TileState], map_lcg: &mut RetailLcg) {
    for nation in MajorNationId::all() {
        let owner = TileOwnerTag::from_nation(nation.nation());
        let linked: Vec<usize> = tiles
            .iter()
            .enumerate()
            .filter_map(|(index, tile)| (tile.owner_nation == Some(owner)).then_some(index))
            .collect();
        if linked.is_empty() {
            continue;
        }

        // Both guarantees use the stock observed before either placement.
        let mut present = ResourceTable::<bool>::default();
        for &index in &linked {
            for resource in tiles[index].edge_resources.into_iter().flatten() {
                present[resource] = true;
            }
        }
        for resource in [ResourceKind::Coal, ResourceKind::Iron] {
            if !present[resource] {
                place_guaranteed_resource(tiles, &linked, map_lcg, resource);
            }
        }
    }
}

fn place_guaranteed_resource(
    tiles: &mut [TileState],
    linked: &[usize],
    map_lcg: &mut RetailLcg,
    resource: ResourceKind,
) {
    let vacant = linked.iter().copied().find(|&index| {
        matches!(tiles[index].gate, 8 | 9) && tiles[index].edge_resources[0].is_none()
    });
    let index = vacant.unwrap_or_else(|| {
        loop {
            let index = linked[map_lcg.next_sample_15() as usize % linked.len()];
            if !matches!(tiles[index].gate, 8 | 9) {
                tiles[index].gate = 8;
                break index;
            }
        }
    });
    tiles[index].edge_resources = [Some(resource), None];
    tiles[index].gate = resolve_region_tile_subtype_code(&tiles[index], index);
}

/// Fresh-map `TMapMgr::AssignPictToTile` pass after `GuaranteeResources`.
/// Each connection is consumed once. Later tiles read the finished pictures.
pub(super) fn assign_fresh_map_pictures(
    tiles: &mut [TileState],
    river_connections: impl ExactSizeIterator<Item = u8>,
    geometry: MapGeometry,
    map_lcg: &mut RetailLcg,
) -> Option<TileId> {
    assert_eq!(river_connections.len(), tiles.len());
    let mut pending = None;
    for (index, connection) in river_connections.enumerate() {
        if assign_picture_to_tile_for_rng(tiles, geometry, index, connection, map_lcg) {
            pending.get_or_insert(TileId::new(index as u16));
        }
    }
    pending
}

pub(super) fn assign_picture_to_tile_for_rng(
    tiles: &mut [TileState],
    geometry: MapGeometry,
    index: usize,
    connection: u8,
    map_lcg: &mut RetailLcg,
) -> bool {
    use TerrainKind::{Hills, Mountain, Water};
    let terrain = tiles[index].terrain;
    let gate = tiles[index].gate;
    let neighbors = HexDirectionTable::from_array(
        geometry
            .neighbors(TileId::new(index as u16))
            .map(|tile| tile.map(|id| usize::from(id.get()))),
    );
    let same_gate = |direction| neighbors[direction].is_some_and(|other| tiles[other].gate == gate);
    let mut variant = u8::from(terrain == Mountain && map_lcg.next_sample_15() & 1 != 0);
    let mut transition = 0;
    let mut secondary = 0;
    for direction in HexDirection::ALL {
        let Some(other) = neighbors[direction] else {
            continue;
        };
        let adjacent = tiles[other].terrain;
        if terrain == Water {
            if adjacent != Water {
                secondary |= direction.bit();
                if map_lcg.next_sample_15() & 1 != 0 {
                    variant |= direction.bit();
                }
            }
            continue;
        }
        if same_gate(direction) {
            transition |= direction.bit();
            if gate == 0x0b {
                // The last matching direction supplies the desert variant.
                variant = match (
                    same_gate(direction.previous_clockwise()),
                    same_gate(direction.next_clockwise()),
                ) {
                    (false, false) => 0,
                    (true, true) => 1,
                    (true, false) => 2,
                    (false, true) => 3,
                };
            }
        }
        match (terrain, adjacent) {
            (Hills, Hills) => transition |= direction.bit(),
            (Hills, Mountain) | (Mountain, Hills) => secondary |= direction.bit(),
            _ => {}
        }
    }

    let mut pending = false;
    let river = if terrain == Water && secondary == 0 {
        (variant, pending) = open_water_variant(&tiles[..index], &neighbors, map_lcg);
        connection
    } else {
        resolve_picture_river_sprite(tiles, index, connection, map_lcg)
    };
    tiles[index].rendering = TileRendering::from_retail(variant, river, transition, secondary)
        .expect("fresh-map picture assignment must produce valid rendering state");
    assert_eq!(
        tiles[index].river().is_some(),
        river != 0,
        "finished river sprite must derive the generation connection"
    );
    pending
}

fn open_water_variant(
    finished: &[TileState],
    neighbors: &HexDirectionTable<Option<usize>>,
    map_lcg: &mut RetailLcg,
) -> (u8, bool) {
    use HexDirection::{NorthEast, NorthWest, West};
    // At the left edge a wrapped west tile exists, but its picture is still zero.
    let variant = |direction| {
        neighbors[direction]
            .and_then(|index| finished.get(index))
            .map_or(0, |tile| tile.rendering.sprite_variant)
    };
    if neighbors[West].is_none() || variant(West) != 0 {
        return (0, false);
    }
    let north = [NorthWest, NorthEast]
        .into_iter()
        .map(variant)
        .find(|&v| v != 0);
    let roll = map_lcg.next_sample_15() % 100;
    match north {
        Some(v) if roll <= 7 => (if v < 4 { v + 1 } else { 1 }, false),
        None if roll <= 3 => ((map_lcg.next_sample_15() & 3) as u8 + 1, true),
        _ => (0, false),
    }
}

fn resolve_picture_river_sprite(
    tiles: &[TileState],
    index: usize,
    code: u8,
    map_lcg: &mut RetailLcg,
) -> u8 {
    let Some(base) = RiverSprite::canonical_for_connection(code) else {
        return 0;
    };
    // Only the six mouth connections (0x10..=0x15) have water pictures.
    if (tiles[index].terrain == TerrainKind::Water) != (code >= 0x10) {
        return 0;
    }

    let width = usize::from(STRATEGIC_MAP_WIDTH);
    // River continuity uses raw picture offsets even on wrapping maps.
    let previous = |offset| {
        let i = index
            .checked_sub(offset)
            .expect("fresh-map river lookup is in bounds");
        tiles[i]
            .rendering
            .river_sprite
            .map_or(0, RiverSprite::retail)
    };
    let west = || match previous(1) {
        0x0f | 0x1f | 0x11 | 0x21 | 0x13 | 0x23 | 0x15 | 0x25 | 0x2c | 0x34 => Some(0),
        0x10 | 0x20 | 0x12 | 0x22 | 0x14 | 0x24 | 0x16 | 0x26 | 0x2d | 0x35 => Some(1),
        _ => None,
    };
    let north = || match previous(width - 1) {
        0x0d | 0x1d | 0x11 | 0x21 | 0x12 | 0x22 | 0x17 | 0x27 | 0x30 | 0x38 => Some(0),
        0x0e | 0x1e | 0x13 | 0x23 | 0x14 | 0x24 | 0x18 | 0x28 | 0x31 | 0x39 => Some(1),
        _ => None,
    };
    let mut draw = || (map_lcg.next_sample_15() & 1) as u8;
    let variant = match code {
        3 | 7 | 0x0e | 0x11 => west().unwrap_or_else(draw),
        4..=6 | 0x0b | 0x14 => {
            // Connection 5 uses the west picture to choose a pair of sprites.
            // In the last column its north continuation never needs a draw.
            let pair = if code == 5 && west() != Some(0) { 2 } else { 0 };
            let within_pair = if index % width != width - 1 {
                1 - draw()
            } else if code == 5 {
                u8::from(north() != Some(0))
            } else {
                north().unwrap_or_else(draw)
            };
            pair + within_pair
        }
        _ => 0,
    };
    base.retail() + variant
}
