use crate::map_geometry::civilian_sea_scan_neighbor;
use bevy_ecs::prelude::Query;
use imperialism_model::*;

pub(crate) const PORT_ZONE_MARKER: Option<TileAction> = TileAction::try_from_retail(-14);

pub(crate) fn first_port_zone_for_nation(
    nation: NationId,
    map: &MapMgr,
    ocean: &Ocean,
) -> Option<OceanZoneId> {
    ocean.first_port_for_nation(map, nation)
}

/// `TOcean::EnsurePortZoneForTile` (0x005635e0).
pub(crate) fn ensure_port_zone_for_tile(
    tile: TileId,
    province_name: &str,
    map: &mut MapMgr,
    ocean: &mut Ocean,
    rng: &mut SimulationRng,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    autos: &mut Query<&mut AutoGreatPowerState>,
) {
    if !map[tile].flags.has_base_transport() || ocean.port_zone_for_tile(tile).is_some() {
        return;
    }
    let Some(seed_owner) = map[tile].owner_nation else {
        return;
    };
    if let Some(nation) = seed_owner.nation() {
        let home = nations.get(nation, homes).and_then(|home| home.0);
        if let Some(representative) = map.representative_tile_index_for_nation(nation, home, false)
        {
            map[representative].action = PORT_ZONE_MARKER;
        }
    }

    let Some(sea) = select_port_sea_tile(map, tile, |candidate| {
        HexDirection::ALL.map(|direction| Some(civilian_sea_scan_neighbor(candidate, direction)))
    }) else {
        return;
    };
    let ordinal = ocean.add_port(map, tile, province_name, sea, &mut rng.zone_status);
    for mut auto in autos.iter_mut() {
        if auto.zone_targets.len() == usize::from(ordinal.get()) {
            auto.zone_targets.push(AiTargetState::Unmarked);
        }
    }
}

/// Setup checks ordinary map neighbors. In play the civilian sea scan has
/// different wrapping and vertical edge rules for the adjacent ownership test.
pub(crate) fn select_port_sea_tile(
    world: &MapMgr,
    tile: TileId,
    neighbors: impl Fn(TileId) -> [Option<TileId>; 6],
) -> Option<TileId> {
    let owner = world[tile].owner_nation?;
    let geometry = world.geometry();
    let tile_index = usize::from(tile.get());
    for offset in 0..6 {
        let direction = HexDirection::ALL[(tile_index + offset) % 6];
        let Some(candidate) = geometry.neighbor(tile, direction) else {
            continue;
        };
        if world[candidate].terrain != TerrainKind::Water {
            continue;
        }
        let shared = neighbors(candidate).into_iter().flatten().any(|neighbor| {
            world[neighbor]
                .owner_nation
                .is_some_and(|other| other.is_claimed_nation() && other != owner)
        });
        if !shared {
            return Some(candidate);
        }
    }
    world.trace_terrain_flow_to_nearest_sea_tile(tile)
}
