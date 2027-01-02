use crate::map_geometry::civilian_sea_scan_neighbor;
use bevy_ecs::prelude::{Event, On, Query, Res, ResMut};
use imperialism_model::*;

pub(crate) const PORT_ZONE_MARKER: Option<TileAction> = TileAction::try_from_retail(-14);

#[derive(Event, Clone, Copy)]
pub(crate) enum OpenPorts {
    ScenarioHomes,
    New(TileId),
}

/// `TOcean::EnsurePortZoneForTile` (0x005635e0). Fixed maps establish
/// home ports in 6..0, 7..22 order before the first script instruction.
pub(crate) fn open_ports(
    request: On<OpenPorts>,
    mut map: ResMut<MapMgr>,
    mut ocean: ResMut<Ocean>,
    mut rng: ResMut<SimulationRng>,
    homes: Query<(&NationId, &HomeTile)>,
    mut autos: Query<&mut AutoGreatPowerState>,
    provinces: Res<ProvinceEntities>,
    names: Query<&ProvinceName>,
) {
    let mut home = NationTable::default();
    for (&nation, &HomeTile(tile)) in &homes {
        home[nation] = tile;
    }
    let mut open = |tile: TileId| {
        if !map[tile].flags.has_base_transport() || ocean.port_zone_for_tile(tile).is_some() {
            return;
        }
        let Some(seed_owner) = map[tile].owner_nation else {
            return;
        };
        if let Some(nation) = seed_owner.nation()
            && let Some(representative) =
                map.representative_tile_index_for_nation(nation, home[nation], false)
        {
            map[representative].action = PORT_ZONE_MARKER;
        }
        let Some(sea) = select_port_sea_tile(&map, tile, |candidate| {
            HexDirection::ALL
                .map(|direction| Some(civilian_sea_scan_neighbor(candidate, direction)))
        }) else {
            return;
        };
        let name = map[tile]
            .province
            .map_or("", |id| &names.get(provinces[id]).unwrap().0);
        let ordinal = ocean.add_port(&mut map, tile, name, sea, &mut rng.zone_status);
        for mut auto in &mut autos {
            if auto.zone_targets.len() == usize::from(ordinal.get()) {
                auto.zone_targets.push(AiTargetState::Unmarked);
            }
        }
    };
    match *request {
        OpenPorts::ScenarioHomes => {
            for tile in MajorNationId::all()
                .rev()
                .map(MajorNationId::nation)
                .chain(MinorNationId::all().map(MinorNationId::nation))
                .filter_map(|nation| home[nation])
            {
                open(tile);
            }
        }
        OpenPorts::New(tile) => open(tile),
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
