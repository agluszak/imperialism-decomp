//! Resource-yield reconstruction from currently linked city territory.

use crate::map_geometry::civilian_sea_scan_neighbor;
use crate::*;
use bevy_ecs::prelude::Query;
use imperialism_model::*;

struct TransportNetwork {
    routes: Vec<u8>,
    sea_ports: Vec<TileId>,
}

impl TransportNetwork {
    fn links(&self, tile: TileId, town: &TownState) -> bool {
        // An inactive port can receive goods by sea but cannot extend the rail network.
        if town.active {
            self.routes[usize::from(tile.get())] != 0
        } else {
            self.sea_ports.contains(&tile)
        }
    }
}

/// Rebuilds one major nation's transportable resource supply from its
/// currently linked city territory.
///
/// Retail invokes this immediately before opening the Transport screen and
/// again from city/transport turn resolution. Targets that no longer fit
/// the rebuilt supply are reduced through the same reserved-capacity seam
/// used by player allocation.
pub fn rebuild_nation_resource_yields(
    nation: MajorNationId,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    autos: &Query<&AutoGreatPowerState>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &mut Query<&mut TownState>,
    patrols: &SeaPatrols,
) {
    let mut influence = apply_town_transport_links(
        nation,
        turn,
        map,
        diplomacy,
        nations,
        towns,
        town_tiles,
        town_states,
        homes,
        patrols,
    )
    .expect("resource-yield rebuild requires the nation's home town marker");
    // A reachable rail tile can lie outside every town's production radius.
    influence.fill(0);
    fill_resource_coverage(
        nation,
        &mut influence,
        |_, town| town.transport_linked,
        map,
        nations,
        towns,
        town_tiles,
        &town_states.as_readonly(),
    );

    let mut current = ResourceTable::<i16>::default();
    for (index, &level) in influence.iter().enumerate() {
        if level == 0 {
            continue;
        }
        let tile_id = TileId::new(index as u16);
        let tile = &map[tile_id];
        if tile.gate == 0 {
            if level == 2 {
                current[ResourceKind::Fish] = current[ResourceKind::Fish].wrapping_add(1);
            }
            continue;
        }

        collect_land_resources(tile_id, &mut current, map, provinces, development);
        if tile.river().is_some() && level == 2 {
            current[ResourceKind::Fish] = current[ResourceKind::Fish].wrapping_add(1);
        }
    }

    nations.write(nation, needs).need_current_by_type = current;
    for resource in all_resources() {
        if nations.read(nation, needs).need_current_by_type[resource]
            < nations.read(nation, needs).need_target_by_type[resource]
        {
            let mut needs = nations.write(nation, needs);
            let current = needs.need_current_by_type[resource];
            needs.update_need_target(resource, current, &mut nations.write(nation, capacities));
        }
    }
    if nations.get(nation, autos).is_some() {
        let fish = nations.read(nation, needs).need_current_by_type[ResourceKind::Fish];
        nations.write(nation, needs).need_current_by_type[ResourceKind::Fish] = 0;
        nations.write(nation, needs).need_current_by_type[ResourceKind::Livestock] =
            nations.write(nation, needs).need_current_by_type[ResourceKind::Livestock]
                .wrapping_add(fish);
    }
}

/// Engineer previews need fresh routes without committing any town links.
pub(crate) fn resource_connection_map(
    nation: MajorNationId,
    turn: &TurnState,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    homes: &Query<&HomeTile>,
    patrols: &SeaPatrols,
) -> Option<Vec<u8>> {
    let network = transport_network(
        nation,
        turn,
        map,
        diplomacy,
        nations,
        towns,
        town_tiles,
        town_states,
        homes,
        patrols,
    )?;
    let mut coverage = vec![0; STRATEGIC_TILE_COUNT];
    fill_resource_coverage(
        nation,
        &mut coverage,
        |tile, town| network.links(tile, town),
        map,
        nations,
        towns,
        town_tiles,
        town_states,
    );
    Some(coverage)
}

/// TGreatPower::MakeConnectionMap includes the neighboring catchment of each linked town.
fn fill_resource_coverage(
    nation: MajorNationId,
    influence: &mut [u8],
    linked: impl Fn(TileId, &TownState) -> bool,
    map: &MapMgr,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
) {
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
    for (town_tile, town) in towns_of(nation, nations, towns, town_tiles) {
        let town = town_states.get(town).expect("a town has its state");
        if !linked(town_tile, town) {
            continue;
        }
        let level = u8::from(town.enabled != 0) + 1;
        influence[usize::from(town_tile.get())] = level;
        for neighbor in map.geometry().neighbors(town_tile).into_iter().flatten() {
            let tile = &map[neighbor];
            let entry = &mut influence[usize::from(neighbor.get())];
            if (tile.owner_nation == owner || tile.gate == 0) && *entry < level {
                *entry = level;
            }
        }
    }
}

pub(crate) fn collect_land_resources(
    tile_id: TileId,
    current: &mut ResourceTable<i16>,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
) {
    let tile = &map[tile_id];
    for resource in tile.edge_resources.into_iter().flatten() {
        let contribution = tile.development.developed_yield(resource);
        current[resource] = current[resource].wrapping_add(contribution);
    }

    if let Some(province) = tile.province
        && map.provinces[province].city_tile == Some(tile_id)
    {
        for resource in ResourceKind::CITY_PRODUCTION {
            current[resource] = current[resource]
                .wrapping_add(provinces.read(province, development).by_resource[resource]);
        }
    }
}

pub fn can_build_port_at_tile(tile: TileId, map: &MapMgr) -> bool {
    let coastal = !matches!(
        map[tile].terrain,
        TerrainKind::Mountain | TerrainKind::Hills
    ) && HexDirection::ALL.into_iter().any(|direction| {
        map[civilian_sea_scan_neighbor(tile, direction)].terrain == TerrainKind::Water
    });
    coastal || map.river_reaches_sea_without_crossing_nation(tile)
}

pub(crate) fn apply_town_transport_links(
    nation: MajorNationId,
    turn: &TurnState,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &mut Query<&mut TownState>,
    homes: &Query<&HomeTile>,
    patrols: &SeaPatrols,
) -> Option<Vec<u8>> {
    let network = transport_network(
        nation,
        turn,
        map,
        diplomacy,
        nations,
        towns,
        town_tiles,
        &town_states.as_readonly(),
        homes,
        patrols,
    )?;
    for (tile, town) in towns_of(nation, nations, towns, town_tiles) {
        let mut town = town_states.get_mut(town).expect("a town has its state");
        town.transport_linked = network.links(tile, &town);
    }
    Some(network.routes)
}

/// Retail `TGreatPower::BuildTransportLinkedInfluenceMap` over the ordered town markers.
fn transport_network(
    nation: MajorNationId,
    turn: &TurnState,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    homes: &Query<&HomeTile>,
    patrols: &SeaPatrols,
) -> Option<TransportNetwork> {
    let home_tile = nations.read(nation, homes).0?;
    let markers: Vec<_> = towns_of(nation, nations, towns, town_tiles)
        .into_iter()
        .map(|(tile, town)| (tile, town_states.get(town).expect("a town has its state")))
        .collect();
    if !markers.iter().any(|&(tile, _)| tile == home_tile) {
        return None;
    }
    let mut unblocked_ports: Vec<_> = markers
        .iter()
        .filter_map(|&(tile, town)| {
            (town.enabled != 0
                && has_reachable_sea_outside_beginning_turn_mask(
                    tile, turn, map, diplomacy, patrols,
                ))
            .then_some(tile)
        })
        .collect();
    let mut influence = vec![0_u8; STRATEGIC_TILE_COUNT];

    let mut sea_access = unblocked_ports.contains(&home_tile);
    if !sea_access {
        mark_transport_component(nation, home_tile, &mut influence, map);
        sea_access = unblocked_ports
            .iter()
            .any(|tile| influence[usize::from(tile.get())] != 0);
    }

    if sea_access {
        for &(tile, town) in &markers {
            if unblocked_ports.contains(&tile)
                && town.active
                && influence[usize::from(tile.get())] == 0
            {
                mark_transport_component(nation, tile, &mut influence, map);
            }
        }
        // Mark inactive ports only after exploring all rail paths. Marking
        // them earlier could truncate a route passing through a port.
        for tile in &unblocked_ports {
            influence[usize::from(tile.get())] = 1;
        }
    } else {
        unblocked_ports.clear();
    }
    Some(TransportNetwork {
        routes: influence,
        sea_ports: unblocked_ports,
    })
}

fn mark_transport_component(
    nation: MajorNationId,
    start: TileId,
    influence: &mut [u8],
    map: &MapMgr,
) {
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
    let geometry = map.geometry();
    let mut pending = vec![start];
    while let Some(tile) = pending.pop() {
        let index = usize::from(tile.get());
        if influence[index] != 0 {
            continue;
        }
        influence[index] = 1;
        for direction in HexDirection::ALL.into_iter().rev() {
            if !map[tile]
                .transport_links
                .contains(TileTransportLinks::for_direction(direction))
            {
                continue;
            }
            if let Some(neighbor) = geometry.neighbor(tile, direction)
                && influence[usize::from(neighbor.get())] == 0
                && map[neighbor].owner_nation == owner
            {
                pending.push(neighbor);
            }
        }
    }
}

pub(crate) fn has_reachable_sea_outside_beginning_turn_mask(
    tile: TileId,
    turn: &TurnState,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    patrols: &SeaPatrols,
) -> bool {
    let origin_nation = map[tile]
        .owner_nation
        .and_then(TileOwnerTag::nation)
        .expect("a town marker must remain on nation-owned territory");
    for direction in HexDirection::ALL {
        let neighbor = civilian_sea_scan_neighbor(tile, direction);
        if map[neighbor].terrain == TerrainKind::Water {
            return sea_zone_allows_port_access(
                neighbor,
                origin_nation,
                turn,
                map,
                diplomacy,
                patrols,
            );
        }
    }
    if !map.river_reaches_sea_without_crossing_nation(tile) {
        return false;
    }
    let sea_tile = map
        .trace_terrain_flow_to_nearest_sea_tile(tile)
        .expect("a boundary-safe retail terrain flow must terminate at sea");
    sea_zone_allows_port_access(sea_tile, origin_nation, turn, map, diplomacy, patrols)
}

/// `TZone::HasDiplomaticallyRelatedNationInActiveType3Or4OrderMask`.
fn sea_zone_allows_port_access(
    sea_tile: TileId,
    origin_nation: NationId,
    turn_state: &TurnState,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    patrols: &SeaPatrols,
) -> bool {
    let zone = map[sea_tile]
        .owner_nation
        .and_then(TileOwnerTag::ocean_zone)
        .expect("reachable sea tile must name a base ocean zone");
    let active_nations = patrols.nations_in(zone);

    let origin_bit = 1_u32 << origin_nation.get();
    if active_nations & origin_bit != 0 {
        return true;
    }
    for candidate in MajorNationId::all().map(MajorNationId::nation) {
        if active_nations & (1_u32 << candidate.get()) == 0 {
            continue;
        }
        if diplomacy.relationships[candidate][origin_nation] == DiplomaticRelationship::War
            && diplomacy.relationship_turns[candidate][origin_nation]
                .is_none_or(|turn| i32::from(turn) != turn_state.economic_turn)
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{nation_records, town};
    use bevy_ecs::prelude::{Res, World};

    #[test]
    fn transport_rebuild_updates_every_town_in_retail_list_order() {
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(100);
        let second = state
            .map
            .geometry()
            .neighbor(home, HexDirection::East)
            .unwrap();
        let owner = Some(TileOwnerTag::from_nation(nation.nation()));
        state.map[home].owner_nation = owner;
        state.map[second].owner_nation = owner;
        state.map[home]
            .transport_links
            .insert(TileTransportLinks::for_direction(HexDirection::East));
        state.map[second]
            .transport_links
            .insert(TileTransportLinks::for_direction(HexDirection::West));

        let major = &mut state.nations.majors[&nation];
        major.common.home_tile.0 = Some(home);
        major.towns = [
            (home, TownState::for_frog_city(nation.nation())),
            (
                second,
                TownState {
                    name: "Altown".to_owned(),
                    needs_naming: false,
                    created_turn: 2,
                    owner_nation: nation.nation(),
                    resource_yield_by_type: ResourceTable::default(),
                    transport_linked: false,
                    enabled: 1,
                    has_adjacent_city: 0,
                    active: true,
                },
            ),
        ]
        .into_iter()
        .collect();

        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             development: Query<&Development>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             autos: Query<&AutoGreatPowerState>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             mut town_states: Query<&mut TownState>,
             patrols: SeaPatrols| {
                rebuild_nation_resource_yields(
                    nation,
                    &turn,
                    &map,
                    &provinces,
                    &development,
                    &diplomacy,
                    &nations,
                    &homes,
                    &mut capacities,
                    &mut needs,
                    &autos,
                    &towns,
                    &town_tiles,
                    &mut town_states,
                    &patrols,
                )
            },
        );

        assert_eq!(
            nation_records(world).majors[&nation]
                .towns
                .iter()
                .map(|(_, town)| town.transport_linked)
                .collect::<Vec<_>>(),
            [true, true]
        );
    }

    #[test]
    fn rail_routes_link_towns_but_only_town_coverage_produces_goods() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let route = [2200, 2201, 2202, 2203, 2204].map(TileId::new);
        let [home, _, middle, _, depot] = route;
        for tile in route {
            game.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
            game.map[tile].gate = 1;
        }
        for &[from, to] in route.array_windows() {
            game.map[from]
                .transport_links
                .insert(TileTransportLinks::EAST);
            game.map[to]
                .transport_links
                .insert(TileTransportLinks::WEST);
        }
        // The middle tile is reachable by rail but outside both town radii.
        for tile in [middle, depot] {
            game.map[tile].edge_resources[0] = Some(ResourceKind::Cotton);
        }
        let major = game.nations.major_mut(nation);
        major.common.home_tile.0 = Some(home);
        major.towns = [home, depot]
            .map(|tile| (tile, TownState::constructed(nation.nation(), 0, 0)))
            .into_iter()
            .collect();

        let world = &mut game.start();
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             development: Query<&Development>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             autos: Query<&AutoGreatPowerState>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             mut town_states: Query<&mut TownState>,
             patrols: SeaPatrols| {
                rebuild_nation_resource_yields(
                    nation,
                    &turn,
                    &map,
                    &provinces,
                    &development,
                    &diplomacy,
                    &nations,
                    &homes,
                    &mut capacities,
                    &mut needs,
                    &autos,
                    &towns,
                    &town_tiles,
                    &mut town_states,
                    &patrols,
                )
            },
        );

        let linked = |tile, world: &World| {
            let town = town(nation, tile, world).unwrap();
            world.get::<TownState>(town).unwrap().transport_linked
        };
        assert!(linked(depot, world));
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_current_by_type[ResourceKind::Cotton],
            1
        );
        world.nation_mut::<NationCapacities>(nation).transport = 1;
        world.access(
            |nations: Res<NationEntities>,
             mut needs: Query<&mut TransportNeeds>,
             mut capacities: Query<&mut NationCapacities>| {
                nations.write(nation, &mut needs).update_need_target(
                    ResourceKind::Cotton,
                    1,
                    &mut nations.write(nation, &mut capacities),
                )
            },
        );

        world.resource_mut::<MapMgr>()[middle].transport_links = TileTransportLinks::empty();
        // An engineer sees the newly disconnected depot immediately. Previewing
        // does not change the live supply, town markers, or allocation.
        let before = GameSnapshot::capture(world);
        let coverage = world
            .access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 homes: Query<&HomeTile>,
                 towns: Query<&Towns>,
                 town_tiles: Query<&TownTile>,
                 town_states: Query<&TownState>,
                 patrols: SeaPatrols| {
                    resource_connection_map(
                        nation,
                        &turn,
                        &map,
                        &diplomacy,
                        &nations,
                        &towns,
                        &town_tiles,
                        &town_states,
                        &homes,
                        &patrols,
                    )
                },
            )
            .unwrap();
        assert_eq!(coverage[usize::from(depot.get())], 0);
        assert_ne!(coverage[usize::from(home.get())], 0);
        assert_eq!(GameSnapshot::capture(world), before);

        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             development: Query<&Development>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             autos: Query<&AutoGreatPowerState>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             mut town_states: Query<&mut TownState>,
             patrols: SeaPatrols| {
                rebuild_nation_resource_yields(
                    nation,
                    &turn,
                    &map,
                    &provinces,
                    &development,
                    &diplomacy,
                    &nations,
                    &homes,
                    &mut capacities,
                    &mut needs,
                    &autos,
                    &towns,
                    &town_tiles,
                    &mut town_states,
                    &patrols,
                )
            },
        );

        assert!(linked(home, world));
        assert!(!linked(depot, world));
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_current_by_type[ResourceKind::Cotton],
            0
        );
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Cotton],
            0
        );
        assert_eq!(
            world.nation::<NationCapacities>(nation).reserved_transport,
            0
        );
    }

    #[test]
    fn inactive_ports_receive_a_sea_link_without_extending_it_inland() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let [home, port, depot] = [2200, 2210, 2211].map(TileId::new);
        for tile in [home, port, depot] {
            game.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        }
        for tile in [home, port] {
            let sea = civilian_sea_scan_neighbor(tile, HexDirection::NorthEast);
            game.map[sea].terrain = TerrainKind::Water;
            game.map[sea].owner_nation = Some(TileOwnerTag::from_ocean_zone(OceanZoneId::new(0)));
        }
        game.map[port].transport_links = TileTransportLinks::EAST;
        game.map[depot].transport_links = TileTransportLinks::WEST;
        let major = game.nations.major_mut(nation);
        major.common.home_tile.0 = Some(home);
        major.towns = [
            (home, TownState::for_frog_city(nation.nation())),
            (port, TownState::constructed(nation.nation(), 1, 0)),
            (depot, TownState::constructed(nation.nation(), 0, 0)),
        ]
        .into_iter()
        .collect();

        let world = &mut game.start();
        for active in [false, true] {
            let port_town = town(nation, port, world).unwrap();
            world.get_mut::<TownState>(port_town).unwrap().active = active;
            let grid = world
                .access(
                    |turn: Res<TurnState>,
                     map: Res<MapMgr>,
                     diplomacy: Res<DiplomacyState>,
                     nations: Res<NationEntities>,
                     homes: Query<&HomeTile>,
                     towns: Query<&Towns>,
                     town_tiles: Query<&TownTile>,
                     mut town_states: Query<&mut TownState>,
                     patrols: SeaPatrols| {
                        apply_town_transport_links(
                            nation,
                            &turn,
                            &map,
                            &diplomacy,
                            &nations,
                            &towns,
                            &town_tiles,
                            &mut town_states,
                            &homes,
                            &patrols,
                        )
                    },
                )
                .unwrap();
            let towns = nation_records(world).major(nation).towns.clone();
            assert!(towns[&port].transport_linked);
            assert_eq!(grid[usize::from(port.get())], 1);
            assert_eq!(towns[&depot].transport_linked, active);
            assert_eq!(grid[usize::from(depot.get())], u8::from(active));
        }
    }

    #[test]
    fn port_access_obeys_active_type_three_and_four_war_orders() {
        let mut state = crate::test_support::game_state();
        let home = TileId::new(2_210);
        let origin = NationId::new(6);
        state.map[home].owner_nation = Some(TileOwnerTag::from_nation(origin));
        for direction in HexDirection::ALL {
            let neighbor = civilian_sea_scan_neighbor(home, direction);
            state.map[neighbor].terrain = TerrainKind::Plains;
        }
        let sea = civilian_sea_scan_neighbor(home, HexDirection::NorthEast);
        state.map[sea].terrain = TerrainKind::Water;
        state.map[sea].owner_nation = Some(TileOwnerTag::new(0x17));

        state.turn.economic_turn = 10;
        let hostile = NationId::new(0);
        state.diplomacy.relationships[hostile][origin] = DiplomaticRelationship::War;
        state.diplomacy.relationship_turns[hostile][origin] = Some(9);
        state.navy.insert_ship(
            ShipId::new(0),
            ShipRecord {
                ship_type: ShipType::Frigate,
                location: OceanZoneId::new(0),
                aggression: NavalAggression::Balanced,
                nation: hostile,
                name: String::new(),
                strength: 1,
                experience: 0,
                selection: ShipSelection::Available,
            },
        );
        state
            .navy
            .insert_task_force(
                TaskForceId::new(0),
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    TaskForceOrder::Patrol,
                    TaskForceTarget::None,
                    OceanZoneId::new(0),
                    hostile,
                    false,
                    None,
                    [(ShipId::new(0), true)].into_iter().collect(),
                ),
            )
            .unwrap();

        let world = &mut state.start();
        assert!(!world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             diplomacy: Res<DiplomacyState>,
             patrols: SeaPatrols| {
                has_reachable_sea_outside_beginning_turn_mask(
                    home, &turn, &map, &diplomacy, &patrols,
                )
            }
        ));

        world.resource_mut::<DiplomacyState>().relationship_turns[hostile][origin] = Some(10);
        assert!(world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             diplomacy: Res<DiplomacyState>,
             patrols: SeaPatrols| {
                has_reachable_sea_outside_beginning_turn_mask(
                    home, &turn, &map, &diplomacy, &patrols,
                )
            }
        ));

        world.resource_mut::<DiplomacyState>().relationship_turns[hostile][origin] = Some(9);
        let force = crate::test_support::force(TaskForceId::new(0), world);
        world.entity_mut(force).insert(Defeated(true));
        assert!(world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             diplomacy: Res<DiplomacyState>,
             patrols: SeaPatrols| {
                has_reachable_sea_outside_beginning_turn_mask(
                    home, &turn, &map, &diplomacy, &patrols,
                )
            }
        ));
    }
}
