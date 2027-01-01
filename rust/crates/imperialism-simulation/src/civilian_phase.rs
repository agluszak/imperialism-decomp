//! Resource-yield reconstruction from currently linked city territory.

use crate::city_transport_phase::CitySlot;
use crate::map_geometry::civilian_sea_scan_neighbor;
use crate::*;
use bevy_ecs::prelude::{Local, Query, Res};
use bevy_ecs::relationship::RelationshipTarget;
use imperialism_model::*;

/// Keep the map and rail traversal storage across cities and turns.
#[derive(Default)]
pub(crate) struct TransportNetwork {
    routes: Vec<u8>,
    sea_ports: Vec<(TileId, bool)>,
    pending: Vec<TileId>,
}

/// Yields see the old counters. New villages and towns pay from next turn.
pub(crate) fn count_resource_yields(
    slot: Res<CitySlot>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    development: Query<&Development>,
    diplomacy: Res<DiplomacyState>,
    patrols: SeaPatrols,
    mut powers: Query<(
        &HomeTile,
        &Towns,
        &mut NationCapacities,
        &mut TransportNeeds,
    )>,
    mut markers: Query<(&TownTile, &mut TownState)>,
    mut network: Local<TransportNetwork>,
) {
    let (home, towns, mut capacities, mut needs) = powers
        .get_mut(slot.entity)
        .expect("a city has a transport network");
    network
        .trace(
            slot.nation,
            home.0,
            &map,
            markers
                .iter_many(towns.iter())
                .map(|town| town.expect("a town has a tile and state")),
            |tile| {
                has_reachable_sea_outside_beginning_turn_mask(
                    tile, &turn, &map, &diplomacy, &patrols,
                )
            },
        )
        .expect("resource-yield rebuild requires the nation's home town marker");

    let mut links = markers.iter_many_mut(towns.iter());
    while let Some(marker) = links.fetch_next() {
        let (tile, mut town) = marker.expect("a town has a tile and state");
        town.transport_linked = network.links(tile.0, &town);
    }
    fill_resource_coverage(
        slot.nation,
        &mut network.routes,
        &map,
        markers
            .iter_many(towns.iter())
            .map(|town| town.expect("a town has a tile and state"))
            .filter(|(_, town)| town.transport_linked),
    );
    update_yields(
        &network.routes,
        &map,
        &provinces,
        &development,
        slot.auto,
        &mut capacities,
        &mut needs,
    );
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
    fill_resource_coverage(
        nation,
        &mut influence,
        map,
        markers(
            nations.read(nation, towns),
            town_tiles,
            &town_states.as_readonly(),
        )
        .filter(|(_, town)| town.transport_linked),
    );
    update_yields(
        &influence,
        map,
        provinces,
        development,
        nations.get(nation, autos).is_some(),
        &mut nations.write(nation, capacities),
        &mut nations.write(nation, needs),
    );
}

fn update_yields(
    influence: &[u8],
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    auto: bool,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
) {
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

    needs.need_current_by_type = current;
    for resource in all_resources() {
        if current[resource] < needs.need_target_by_type[resource] {
            needs.update_need_target(resource, current[resource], capacities);
        }
    }
    if auto {
        let supply = &mut needs.need_current_by_type;
        let fish = std::mem::take(&mut supply[ResourceKind::Fish]);
        supply[ResourceKind::Livestock] = supply[ResourceKind::Livestock].wrapping_add(fish);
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
    let towns = nations.get(nation, towns)?;
    let mut network = TransportNetwork::default();
    network.trace(
        nation,
        nations.read(nation, homes).0,
        map,
        markers(towns, town_tiles, town_states),
        |tile| has_reachable_sea_outside_beginning_turn_mask(tile, turn, map, diplomacy, patrols),
    )?;
    let mut coverage = vec![0; STRATEGIC_TILE_COUNT];
    fill_resource_coverage(
        nation,
        &mut coverage,
        map,
        markers(towns, town_tiles, town_states).filter(|(tile, town)| network.links(tile.0, town)),
    );
    Some(coverage)
}

fn markers<'a>(
    towns: &'a Towns,
    tiles: &'a Query<&TownTile>,
    states: &'a Query<&TownState>,
) -> impl Iterator<Item = (&'a TownTile, &'a TownState)> {
    towns.iter().map(move |town| {
        (
            tiles.get(town).expect("a town stands on a tile"),
            states.get(town).expect("a town has its state"),
        )
    })
}

/// TGreatPower::MakeConnectionMap includes the neighboring catchment of each linked town.
fn fill_resource_coverage<'a>(
    nation: MajorNationId,
    influence: &mut [u8],
    map: &MapMgr,
    linked: impl Iterator<Item = (&'a TownTile, &'a TownState)>,
) {
    // A reachable rail tile can lie outside every town's production radius.
    influence.fill(0);
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
    for (&TownTile(town_tile), town) in linked {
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
        let production = &provinces.read(province, development).by_resource;
        for resource in ResourceKind::CITY_PRODUCTION {
            current[resource] = current[resource].wrapping_add(production[resource]);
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
    let towns = nations.get(nation, towns)?;
    let mut network = TransportNetwork::default();
    network.trace(
        nation,
        nations.read(nation, homes).0,
        map,
        markers(towns, town_tiles, &town_states.as_readonly()),
        |tile| has_reachable_sea_outside_beginning_turn_mask(tile, turn, map, diplomacy, patrols),
    )?;
    for town in towns.iter() {
        let tile = town_tiles.get(town).expect("a town stands on a tile").0;
        let mut town = town_states.get_mut(town).expect("a town has its state");
        town.transport_linked = network.links(tile, &town);
    }
    Some(network.routes)
}

impl TransportNetwork {
    /// Retail TGreatPower::BuildTransportLinkedInfluenceMap over the ordered town markers.
    fn trace<'a>(
        &mut self,
        nation: MajorNationId,
        home: Option<TileId>,
        map: &MapMgr,
        markers: impl Iterator<Item = (&'a TownTile, &'a TownState)>,
        unblocked: impl Fn(TileId) -> bool,
    ) -> Option<()> {
        let home = home?;
        let mut found_home = false;
        self.sea_ports.clear();
        for (&TownTile(tile), town) in markers {
            found_home |= tile == home;
            if town.enabled != 0 {
                self.sea_ports.push((tile, town.active));
            }
        }
        if !found_home {
            return None;
        }
        self.sea_ports.retain(|&(tile, _)| unblocked(tile));
        self.routes.clear();
        self.routes.resize(STRATEGIC_TILE_COUNT, 0);
        if !self.sea_ports.iter().any(|&(tile, _)| tile == home) {
            mark_transport_component(nation, home, &mut self.routes, map, &mut self.pending);
            if !self
                .sea_ports
                .iter()
                .any(|&(tile, _)| self.routes[usize::from(tile.get())] != 0)
            {
                self.sea_ports.clear();
                return Some(());
            }
        }

        for &(tile, active) in &self.sea_ports {
            if active && self.routes[usize::from(tile.get())] == 0 {
                mark_transport_component(nation, tile, &mut self.routes, map, &mut self.pending);
            }
        }
        // Mark inactive ports only after exploring all rail paths. Marking
        // them earlier could truncate a route passing through a port.
        for &(tile, _) in &self.sea_ports {
            self.routes[usize::from(tile.get())] = 1;
        }
        Some(())
    }

    fn links(&self, tile: TileId, town: &TownState) -> bool {
        // An inactive port can receive goods by sea but cannot extend the rail network.
        if town.active {
            self.routes[usize::from(tile.get())] != 0
        } else {
            self.sea_ports.iter().any(|&(port, _)| port == tile)
        }
    }
}

fn mark_transport_component(
    nation: MajorNationId,
    start: TileId,
    influence: &mut [u8],
    map: &MapMgr,
    pending: &mut Vec<TileId>,
) {
    let owner = Some(TileOwnerTag::from_nation(nation.nation()));
    let geometry = map.geometry();
    pending.push(start);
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
    use bevy_ecs::prelude::World;

    fn count_yields(nation: MajorNationId, world: &mut World) {
        let entity = world.resource::<NationEntities>().nation(nation).unwrap();
        world.insert_resource(CitySlot {
            entity,
            nation,
            auto: world.get::<AutoGreatPowerState>(entity).is_some(),
            army_arms: 0,
            naval_arms: 0,
            next_seniority: 0,
        });
        world.run_system_cached(count_resource_yields).unwrap();
        world.remove_resource::<CitySlot>();
    }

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
        count_yields(nation, world);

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

        count_yields(nation, world);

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
