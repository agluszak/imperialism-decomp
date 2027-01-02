use super::*;
use crate::navy::ElectFlagship;
use crate::order_cycle::CycleSelection;
use crate::strategic_map::MapClickResolved;
use crate::strategic_orders::SelectionChanged;

/// Player orders carry their required targets. Only an invasion can name a province.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyOrder {
    Sail(OceanZoneId),
    Patrol,
    Marines(ProvinceId),
    Blockade(OceanZoneId),
    Repair,
    Evade,
}

/// `TNavyToolbarCluster` class buckets (`cls0..cls3`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NavyToolbarCounts {
    pub available: NavyToolbarClassTable<i16>,
    pub selected: NavyToolbarClassTable<i16>,
}

impl NavyToolbarCounts {
    /// `TTaskForce::GetSelected` plus `shipCountsByToolbarSlot`.
    pub fn for_fleet<'a>(
        members: Option<&FleetMembers>,
        ship: impl FnMut(Entity) -> Option<(&'a ShipType, &'a JoinsOrder)>,
    ) -> Self {
        let Some(members) = members else {
            return Self {
                available: NavyToolbarClassTable::default(),
                selected: NavyToolbarClassTable::from_array([-1; 4]),
            };
        };
        let mut counts = Self::default();
        for (&kind, joins) in members.iter().filter_map(ship) {
            if let Some(class) = NAVY_DESCRIPTORS[kind].toolbar_class {
                counts.available[class] += 1;
                if joins.0 {
                    counts.selected[class] += 1;
                }
            }
        }
        counts
    }
}

/// `TTaskForce::IsValidTarget(TZone*)`.
pub(crate) fn navy_zone_is_valid_target(
    from: OceanZoneId,
    range: Option<i32>,
    zone: OceanZoneId,
    ocean: &Ocean,
) -> bool {
    range.is_some_and(|range| {
        i32::from(hop_distance(&zone_hop_distances_from(from, ocean), zone)) <= range
    })
}

/// `TTaskForce::IsValidTarget(Province*)`.
pub(crate) fn navy_province_is_valid_target(
    range: Option<i32>,
    province: ProvinceId,
    map: &MapMgr,
) -> bool {
    range.is_some() && map.provinces[province].navy_order_reachable
}

#[derive(EntityEvent)]
pub struct OrderFleet {
    #[event_target]
    pub(super) force: Entity,
    pub(super) order: NavyOrder,
    pub(super) tile: Option<TileId>,
}

impl OrderFleet {
    pub fn new(force: Entity, order: NavyOrder) -> Self {
        Self {
            force,
            order,
            tile: None,
        }
    }
}

/// `FreeAvailables` leaves unselected ships behind. Re-elect the
/// flagship and refresh the marker before advancing the order cycle.
pub(crate) fn order_fleet(
    request: On<OrderFleet>,
    mut forces: Query<
        (&SeaZone, &Owner, Option<&FleetMembers>, &mut OrderMarker),
        With<TaskForceId>,
    >,
    ships: Query<&JoinsOrder>,
    mut map: ResMut<MapMgr>,
    ocean: Res<Ocean>,
    mut commands: Commands,
) {
    let force = request.force;
    let Ok((&SeaZone(zone), &Owner(nation), members, mut marker)) = forces.get_mut(force) else {
        return;
    };
    let mut sailing = false;
    for ship in members.into_iter().flat_map(FleetMembers::iter) {
        if ships.get(ship).unwrap().0 {
            sailing = true;
        } else {
            commands.entity(ship).remove::<MemberOf>();
        }
    }
    let click = if sailing {
        // FinalizeQueuedMapOrderEntry clears the previous OrderMarker even
        // for Evade and Repair, which leave no marker of their own.
        destroy_order_marker(&mut marker, &mut map);
        let target_tile =
            |zone: OceanZoneId| ocean.zones.get(usize::from(zone.get()))?.zone().target_tile;
        let (order, target, action, tile) = match request.order {
            NavyOrder::Sail(zone) => (
                TaskForceOrder::Sail,
                TaskForceTarget::Zone(zone),
                4,
                target_tile(zone),
            ),
            NavyOrder::Patrol => (
                TaskForceOrder::Patrol,
                TaskForceTarget::None,
                5,
                target_tile(zone),
            ),
            NavyOrder::Marines(province) => (
                TaskForceOrder::Marines,
                TaskForceTarget::Province(province),
                6,
                pick_invasion_marker(zone, province, &map, &ocean),
            ),
            NavyOrder::Blockade(zone) => (
                TaskForceOrder::Blockade,
                TaskForceTarget::Zone(zone),
                2,
                target_tile(zone),
            ),
            NavyOrder::Repair => (TaskForceOrder::Repair, TaskForceTarget::None, 0, None),
            NavyOrder::Evade => (TaskForceOrder::Evade, TaskForceTarget::None, 0, None),
        };
        if let Some(tile) = tile {
            marker.0 = Some(tile);
            map[tile].action = TileAction::try_from_retail(action);
        }
        commands.entity(force).insert((order, target));
        commands.trigger(ElectFlagship { entity: force });
        commands.trigger(RefreshZoneFocus { zone, nation });
        StrategicMapClick::OrdersIssued
    } else {
        commands.entity(force).despawn();
        StrategicMapClick::Ignored
    };
    if let Some(tile) = request.tile {
        commands.trigger(MapClickResolved {
            from: StrategicSelection::Navy(Some(NavyFocus::Force(force))),
            tile,
            click,
        });
    }
}

#[derive(Event)]
pub struct FinishFleet {
    pub from: StrategicSelection,
    pub reserve_extra: Option<bool>,
}

/// `TTaskForce::DropShips` sets aside selected ships. The cycle releases
/// this temporary force before looking for the next available zone.
pub(crate) fn finish_fleet(
    request: On<FinishFleet>,
    turn: Res<TurnState>,
    forces: Query<(&Owner, &TaskForceOrder, &FleetMembers)>,
    mut ships: Query<(&JoinsOrder, &mut ShipSelection)>,
    mut commands: Commands,
) {
    if !matches!(request.from, StrategicSelection::Navy(_)) {
        return;
    }
    if let (Some(force), Some(reserve)) = (request.from.navy_force(), request.reserve_extra)
        && let Ok((owner, TaskForceOrder::None, members)) = forces.get(force)
        && owner.0 == turn.active_nation
    {
        let state = if reserve {
            ShipSelection::Transient
        } else {
            ShipSelection::Reserved
        };
        for ship in members.iter() {
            let (joins, mut selection) = ships.get_mut(ship).unwrap();
            if joins.0 {
                selection.set_if_neq(state);
            }
        }
    }
    commands.trigger(CycleSelection::new(request.from));
}

#[derive(Event)]
pub struct RecallFleet {
    pub from: StrategicSelection,
    pub force: Entity,
}

pub(crate) fn recall_fleet(
    request: On<RecallFleet>,
    turn: Res<TurnState>,
    forces: Query<(&Owner, &SeaZone), With<TaskForceId>>,
    mut commands: Commands,
) {
    let Ok((owner, zone)) = forces.get(request.force) else {
        return;
    };
    if owner.0 != turn.active_nation {
        return;
    }
    commands.entity(request.force).despawn();
    commands.trigger(SelectionChanged {
        from: request.from,
        selection: StrategicSelection::Navy(Some(NavyFocus::Zone(zone.0))),
        marker: None,
        center: false,
    });
}

#[derive(Event)]
pub struct FreePlayerShips(pub StrategicSelection);

/// `TNavyMgr::FreeShipsOf` (0x00556f60).
pub(crate) fn free_player_ships(
    request: On<FreePlayerShips>,
    turn: Res<TurnState>,
    roster: Res<FleetRoster>,
    forces: Query<(Entity, &Owner, &SeaZone), With<TaskForceId>>,
    mut ships: Query<(&Owner, &mut ShipSelection)>,
    mut commands: Commands,
) {
    let from = request.event().0;
    let selection = match from.navy_force() {
        Some(id) => StrategicSelection::Navy(
            forces
                .get(id)
                .ok()
                .map(|(_, _, zone)| NavyFocus::Zone(zone.0)),
        ),
        None => from,
    };
    for (force, owner, _) in forces.iter_many(roster.task_forces().rev()).matched() {
        if owner.0 == turn.active_nation {
            commands.entity(force).despawn();
        }
    }
    for (owner, mut selection) in &mut ships {
        if owner.0 == turn.active_nation {
            selection.set_if_neq(ShipSelection::Available);
        }
    }
    commands.trigger(SelectionChanged {
        from,
        selection,
        marker: None,
        center: false,
    });
}

/// Highest enabled ship type in one retail navy-toolbar class.
pub fn navy_toolbar_class_ship_type(
    class: NavyToolbarClass,
    technology: &TechnologyState,
) -> Option<ShipType> {
    for slot in IndustryCapabilitySlot::ALL.into_iter().rev().skip(1) {
        if let Some(ship_type) = ShipType::from_index(slot.retail())
            && NAVY_DESCRIPTORS[ship_type].toolbar_class == Some(class)
            && technology.industry_enabled_by_slot[slot]
        {
            return Some(ship_type);
        }
    }
    None
}

/// `TOcean::GetLinkedZoneForSeaTile`.
pub fn zone_for_sea_tile(tile: TileId, map: &MapMgr, ocean: &Ocean) -> Option<OceanZoneId> {
    ocean
        .linked_zone_for_tile(map, tile)
        .filter(|zone| usize::from(zone.get()) < ocean.zones.len())
}

/// `TZone::ScoreCoastalTile` (0x0055ff70).
pub(crate) fn coastal_tile_score(
    tile: TileId,
    zone: OceanZoneId,
    province: ProvinceId,
    map: &MapMgr,
    ocean: &Ocean,
) -> i32 {
    if map[tile].terrain != TerrainKind::Water || map[tile].action.is_some() {
        return 0;
    }
    if ocean.linked_zone_for_tile(map, tile) != Some(zone) {
        return 1000;
    }
    let mut score = 5000;
    for neighbor in map.geometry().neighbors(tile).into_iter().flatten() {
        if map[neighbor].terrain == TerrainKind::Water {
            if ocean.linked_zone_for_tile(map, neighbor) != Some(zone) {
                score -= 1;
            }
        } else if map[neighbor].province == Some(province) {
            score += 100;
        } else {
            score -= 10;
        }
    }
    score
}

/// `TZone::PickInvasionIngotTile` walks eleven rings around the first coastal
/// tile. Ties keep the earlier tile, including the center of the spiral.
pub(super) fn pick_invasion_marker(
    zone: OceanZoneId,
    province: ProvinceId,
    map: &MapMgr,
    ocean: &Ocean,
) -> Option<TileId> {
    let geometry = map.geometry();
    let mut best = TileId::all()
        .find(|&tile| {
            map[tile].terrain == TerrainKind::Water
                && ocean.linked_zone_for_tile(map, tile) == Some(zone)
                && geometry
                    .neighbors(tile)
                    .into_iter()
                    .flatten()
                    .any(|neighbor| {
                        map[neighbor].terrain != TerrainKind::Water
                            && map[neighbor].province == Some(province)
                    })
        })
        .or_else(|| {
            let center = ocean
                .zones
                .get(usize::from(zone.get()))?
                .zone()
                .target_tile?;
            TileId::try_new(center.get() + STRATEGIC_MAP_WIDTH)
        })?;
    let mut best_score = coastal_tile_score(best, zone, province, map, ocean);
    let (row, column) = geometry.row_column(best);
    let mut position = (i32::from(row), i32::from(column));
    for radius in 1..12 {
        position = geometry.step(position, HexDirection::West);
        for direction in HexDirection::ALL {
            for _ in 0..radius {
                position = geometry.step(position, direction);
                let Some(tile) = geometry.tile_at(position) else {
                    continue;
                };
                let score = coastal_tile_score(tile, zone, province, map, ocean);
                if score > best_score {
                    best = tile;
                    best_score = score;
                }
            }
        }
    }
    Some(best)
}

/// `TOcean::ForgetForce` checks loose ships after detachment. The `FleetMembers`
/// discard hook queues `MemberOf` removals before this observer queues the refresh.
pub(crate) fn remove_task_force_marker(
    removed: On<Remove<TaskForceId>>,
    roster: Option<Res<FleetRoster>>,
    turn: Option<Res<TurnState>>,
    map: Option<ResMut<MapMgr>>,
    mut forces: Query<(&Owner, &SeaZone, &mut OrderMarker)>,
    mut commands: Commands,
) {
    let (Some(_), Some(turn), Some(mut map)) = (roster, turn, map) else {
        return;
    };
    if let Ok((&Owner(nation), &SeaZone(zone), mut marker)) = forces.get_mut(removed.entity)
        && nation == turn.active_nation
    {
        destroy_order_marker(&mut marker, &mut map);
        commands.trigger(RefreshZoneFocus { zone, nation });
    }
}

#[derive(Event)]
pub(crate) struct RefreshZoneFocus {
    zone: OceanZoneId,
    nation: NationId,
}

pub(crate) fn show_zone_focus(
    event: On<RefreshZoneFocus>,
    mut map: ResMut<MapMgr>,
    ocean: Res<Ocean>,
    loose: LooseShips,
) {
    let has_loose_ship = loose
        .iter()
        .any(|(_, owner, location, _)| owner.0 == event.nation && location.0 == event.zone);
    refresh_zone_focus(event.zone, &mut map, &ocean, has_loose_ship);
}

pub(crate) fn refresh_zone_focus(
    zone: OceanZoneId,
    map: &mut MapMgr,
    ocean: &Ocean,
    has_loose_ship: bool,
) {
    let Some(zone) = ocean.zones.get(usize::from(zone.get())) else {
        return;
    };
    let Some(active_tile) = zone.zone().active_tile else {
        return;
    };
    let currently_shown = map[active_tile]
        .action
        .is_some_and(|action| action.retail() >= 0);
    if currently_shown == has_loose_ship {
        return;
    }
    let sign = if has_loose_ship { 1 } else { -1 };
    if matches!(zone, ZoneKind::PortZone(_)) {
        map[active_tile].action = TileAction::try_from_retail(sign * 14);
        return;
    }
    map[active_tile].action = TileAction::try_from_retail(sign * 16);
    let geometry = map.geometry();
    let Some(north_west) = geometry.neighbor(active_tile, HexDirection::NorthWest) else {
        return;
    };
    map[north_west].action = TileAction::try_from_retail(sign * 18);
    if let Some(north_east) = geometry.neighbor(north_west, HexDirection::NorthEast) {
        map[north_east].action = TileAction::try_from_retail(sign * 20);
    }
}

/// `TTaskForce::DestroyIngot` (0x005564f0).
fn destroy_order_marker(marker: &mut OrderMarker, map: &mut MapMgr) {
    if let Some(tile) = marker.0.take() {
        map[tile].action = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StartGame;
    use crate::military_reports::fleet_report_model;
    use crate::navy_orders::roster::create_task_force;
    use crate::strategic_map::resolve_strategic_click;
    use crate::strategic_orders::response;
    use crate::test_support::game_state;
    use imperialism_model::GamePart;
    use imperialism_model::UnitName;
    use imperialism_model::insert_ship;

    const ZONE: OceanZoneId = OceanZoneId::new(0);

    fn frigate(nation: NationId, name: &str) -> ShipRecord {
        ShipRecord {
            ship_type: ShipType::Frigate,
            location: ZONE,
            aggression: NavalAggression::Balanced,
            nation,
            name: name.to_string(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        }
    }

    fn two_selected_frigates() -> (World, Entity, Entity, Entity) {
        two_selected_frigates_of(NationId::new(0))
    }

    fn two_selected_frigates_of(nation: NationId) -> (World, Entity, Entity, Entity) {
        let mut world = game_state().start();
        let [first, second] =
            ["Alpha", "Beta"].map(|name| insert_ship(frigate(nation, name), &mut world));
        let force = create_task_force(ZONE, nation, second, &mut world);
        crate::navy::assign_ship(first, force, &mut world);
        world.entity_mut(force).insert(NavalAggression::Balanced);
        (world, force, first, second)
    }

    /// Every ship in toolbar order, and whether it joins the next order.
    fn members(force: Entity, world: &World) -> Vec<(Entity, bool)> {
        let members = world
            .get::<FleetMembers>(force)
            .expect("the force has ships");
        members
            .iter()
            .map(|ship| (ship, world.get::<JoinsOrder>(ship).unwrap().0))
            .collect()
    }

    fn force_of(ship: Entity, world: &World) -> Option<Entity> {
        world.get::<MemberOf>(ship).map(MemberOf::get)
    }

    fn zone_of(focus: NavyFocus, world: &World) -> Option<OceanZoneId> {
        focus.zone(|id| world.get::<SeaZone>(id).map(|zone| zone.0))
    }

    fn map_action(tile: TileId, focus: Option<NavyFocus>, world: &mut World) -> NavyMapAction {
        let pointer = MapPointer::hover(StrategicSelection::Navy(focus), tile);
        match response::<MapHovered>(world, pointer).unwrap().action {
            StrategicMapAction::Navy(action) => action,
            other => panic!("expected navy hover, found {other:?}"),
        }
    }

    fn toolbar_counts(force: Option<Entity>, world: &World) -> NavyToolbarCounts {
        NavyToolbarCounts::for_fleet(force.and_then(|id| world.get(id)), |id| {
            Some((world.get(id)?, world.get(id)?))
        })
    }

    #[test]
    fn invasion_marker_prefers_more_target_coast_and_skips_occupied_water() {
        let (mut world, force, _, _) = two_selected_frigates();
        let province = ProvinceId::new(0);
        let mut map = world.resource_mut::<MapMgr>();
        for tile in &mut map.tiles[..] {
            tile.terrain = TerrainKind::Water;
            tile.owner_nation = Some(TileOwnerTag::from_ocean_zone(ZONE));
        }
        for tile in [TileId::new(3270), TileId::new(3271)] {
            map[tile].terrain = TerrainKind::Plains;
            map[tile].province = Some(province);
        }
        let score = |tile, world: &World| {
            coastal_tile_score(tile, ZONE, province, world.resource(), world.resource())
        };
        let first = TileId::new(3161);
        let best = TileId::new(3162);
        assert_eq!(score(first, &world), 5100);
        assert_eq!(score(best, &world), 5200);
        world.trigger(OrderFleet::new(force, NavyOrder::Marines(province)));
        world.flush();
        assert_eq!(world.get(force), Some(&OrderMarker(Some(best))));
        assert_eq!(score(best, &world), 0);
        assert_eq!(
            pick_invasion_marker(ZONE, province, world.resource(), world.resource()),
            Some(TileId::new(3378))
        );
    }

    #[test]
    fn assembly_and_refill_order_the_live_roster_by_toolbar_slot() {
        let world = &mut game_state().start();
        let nation = NationId::new(0);
        let [first, ironclad, second, line] = [
            ShipType::Frigate,
            ShipType::AdvancedIronclad,
            ShipType::Frigate,
            ShipType::ShipOfTheLine,
        ]
        .map(|ship_type| {
            let ship = ShipRecord {
                ship_type,
                strength: ship_stock_cap(ship_type),
                ..frigate(nation, "")
            };
            insert_ship(ship, world)
        });
        let selected = response::<SelectionChanged>(
            world,
            SelectRosterShip {
                from: StrategicSelection::None,
                ship: first,
            },
        )
        .unwrap();
        let force = selected.selection.navy_force().unwrap();
        assert_eq!(
            members(force, world),
            [
                (ironclad, true),
                (line, true),
                (first, true),
                (second, true)
            ]
        );
        assert_eq!(world.get(force), Some(&Flagship(Some(ironclad))));

        let reinforcement = insert_ship(frigate(nation, "Delta"), world);
        for ship in [first, second, ironclad, line] {
            world.entity_mut(ship).insert(ShipSelection::Reserved);
        }
        world.trigger(SelectRosterShip {
            from: selected.selection,
            ship: reinforcement,
        });
        world.flush();
        assert_eq!(
            members(force, world),
            [
                (ironclad, false),
                (line, false),
                (reinforcement, true),
                (first, false),
                (second, false)
            ]
        );
        world.trigger(ToggleShip {
            ship: ironclad,
            force,
        });
        world.trigger(OrderFleet::new(force, NavyOrder::Evade));
        world.flush();
        assert_eq!(world.get(force), Some(&TaskForceOrder::Evade));
        assert_eq!(
            members(force, world),
            [(ironclad, true), (reinforcement, true)]
        );
        assert_eq!(force_of(line, world), None);
        assert_eq!(force_of(first, world), None);
        assert_eq!(force_of(second, world), None);
    }

    #[test]
    fn roster_toggles_the_live_ship_and_only_selection_releases_a_reservation() {
        let (mut world, force, first, second) = two_selected_frigates();
        let world = &mut world;
        world.entity_mut(first).insert(ShipSelection::Reserved);
        world.trigger(ToggleShip { ship: first, force });
        assert_eq!(members(force, world), [(first, false), (second, true)]);
        assert_eq!(world.get(first), Some(&ShipSelection::Reserved));
        world.trigger(ToggleShip { ship: first, force });
        assert_eq!(members(force, world), [(first, true), (second, true)]);
        assert_eq!(world.get(first), Some(&ShipSelection::Available));
        world.trigger(SelectToolbarClass {
            force,
            class: NavyToolbarClass::Class1,
            selected: false,
        });
        assert_eq!(members(force, world), [(first, false), (second, true)]);

        // An open roster can still name a ship that has left the force.
        world.trigger(OrderFleet::new(force, NavyOrder::Evade));
        world.flush();
        world.trigger(ToggleShip { ship: first, force });
        assert_eq!(members(force, world), [(second, true)]);
        assert_eq!(world.get(first), Some(&JoinsOrder(false)));
    }

    #[test]
    fn a_ship_is_renamed_only_while_it_sails_in_the_players_force() {
        let (mut world, force, first, second) = two_selected_frigates();
        let rename = |ship, world: &mut World| {
            world.trigger(RenameShip {
                ship,
                force,
                name: "Étoile du matin des mers".to_owned(),
            });
            world.get::<UnitName>(ship).unwrap().0.clone()
        };
        assert_eq!(rename(first, &mut world), "Étoile du matin ");
        crate::navy::detach_ship(second, &mut world);
        assert_eq!(rename(second, &mut world), "Beta");

        let (mut world, force, first, _) = two_selected_frigates_of(NationId::new(1));
        world.trigger(RenameShip {
            ship: first,
            force,
            name: "Ours".to_owned(),
        });
        assert_eq!(world.get::<UnitName>(first).unwrap().0, "Alpha");
    }

    #[test]
    fn navy_toolbar_without_a_force_has_no_available_ships_and_disabled_selections() {
        let counts = toolbar_counts(None, &World::new());
        assert_eq!(counts.available.into_array(), [0; 4]);
        assert_eq!(counts.selected.into_array(), [-1; 4]);
    }

    #[test]
    fn deselecting_a_ship_updates_toolbar_counts_without_submitting_an_order() {
        let (mut world, force, first, second) = two_selected_frigates();
        let world = &mut world;
        let class = NavyToolbarClass::Class1;
        for (selected, expected) in [(2, [true, true]), (1, [false, true]), (2, [true, true])] {
            let counts = toolbar_counts(Some(force), world);
            assert_eq!(counts.available[class], 2);
            assert_eq!(counts.selected[class], selected);
            assert_eq!(
                members(force, world),
                [(first, expected[0]), (second, expected[1])]
            );
            assert_eq!(world.get(force), Some(&TaskForceOrder::None));
            world.trigger(ToggleShip { ship: first, force });
        }
    }

    #[test]
    fn focus_after_a_partial_order_assembles_only_the_remaining_loose_ships() {
        let (mut world, committed, sailing, loose) = two_selected_frigates();
        let world = &mut world;
        let destination = OceanZoneId::new(1);
        let marker = TileId::new(1);
        let mut ocean = world.resource_mut::<Ocean>();
        ocean.zones = vec![ZoneKind::Zone(Zone::default()); 2];
        ocean.zones[1].zone_mut().target_tile = Some(marker);
        world.trigger(ToggleShip {
            ship: loose,
            force: committed,
        });
        world.trigger(OrderFleet::new(committed, NavyOrder::Sail(destination)));
        world.flush();
        assert_eq!(world.get(committed), Some(&TaskForceOrder::Sail));
        let committed_id = *world.get::<TaskForceId>(committed).unwrap();
        let order = NavyRecord::capture(world)[committed_id].clone();

        let selected = response::<SelectionChanged>(
            world,
            SelectRosterShip {
                from: StrategicSelection::None,
                ship: loose,
            },
        )
        .unwrap();
        let temporary = selected.selection.navy_force().unwrap();
        assert_ne!(temporary, committed);
        assert_eq!(members(temporary, world), [(loose, true)]);
        assert_eq!(force_of(sailing, world), Some(committed));
        let origin = TileId::new(3);
        let mut map = world.resource_mut::<MapMgr>();
        map[origin].action = TileAction::try_from_retail(16);
        map[origin].owner_nation = Some(TileOwnerTag::from_ocean_zone(ZONE));
        assert_eq!(
            resolve_strategic_click(world, StrategicSelection::None, origin),
            StrategicMapClick::SelectZone(NavyFocus::Zone(ZONE))
        );

        // A stale selection must not retarget a force which now has orders.
        let tile = TileId::new(2);
        let mut map = world.resource_mut::<MapMgr>();
        map[tile].action = TileAction::try_from_retail(16);
        map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(destination));
        let stale = StrategicSelection::Navy(Some(NavyFocus::Force(committed)));
        assert_eq!(
            resolve_strategic_click(world, stale, tile),
            StrategicMapClick::SelectZone(NavyFocus::Zone(destination))
        );
        let order_target = response::<SelectionChanged>(
            world,
            SelectRosterShip {
                from: selected.selection,
                ship: sailing,
            },
        )
        .unwrap();
        assert_eq!(order_target.selection, StrategicSelection::None);
        assert_eq!(order_target.marker, Some(marker));
        assert!(world.get_entity(temporary).is_err());
        assert_eq!(NavyRecord::capture(world)[committed_id], order);
        assert_eq!(
            world.resource::<MapMgr>()[marker].action,
            TileAction::try_from_retail(4)
        );
    }

    #[test]
    fn switching_zones_reuses_the_selected_temporary_force_and_releases_old_ships() {
        let (mut world, force, ship, second) = two_selected_frigates();
        let world = &mut world;
        let tile = TileId::new(1);
        let other_tile = TileId::new(2);
        let destination = OceanZoneId::new(1);
        world.resource_mut::<Ocean>().zones = vec![ZoneKind::Zone(Zone::default()); 2];
        let mut map = world.resource_mut::<MapMgr>();
        for (marker, location) in [(tile, ZONE), (other_tile, destination)] {
            map[marker].action = TileAction::try_from_retail(16);
            map[marker].owner_nation = Some(TileOwnerTag::from_ocean_zone(location));
        }
        let other = ShipRecord {
            location: destination,
            ..frigate(NationId::new(0), "Gamma")
        };
        let other = insert_ship(other, world);
        world.trigger(SetAggression {
            force,
            aggression: NavalAggression::Aggressive,
        });
        let focus = NavyFocus::Force(force);
        let selected = StrategicSelection::Navy(Some(focus));
        let current = response::<SelectionChanged>(
            world,
            SelectRosterShip {
                from: StrategicSelection::None,
                ship,
            },
        )
        .unwrap();
        assert_eq!(current.selection, selected);
        assert_eq!(zone_of(focus, world), Some(ZONE));
        assert_eq!(
            resolve_strategic_click(world, selected, tile),
            StrategicMapClick::Roster(force)
        );

        assert_eq!(
            resolve_strategic_click(world, selected, other_tile),
            StrategicMapClick::SelectZone(focus)
        );
        assert_eq!(world.get(force), Some(&NavalAggression::Aggressive));
        assert_eq!(world.get(force), Some(&Flagship(Some(other))));
        assert_eq!(members(force, world), [(other, true)]);
        assert_eq!(force_of(ship, world), None);
        assert_eq!(force_of(second, world), None);
        assert_eq!(zone_of(focus, world), Some(destination));
        assert_eq!(
            map_action(tile, Some(focus), world),
            NavyMapAction::SelectZone(Some(ZONE))
        );
        world.trigger(RecallFleet {
            from: StrategicSelection::None,
            force,
        });
        world.flush();
        assert_eq!(zone_of(focus, world), None);
        let restored = response::<SelectionChanged>(
            world,
            SelectRosterShip {
                from: selected,
                ship: other,
            },
        )
        .unwrap();
        let rebuilt = restored.selection.navy().unwrap();
        assert_eq!(zone_of(rebuilt, world), Some(destination));
        assert_ne!(rebuilt, focus);
        assert!(rebuilt.force().is_some());
        crate::navy::remove_ship(ship, world);
        assert!(
            response::<SelectionChanged>(
                world,
                SelectRosterShip {
                    from: StrategicSelection::None,
                    ship
                }
            )
            .is_none()
        );
    }

    #[test]
    fn roster_cursor_without_a_live_force_consumes_the_click() {
        let (mut world, stale, first, second) = two_selected_frigates();
        let world = &mut world;
        crate::navy::remove_ship(first, world);
        crate::navy::remove_ship(second, world);
        world.despawn(stale);
        let tile = TileId::new(1);
        world
            .resource_mut::<Ocean>()
            .zones
            .push(ZoneKind::Zone(Zone::default()));
        let mut map = world.resource_mut::<MapMgr>();
        map[tile].action = TileAction::try_from_retail(16);
        map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(ZONE));
        let focus = NavyFocus::Zone(ZONE);
        assert_eq!(
            resolve_strategic_click(world, StrategicSelection::None, tile),
            StrategicMapClick::SelectZone(focus)
        );
        assert_eq!(map_action(tile, Some(focus), world), NavyMapAction::Roster);
        assert_eq!(
            resolve_strategic_click(world, StrategicSelection::Navy(Some(focus)), tile),
            StrategicMapClick::StaleMarker
        );

        // A docked marker with no linked port compares equal to a missing context.
        world.resource_mut::<MapMgr>()[tile].action = TileAction::try_from_retail(14);
        for focus in [None, Some(NavyFocus::Force(stale))] {
            assert_eq!(map_action(tile, focus, world), NavyMapAction::Roster);
            assert_eq!(
                resolve_strategic_click(world, StrategicSelection::Navy(focus), tile),
                StrategicMapClick::StaleMarker
            );
        }
    }

    #[test]
    fn fleet_markers_consume_clicks_even_without_a_current_order() {
        let (mut world, force, _, _) = two_selected_frigates();
        let world = &mut world;
        let tile = TileId::new(1);
        let destination = OceanZoneId::new(1);
        world.resource_mut::<Ocean>().zones = vec![
            ZoneKind::Zone(Zone {
                primary_neighbors: vec![destination],
                ..Default::default()
            }),
            ZoneKind::Zone(Zone {
                target_tile: Some(tile),
                ..Default::default()
            }),
        ];
        let mut map = world.resource_mut::<MapMgr>();
        map[tile].terrain = TerrainKind::Water;
        map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(destination));
        let focus = Some(NavyFocus::Force(force));
        let click = |world: &mut World| {
            resolve_strategic_click(world, StrategicSelection::Navy(focus), tile)
        };

        assert_eq!(
            map_action(tile, focus, world),
            NavyMapAction::SailToSea(destination)
        );
        for marker in [2, 4, 5, 6] {
            world.resource_mut::<MapMgr>()[tile].action = TileAction::try_from_retail(marker);
            let before = GameSnapshot::capture(world);
            assert_eq!(map_action(tile, focus, world), NavyMapAction::InspectForce);
            assert_eq!(click(world), StrategicMapClick::StaleMarker);
            assert_eq!(GameSnapshot::capture(world), before);
        }
        world.resource_mut::<MapMgr>()[tile].action = None;
        assert_eq!(click(world), StrategicMapClick::OrdersIssued);
        assert_eq!(world.get(force), Some(&OrderMarker(Some(tile))));
        let before = GameSnapshot::capture(world);
        assert_eq!(
            click(world),
            StrategicMapClick::FleetReport(FleetReportKind::Friendly(force))
        );
        assert_eq!(GameSnapshot::capture(world), before);
        world.trigger(RecallFleet {
            from: StrategicSelection::None,
            force,
        });
        world.flush();
        assert_eq!(world.resource::<MapMgr>()[tile].action, None);
    }

    #[test]
    fn intelligence_counts_forces_in_national_queue_order_and_falls_back_to_the_zone() {
        let nation = NationId::new(2);
        let (mut world, force, _, second) = two_selected_frigates_of(nation);
        let world = &mut world;
        let tile = TileId::new(1);
        let target = ProvinceId::new(0);
        world
            .resource_mut::<Ocean>()
            .zones
            .push(ZoneKind::Zone(Zone::default()));
        let mut map = world.resource_mut::<MapMgr>();
        map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(ZONE));
        map[tile].action = TileAction::try_from_retail(9);
        let haven = world.resource::<ProvinceEntities>()[target];
        world
            .entity_mut(haven)
            .insert(ProvinceName("Haven".to_owned()));
        let newest = create_task_force(ZONE, nation, second, world);
        for (force, province) in [(force, target), (newest, ProvinceId::new(1))] {
            world
                .entity_mut(force)
                .insert((TaskForceOrder::Marines, TaskForceTarget::Province(province)));
        }

        let whole_zone = FleetReportKind::Intelligence { zone: ZONE, nation };
        let invasion = |force| FleetReportKind::Invasion { zone: ZONE, force };
        for (index, report) in [
            (None, whole_zone),
            (Some(0), invasion(newest)),
            (Some(1), invasion(force)),
            (Some(2), whole_zone),
        ] {
            world.resource_mut::<MapMgr>()[tile].invasion_force_index = index;
            let before = GameSnapshot::capture(world);
            assert_eq!(
                map_action(tile, None, world),
                NavyMapAction::Intelligence(nation)
            );
            assert_eq!(
                resolve_strategic_click(world, StrategicSelection::None, tile),
                StrategicMapClick::FleetReport(report)
            );
            assert_eq!(GameSnapshot::capture(world), before);
        }
        let mut enemy_report = |kind| match world
            .run_system_cached_with(fleet_report_model, kind)
            .unwrap()
        {
            Some(FleetReportModel::Intelligence(report)) => report,
            _ => panic!("expected an intelligence report"),
        };
        let report = enemy_report(invasion(force));
        assert_eq!(
            report.source,
            EnemyFleetSource::Invasion {
                target_city: "Haven".into()
            }
        );
        assert_eq!(report.composition, [(ShipType::Frigate, 1)]);
        assert_eq!(
            enemy_report(whole_zone).composition,
            [(ShipType::Frigate, 2)]
        );
    }

    #[test]
    fn port_orders_depend_on_ownership_established_war_and_adjacency() {
        let (mut world, force, _, _) = two_selected_frigates();
        let world = &mut world;
        let tile = TileId::new(1);
        let port_tile = TileId::new(2);
        let port = OceanZoneId::new(1);
        world.resource_mut::<Ocean>().zones = vec![
            ZoneKind::Zone(Zone {
                primary_neighbors: vec![port],
                ..Default::default()
            }),
            ZoneKind::PortZone(PortZone {
                port_tile,
                zone: Zone {
                    target_tile: Some(tile),
                    primary_neighbors: vec![ZONE],
                    ..Default::default()
                },
            }),
        ];
        let player = world.resource::<TurnState>().active_nation;
        let mut map = world.resource_mut::<MapMgr>();
        map[tile].terrain = TerrainKind::Water;
        map[tile].action = TileAction::try_from_retail(3);
        map[port_tile].owner_nation = Some(TileOwnerTag::from_nation(player));
        let action = |world: &mut World| map_action(tile, Some(NavyFocus::Force(force)), world);
        assert_eq!(action(world), NavyMapAction::SailToPort(port));
        let enemy = NationId::new(3);
        world.resource_mut::<MapMgr>()[port_tile].owner_nation =
            Some(TileOwnerTag::from_nation(enemy));
        let turn = world.resource::<TurnState>().economic_turn as i16;
        let mut diplomacy = world.resource_mut::<DiplomacyState>();
        diplomacy.relationships[enemy][player] = DiplomaticRelationship::War;
        diplomacy.relationship_turns[enemy][player] = Some(turn);
        assert_eq!(action(world), NavyMapAction::Blocked);
        world.resource_mut::<TurnState>().advance_season();
        assert_eq!(action(world), NavyMapAction::Blockade(port));
        world.resource_mut::<Ocean>().zones[1]
            .zone_mut()
            .primary_neighbors
            .clear();
        assert_eq!(action(world), NavyMapAction::Blocked);
        world.entity_mut(force).insert(SeaZone(port));
        assert_eq!(action(world), NavyMapAction::Patrol);
    }
}
