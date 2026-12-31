use super::*;
use crate::navy_orders::roster::{
    democratically_determine_aggression, fill_task_force_from_loose_ships, free_task_force,
    loose_ships_at,
};
use bevy_ecs::prelude::{Query, Res, ResMut, World};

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

fn toolbar_class(ship_type: ShipType) -> Option<NavyToolbarClass> {
    NAVY_DESCRIPTORS[ship_type].toolbar_class
}

/// `TTaskForce::Select(TShip*, activeFlag)`.
pub fn set_task_force_ship_selected(
    force: TaskForceId,
    ship: ShipId,
    selected: bool,
    navy: &mut NavyMut,
) {
    navy.update_ship_selection(force, ship, |_| selected);
}

/// The roster may stay open across multiple clicks or a toolbar change.
pub fn toggle_task_force_ship(
    force: TaskForceId,
    ship: ShipId,
    navy: &mut NavyMut,
) -> Result<bool, OrderRefused> {
    navy.update_ship_selection(force, ship, |selected| !selected)
        .ok_or(OrderRefused)
}

/// `TTaskForce::Select(toolbarSlot, activeFlag)`.
pub fn select_task_force_toolbar_class(
    force: TaskForceId,
    class: NavyToolbarClass,
    selecting: bool,
    navy: &mut NavyMut,
) -> Result<(), OrderRefused> {
    let navy_state = navy.as_readonly();
    let ship_id = navy_state
        .find_task_force(force)
        .and_then(|entry| {
            entry.ships().find_map(|(ship_id, selected)| {
                let ship_type = navy_state.ship(ship_id).ship_type;
                (toolbar_class(ship_type) == Some(class) && selected != selecting)
                    .then_some(ship_id)
            })
        })
        .ok_or(OrderRefused)?;
    set_task_force_ship_selected(force, ship_id, selecting, navy);
    Ok(())
}

/// `TTaskForce::GetSelected` plus `shipCountsByToolbarSlot`.
pub fn navy_toolbar_counts(force: Option<TaskForceId>, navy: &Navy) -> NavyToolbarCounts {
    let Some(force) = force.and_then(|id| navy.find_task_force(id)) else {
        return NavyToolbarCounts {
            available: NavyToolbarClassTable::default(),
            selected: NavyToolbarClassTable::from_array([-1; 4]),
        };
    };
    let mut counts = NavyToolbarCounts {
        available: NavyToolbarClassTable::default(),
        selected: NavyToolbarClassTable::default(),
    };
    for (ship_id, selected) in force.ships() {
        let Some(ship) = navy.find_ship(ship_id) else {
            continue;
        };
        if let Some(class) = toolbar_class(ship.ship_type) {
            counts.available[class] += 1;
            if selected {
                counts.selected[class] += 1;
            }
        }
    }
    counts
}

/// `TTaskForce::SetAggression`.
pub fn set_task_force_aggression(
    force: TaskForceId,
    aggression: NavalAggression,
    navy: &mut NavyMut,
) -> Result<(), OrderRefused> {
    let mut entry = navy.find_task_force_mut(force).ok_or(OrderRefused)?;
    *entry.aggression = aggression;
    Ok(())
}

/// `TTaskForce::IsValidTarget(TZone*)`.
pub fn navy_zone_is_valid_target(
    force: TaskForceId,
    zone: OceanZoneId,
    ocean: &Ocean,
    navy: &Navy,
) -> bool {
    let Some(entry) = navy.find_task_force(force) else {
        return false;
    };
    let Some(range) = slowest_selected_speed(entry, navy) else {
        return false;
    };
    i32::from(hop_distance(
        &zone_hop_distances_from(entry.location, ocean),
        zone,
    )) <= range
}

/// `TTaskForce::IsValidTarget(Province*)`.
pub fn navy_province_is_valid_target(
    force: TaskForceId,
    province: ProvinceId,
    provinces: &Provinces,
    navy: &Navy,
) -> bool {
    let Some(entry) = navy.find_task_force(force) else {
        return false;
    };
    entry.selected_ships().next().is_some() && provinces.province(province).navy_order_reachable
}

/// Drop unselected ships (`FreeAvailables`) and commit the order.
pub fn submit_navy_order(force: TaskForceId, order: NavyOrder, world: &mut World) -> bool {
    crate::navy::detach_unselected_ships(force, world);
    match world.access(|navy: Navy| Some(navy.find_task_force(force)?.is_empty())) {
        None => return false,
        Some(true) => {
            free_task_force(force, world);
            return false;
        }
        Some(false) => {}
    }
    let (order, target) = match order {
        NavyOrder::Sail(zone) => (TaskForceOrder::Sail, TaskForceTarget::Zone(zone)),
        NavyOrder::Patrol => (TaskForceOrder::Patrol, TaskForceTarget::None),
        NavyOrder::Marines(province) => {
            (TaskForceOrder::Marines, TaskForceTarget::Province(province))
        }
        NavyOrder::Blockade(zone) => (TaskForceOrder::Blockade, TaskForceTarget::Zone(zone)),
        NavyOrder::Repair => (TaskForceOrder::Repair, TaskForceTarget::None),
        NavyOrder::Evade => (TaskForceOrder::Evade, TaskForceTarget::None),
    };
    world.access(
        |mut map: ResMut<MapMgr>, ocean: Res<Ocean>, mut navy: NavyMut| {
            let mut entry = navy.task_force_mut(force);
            *entry.order = order;
            *entry.target = target;
            create_order_marker(force, &mut map, &ocean, &mut navy);
            refresh_task_force_zone_focus(force, &mut map, &ocean, &navy.as_readonly());
        },
    );
    true
}

/// `TTaskForce::DropShips(reserveExtraSlot)`.
pub(crate) fn drop_task_force_ships(force: TaskForceId, reserve_extra: bool, world: &mut World) {
    let selection = if reserve_extra {
        ShipSelection::Transient
    } else {
        ShipSelection::Reserved
    };
    let Some((location, nation)) = world.access(|mut navy: NavyMut| {
        let navy_state = navy.as_readonly();
        let entry = navy_state.find_task_force(force)?;
        let (location, nation) = (entry.location, entry.nation);
        for ship in entry.selected_ships().collect::<Vec<_>>() {
            *navy.ship_mut(ship).selection = selection;
        }
        Some((location, nation))
    }) else {
        return;
    };
    fill_task_force_from_loose_ships(location, nation, Some(force), world);
}

pub fn cancel_task_force(force: TaskForceId, world: &mut World) -> Option<TileId> {
    let zone = world.access(|navy: Navy| Some(navy.find_task_force(force)?.location))?;
    free_task_force(force, world);
    world
        .resource::<Ocean>()
        .zones
        .get(usize::from(zone.get()))?
        .zone()
        .target_tile
}

/// `TNavyMgr::FreeShipsOf` (0x00556f60): cancel every queued force for `nation`.
pub(crate) fn free_ships_of(nation: NationId, world: &mut World) {
    let forces = world.access(|navy: Navy| {
        navy.task_forces()
            .filter_map(|(id, force)| (force.nation == nation).then_some(id))
            .collect::<Vec<_>>()
    });
    for force in forces {
        free_task_force(force, world);
    }
    world.access(|mut ships: Query<(&Owner, &mut ShipSelection)>| {
        for (owner, mut selection) in &mut ships {
            if owner.0 == nation {
                *selection = ShipSelection::Available;
            }
        }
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

/// `TZone::AssembleTaskForce` builds a new force from unassigned ships only.
pub fn demand_task_force_for_zone(
    zone: OceanZoneId,
    nation: NationId,
    world: &mut World,
) -> Option<TaskForceId> {
    let force = fill_task_force_from_loose_ships(zone, nation, None, world)?;
    world.access(|mut navy: NavyMut| democratically_determine_aggression(force, &mut navy));
    Some(force)
}

/// `TZone::CanDisplayMapOrderEntryInCurrentContext` walk via `prev18`.
pub fn next_navy_order_zone(
    nation: NationId,
    from: Option<OceanZoneId>,
    ocean: &Ocean,
    navy: &Navy,
) -> Option<OceanZoneId> {
    let end = from.map_or(ocean.zones.len(), |zone| usize::from(zone.get()));
    if end > ocean.zones.len() {
        return None;
    }
    (0..end)
        .rev()
        .map(|index| OceanZoneId::new(index as u16))
        .find(|&zone| zone_can_display_map_order(zone, nation, navy))
}

fn zone_can_display_map_order(zone: OceanZoneId, nation: NationId, navy: &Navy) -> bool {
    loose_ships_at(zone, nation, navy).any(|id| navy.ship(id).selection == ShipSelection::Available)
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

/// `TTaskForce::CreateIngot` (0x00556410). Evade/repair leave the marker unset.
fn create_order_marker(force: TaskForceId, map: &mut MapMgr, ocean: &Ocean, navy: &mut NavyMut) {
    destroy_order_marker(force, map, navy);
    let Some((order, target, location)) = navy
        .as_readonly()
        .find_task_force(force)
        .map(|entry| (entry.order, entry.target, entry.location))
    else {
        return;
    };
    let target_tile =
        |zone: OceanZoneId| ocean.zones.get(usize::from(zone.get()))?.zone().target_tile;
    let (action, tile) = match (order, target) {
        (TaskForceOrder::Sail, TaskForceTarget::Zone(zone)) => (4, target_tile(zone)),
        (TaskForceOrder::Blockade, TaskForceTarget::Zone(zone)) => (2, target_tile(zone)),
        (TaskForceOrder::Patrol, _) => (5, target_tile(location)),
        (TaskForceOrder::Marines, TaskForceTarget::Province(province)) => {
            (6, pick_invasion_marker(location, province, map, ocean))
        }
        _ => return,
    };
    if let Some(tile) = tile {
        navy.task_force_mut(force).order_marker.0 = Some(tile);
        map[tile].action = TileAction::try_from_retail(action);
    }
}

/// `TOcean::FinalizeQueuedMapOrderEntry` / `TZone::ShowFocusIngot`.
fn refresh_task_force_zone_focus(force: TaskForceId, map: &mut MapMgr, ocean: &Ocean, navy: &Navy) {
    let Some((zone, nation)) = navy
        .find_task_force(force)
        .map(|entry| (entry.location, entry.nation))
    else {
        return;
    };
    refresh_zone_focus(zone, nation, map, ocean, navy);
}

pub(crate) fn refresh_zone_focus(
    zone: OceanZoneId,
    nation: NationId,
    map: &mut MapMgr,
    ocean: &Ocean,
    navy: &Navy,
) {
    let has_loose_ship = loose_ships_at(zone, nation, navy).next().is_some();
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
pub(crate) fn destroy_order_marker(force: TaskForceId, map: &mut MapMgr, navy: &mut NavyMut) {
    if let Some(mut entry) = navy.find_task_force_mut(force)
        && let Some(tile) = entry.order_marker.0.take()
    {
        map[tile].action = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::military::insert_ship;
    use crate::military_reports::fleet_report_model;
    use crate::navy_orders::map_action::{
        focus_navy_zone, navy_map_action, select_navy_roster_ship,
    };
    use crate::navy_orders::roster::create_task_force;
    use crate::strategic_map::resolve_strategic_click;
    use crate::test_support::game_state;
    use indexmap::IndexMap;

    fn two_selected_frigates() -> (GameSnapshot, TaskForceId, ShipId, ShipId) {
        two_selected_frigates_of(NationId::new(0))
    }

    fn two_selected_frigates_of(nation: NationId) -> (GameSnapshot, TaskForceId, ShipId, ShipId) {
        let mut state = game_state();
        let first = state.object_ids.ship();
        let second = state.object_ids.ship();
        let force = state.object_ids.task_force();
        let location = OceanZoneId::new(0);
        let ship = |name: &str| ShipRecord {
            ship_type: ShipType::Frigate,
            location,
            aggression: NavalAggression::Balanced,
            nation,
            name: name.to_string(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        };
        state.navy.insert_ship(first, ship("Alpha"));
        state.navy.insert_ship(second, ship("Beta"));
        state
            .navy
            .insert_task_force(
                force,
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    TaskForceOrder::None,
                    TaskForceTarget::None,
                    location,
                    nation,
                    false,
                    None,
                    [(first, true), (second, true)]
                        .into_iter()
                        .collect::<IndexMap<_, _>>(),
                ),
            )
            .unwrap();
        (state, force, first, second)
    }

    #[test]
    fn invasion_marker_prefers_more_target_coast_and_skips_occupied_water() {
        let (mut game, force, _, _) = two_selected_frigates();
        let zone = OceanZoneId::new(0);
        let province = ProvinceId::new(0);
        for tile in &mut game.map.tiles[..] {
            tile.terrain = TerrainKind::Water;
            tile.owner_nation = Some(TileOwnerTag::from_ocean_zone(zone));
        }
        for tile in [TileId::new(3270), TileId::new(3271)] {
            game.map[tile].terrain = TerrainKind::Plains;
            game.map[tile].province = Some(province);
        }
        let first = TileId::new(3161);
        let best = TileId::new(3162);
        assert_eq!(
            coastal_tile_score(first, zone, province, &game.map, &game.ocean),
            5100
        );
        assert_eq!(
            coastal_tile_score(best, zone, province, &game.map, &game.ocean),
            5200
        );
        game.navy[force].order = TaskForceOrder::Marines;
        game.navy[force].target = TaskForceTarget::Province(province);
        game.access(
            |mut map: ResMut<MapMgr>, ocean: Res<Ocean>, mut navy: NavyMut| {
                create_order_marker(force, &mut map, &ocean, &mut navy)
            },
        );
        assert_eq!(game.navy[force].order_marker, Some(best));
        assert_eq!(
            coastal_tile_score(best, zone, province, &game.map, &game.ocean),
            0
        );
        assert_eq!(
            pick_invasion_marker(zone, province, &game.map, &game.ocean),
            Some(TileId::new(3378))
        );
    }

    #[test]
    fn assembly_and_refill_order_the_live_roster_by_toolbar_slot() {
        let (mut game, old, first, second) = two_selected_frigates();
        game.run(|world| free_task_force(old, world));
        let zone = OceanZoneId::new(0);
        let nation = NationId::new(0);
        let ironclad = ShipRecord {
            ship_type: ShipType::AdvancedIronclad,
            ..game.navy[first].clone()
        };
        let ironclad = game.run(|world| insert_ship(ironclad, world));
        let force = game
            .run(|world| demand_task_force_for_zone(zone, nation, world))
            .unwrap();
        let roster = |game: &GameSnapshot| game.navy[force].ships().collect::<Vec<_>>();
        assert_eq!(
            roster(&game),
            [(ironclad, true), (first, true), (second, true)]
        );

        assert_eq!(game.navy[force].flagship, Some(ironclad));

        let reinforcement = game.navy[first].clone();
        let reinforcement = game.run(|world| insert_ship(reinforcement, world));
        game.run(|world| drop_task_force_ships(force, false, world));
        assert_eq!(
            roster(&game),
            [
                (ironclad, false),
                (reinforcement, true),
                (first, false),
                (second, false)
            ]
        );
        game.access(|mut navy: NavyMut| {
            set_task_force_ship_selected(force, ironclad, true, &mut navy)
        });
        assert!(game.run(|world| submit_navy_order(force, NavyOrder::Evade, world)));
        assert_eq!(roster(&game), [(ironclad, true), (reinforcement, true)]);
        assert_eq!(game.navy.task_force_of_ship(first), None);
        assert_eq!(game.navy.task_force_of_ship(second), None);
    }

    #[test]
    fn roster_toggles_the_live_ship_and_only_selection_releases_a_reservation() {
        let (mut game, force, first, second) = two_selected_frigates();
        game.navy[first].selection = ShipSelection::Reserved;
        assert_eq!(
            game.access(|mut navy: NavyMut| toggle_task_force_ship(force, first, &mut navy)),
            Ok(false)
        );
        assert_eq!(game.navy[first].selection, ShipSelection::Reserved);
        assert_eq!(
            game.access(|mut navy: NavyMut| toggle_task_force_ship(force, first, &mut navy)),
            Ok(true)
        );
        assert_eq!(game.navy[first].selection, ShipSelection::Available);
        assert!(
            game.access(|mut navy: NavyMut| select_task_force_toolbar_class(
                force,
                NavyToolbarClass::Class1,
                false,
                &mut navy
            ))
            .is_ok()
        );
        assert_eq!(
            game.access(|mut navy: NavyMut| toggle_task_force_ship(force, first, &mut navy)),
            Ok(true)
        );
        assert!(game.navy[force].ships().eq([(first, true), (second, true)]));
        let absent = game.object_ids.ship();
        assert_eq!(
            game.access(|mut navy: NavyMut| toggle_task_force_ship(force, absent, &mut navy)),
            Err(OrderRefused)
        );
    }

    #[test]
    fn navy_toolbar_without_a_force_has_no_available_ships_and_disabled_selections() {
        let counts = game_state().read(|navy: Navy| navy_toolbar_counts(None, &navy));
        assert_eq!(counts.available.into_array(), [0; 4]);
        assert_eq!(counts.selected.into_array(), [-1; 4]);
    }

    #[test]
    fn deselecting_a_ship_updates_toolbar_counts_without_submitting_an_order() {
        let (mut state, force, first, second) = two_selected_frigates();
        let before = state.read(|navy: Navy| navy_toolbar_counts(Some(force), &navy));
        assert_eq!(before.available[NavyToolbarClass::Class1], 2);
        assert_eq!(before.selected[NavyToolbarClass::Class1], 2);
        let order = state.navy[force].order;
        assert_eq!(order, TaskForceOrder::None);

        state.access(|mut navy: NavyMut| {
            set_task_force_ship_selected(force, first, false, &mut navy)
        });
        let after = state.read(|navy: Navy| navy_toolbar_counts(Some(force), &navy));
        assert_eq!(after.available[NavyToolbarClass::Class1], 2);
        assert_eq!(after.selected[NavyToolbarClass::Class1], 1);
        assert_eq!(state.navy[force].order, TaskForceOrder::None);

        state.access(|mut navy: NavyMut| {
            set_task_force_ship_selected(force, first, true, &mut navy)
        });
        let restored = state.read(|navy: Navy| navy_toolbar_counts(Some(force), &navy));
        assert_eq!(restored.selected[NavyToolbarClass::Class1], 2);
        assert!(
            state.navy[force]
                .ships()
                .eq([(first, true), (second, true)])
        );
    }

    #[test]
    fn focus_after_a_partial_order_assembles_only_the_remaining_loose_ships() {
        let (mut game, committed, sailing, loose) = two_selected_frigates();
        let zone = OceanZoneId::new(0);
        let destination = OceanZoneId::new(1);
        let marker = TileId::new(1);
        game.ocean.zones = vec![ZoneKind::Zone(Zone::default()); 2];
        game.ocean.zones[1].zone_mut().target_tile = Some(marker);
        game.access(|mut navy: NavyMut| {
            set_task_force_ship_selected(committed, loose, false, &mut navy)
        });
        assert!(game.run(|world| submit_navy_order(
            committed,
            NavyOrder::Sail(destination),
            world
        )));
        let order = game.navy[committed].clone();

        let temporary = game
            .run(|world| focus_navy_zone(zone, world))
            .force()
            .unwrap();
        assert_ne!(temporary, committed);
        assert!(game.navy[temporary].ships().eq([(loose, true)]));
        assert_eq!(game.navy.task_force_of_ship(sailing), Some(committed));
        assert_eq!(
            game.run(|world| focus_navy_zone(zone, world)),
            NavyFocus::Zone(zone)
        );

        // A stale selection must not retarget a force which now has orders.
        let tile = TileId::new(2);
        game.map[tile].action = TileAction::try_from_retail(16);
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(destination));
        let stale = StrategicSelection::Navy(Some(NavyFocus::Force(committed)));
        assert_eq!(
            game.run(|world| resolve_strategic_click(stale, tile, world)),
            StrategicMapClick::SelectZone(NavyFocus::Zone(destination))
        );
        assert_eq!(
            game.run(|world| select_navy_roster_ship(
                Some(NavyFocus::Force(temporary)),
                sailing,
                world
            )),
            Some(NavyRosterTarget::Order(Some(marker)))
        );
        assert_eq!(game.navy[committed], order);
        assert_eq!(game.map[marker].action, TileAction::try_from_retail(4));
    }

    #[test]
    fn switching_zones_reuses_the_selected_temporary_force_and_releases_old_ships() {
        let (mut game, force, ship, _) = two_selected_frigates();
        let tile = TileId::new(1);
        let other_tile = TileId::new(2);
        let zone = OceanZoneId::new(0);
        let destination = OceanZoneId::new(1);
        game.ocean.zones = vec![ZoneKind::Zone(Zone::default()); 2];
        for (marker, location) in [(tile, zone), (other_tile, destination)] {
            game.map[marker].action = TileAction::try_from_retail(16);
            game.map[marker].owner_nation = Some(TileOwnerTag::from_ocean_zone(location));
        }
        let other = ShipRecord {
            location: destination,
            ..game.navy[ship].clone()
        };
        let other = game.run(|world| insert_ship(other, world));
        assert!(
            game.access(|mut navy: NavyMut| set_task_force_aggression(
                force,
                NavalAggression::Aggressive,
                &mut navy
            ))
            .is_ok()
        );
        let focus = NavyFocus::Force(force);
        let selected = StrategicSelection::Navy(Some(focus));
        assert_eq!(
            game.run(|world| select_navy_roster_ship(None, ship, world)),
            Some(NavyRosterTarget::Focus(focus))
        );
        assert_eq!(game.read(|navy: Navy| focus.zone(&navy)), Some(zone));
        assert_eq!(
            game.run(|world| resolve_strategic_click(selected, tile, world)),
            StrategicMapClick::Roster(force)
        );

        assert_eq!(
            game.run(|world| resolve_strategic_click(selected, other_tile, world)),
            StrategicMapClick::SelectZone(focus)
        );
        let moved = &game.navy[force];
        assert_eq!(moved.aggression, NavalAggression::Aggressive);
        assert_eq!(moved.flagship, Some(other));
        assert!(moved.ships().eq([(other, true)]));
        assert_eq!(game.navy.task_force_of_ship(ship), None);
        assert_eq!(game.navy.task_force_of_ship(other), Some(force));
        assert_eq!(game.read(|navy: Navy| focus.zone(&navy)), Some(destination));
        assert_eq!(
            game.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 navy: Navy| navy_map_action(
                    tile,
                    Some(focus),
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &diplomacy,
                    &navy
                )
            ),
            NavyMapAction::SelectZone(Some(zone))
        );
        game.run(|world| cancel_task_force(force, world));
        assert_eq!(game.read(|navy: Navy| focus.zone(&navy)), None);
        let Some(NavyRosterTarget::Focus(rebuilt)) =
            game.run(|world| select_navy_roster_ship(Some(focus), other, world))
        else {
            panic!("a released ship can be assembled again");
        };
        assert_eq!(
            game.read(|navy: Navy| rebuilt.zone(&navy)),
            Some(destination)
        );
        assert_ne!(rebuilt, focus);
        assert!(rebuilt.force().is_some());
        let absent = game.object_ids.ship();
        assert_eq!(
            game.run(|world| select_navy_roster_ship(None, absent, world)),
            None
        );
    }

    #[test]
    fn roster_cursor_without_a_live_force_consumes_the_click() {
        let mut game = game_state();
        let tile = TileId::new(1);
        let zone = OceanZoneId::new(0);
        game.ocean.zones.push(ZoneKind::Zone(Zone::default()));
        game.map[tile].action = TileAction::try_from_retail(16);
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(zone));
        let focus = NavyFocus::Zone(zone);
        assert_eq!(
            game.run(|world| resolve_strategic_click(StrategicSelection::None, tile, world)),
            StrategicMapClick::SelectZone(focus)
        );
        assert_eq!(
            game.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 navy: Navy| navy_map_action(
                    tile,
                    Some(focus),
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &diplomacy,
                    &navy
                )
            ),
            NavyMapAction::Roster
        );
        assert_eq!(
            game.run(|world| resolve_strategic_click(
                StrategicSelection::Navy(Some(focus)),
                tile,
                world
            )),
            StrategicMapClick::StaleMarker
        );

        // A docked marker with no linked port compares equal to a missing context.
        game.map[tile].action = TileAction::try_from_retail(14);
        let stale = NavyFocus::Force(game.object_ids.task_force());
        for focus in [None, Some(stale)] {
            assert_eq!(
                game.read(
                    |turn: Res<TurnState>,
                     map: Res<MapMgr>,
                     provinces: Provinces,
                     ocean: Res<Ocean>,
                     diplomacy: Res<DiplomacyState>,
                     navy: Navy| navy_map_action(
                        tile, focus, &turn, &map, &provinces, &ocean, &diplomacy, &navy
                    )
                ),
                NavyMapAction::Roster
            );
            assert_eq!(
                game.run(|world| resolve_strategic_click(
                    StrategicSelection::Navy(focus),
                    tile,
                    world
                )),
                StrategicMapClick::StaleMarker
            );
        }
    }

    #[test]
    fn fleet_markers_consume_clicks_even_without_a_current_order() {
        let (mut game, force, _, _) = two_selected_frigates();
        let tile = TileId::new(1);
        let destination = OceanZoneId::new(1);
        game.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                primary_neighbors: vec![destination],
                ..Default::default()
            }),
            ZoneKind::Zone(Zone {
                target_tile: Some(tile),
                ..Default::default()
            }),
        ];
        game.map[tile].terrain = TerrainKind::Water;
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(destination));
        let focus = Some(NavyFocus::Force(force));
        let action = |game: &mut GameSnapshot| {
            game.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 navy: Navy| {
                    navy_map_action(
                        tile, focus, &turn, &map, &provinces, &ocean, &diplomacy, &navy,
                    )
                },
            )
        };
        let click = |game: &mut GameSnapshot| {
            game.run(|world| resolve_strategic_click(StrategicSelection::Navy(focus), tile, world))
        };

        assert_eq!(action(&mut game), NavyMapAction::SailToSea(destination));
        for marker in [2, 4, 5, 6] {
            game.map[tile].action = TileAction::try_from_retail(marker);
            let before = game.clone();
            assert_eq!(action(&mut game), NavyMapAction::InspectForce);
            assert_eq!(click(&mut game), StrategicMapClick::StaleMarker);
            assert_eq!(game, before);
        }
        game.map[tile].action = None;
        assert_eq!(click(&mut game), StrategicMapClick::OrdersIssued);
        assert_eq!(game.navy[force].order_marker, Some(tile));
        let before = game.clone();
        assert_eq!(
            click(&mut game),
            StrategicMapClick::FleetReport(FleetReportKind::Friendly(force))
        );
        assert_eq!(game, before);
        game.run(|world| cancel_task_force(force, world));
        assert_eq!(game.map[tile].action, None);
    }

    #[test]
    fn intelligence_counts_forces_in_national_queue_order_and_falls_back_to_the_zone() {
        let nation = NationId::new(2);
        let (mut game, force, _, second) = two_selected_frigates_of(nation);
        let tile = TileId::new(1);
        let zone = OceanZoneId::new(0);
        game.ocean.zones.push(ZoneKind::Zone(Zone::default()));
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(zone));
        game.map[tile].action = TileAction::try_from_retail(9);
        let target = ProvinceId::new(0);
        game.provinces[target].name = "Haven".to_string();
        let entry = &mut game.navy[force];
        entry.order = TaskForceOrder::Marines;
        entry.target = TaskForceTarget::Province(target);
        let newest = game.run(|world| create_task_force(zone, nation, second, world));
        game.navy[newest].order = TaskForceOrder::Marines;
        game.navy[newest].target = TaskForceTarget::Province(ProvinceId::new(1));

        let whole_zone = FleetReportKind::Intelligence { zone, nation };
        let invasion = FleetReportKind::Invasion { zone, force };
        for (index, report) in [
            (None, whole_zone),
            (
                Some(0),
                FleetReportKind::Invasion {
                    zone,
                    force: newest,
                },
            ),
            (Some(1), invasion),
            (Some(2), whole_zone),
        ] {
            game.map[tile].invasion_force_index = index;
            let before = game.clone();
            assert_eq!(
                game.read(
                    |turn: Res<TurnState>,
                     map: Res<MapMgr>,
                     provinces: Provinces,
                     ocean: Res<Ocean>,
                     diplomacy: Res<DiplomacyState>,
                     navy: Navy| navy_map_action(
                        tile, None, &turn, &map, &provinces, &ocean, &diplomacy, &navy
                    )
                ),
                NavyMapAction::Intelligence(nation)
            );
            assert_eq!(
                game.run(|world| resolve_strategic_click(StrategicSelection::None, tile, world)),
                StrategicMapClick::FleetReport(report)
            );
            assert_eq!(game, before);
        }
        let enemy_report = |kind| match game
            .read(
                |turn: Res<TurnState>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 nations: Res<Nations>,
                 navy: Navy| {
                    fleet_report_model(kind, &turn, &provinces, &ocean, &nations, &navy)
                },
            )
            .unwrap()
        {
            FleetReportModel::Intelligence(report) => report,
            _ => panic!("expected an intelligence report"),
        };
        let report = enemy_report(invasion);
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
        let (mut game, force, _, _) = two_selected_frigates();
        let tile = TileId::new(1);
        let port_tile = TileId::new(2);
        let zone = OceanZoneId::new(0);
        let port = OceanZoneId::new(1);
        game.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                primary_neighbors: vec![port],
                ..Default::default()
            }),
            ZoneKind::PortZone(PortZone {
                port_tile,
                zone: Zone {
                    target_tile: Some(tile),
                    primary_neighbors: vec![zone],
                    ..Default::default()
                },
            }),
        ];
        game.map[tile].terrain = TerrainKind::Water;
        game.map[tile].action = TileAction::try_from_retail(3);
        let player = game.turn.active_nation;
        game.map[port_tile].owner_nation = Some(TileOwnerTag::from_nation(player));
        let action = |game: &mut GameSnapshot| {
            game.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 navy: Navy| {
                    navy_map_action(
                        tile,
                        Some(NavyFocus::Force(force)),
                        &turn,
                        &map,
                        &provinces,
                        &ocean,
                        &diplomacy,
                        &navy,
                    )
                },
            )
        };
        assert_eq!(action(&mut game), NavyMapAction::SailToPort(port));
        let enemy = NationId::new(3);
        game.map[port_tile].owner_nation = Some(TileOwnerTag::from_nation(enemy));
        game.diplomacy.relationships[enemy][player] = DiplomaticRelationship::War;
        game.diplomacy.relationship_turns[enemy][player] = Some(game.turn.economic_turn as i16);
        assert_eq!(action(&mut game), NavyMapAction::Blocked);
        game.turn.advance_season();
        assert_eq!(action(&mut game), NavyMapAction::Blockade(port));
        game.ocean.zones[1].zone_mut().primary_neighbors.clear();
        assert_eq!(action(&mut game), NavyMapAction::Blocked);
        game.navy[force].location = port;
        assert_eq!(action(&mut game), NavyMapAction::Patrol);
    }
}
