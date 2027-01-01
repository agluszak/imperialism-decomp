//! Strategic-map order selection (`TMapUberPicture::CycleSelection`).

use crate::ArmyOrders;
use crate::army_orders::{
    apply_army_province_selection, find_next_selectable_army_province, reset_army_cycle,
};
use crate::civilian_work::{
    activate_civilian_selection, reset_civilian_cycle, take_civilian_completion,
};
use crate::components::Owner;
use crate::diplomacy::remember_overlay_anchors;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::navy_orders::map_action::focus_navy_zone;
use crate::navy_orders::player::next_navy_order_zone;
use crate::navy_orders::roster::free_task_force;
use crate::{
    CivilianCompletion, CivilianUnitId, CivilianUnitState, CivilianUnits, CivilianWorkOrder,
    FleetRoster, LooseShips, MapMgr, NationId, Nations, NavyFocus, Ocean, OceanZoneId,
    ProvinceEntities, ProvinceId, ProvinceOwners, SeaZone, TaskForceId, TaskForceOrder, TileId,
    TurnState, WorldAccess,
};
use bevy_ecs::prelude::*;

/// The active map tool and its current target. The map keeps this cursor
/// between orders, while units and their orders belong to the game.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StrategicSelection {
    #[default]
    None,
    Civilian(Option<CivilianUnitId>),
    Army(ProvinceId),
    Navy(Option<NavyFocus>),
}

/// The next selection in the order cycle, with the finished work it reports.
pub type StrategicCycle = (StrategicSelection, Option<CivilianCompletion>);

impl StrategicSelection {
    pub fn civilian(self) -> Option<CivilianUnitId> {
        match self {
            Self::Civilian(unit) => unit,
            _ => None,
        }
    }

    pub fn army(self) -> Option<ProvinceId> {
        match self {
            Self::Army(province) => Some(province),
            _ => None,
        }
    }

    pub fn navy(self) -> Option<NavyFocus> {
        match self {
            Self::Navy(focus) => focus,
            _ => None,
        }
    }

    pub fn navy_force(self) -> Option<Entity> {
        self.navy().and_then(NavyFocus::force)
    }

    /// A focused zone without a task force has no unit to order.
    pub fn has_target(self) -> bool {
        matches!(
            self,
            Self::Civilian(Some(_)) | Self::Army(_) | Self::Navy(Some(NavyFocus::Force(_)))
        )
    }
}

/// `TViewMgr::ShowTerrainMap` and `TMapUberPicture` start a new pass.
/// Release the temporary fleet from the previous visit before finding orders.
pub fn enter_terrain_map(world: &mut World) -> StrategicCycle {
    let nation = world.resource::<TurnState>().active_nation;
    world.access(|mut turn: ResMut<TurnState>, nations: Res<Nations>| {
        if !nation_is_eligible_for_optional_phase(nation, &nations) {
            turn.turn_flow_status_flags = u32::MAX;
        }
    });
    // A loaded game has the roster but no map cursor. Reclaim the player's
    // temporary ships even when no presentation selection survived.
    let temporary = world.access(
        |roster: Res<FleetRoster>, forces: Query<(Entity, &Owner, &TaskForceOrder)>| {
            forces
                .iter_many(roster.task_forces())
                .flatten()
                .filter(|&(_, owner, &order)| owner.0 == nation && order == TaskForceOrder::None)
                .map(|(force, ..)| force)
                .collect::<Vec<_>>()
        },
    );
    for force in temporary {
        free_task_force(force, world);
    }
    let selection = cycle_strategic_selection(StrategicSelection::None, world);
    world.access(|map: Res<MapMgr>, mut nations: ResMut<Nations>| {
        remember_overlay_anchors(&map, &mut nations)
    });
    selection
}

/// Finish the current pass in civilian, army, navy order, then wrap.
/// Deferred orders become available only when re-entering their list.
pub(crate) fn cycle_strategic_selection(
    from: StrategicSelection,
    world: &mut World,
) -> StrategicCycle {
    use StrategicSelection::{Army, Civilian};

    let nation = world.resource::<TurnState>().active_nation;
    let navy_cursor = from.navy().and_then(|focus| {
        let zone = world.access(|zones: Query<&SeaZone, With<TaskForceId>>| focus.zone(&zones))?;
        release_navy_focus(focus, world);
        // The walk follows prevZone. A null predecessor starts at the head.
        (zone.get() != 0).then_some(zone)
    });
    if world
        .access(|nations: Res<Nations>| !nation_is_eligible_for_optional_phase(nation, &nations))
    {
        // Retail still checks for naval orders when the player is a protectorate.
        return (cycle_navy(navy_cursor, world), None);
    }

    let from_civilians = matches!(from, Civilian(_));
    if from_civilians
        && let Some(next) = world.access(
            |turn: Res<TurnState>, mut civilian_units: ResMut<CivilianUnits>| {
                cycle_idle_civilian(&turn, &mut civilian_units)
            },
        )
    {
        return next;
    }
    if matches!(from, Civilian(_) | Army(_))
        && let Some(province) = world.access(
            |turn: Res<TurnState>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<Nations>,
             mut units: ArmyOrders| {
                cycle_army_province(
                    from.army(),
                    &turn,
                    &provinces,
                    &owners,
                    &nations,
                    &mut units,
                )
            },
        )
    {
        return (Army(province), None);
    }
    if from != StrategicSelection::None {
        let next = cycle_navy(navy_cursor, world);
        if next != StrategicSelection::None {
            return (next, None);
        }
    }

    world.access(|mut civilian_units: ResMut<CivilianUnits>| {
        reset_civilian_cycle(nation, &mut civilian_units)
    });
    if let Some(next) = world.access(
        |turn: Res<TurnState>, mut civilian_units: ResMut<CivilianUnits>| {
            cycle_idle_civilian(&turn, &mut civilian_units)
        },
    ) {
        return next;
    }
    // Starting with civilians already gave the army a full pass.
    if !from_civilians
        && let Some(province) = world.access(
            |turn: Res<TurnState>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<Nations>,
             mut units: ArmyOrders| {
                cycle_army_province(None, &turn, &provinces, &owners, &nations, &mut units)
            },
        )
    {
        return (Army(province), None);
    }
    // Only a new cycle or a partial naval pass can have unvisited zones.
    if from == StrategicSelection::None || navy_cursor.is_some() {
        return (cycle_navy(None, world), None);
    }
    (StrategicSelection::None, None)
}

fn cycle_idle_civilian(
    turn: &TurnState,
    civilian_units: &mut CivilianUnits,
) -> Option<StrategicCycle> {
    let (id, _) = first_idle_civilian(turn.active_nation, civilian_units)?;
    let completion = take_civilian_completion(id, turn, civilian_units);
    activate_civilian_selection(id, civilian_units);
    Some((StrategicSelection::Civilian(Some(id)), completion))
}

fn cycle_army_province(
    from: Option<ProvinceId>,
    turn: &TurnState,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &Nations,
    units: &mut ArmyOrders,
) -> Option<ProvinceId> {
    let nation = turn.active_nation;
    if from.is_none() {
        reset_army_cycle(nation, units);
    }
    let province = find_next_selectable_army_province(
        nation,
        from,
        provinces,
        owners,
        nations,
        &units.as_readonly(),
    )?;
    apply_army_province_selection(provinces[province], units);
    Some(province)
}

/// `TOcean::AssembleUIForce(NULL)` detaches the temporary force. A fleet
/// that already has orders must stay in the queue when its focus changes.
pub(crate) fn release_navy_focus(focus: NavyFocus, world: &mut World) {
    let player = Owner(world.resource::<TurnState>().active_nation);
    if let Some(force) = focus.force()
        && world.get::<Owner>(force) == Some(&player)
        && world.get::<TaskForceOrder>(force) == Some(&TaskForceOrder::None)
    {
        free_task_force(force, world);
    }
}

fn cycle_navy(after: Option<OceanZoneId>, world: &mut World) -> StrategicSelection {
    match world.access(
        |turn: Res<TurnState>, ocean: Res<Ocean>, loose: LooseShips| {
            next_navy_order_zone(turn.active_nation, after, &ocean, &loose)
        },
    ) {
        Some(zone) => StrategicSelection::Navy(Some(focus_navy_zone(zone, world))),
        None => StrategicSelection::None,
    }
}

/// First idle civilian for `nation` that is on the map, if any.
pub fn first_idle_civilian_tile(
    nation: NationId,
    civilian_units: &CivilianUnits,
) -> Option<TileId> {
    first_idle_civilian(nation, civilian_units).and_then(|(_, unit)| unit.location().tile())
}

/// First idle, on-map candidate in `TCivMgr::SelectFirstAvailableCivilianForNation` list order.
pub fn first_idle_civilian(
    nation: NationId,
    civilian_units: &CivilianUnits,
) -> Option<(CivilianUnitId, &CivilianUnitState)> {
    civilian_units.iter().find_map(|(&id, unit)| {
        (unit.nation() == nation
            && *unit.order() == CivilianWorkOrder::Idle
            && unit.location().tile().is_some())
        .then_some((id, unit))
    })
}

#[cfg(test)]
mod tests {
    use crate::army_orders::set_idle_unit_orders_on_province;
    use crate::civilian_work::{
        civilian_chain_head_on_tile, insert_civilian_unit, set_civilian_idle_order,
    };
    use crate::military::insert_ship;
    use crate::navy_orders::player::{drop_task_force_ships, submit_navy_order};
    use crate::order_cycle::{cycle_strategic_selection, enter_terrain_map};
    use crate::territory::set_country_status;
    use crate::test_support::{game_state, push_unit, seed_province};
    use crate::*;
    use StrategicSelection::{Army, Civilian, Navy};
    use bevy_ecs::prelude::*;

    fn add_regulars(game: &mut GameSnapshot, province: ProvinceId) -> MilitaryUnitId {
        push_unit(game, 0, province.get(), MilitaryUnitKind::Regulars, None)
    }

    fn add_civilian(game: &mut GameSnapshot) -> CivilianUnitId {
        let id = game.unit_ids.next_civilian();
        let nation = game.turn.active_nation;
        game.run(|world| insert_civilian_unit(id, idle_miner(nation), world));
        id
    }

    fn idle_miner(nation: NationId) -> CivilianUnitState {
        CivilianUnitState::idle(
            nation,
            CivilianUnitKind::Miner,
            CivilianLocation::OnMap(TileId::new(1)),
        )
    }

    fn set_idle_orders(game: &mut GameSnapshot, province: ProvinceId, mode: ArmyIdleOrderMode) {
        game.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
            set_idle_unit_orders_on_province(provinces[province], mode, &mut units);
        });
    }

    #[test]
    fn army_cycle_resumes_inclusively_and_wraps_only_after_the_last_province() {
        let mut game = game_state();
        let [first, current, last] = [1, 3, 5].map(ProvinceId::new);
        let [last_unit, current_unit, _] = [last, current, first].map(|province| {
            seed_province(&mut game, province.get(), 0, &[]);
            add_regulars(&mut game, province)
        });
        assert_eq!(
            game.run(|world| cycle_strategic_selection(Army(current), world)),
            (Army(current), None)
        );

        set_idle_orders(&mut game, current, ArmyIdleOrderMode::Done);
        assert_eq!(
            game.run(|world| cycle_strategic_selection(Army(current), world)),
            (Army(last), None)
        );

        set_idle_orders(&mut game, last, ArmyIdleOrderMode::Latr);
        assert_eq!(
            game.run(|world| cycle_strategic_selection(Army(last), world)),
            (Army(first), None)
        );
        assert_eq!(
            game.military_units[&last_unit].order.code,
            MilitaryOrderCode::Idle
        );
        assert_eq!(
            game.military_units[&current_unit].order.code,
            MilitaryOrderCode::Done
        );
    }

    #[test]
    fn deferred_army_waits_for_reentry_and_selection_activates_the_province() {
        let mut game = game_state();
        let province = ProvinceId::new(3);
        seed_province(&mut game, province.get(), 0, &[]);
        let done = add_regulars(&mut game, province);
        set_idle_orders(&mut game, province, ArmyIdleOrderMode::Done);
        let later = add_regulars(&mut game, province);
        set_idle_orders(&mut game, province, ArmyIdleOrderMode::Latr);
        let civilian = add_civilian(&mut game);

        let (next, _) = game.run(|world| cycle_strategic_selection(Army(province), world));
        assert_eq!(next, Civilian(Some(civilian)));
        assert_eq!(
            game.military_units[&later].order.code,
            MilitaryOrderCode::Latr
        );
        assert_eq!(
            game.military_units[&done].order.code,
            MilitaryOrderCode::Done
        );

        assert!(
            set_civilian_idle_order(
                civilian,
                CivilianIdleOrderMode::Done,
                &mut game.civilian_units
            )
            .is_ok()
        );
        assert_eq!(
            game.run(|world| cycle_strategic_selection(next, world)),
            (Army(province), None)
        );
        for id in [later, done] {
            assert_eq!(game.military_units[&id].order.code, MilitaryOrderCode::Idle);
        }
    }

    #[test]
    fn cycling_back_to_civilians_reactivates_only_deferred_orders() {
        let mut game = game_state();
        let [sleep, done, later, idle] = std::array::from_fn(|_| add_civilian(&mut game));
        assert!(
            set_civilian_idle_order(
                sleep,
                CivilianIdleOrderMode::Sleep,
                &mut game.civilian_units
            )
            .is_ok()
        );
        assert!(
            set_civilian_idle_order(done, CivilianIdleOrderMode::Done, &mut game.civilian_units)
                .is_ok()
        );
        assert!(
            set_civilian_idle_order(
                later,
                CivilianIdleOrderMode::Later,
                &mut game.civilian_units
            )
            .is_ok()
        );

        let (next, _) = game.run(|world| cycle_strategic_selection(Civilian(None), world));
        assert_eq!(next, Civilian(Some(idle)));
        assert_eq!(game.civilian_units[&later].order, CivilianWorkOrder::Later);
        let (next, _) = game.run(|world| cycle_strategic_selection(Navy(None), world));
        assert_eq!(next, Civilian(Some(later)));
        assert_eq!(game.civilian_units[&later].order, CivilianWorkOrder::Idle);
        assert_eq!(game.civilian_units[&sleep].order, CivilianWorkOrder::Sleep);
        assert_eq!(game.civilian_units[&done].order, CivilianWorkOrder::Done);
    }

    #[test]
    fn civilian_cycle_activates_the_unit_delivers_feedback_once_and_clears_the_tool() {
        let mut game = game_state();
        let miner = add_civilian(&mut game);
        let other = add_civilian(&mut game);
        let tile = TileId::new(1);
        assert!(
            set_civilian_idle_order(other, CivilianIdleOrderMode::Done, &mut game.civilian_units)
                .is_ok()
        );
        game.civilian_units[&miner].completion = Some(CivilianCompletion::MineralsDiscovered);
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(other)
        );

        let selected = Civilian(Some(miner));
        assert_eq!(
            game.run(|world| cycle_strategic_selection(StrategicSelection::None, world)),
            (selected, Some(CivilianCompletion::MineralsDiscovered))
        );
        assert_eq!(
            civilian_chain_head_on_tile(tile, &game.civilian_units),
            Some(miner)
        );
        assert_eq!(
            game.run(|world| cycle_strategic_selection(selected, world)),
            (selected, None)
        );
        assert!(
            set_civilian_idle_order(miner, CivilianIdleOrderMode::Done, &mut game.civilian_units)
                .is_ok()
        );
        assert_eq!(
            game.run(|world| cycle_strategic_selection(selected, world)),
            (StrategicSelection::None, None)
        );
    }

    fn add_frigate(world: &mut World) -> Entity {
        let mut ocean = world.resource_mut::<Ocean>();
        let zone = OceanZoneId::new(ocean.zones.len() as u16);
        ocean.zones.push(ZoneKind::Zone(Zone::default()));
        let nation = world.resource::<TurnState>().active_nation;
        insert_ship(
            ShipRecord {
                ship_type: ShipType::Frigate,
                location: zone,
                aggression: NavalAggression::Balanced,
                nation,
                name: String::new(),
                strength: 900,
                experience: 0,
                selection: ShipSelection::Available,
            },
            world,
        )
    }

    fn force_of(ship: Entity, world: &World) -> Option<Entity> {
        world.get::<MemberOf>(ship).map(MemberOf::get)
    }

    #[test]
    fn next_releases_uncommitted_ships_and_wraps_from_zone_zero_before_civilians() {
        let mut game = game_state();
        let civilian = add_civilian(&mut game);
        let world = &mut game.start();
        let first = add_frigate(world);
        let second = add_frigate(world);
        let (high, _) = cycle_strategic_selection(Navy(None), world);
        let original = high.navy_force().unwrap();
        assert_eq!(force_of(second, world), Some(original));
        let (low, _) = cycle_strategic_selection(high, world);
        assert!(world.get_entity(original).is_err());
        assert_eq!(force_of(second, world), None);
        assert_eq!(force_of(first, world), Some(low.navy_force().unwrap()));

        let (wrapped, _) = cycle_strategic_selection(low, world);
        let committed = wrapped.navy_force().unwrap();
        assert_eq!(force_of(second, world), Some(committed));
        assert!(submit_navy_order(committed, NavyOrder::Patrol, world));
        let (next, _) = cycle_strategic_selection(wrapped, world);
        assert_eq!(force_of(second, world), Some(committed));
        assert_eq!(world.get(committed), Some(&TaskForceOrder::Patrol));
        let remaining = next.navy_force().unwrap();
        assert_eq!(force_of(first, world), Some(remaining));
        drop_task_force_ships(remaining, true, world);
        assert_eq!(
            cycle_strategic_selection(next, world),
            (Civilian(Some(civilian)), None)
        );
    }

    #[test]
    fn reentering_the_map_releases_the_old_temporary_fleet_before_starting_a_new_pass() {
        let world = &mut crate::test_support::game_with_home_provinces().start();
        let ship = add_frigate(world);
        let (selected, _) = enter_terrain_map(world);
        assert!(selected.navy_force().is_some());
        assert_eq!(force_of(ship, world), selected.navy_force());
        let civilian = world.resource_mut::<UnitIdAllocator>().next_civilian();
        insert_civilian_unit(civilian, idle_miner(NationId::new(0)), world);
        assert_eq!(enter_terrain_map(world), (Civilian(Some(civilian)), None));
        assert_eq!(force_of(ship, world), None);
    }

    #[test]
    fn a_stale_navy_selection_cannot_release_another_nations_force() {
        let world = &mut game_state().start();
        let ship = add_frigate(world);
        let (selected, _) = cycle_strategic_selection(StrategicSelection::None, world);
        let force = selected.navy_force().unwrap();
        world.resource_mut::<TurnState>().active_nation = NationId::new(1);
        assert_eq!(
            cycle_strategic_selection(selected, world),
            (StrategicSelection::None, None)
        );
        assert_eq!(force_of(ship, world), Some(force));
    }

    #[test]
    fn dropped_ships_remain_unavailable_after_the_temporary_force_is_freed() {
        for (done, expected) in [
            (true, ShipSelection::Transient),
            (false, ShipSelection::Reserved),
        ] {
            let world = &mut game_state().start();
            let ship = add_frigate(world);
            let (selected, _) = cycle_strategic_selection(StrategicSelection::None, world);
            drop_task_force_ships(selected.navy_force().unwrap(), done, world);
            assert_eq!(
                cycle_strategic_selection(selected, world),
                (StrategicSelection::None, None)
            );
            assert_eq!(force_of(ship, world), None);
            assert_eq!(world.get(ship), Some(&expected));
        }
    }

    #[test]
    fn protectorate_skips_land_orders_but_can_still_focus_a_naval_force() {
        let mut game = game_state();
        let nation = game.turn.active_nation;
        set_country_status(
            nation,
            CountryStatus::ProtectorateOf(NationId::new(1)),
            &mut game.nations,
        );
        let civilian = add_civilian(&mut game);
        let world = &mut game.start();
        let zone = OceanZoneId::new(0);
        let ship = add_frigate(world);

        let (next, _) = cycle_strategic_selection(Civilian(Some(civilian)), world);
        assert!(next.has_target());
        let force = next
            .navy_force()
            .expect("free ship joined the selected force");
        assert_eq!(force_of(ship, world), Some(force));
        let focus = next.navy().unwrap();
        assert_eq!(
            world.access(|forces: Query<&SeaZone, With<TaskForceId>>| focus.zone(&forces)),
            Some(zone)
        );
        assert!(!Navy(Some(NavyFocus::Zone(zone))).has_target());
    }
}
