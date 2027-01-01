//! Strategic-map order selection (`TMapUberPicture::CycleSelection`).

use crate::army_orders::{
    apply_army_province_selection, find_next_selectable_army_province, reset_army_cycle,
};
use crate::civilian_work::{
    activate_civilian_selection, reset_civilian_cycle, take_civilian_completion,
};
use crate::civilians::tile_of;
use crate::diplomacy::remember_overlay_anchors;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::navy_orders::map_action::focus_navy_zone;
use crate::navy_orders::player::next_navy_order_zone;
use crate::navy_orders::roster::free_task_force;
use crate::{ArmyOrders, CivilianPlaces, LooseShips, NavyFocus, ProvinceOwners, WorldAccess};
use bevy_ecs::prelude::*;
use imperialism_model::{
    CivilianCompletion, CivilianWorkOrder, CountryStatus, CurrentWork, FinishedWork, FleetRoster,
    HomeTile, MapMgr, NationEntities, NationId, Ocean, OceanZoneId, OverlayAnchor, Owner,
    ProvinceEntities, ProvinceId, SeaZone, StandingCivilians, TaskForceId, TaskForceOrder, TileId,
    TurnState,
};

/// The active map tool and its current target. The map keeps this cursor
/// between orders, while units and their orders belong to the game.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StrategicSelection {
    #[default]
    None,
    Civilian(Option<Entity>),
    Army(ProvinceId),
    Navy(Option<NavyFocus>),
}

/// The next selection in the order cycle, with the finished work it reports.
pub type StrategicCycle = (StrategicSelection, Option<CivilianCompletion>);

impl StrategicSelection {
    pub fn civilian(self) -> Option<Entity> {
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
    world.access(
        |mut turn: ResMut<TurnState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            if !nation_is_eligible_for_optional_phase(nation, &nations, &statuses) {
                turn.turn_flow_status_flags = u32::MAX;
            }
        },
    );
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
    world.access(
        |map: Res<MapMgr>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         mut anchors: Query<&mut OverlayAnchor>| {
            remember_overlay_anchors(&map, &nations, &homes, &mut anchors)
        },
    );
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
    if world.access(
        |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
            !nation_is_eligible_for_optional_phase(nation, &nations, &statuses)
        },
    ) {
        // Retail still checks for naval orders when the player is a protectorate.
        return (cycle_navy(navy_cursor, world), None);
    }

    let from_civilians = matches!(from, Civilian(_));
    if from_civilians && let Some(next) = cycle_idle_civilian(world) {
        return next;
    }
    if matches!(from, Civilian(_) | Army(_))
        && let Some(province) = world.access(
            |turn: Res<TurnState>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut units: ArmyOrders| {
                cycle_army_province(
                    from.army(),
                    &turn,
                    &provinces,
                    &owners,
                    &nations,
                    &statuses,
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

    world.access(|mut orders: Query<(&Owner, &mut CivilianWorkOrder)>| {
        reset_civilian_cycle(nation, &mut orders)
    });
    if let Some(next) = cycle_idle_civilian(world) {
        return next;
    }
    // Starting with civilians already gave the army a full pass.
    if !from_civilians
        && let Some(province) = world.access(
            |turn: Res<TurnState>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut units: ArmyOrders| {
                cycle_army_province(
                    None, &turn, &provinces, &owners, &nations, &statuses, &mut units,
                )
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

fn cycle_idle_civilian(world: &mut World) -> Option<StrategicCycle> {
    let civilian = world.access(
        |turn: Res<TurnState>, mut civilians: CivilianPlaces, work: CurrentWork| {
            let next = first_idle_civilian(turn.active_nation, &civilians.as_readonly(), &work)?;
            activate_civilian_selection(next, &mut civilians);
            Some(next)
        },
    )?;
    let completion = world.access(
        |turn: Res<TurnState>,
         mut civilians: Query<(&Owner, &CivilianWorkOrder, &mut FinishedWork)>| {
            take_civilian_completion(civilian, &turn, &mut civilians)
        },
    );
    Some((StrategicSelection::Civilian(Some(civilian)), completion))
}

fn cycle_army_province(
    from: Option<ProvinceId>,
    turn: &TurnState,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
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
        statuses,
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
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> Option<TileId> {
    tile_of(first_idle_civilian(nation, civilians, work)?, civilians)
}

/// First idle, on-map candidate in `TCivMgr::SelectFirstAvailableCivilianForNation` list order.
pub fn first_idle_civilian(
    nation: NationId,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> Option<Entity> {
    civilians
        .iter()
        .filter(|(civilian, _, owner, location, _)| {
            owner.0 == nation
                && location.tile().is_some()
                && matches!(work.get(*civilian), Ok((_, CivilianWorkOrder::Idle)))
        })
        .min_by_key(|&(_, &place, ..)| place)
        .map(|(civilian, ..)| civilian)
}

#[cfg(test)]
mod tests {
    use crate::StartGame;
    use crate::army_orders::set_idle_unit_orders_on_province;
    use crate::civilian_work::set_civilian_idle_order;
    use crate::civilians::hire_civilian;
    use crate::navy_orders::player::{drop_task_force_ships, submit_navy_order};
    use crate::order_cycle::{cycle_strategic_selection, enter_terrain_map};
    use crate::territory::set_country_status;
    use crate::test_support::{entity, game_state, push_unit, seed_province, unit_records};
    use crate::*;
    use StrategicSelection::{Army, Civilian, Navy};
    use bevy_ecs::prelude::*;
    use imperialism_model::insert_ship;
    use imperialism_model::*;

    fn add_regulars(game: &mut GameSnapshot, province: ProvinceId) -> MilitaryUnitId {
        push_unit(game, 0, province.get(), MilitaryUnitKind::Regulars, None)
    }

    fn add_civilian(world: &mut World) -> Entity {
        let id = world.resource_mut::<UnitIdAllocator>().next_civilian();
        let nation = world.resource::<TurnState>().active_nation;
        hire_civilian(id, idle_miner(nation), world)
    }

    fn set_aside(civilian: Entity, mode: CivilianIdleOrderMode, world: &mut World) {
        world
            .access(|mut orders: Query<&mut CivilianWorkOrder>| {
                set_civilian_idle_order(civilian, mode, &mut orders)
            })
            .unwrap();
    }

    fn front(tile: TileId, world: &mut World) -> Option<Entity> {
        world.access(|civilians: StandingCivilians| front_civilian(tile, &civilians))
    }

    fn idle_miner(nation: NationId) -> CivilianUnitRecord {
        CivilianUnitRecord::idle(
            nation,
            CivilianUnitKind::Miner,
            CivilianLocation::OnMap(TileId::new(1)),
        )
    }

    fn set_idle_orders(world: &mut World, province: ProvinceId, mode: ArmyIdleOrderMode) {
        world.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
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
        let world = &mut game.start();
        assert_eq!(
            cycle_strategic_selection(Army(current), world),
            (Army(current), None)
        );

        set_idle_orders(world, current, ArmyIdleOrderMode::Done);
        assert_eq!(
            cycle_strategic_selection(Army(current), world),
            (Army(last), None)
        );

        set_idle_orders(world, last, ArmyIdleOrderMode::Latr);
        assert_eq!(
            cycle_strategic_selection(Army(last), world),
            (Army(first), None)
        );
        assert_eq!(
            unit_records(world)[&last_unit].order.code,
            MilitaryOrderCode::Idle
        );
        assert_eq!(
            unit_records(world)[&current_unit].order.code,
            MilitaryOrderCode::Done
        );
    }

    #[test]
    fn deferred_army_waits_for_reentry_and_selection_activates_the_province() {
        let mut game = game_state();
        let province = ProvinceId::new(3);
        seed_province(&mut game, province.get(), 0, &[]);
        let done = add_regulars(&mut game, province);
        let world = &mut game.start();
        set_idle_orders(world, province, ArmyIdleOrderMode::Done);
        let done = entity(done, world);
        let later = world.resource_mut::<UnitIdAllocator>().next_military();
        let later = crate::army::raise_unit(
            later,
            MilitaryUnitRecord::spawn(
                NationId::new(0),
                MilitaryUnitKind::Regulars,
                Some(province),
                MilitaryOrderCode::Idle,
            ),
            world,
        );
        set_idle_orders(world, province, ArmyIdleOrderMode::Latr);
        let civilian = add_civilian(world);

        let (next, _) = cycle_strategic_selection(Army(province), world);
        assert_eq!(next, Civilian(Some(civilian)));
        assert_eq!(
            world.get::<MilitaryOrder>(later).unwrap().code,
            MilitaryOrderCode::Latr
        );
        assert_eq!(
            world.get::<MilitaryOrder>(done).unwrap().code,
            MilitaryOrderCode::Done
        );

        set_aside(civilian, CivilianIdleOrderMode::Done, world);
        assert_eq!(
            cycle_strategic_selection(next, world),
            (Army(province), None)
        );
        for id in [later, done] {
            assert_eq!(
                world.get::<MilitaryOrder>(id).unwrap().code,
                MilitaryOrderCode::Idle
            );
        }
    }

    #[test]
    fn cycling_back_to_civilians_reactivates_only_deferred_orders() {
        let world = &mut game_state().start();
        let [sleep, done, later, idle] = std::array::from_fn(|_| add_civilian(world));
        set_aside(sleep, CivilianIdleOrderMode::Sleep, world);
        set_aside(done, CivilianIdleOrderMode::Done, world);
        set_aside(later, CivilianIdleOrderMode::Later, world);

        let (next, _) = cycle_strategic_selection(Civilian(None), world);
        assert_eq!(next, Civilian(Some(idle)));
        assert_eq!(
            world.get::<CivilianWorkOrder>(later).cloned().unwrap(),
            CivilianWorkOrder::Later
        );
        let (next, _) = cycle_strategic_selection(Navy(None), world);
        assert_eq!(next, Civilian(Some(later)));
        assert_eq!(
            world.get::<CivilianWorkOrder>(later).cloned().unwrap(),
            CivilianWorkOrder::Idle
        );
        assert_eq!(
            world.get::<CivilianWorkOrder>(sleep).cloned().unwrap(),
            CivilianWorkOrder::Sleep
        );
        assert_eq!(
            world.get::<CivilianWorkOrder>(done).cloned().unwrap(),
            CivilianWorkOrder::Done
        );
    }

    #[test]
    fn civilian_cycle_activates_the_unit_delivers_feedback_once_and_clears_the_tool() {
        let world = &mut game_state().start();
        let miner = add_civilian(world);
        let other = add_civilian(world);
        let tile = TileId::new(1);
        set_aside(other, CivilianIdleOrderMode::Done, world);
        world
            .entity_mut(miner)
            .insert(FinishedWork(Some(CivilianCompletion::MineralsDiscovered)));
        assert_eq!(front(tile, world), Some(other));

        let selected = Civilian(Some(miner));
        assert_eq!(
            cycle_strategic_selection(StrategicSelection::None, world),
            (selected, Some(CivilianCompletion::MineralsDiscovered))
        );
        assert_eq!(front(tile, world), Some(miner));
        assert_eq!(cycle_strategic_selection(selected, world), (selected, None));
        set_aside(miner, CivilianIdleOrderMode::Done, world);
        assert_eq!(
            cycle_strategic_selection(selected, world),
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
        let game = game_state();
        let world = &mut game.start();
        let civilian = add_civilian(world);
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
        let civilian = add_civilian(world);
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
        let game = game_state();
        let nation = game.turn.active_nation;
        let game = &mut game.start();
        game.access(
            |nations: Res<NationEntities>, mut statuses: Query<&mut CountryStatus>| {
                set_country_status(
                    nation,
                    CountryStatus::ProtectorateOf(NationId::new(1)),
                    &nations,
                    &mut statuses,
                )
            },
        );
        let world = game;
        let civilian = add_civilian(world);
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
