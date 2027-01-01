//! Strategic-map order selection (`TMapUberPicture::CycleSelection`).

use crate::NavyFocus;
use crate::army_orders::ArmyCycle;
use crate::civilians::restack;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::navy_orders::roster::FleetAssembly;
use crate::strategic_map::{MapClickResolved, StrategicMapOutcome};
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::system::SystemParam;
use imperialism_model::*;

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

#[derive(Event)]
pub struct EnterTerrainMap;

#[derive(Event, Clone, Copy)]
pub struct SelectionCycled(pub StrategicCycle);

#[derive(Event, Clone, Copy)]
pub(crate) struct CycleSelection {
    pub from: StrategicSelection,
    pub click: Option<MapClickResolved>,
}

impl CycleSelection {
    pub fn new(from: StrategicSelection) -> Self {
        Self { from, click: None }
    }
}

#[derive(Event)]
struct FindNext {
    order: CycleSelection,
    after: Option<OceanZoneId>,
}

pub(super) fn register(app: &mut bevy_app::App) {
    app.add_observer(enter_terrain_map)
        .add_observer(advance_selection)
        .add_observer(find_next);
}

/// `TViewMgr::ShowTerrainMap` starts a new pass. Even a loaded game with no
/// presentation cursor can have temporary ships to reclaim before this pass.
fn enter_terrain_map(
    _: On<EnterTerrainMap>,
    mut turn: ResMut<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    forces: Query<(Entity, &Owner, &TaskForceOrder), With<TaskForceId>>,
    mut commands: Commands,
) {
    let nation = turn.active_nation;
    if !nation_is_eligible_for_optional_phase(nation, nations.get(nation, &statuses)) {
        turn.turn_flow_status_flags = u32::MAX;
    }
    for (force, owner, &order) in &forces {
        if owner.0 == nation && order == TaskForceOrder::None {
            commands.entity(force).despawn();
        }
    }
    commands.trigger(FindNext {
        order: CycleSelection::new(StrategicSelection::None),
        after: None,
    });
}

/// A temporary fleet holds otherwise free ships. Capture the old zone first
/// and let Bevy detach the members before looking for the next order.
#[derive(SystemParam)]
pub(crate) struct FleetSelection<'w, 's> {
    turn: Res<'w, TurnState>,
    forces: Query<
        'w,
        's,
        (&'static Owner, &'static TaskForceOrder, &'static SeaZone),
        With<TaskForceId>,
    >,
}

impl FleetSelection<'_, '_> {
    pub fn leave(
        &self,
        from: StrategicSelection,
        to: StrategicSelection,
        commands: &mut Commands,
    ) -> Option<OceanZoneId> {
        let focus = from.navy()?;
        if Some(focus) != to.navy()
            && let Some(id) = focus.force()
            && let Ok((owner, TaskForceOrder::None, _)) = self.forces.get(id)
            && owner.0 == self.turn.active_nation
        {
            commands.entity(id).despawn();
        }
        focus.zone(|id| self.forces.get(id).ok().map(|(_, _, zone)| zone.0))
    }
}

fn advance_selection(order: On<CycleSelection>, fleet: FleetSelection, mut commands: Commands) {
    // The walk follows prevZone. A null predecessor starts at the head.
    let after = fleet
        .leave(order.from, StrategicSelection::None, &mut commands)
        .filter(|zone| zone.get() != 0);
    commands.trigger(FindNext {
        order: *order,
        after,
    });
}

/// Finish the civilian, army and navy lists, then wrap. A list resets its
/// deferred orders only on re-entry. Never revisit a list already exhausted.
fn find_next(
    next: On<FindNext>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut civilians: CivilianCycle,
    mut armies: ArmyCycle,
    mut fleets: FleetAssembly,
    ocean: Res<Ocean>,
    mut commands: Commands,
) {
    use StrategicSelection::{Army, Civilian, Navy};
    let nation = turn.active_nation;
    let from = next.order.from;
    let from_civilians = matches!(from, Civilian(_));
    let mut navy = |after| {
        fleets
            .next(nation, after, &ocean)
            .map(|focus| Navy(Some(focus)))
    };
    let selection =
        if !nation_is_eligible_for_optional_phase(nation, nations.get(nation, &statuses)) {
            // Retail still checks for naval orders when the player is a protectorate.
            navy(next.after).unwrap_or_default()
        } else if from_civilians && let Some(unit) = civilians.next(nation, false) {
            Civilian(Some(unit))
        } else if matches!(from, Civilian(_) | Army(_))
            && let Some(province) = armies.resume(nation, from.army())
        {
            Army(province)
        } else if from != StrategicSelection::None
            && let Some(fleet) = navy(next.after)
        {
            fleet
        } else if let Some(unit) = civilians.next(nation, true) {
            Civilian(Some(unit))
        } else if !from_civilians && let Some(province) = armies.resume(nation, None) {
            Army(province)
        } else if from == StrategicSelection::None || next.after.is_some() {
            navy(None).unwrap_or_default()
        } else {
            StrategicSelection::None
        };
    // Only an automatic selection of an idle civilian consumes its report.
    let completion = selection
        .civilian()
        .and_then(|unit| civilians.completion(nation, unit));
    if let Some(MapClickResolved { from, tile, click }) = next.order.click {
        commands.trigger(StrategicMapOutcome {
            from,
            tile,
            click,
            selection,
            completion,
        });
    } else {
        commands.trigger(SelectionCycled((selection, completion)));
    }
}

/// Both pointing at the map and issuing an order use this same population.
/// Stack depth and cycle order answer different selection questions.
#[derive(QueryData)]
#[query_data(mutable)]
pub(crate) struct MapCivilian {
    pub id: Entity,
    pub owner: &'static Owner,
    pub kind: &'static CivilianUnitKind,
    pub cycle: &'static CycleOrder,
    pub location: &'static mut CivilianLocation,
    pub depth: &'static mut StackDepth,
    pub work: &'static mut CivilianWorkOrder,
    pub finished: &'static mut FinishedWork,
}

#[derive(SystemParam)]
pub struct CivilianCycle<'w, 's> {
    pub(crate) units: Query<'w, 's, MapCivilian>,
}

impl CivilianCycle<'_, '_> {
    /// TCivMgr uses cycle order, independent of the visible stack on a tile.
    pub fn first_idle(&self, nation: NationId) -> Option<(Entity, TileId)> {
        self.units
            .iter()
            .filter(|unit| unit.owner.0 == nation && *unit.work == CivilianWorkOrder::Idle)
            .filter_map(|unit| Some((unit.cycle, unit.id, unit.location.tile()?)))
            .min_by_key(|&(cycle, ..)| *cycle)
            .map(|(_, id, tile)| (id, tile))
    }

    pub(crate) fn completion(
        &mut self,
        nation: NationId,
        unit: Entity,
    ) -> Option<CivilianCompletion> {
        let mut unit = self.units.get_mut(unit).ok()?;
        if unit.owner.0 != nation || *unit.work != CivilianWorkOrder::Idle {
            return None;
        }
        unit.finished.0?;
        unit.finished.0.take()
    }

    pub(crate) fn move_to(&mut self, id: Entity, tile: TileId) {
        let unit = self.units.get(id).expect("a civilian in service");
        restack(
            id,
            *unit.location,
            *unit.depth,
            CivilianLocation::OnMap(tile),
            self.units.iter_mut().map(|worker| {
                (
                    worker.id,
                    worker.cycle,
                    worker.owner,
                    worker.location,
                    worker.depth,
                )
            }),
        );
    }

    pub fn activate(&mut self, unit: Entity) {
        if let Ok(worker) = self.units.get(unit)
            && let Some(tile) = worker.location.tile()
        {
            self.move_to(unit, tile);
        }
    }

    pub(crate) fn next(&mut self, nation: NationId, reset: bool) -> Option<Entity> {
        if reset {
            for mut unit in &mut self.units {
                if unit.owner.0 == nation && *unit.work == CivilianWorkOrder::Later {
                    *unit.work = CivilianWorkOrder::Idle;
                }
            }
        }
        let (unit, _) = self.first_idle(nation)?;
        self.activate(unit);
        Some(unit)
    }

    pub(crate) fn select_at(&mut self, nation: NationId, tile: TileId) -> Option<Entity> {
        let worker = self
            .units
            .iter()
            .filter(|worker| worker.owner.0 == nation && worker.location.tile() == Some(tile))
            .min_by_key(|worker| *worker.depth)?;
        let unit = worker.work.is_selectable().then_some(worker.id)?;
        self.activate(unit);
        Some(unit)
    }
}

#[cfg(test)]
mod tests {
    use crate::StartGame;
    use crate::army_orders::ArmyCycle;
    use crate::civilians::hire_civilian;
    use crate::order_cycle::CycleSelection;
    use crate::strategic_orders::response;
    use crate::territory::set_country_status;
    use crate::test_support::{entity, game_state, push_unit, seed_province, unit_records};
    use crate::*;
    use StrategicSelection::{Army, Civilian, Navy};
    use bevy_ecs::prelude::*;
    use bevy_ecs::system::RunSystemOnce;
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

    fn cycle(from: StrategicSelection, world: &mut World) -> StrategicCycle {
        response::<SelectionCycled>(world, CycleSelection::new(from))
            .unwrap()
            .0
    }

    fn front(tile: TileId, world: &mut World) -> Option<Entity> {
        world
            .run_system_once(move |civilians: StandingCivilians| front_civilian(tile, &civilians))
            .unwrap()
    }

    fn idle_miner(nation: NationId) -> CivilianUnitRecord {
        CivilianUnitRecord::idle(
            nation,
            CivilianUnitKind::Miner,
            CivilianLocation::OnMap(TileId::new(1)),
        )
    }

    fn set_idle_orders(world: &mut World, province: ProvinceId, mode: ArmyIdleOrderMode) {
        world
            .run_system_once(move |mut armies: ArmyCycle| armies.defer(province, mode))
            .unwrap();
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
        assert_eq!(cycle(Army(current), world), (Army(current), None));

        set_idle_orders(world, current, ArmyIdleOrderMode::Done);
        assert_eq!(cycle(Army(current), world), (Army(last), None));

        set_idle_orders(world, last, ArmyIdleOrderMode::Latr);
        assert_eq!(cycle(Army(last), world), (Army(first), None));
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

        let (next, _) = cycle(Army(province), world);
        assert_eq!(next, Civilian(Some(civilian)));
        assert_eq!(
            world.get::<MilitaryOrder>(later).unwrap().code,
            MilitaryOrderCode::Latr
        );
        assert_eq!(
            world.get::<MilitaryOrder>(done).unwrap().code,
            MilitaryOrderCode::Done
        );

        world.entity_mut(civilian).insert(CivilianWorkOrder::Done);
        assert_eq!(cycle(next, world), (Army(province), None));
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
        world.entity_mut(sleep).insert(CivilianWorkOrder::Sleep);
        world.entity_mut(done).insert(CivilianWorkOrder::Done);
        world.entity_mut(later).insert(CivilianWorkOrder::Later);

        let (next, _) = cycle(Civilian(None), world);
        assert_eq!(next, Civilian(Some(idle)));
        assert_eq!(
            world.get::<CivilianWorkOrder>(later).cloned().unwrap(),
            CivilianWorkOrder::Later
        );
        let (next, _) = cycle(Navy(None), world);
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
        world.entity_mut(other).insert(CivilianWorkOrder::Done);
        world
            .entity_mut(miner)
            .insert(FinishedWork(Some(CivilianCompletion::MineralsDiscovered)));
        assert_eq!(front(tile, world), Some(other));

        let selected = Civilian(Some(miner));
        assert_eq!(
            cycle(StrategicSelection::None, world),
            (selected, Some(CivilianCompletion::MineralsDiscovered))
        );
        assert_eq!(front(tile, world), Some(miner));
        assert_eq!(cycle(selected, world), (selected, None));
        world.entity_mut(miner).insert(CivilianWorkOrder::Done);
        assert_eq!(cycle(selected, world), (StrategicSelection::None, None));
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
        let (high, _) = cycle(Navy(None), world);
        let original = high.navy_force().unwrap();
        assert_eq!(force_of(second, world), Some(original));
        let (low, _) = cycle(high, world);
        assert!(world.get_entity(original).is_err());
        assert_eq!(force_of(second, world), None);
        assert_eq!(force_of(first, world), Some(low.navy_force().unwrap()));

        let (wrapped, _) = cycle(low, world);
        let committed = wrapped.navy_force().unwrap();
        assert_eq!(force_of(second, world), Some(committed));
        world.trigger(OrderFleet::new(committed, NavyOrder::Patrol));
        world.flush();
        let (next, _) = cycle(wrapped, world);
        assert_eq!(force_of(second, world), Some(committed));
        assert_eq!(world.get(committed), Some(&TaskForceOrder::Patrol));
        let remaining = next.navy_force().unwrap();
        assert_eq!(force_of(first, world), Some(remaining));
        assert_eq!(
            response::<SelectionCycled>(
                world,
                FinishFleet {
                    from: next,
                    reserve_extra: Some(true)
                }
            )
            .unwrap()
            .0,
            (Civilian(Some(civilian)), None)
        );
    }

    #[test]
    fn reentering_the_map_releases_the_old_temporary_fleet_before_starting_a_new_pass() {
        let world = &mut crate::test_support::game_with_home_provinces().start();
        let ship = add_frigate(world);
        let (selected, _) = response::<SelectionCycled>(world, EnterTerrainMap)
            .unwrap()
            .0;
        assert!(selected.navy_force().is_some());
        assert_eq!(force_of(ship, world), selected.navy_force());
        let civilian = add_civilian(world);
        assert_eq!(
            response::<SelectionCycled>(world, EnterTerrainMap)
                .unwrap()
                .0,
            (Civilian(Some(civilian)), None)
        );
        assert_eq!(force_of(ship, world), None);
    }

    #[test]
    fn a_stale_navy_selection_cannot_release_another_nations_force() {
        let world = &mut game_state().start();
        let ship = add_frigate(world);
        let (selected, _) = cycle(StrategicSelection::None, world);
        let force = selected.navy_force().unwrap();
        world.resource_mut::<TurnState>().active_nation = NationId::new(1);
        assert_eq!(cycle(selected, world), (StrategicSelection::None, None));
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
            let (selected, _) = cycle(StrategicSelection::None, world);
            assert_eq!(
                response::<SelectionCycled>(
                    world,
                    FinishFleet {
                        from: selected,
                        reserve_extra: Some(done)
                    }
                )
                .unwrap()
                .0,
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

        let (next, _) = cycle(Civilian(Some(civilian)), world);
        assert!(next.has_target());
        let force = next
            .navy_force()
            .expect("free ship joined the selected force");
        assert_eq!(force_of(ship, world), Some(force));
        let focus = next.navy().unwrap();
        assert_eq!(
            focus.zone(|id| world.get::<SeaZone>(id).map(|zone| zone.0)),
            Some(zone)
        );
        assert!(!Navy(Some(NavyFocus::Zone(zone))).has_target());
    }
}
