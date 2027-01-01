//! Strategic-map toolbar and roster orders. The presentation owns the
//! selection, the simulation decides which unit takes the next order.

use crate::army_orders::ArmyCycle;
use crate::order_cycle::{CycleSelection, FleetSelection};
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;

pub(crate) fn register(app: &mut bevy_app::App) {
    crate::strategic_map::register(app);
    crate::order_cycle::register(app);
    crate::civilian_work::register_orders(app);
    app.add_observer(leave_old_fleet)
        .add_observer(select_army)
        .add_observer(finish_army)
        .add_observer(wake_armies)
        .add_observer(select_civilian)
        .add_observer(finish_civilian)
        .add_observer(wake_civilians);
}

#[derive(Event, Clone, Copy)]
pub struct SelectionChanged {
    pub from: StrategicSelection,
    pub selection: StrategicSelection,
    pub marker: Option<TileId>,
    pub center: bool,
}

fn leave_old_fleet(event: On<SelectionChanged>, fleet: FleetSelection, mut commands: Commands) {
    fleet.leave(event.from, event.selection, &mut commands);
}

#[derive(Event)]
pub struct SelectArmy {
    pub from: StrategicSelection,
    pub province: ProvinceId,
}

fn select_army(order: On<SelectArmy>, mut armies: ArmyCycle, mut commands: Commands) {
    armies.activate(order.province);
    commands.trigger(SelectionChanged {
        from: order.from,
        selection: StrategicSelection::Army(order.province),
        marker: None,
        center: true,
    });
}

#[derive(Event)]
pub struct FinishArmy {
    pub from: StrategicSelection,
    pub mode: ArmyIdleOrderMode,
}

fn finish_army(order: On<FinishArmy>, mut armies: ArmyCycle, mut commands: Commands) {
    if let Some(province) = order.from.army() {
        armies.defer(province, order.mode);
        commands.trigger(CycleSelection::new(order.from));
    }
}

#[derive(Event)]
pub struct WakeArmies(pub StrategicSelection);

fn wake_armies(
    order: On<WakeArmies>,
    turn: Res<TurnState>,
    mut armies: ArmyCycle,
    mut commands: Commands,
) {
    armies.wake(turn.active_nation);
    if !order.0.has_target() {
        commands.trigger(CycleSelection::new(order.0));
    }
}

#[derive(Event)]
pub struct SelectCivilian {
    pub from: StrategicSelection,
    pub tile: TileId,
}

/// TMiniCivView selects a tile. Resolve the stack that is there now.
fn select_civilian(
    order: On<SelectCivilian>,
    turn: Res<TurnState>,
    mut civilians: CivilianCycle,
    mut commands: Commands,
) {
    if let Some(unit) = civilians.select_at(turn.active_nation, order.tile) {
        commands.trigger(SelectionChanged {
            from: order.from,
            selection: StrategicSelection::Civilian(Some(unit)),
            marker: Some(order.tile),
            center: false,
        });
    }
}

#[derive(Event)]
pub struct FinishCivilian {
    pub from: StrategicSelection,
    pub mode: CivilianIdleOrderMode,
}

fn finish_civilian(
    order: On<FinishCivilian>,
    mut work: Query<&mut CivilianWorkOrder>,
    mut commands: Commands,
) {
    if let Some(unit) = order.from.civilian()
        && let Ok(mut work) = work.get_mut(unit)
        && work.is_selectable()
    {
        work.set_if_neq(match order.mode {
            CivilianIdleOrderMode::Sleep => CivilianWorkOrder::Sleep,
            CivilianIdleOrderMode::Later => CivilianWorkOrder::Later,
            CivilianIdleOrderMode::Done => CivilianWorkOrder::Done,
        });
        commands.trigger(CycleSelection::new(order.from));
    }
}

#[derive(Event)]
pub struct WakeCivilians(pub StrategicSelection);

fn wake_civilians(
    order: On<WakeCivilians>,
    turn: Res<TurnState>,
    mut workers: Query<(&Owner, &mut CivilianWorkOrder)>,
    mut commands: Commands,
) {
    for (owner, mut work) in &mut workers {
        if owner.0 == turn.active_nation
            && matches!(
                *work,
                CivilianWorkOrder::Sleep | CivilianWorkOrder::Later | CivilianWorkOrder::Done
            )
        {
            *work = CivilianWorkOrder::Idle;
        }
    }
    if !order.0.has_target() {
        commands.trigger(CycleSelection::new(order.0));
    }
}

#[cfg(test)]
pub(crate) fn response<T: Event + Copy>(
    world: &mut World,
    order: impl for<'a> Event<Trigger<'a> = bevy_ecs::event::GlobalTrigger>,
) -> Option<T> {
    #[derive(Resource)]
    struct Reply<T>(T);
    let listener = world
        .add_observer(|event: On<T>, mut commands: Commands| {
            commands.insert_resource(Reply(*event));
        })
        .id();
    world.trigger(order);
    world.flush();
    world.despawn(listener);
    world.remove_resource::<Reply<T>>().map(|reply| reply.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::civilians::hire_civilian;
    use crate::test_support::{game_state, push_unit, seed_province};
    use StrategicSelection::{Army, Civilian, Navy};
    use imperialism_model::insert_ship;

    #[test]
    fn a_player_can_work_through_every_map_tool_without_a_presentation() {
        let mut game = game_state();
        let nation = game.turn.active_nation;
        let province = ProvinceId::new(3);
        seed_province(&mut game, province.get(), 0, &[]);
        push_unit(
            &mut game,
            0,
            province.get(),
            MilitaryUnitKind::Regulars,
            None,
        );
        let tile = TileId::new(1);
        let world = &mut game.start();
        let miner = world.resource_mut::<UnitIdAllocator>().next_civilian();
        let miner = hire_civilian(
            miner,
            CivilianUnitRecord::idle(
                nation,
                CivilianUnitKind::Miner,
                CivilianLocation::OnMap(tile),
            ),
            world,
        );
        let SelectionCycled((selection, _)) = response(world, EnterTerrainMap).unwrap();
        assert_eq!(selection, Civilian(Some(miner)));
        let SelectionCycled((selection, _)) = response(
            world,
            FinishCivilian {
                from: selection,
                mode: CivilianIdleOrderMode::Done,
            },
        )
        .unwrap();
        assert_eq!(selection, Army(province));

        let mut ocean = world.resource_mut::<Ocean>();
        let zone = OceanZoneId::new(ocean.zones.len() as u16);
        ocean.zones.push(ZoneKind::Zone(Zone::default()));
        let ship = insert_ship(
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
        );
        // The roster assembles a temporary fleet. Leaving it frees the ship.
        let SelectionChanged {
            selection: fleet,
            marker,
            ..
        } = response(
            world,
            SelectRosterShip {
                from: selection,
                ship,
            },
        )
        .unwrap();
        let force = fleet.navy_force().expect("a temporary fleet");
        assert_eq!(marker, None);
        let selected = response::<SelectionChanged>(
            world,
            SelectArmy {
                from: fleet,
                province,
            },
        )
        .unwrap();
        assert_eq!(selected.selection, Army(province));
        assert!(world.get_entity(force).is_err());

        let fleet = response::<SelectionChanged>(
            world,
            SelectRosterShip {
                from: selected.selection,
                ship,
            },
        )
        .unwrap();
        let free = response::<SelectionChanged>(world, FreePlayerShips(fleet.selection)).unwrap();
        assert_eq!(free.selection, Navy(Some(NavyFocus::Zone(zone))));
        assert_eq!(world.resource::<FleetRoster>().task_forces().count(), 0);

        // Waking units moves on only when nothing is selected.
        assert!(response::<SelectionCycled>(world, WakeCivilians(Army(province))).is_none());
        let SelectionCycled((selection, _)) =
            response(world, WakeCivilians(StrategicSelection::None)).unwrap();
        assert_eq!(selection, Civilian(Some(miner)));
        let SelectionCycled((selection, _)) = response(
            world,
            DisbandCivilian {
                from: selection,
                unit: miner,
            },
        )
        .unwrap();
        assert_eq!(selection, Army(province));
        assert!(
            response::<SelectionCycled>(
                world,
                FinishCivilian {
                    from: selection,
                    mode: CivilianIdleOrderMode::Done
                }
            )
            .is_none()
        );
    }
}
