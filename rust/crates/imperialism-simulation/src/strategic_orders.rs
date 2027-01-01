//! Complete player actions on the strategic map. Each one takes the current
//! selection and returns the next, including every fleet it releases, unit it
//! activates and order cycle it advances. A presentation only shows the result.

use crate::army_orders::{
    apply_army_province_selection, clear_nation_army_action_modes, set_idle_unit_orders_on_province,
};
use crate::civilian_work::{
    activate_civilian_selection, cancel_civilian_work_order, clear_nation_civilian_action_modes,
    confirm_developer_tile_purchase, is_selectable, queue_engineer_construction,
    remove_disbanded_civilian, set_civilian_idle_order,
};
use crate::navy_orders::map_action::select_navy_roster_ship;
use crate::navy_orders::player::{cancel_task_force, drop_task_force_ships, free_ships_of};
use crate::order_cycle::{cycle_strategic_selection, release_navy_focus};
use crate::strategic_map::resolve_strategic_click;
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;

/// Leaving a fleet for another target releases its temporary force.
fn change_strategic_selection(
    from: StrategicSelection,
    to: StrategicSelection,
    world: &mut World,
) -> StrategicSelection {
    if let Some(focus) = from.navy()
        && to.navy() != Some(focus)
    {
        release_navy_focus(focus, world);
    }
    to
}

/// Apply one press of the map. An accepted order moves on to the next unit.
pub fn click_strategic_map(
    selection: StrategicSelection,
    tile: TileId,
    world: &mut World,
) -> StrategicMapOutcome {
    use StrategicMapClick as Click;
    let click = resolve_strategic_click(selection, tile, world);
    let (selection, completion) = match click {
        Click::SelectProvince(province) => (
            change_strategic_selection(selection, StrategicSelection::Army(province), world),
            None,
        ),
        Click::SelectCivilian(unit) => (
            change_strategic_selection(selection, StrategicSelection::Civilian(unit), world),
            None,
        ),
        Click::SelectZone(focus) => (
            change_strategic_selection(selection, StrategicSelection::Navy(Some(focus)), world),
            None,
        ),
        Click::CivilianOrderIssued(_) | Click::OrdersIssued => {
            cycle_strategic_selection(selection, world)
        }
        _ => (selection, None),
    };
    StrategicMapOutcome {
        click,
        selection,
        completion,
    }
}

/// Select an army from the national roster.
pub fn select_army(
    selection: StrategicSelection,
    province: ProvinceId,
    world: &mut World,
) -> StrategicSelection {
    let next = change_strategic_selection(selection, StrategicSelection::Army(province), world);
    world.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
        apply_army_province_selection(provinces[province], &mut units)
    });
    next
}

/// `TMiniCivView` selects a tile. Resolve the stack that is there now.
pub fn select_civilian_on_tile(
    selection: StrategicSelection,
    tile: TileId,
    world: &mut World,
) -> Result<StrategicSelection, OrderRefused> {
    let civilian = world
        .access(
            |turn: Res<TurnState>, civilians: StandingCivilians, work: CurrentWork| {
                front_civilian_of(turn.active_nation, tile, &civilians)
                    .filter(|&civilian| is_selectable(civilian, &work))
            },
        )
        .ok_or(OrderRefused)?;
    let next = change_strategic_selection(
        selection,
        StrategicSelection::Civilian(Some(civilian)),
        world,
    );
    world.access(|mut civilians: CivilianPlaces| {
        activate_civilian_selection(civilian, &mut civilians)
    });
    Ok(next)
}

/// Select a fleet from the national roster, or leave the map tools to show
/// where a ship with orders is. Also returns that order's marker.
pub fn select_roster_ship(
    selection: StrategicSelection,
    ship: Entity,
    world: &mut World,
) -> Result<(StrategicSelection, Option<TileId>), OrderRefused> {
    let (next, marker) =
        match select_navy_roster_ship(selection.navy(), ship, world).ok_or(OrderRefused)? {
            NavyRosterTarget::Focus(focus) => (StrategicSelection::Navy(Some(focus)), None),
            NavyRosterTarget::Order(marker) => (StrategicSelection::None, marker),
        };
    Ok((change_strategic_selection(selection, next, world), marker))
}

/// Set the selected civilian aside and move on.
pub fn finish_civilian(
    selection: StrategicSelection,
    mode: CivilianIdleOrderMode,
    world: &mut World,
) -> Result<StrategicCycle, OrderRefused> {
    let unit = selection.civilian().ok_or(OrderRefused)?;
    world.access(|mut orders: Query<&mut CivilianWorkOrder>| {
        set_civilian_idle_order(unit, mode, &mut orders)
    })?;
    Ok(cycle_strategic_selection(selection, world))
}

/// Set the selected army aside and move on.
pub fn finish_army(
    selection: StrategicSelection,
    mode: ArmyIdleOrderMode,
    world: &mut World,
) -> Result<StrategicCycle, OrderRefused> {
    let province = selection.army().ok_or(OrderRefused)?;
    world.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
        set_idle_unit_orders_on_province(provinces[province], mode, &mut units)
    });
    Ok(cycle_strategic_selection(selection, world))
}

/// Move on from the selected fleet, optionally leaving its ships behind.
pub fn finish_fleet(
    selection: StrategicSelection,
    reserve_extra: Option<bool>,
    world: &mut World,
) -> Result<StrategicCycle, OrderRefused> {
    if !matches!(selection, StrategicSelection::Navy(_)) {
        return Err(OrderRefused);
    }
    if let (Some(force), Some(reserve_extra)) = (selection.navy_force(), reserve_extra) {
        drop_task_force_ships(force, reserve_extra, world);
    }
    Ok(cycle_strategic_selection(selection, world))
}

pub fn disband_civilian(
    selection: StrategicSelection,
    unit: Entity,
    world: &mut World,
) -> Result<StrategicCycle, OrderRefused> {
    world.access(
        |turn: Res<TurnState>,
         nations: Res<NationEntities>,
         mut workforces: Query<&mut Workforce>,
         mut civilians: CivilianPlaces,
         kinds: Query<&CivilianUnitKind>,
         mut commands: Commands,
         mut pending: ResMut<PendingWorkState>| {
            remove_disbanded_civilian(
                unit,
                &turn,
                &nations,
                &mut workforces,
                &mut civilians,
                &kinds,
                &mut commands,
                &mut pending,
            )
        },
    )?;
    Ok(cycle_strategic_selection(selection, world))
}

pub fn order_engineer_construction(
    selection: StrategicSelection,
    unit: Entity,
    choice: EngineerConstructionChoice,
    world: &mut World,
) -> Result<StrategicCycle, CivilianOrderRejection> {
    world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         technology: Res<TechnologyState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         credits: Query<&Credit>,
         civilians: StandingCivilians,
         mut work: CivilianWork| {
            queue_engineer_construction(
                unit,
                choice,
                &map,
                &provinces,
                &forts,
                &technology,
                &nations,
                &mut treasuries,
                &credits,
                &civilians,
                &mut work,
            )
        },
    )?;
    Ok(cycle_strategic_selection(selection, world))
}

pub fn order_developer_purchase(
    selection: StrategicSelection,
    unit: Entity,
    tile: TileId,
    world: &mut World,
) -> Result<StrategicCycle, CivilianOrderRejection> {
    world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         market: Res<TradeMarket>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut treasuries: Query<&mut Treasury>,
         credits: Query<&Credit>,
         towns: Query<&Towns>,
         town_tiles: Query<&TownTile>,
         town_states: Query<&TownState>,
         mut civilians: CivilianPlaces,
         mut work: CivilianWork| {
            confirm_developer_tile_purchase(
                unit,
                tile,
                &map,
                &provinces,
                &forts,
                &market,
                &technology,
                &diplomacy,
                &nations,
                &statuses,
                &mut treasuries,
                &credits,
                &towns,
                &town_tiles,
                &town_states,
                &mut civilians,
                &mut work,
            )
        },
    )?;
    Ok(cycle_strategic_selection(selection, world))
}

/// Take back a civilian's work order and select it again.
pub fn recall_civilian(
    selection: StrategicSelection,
    unit: Entity,
    world: &mut World,
) -> Result<StrategicSelection, CivilianOrderRejection> {
    world.access(
        |mut map: ResMut<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         market: Res<TradeMarket>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut civilians: CivilianPlaces,
         mut work: CivilianWork| {
            cancel_civilian_work_order(
                unit,
                &mut map,
                &provinces,
                &forts,
                &market,
                &nations,
                &mut treasuries,
                &mut civilians,
                &mut work,
            )
        },
    )?;
    Ok(change_strategic_selection(
        selection,
        StrategicSelection::Civilian(Some(unit)),
        world,
    ))
}

/// Cancel a fleet's orders and select the zone it was in.
pub fn recall_fleet(
    selection: StrategicSelection,
    force: Entity,
    world: &mut World,
) -> StrategicSelection {
    let zone = world.get::<SeaZone>(force).map(|zone| zone.0);
    cancel_task_force(force, world);
    change_strategic_selection(
        selection,
        StrategicSelection::Navy(zone.map(NavyFocus::Zone)),
        world,
    )
}

/// Wake every army. An idle map moves on to the first one.
pub fn wake_armies(selection: StrategicSelection, world: &mut World) -> Option<StrategicCycle> {
    world.access(
        |turn: Res<TurnState>,
         provinces: Res<ProvinceEntities>,
         nations: Res<NationEntities>,
         holdings: Query<&Holdings>,
         mut units: ArmyOrders| {
            clear_nation_army_action_modes(
                turn.active_nation,
                &provinces,
                &nations,
                &holdings,
                &mut units,
            )
        },
    );
    (!selection.has_target()).then(|| cycle_strategic_selection(selection, world))
}

/// Wake every civilian. An idle map moves on to the first one.
pub fn wake_civilians(selection: StrategicSelection, world: &mut World) -> Option<StrategicCycle> {
    world.access(
        |turn: Res<TurnState>, mut orders: Query<(&Owner, &mut CivilianWorkOrder)>| {
            clear_nation_civilian_action_modes(turn.active_nation, &mut orders)
        },
    );
    (!selection.has_target()).then(|| cycle_strategic_selection(selection, world))
}

/// Cancel every fleet. A selected one leaves its zone selected.
pub fn free_player_ships(selection: StrategicSelection, world: &mut World) -> StrategicSelection {
    let next = world.access(
        |zones: Query<&SeaZone, With<TaskForceId>>| match selection.navy() {
            Some(focus @ NavyFocus::Force(_)) => {
                StrategicSelection::Navy(focus.zone(&zones).map(NavyFocus::Zone))
            }
            _ => selection,
        },
    );
    free_ships_of(world.resource::<TurnState>().active_nation, world);
    next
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
        let (selection, _) = cycle_strategic_selection(StrategicSelection::None, world);
        assert_eq!(selection, Civilian(Some(miner)));
        let (selection, _) =
            finish_civilian(selection, CivilianIdleOrderMode::Done, world).unwrap();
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
        let (fleet, marker) = select_roster_ship(selection, ship, world).unwrap();
        let force = fleet.navy_force().expect("a temporary fleet");
        assert_eq!(marker, None);
        assert_eq!(select_army(fleet, province, world), Army(province));
        assert!(world.get_entity(force).is_err());

        let (fleet, _) = select_roster_ship(Army(province), ship, world).unwrap();
        assert_eq!(
            free_player_ships(fleet, world),
            Navy(Some(NavyFocus::Zone(zone)))
        );
        assert_eq!(world.resource::<FleetRoster>().task_forces().count(), 0);

        // Waking units moves on only when nothing is selected.
        assert_eq!(wake_civilians(Army(province), world), None);
        let (selection, _) = wake_civilians(StrategicSelection::None, world).unwrap();
        assert_eq!(selection, Civilian(Some(miner)));
        let (selection, _) = disband_civilian(selection, miner, world).unwrap();
        assert_eq!(selection, Army(province));
        assert_eq!(
            finish_civilian(selection, CivilianIdleOrderMode::Done, world),
            Err(OrderRefused)
        );
    }
}
