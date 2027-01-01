//! Strategic map input. The open map owns the selection. Hover and a normal
//! press resolve against the same selection and the current simulation.

use crate::army_orders::{apply_army_map_action, army_map_cursor_state};
use crate::civilian_work::{
    activate_civilian_selection, apply_civilian_order, civilian_tile_action,
    unselected_civilian_action,
};
use crate::navy_orders::map_action::{apply_navy_map_action, navy_map_action};
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StrategicMapAction {
    Army(ArmyMapCursorState),
    Civilian(CivilianTileAction),
    Navy(NavyMapAction),
}

/// A normal press has one outcome, even when several markers overlap. Only
/// accepted orders advance the cycle. A stale marker still consumes the press.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StrategicMapClick {
    Ignored,
    StaleMarker,
    SelectCivilian(Option<Entity>),
    SelectProvince(ProvinceId),
    SelectZone(NavyFocus),
    CivilianReport(Entity),
    SpyReport(ProvinceId),
    Garrison(ProvinceId),
    FleetReport(FleetReportKind),
    Roster(Entity),
    Marched,
    ArmyOrderRejected(ArmyOrderIssue),
    CivilianOrderRejected(Entity, CivilianOrderRejection),
    CivilianOrderIssued(CivilianTileAction),
    OrdersIssued,
}

/// What one press did, and the selection that follows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StrategicMapOutcome {
    pub click: StrategicMapClick,
    pub selection: StrategicSelection,
    pub completion: Option<CivilianCompletion>,
}

/// `TWorldView::NormalClick` (0x005964b0) gives the army overlay first
/// refusal. A civilian can preempt a fleet marker only outside its own tool.
pub fn strategic_map_action(
    selection: StrategicSelection,
    tile: TileId,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    explored: &Query<&ExploredBy>,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    units: &StandingOrders,
    civilians: &StandingCivilians,
    work: &CurrentWork,
    forces: &Query<FocusedFleet, With<TaskForceId>>,
    ships: &Query<(&ShipType, &JoinsOrder)>,
) -> StrategicMapAction {
    use StrategicMapAction as Action;
    let nation = turn.active_nation;
    let army = army_map_cursor_state(
        nation,
        None,
        tile,
        0,
        selection.has_target(),
        map,
        provinces,
        owners,
        explored,
        diplomacy,
        nations,
        statuses,
        units,
        civilians,
    );
    if army != ArmyMapCursorState::None {
        return Action::Army(army);
    }

    if !matches!(selection, StrategicSelection::Civilian(_)) {
        let civilian = unselected_civilian_action(tile, turn, map, civilians, work);
        if civilian != CivilianTileAction::None {
            return Action::Civilian(civilian);
        }
    }

    let navy = navy_map_action(
        tile,
        selection.navy(),
        turn,
        map,
        provinces,
        owners,
        ocean,
        diplomacy,
        forces,
        ships,
    );
    if navy != NavyMapAction::None {
        return Action::Navy(navy);
    }
    match selection {
        StrategicSelection::Civilian(Some(unit)) => Action::Civilian(civilian_tile_action(
            unit,
            tile,
            map,
            provinces,
            forts,
            technology,
            diplomacy,
            nations,
            statuses,
            towns,
            town_tiles,
            town_states,
            civilians,
            work,
        )),
        StrategicSelection::Civilian(None) => {
            Action::Civilian(unselected_civilian_action(tile, turn, map, civilians, work))
        }
        StrategicSelection::Army(source) => Action::Army(army_map_cursor_state(
            nation,
            Some(source),
            tile,
            0,
            true,
            map,
            provinces,
            owners,
            explored,
            diplomacy,
            nations,
            statuses,
            units,
            civilians,
        )),
        StrategicSelection::Navy(_) | StrategicSelection::None => Action::Navy(navy),
    }
}

/// Re-evaluate the live tile on press, without trusting a previous frame's hover.
pub(crate) fn resolve_strategic_click(
    selection: StrategicSelection,
    tile: TileId,
    world: &mut World,
) -> StrategicMapClick {
    use StrategicMapAction as Action;
    use StrategicMapClick as Click;
    match world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         forts: Query<&Fortification>,
         explored: Query<&ExploredBy>,
         ocean: Res<Ocean>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         (statuses, towns, town_tiles, town_states): (
            Query<&CountryStatus>,
            Query<&Towns>,
            Query<&TownTile>,
            Query<&TownState>,
        ),
         units: StandingOrders,
         (civilians, work): (StandingCivilians, CurrentWork),
         forces: Query<FocusedFleet, With<TaskForceId>>,
         ships: Query<(&ShipType, &JoinsOrder)>| {
            strategic_map_action(
                selection,
                tile,
                &turn,
                &map,
                &provinces,
                &owners,
                &forts,
                &explored,
                &ocean,
                &technology,
                &diplomacy,
                &nations,
                &statuses,
                &towns,
                &town_tiles,
                &town_states,
                &units,
                &civilians,
                &work,
                &forces,
                &ships,
            )
        },
    ) {
        Action::Army(action) => world.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Res<ProvinceEntities>,
             province_ids: Query<&ProvinceId>,
             owners: ProvinceOwners,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             mut military_budgets: Query<&mut MilitaryBudget>,
             mut units: ArmyOrders,
             landings: Landings,
             patrols: SeaPatrols| {
                apply_army_map_action(
                    selection.army(),
                    tile,
                    action,
                    &turn,
                    &mut map,
                    &provinces,
                    &province_ids,
                    &owners,
                    &diplomacy,
                    &nations,
                    &mut military_budgets,
                    &mut units,
                    &landings,
                    &patrols,
                )
            },
        ),
        Action::Navy(action) => apply_navy_map_action(tile, selection.navy(), action, world),
        Action::Civilian(CivilianTileAction::SelectUnit(unit)) => {
            world.access(|mut civilians: CivilianPlaces| {
                activate_civilian_selection(unit, &mut civilians)
            });
            Click::SelectCivilian(Some(unit))
        }
        Action::Civilian(CivilianTileAction::ShowOrderReport(unit)) => Click::CivilianReport(unit),
        Action::Civilian(action) => {
            let Some(unit) = selection.civilian() else {
                return Click::Ignored;
            };
            if world.get_entity(unit).is_err() {
                return Click::SelectCivilian(None);
            }
            world.access(
                |mut map: ResMut<MapMgr>,
                 technology: Res<TechnologyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 credits: Query<&Credit>,
                 mut civilians: CivilianPlaces,
                 mut work: CivilianWork,
                 mut finished: Query<&mut FinishedWork>| {
                    match apply_civilian_order(
                        unit,
                        tile,
                        action,
                        &mut map,
                        &technology,
                        &nations,
                        &mut treasuries,
                        &credits,
                        &mut civilians,
                        &mut work,
                        &mut finished,
                    ) {
                        Ok(()) => Click::CivilianOrderIssued(action),
                        Err(reason) => Click::CivilianOrderRejected(unit, reason),
                    }
                },
            )
        }
    }
}
