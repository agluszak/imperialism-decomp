//! Strategic map input. The open map owns the selection. Hover and a normal
//! press resolve against the same selection and the current simulation.

use crate::army_orders::{ArmyCursor, ArmyMapOrder};
use crate::civilian_work::{CivilianCursor, CivilianMapOrder};
use crate::navy_orders::map_action::{NavyMapOrder, navy_cursor};
use crate::order_cycle::{CycleSelection, FleetSelection};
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

/// Hover and press both inspect the current game. Never use a previous
/// frame's hover to decide what a press should do.
#[derive(Event, Clone, Copy)]
pub struct MapPointer {
    pub(crate) from: StrategicSelection,
    pub(crate) tile: TileId,
    pub(crate) press: bool,
    pub(crate) action: Option<StrategicMapAction>,
}

impl MapPointer {
    pub fn hover(from: StrategicSelection, tile: TileId) -> Self {
        Self {
            from,
            tile,
            press: false,
            action: None,
        }
    }

    pub fn press(from: StrategicSelection, tile: TileId) -> Self {
        Self {
            press: true,
            ..Self::hover(from, tile)
        }
    }
}

#[derive(Event, Clone, Copy)]
pub struct MapHovered {
    pub from: StrategicSelection,
    pub tile: TileId,
    pub action: StrategicMapAction,
}

#[derive(Event, Clone, Copy)]
pub(crate) struct MapClickResolved {
    pub from: StrategicSelection,
    pub tile: TileId,
    pub click: StrategicMapClick,
}

/// What one press did, and the selection that follows it.
#[derive(Event, Clone, Copy, Debug, Eq, PartialEq)]
pub struct StrategicMapOutcome {
    pub from: StrategicSelection,
    pub tile: TileId,
    pub click: StrategicMapClick,
    pub selection: StrategicSelection,
    pub completion: Option<CivilianCompletion>,
}

pub(super) fn register(app: &mut bevy_app::App) {
    app.add_observer(overlays.pipe(navy_cursor).pipe(selected_tool))
        .add_observer(resolve_click);
}

/// `TWorldView::NormalClick` (0x005964b0) gives the army overlay first
/// refusal. A civilian can preempt a fleet marker only outside its own tool.
fn overlays(
    pointer: On<MapPointer>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    armies: ArmyCursor,
    civilians: CivilianCursor,
) -> MapPointer {
    let mut pointer = *pointer;
    let MapPointer { from, tile, .. } = pointer;
    let nation = turn.active_nation;
    let army = armies.overlay(nation, tile, from.has_target() || civilians.present(tile));
    if army != ArmyMapCursorState::None {
        pointer.action = Some(StrategicMapAction::Army(army));
    } else if !matches!(from, StrategicSelection::Civilian(_)) {
        let action = civilians.unselected(nation, tile, &map);
        if action != CivilianTileAction::None {
            pointer.action = Some(StrategicMapAction::Civilian(action));
        }
    }
    pointer
}

fn selected_tool(
    In(pointer): In<MapPointer>,
    turn: Res<TurnState>,
    armies: ArmyCursor,
    civilians: CivilianCursor,
    targets: CivilianTargets,
    mut commands: Commands,
) {
    use StrategicMapAction as Action;
    let MapPointer { from, tile, .. } = pointer;
    let action = pointer.action.unwrap_or_else(|| match from {
        StrategicSelection::Civilian(Some(unit)) => {
            Action::Civilian(civilians.action(unit, tile, &targets))
        }
        StrategicSelection::Civilian(None) => {
            Action::Civilian(civilians.unselected(turn.active_nation, tile, &targets.map))
        }
        StrategicSelection::Army(source) => Action::Army(armies.target(source, tile)),
        StrategicSelection::Navy(_) | StrategicSelection::None => Action::Navy(NavyMapAction::None),
    });
    if !pointer.press {
        commands.trigger(MapHovered { from, tile, action });
        return;
    }
    match action {
        Action::Army(action) => commands.trigger(ArmyMapOrder { from, tile, action }),
        Action::Navy(action) => commands.trigger(NavyMapOrder { from, tile, action }),
        Action::Civilian(action) => commands.trigger(CivilianMapOrder { from, tile, action }),
    }
}

fn resolve_click(event: On<MapClickResolved>, fleet: FleetSelection, mut commands: Commands) {
    use StrategicMapClick as Click;
    let MapClickResolved { from, tile, click } = *event;
    let selection = match click {
        Click::SelectProvince(province) => StrategicSelection::Army(province),
        Click::SelectCivilian(unit) => StrategicSelection::Civilian(unit),
        Click::SelectZone(focus) => StrategicSelection::Navy(Some(focus)),
        Click::CivilianOrderIssued(_) | Click::OrdersIssued => {
            commands.trigger(CycleSelection {
                from,
                click: Some(*event),
            });
            return;
        }
        _ => from,
    };
    fleet.leave(from, selection, &mut commands);
    commands.trigger(StrategicMapOutcome {
        from,
        tile,
        click,
        selection,
        completion: None,
    });
}

#[cfg(test)]
pub(crate) fn resolve_strategic_click(
    world: &mut World,
    from: StrategicSelection,
    tile: TileId,
) -> StrategicMapClick {
    crate::strategic_orders::response::<StrategicMapOutcome>(world, MapPointer::press(from, tile))
        .unwrap()
        .click
}
