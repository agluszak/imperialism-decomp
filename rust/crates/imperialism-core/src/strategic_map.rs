//! Strategic map input. The open map owns the selection. Hover and a normal
//! press resolve against the same selection and the current simulation.

use crate::*;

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
    SelectCivilian(Option<CivilianUnitId>),
    SelectProvince(ProvinceId),
    SelectZone(NavyFocus),
    CivilianReport(CivilianUnitId),
    SpyReport(ProvinceId),
    Garrison(ProvinceId),
    FleetReport(FleetReportKind),
    Roster(TaskForceId),
    Marched,
    ArmyOrderRejected(ArmyOrderIssue),
    CivilianOrderRejected(CivilianUnitId, CivilianOrderRejection),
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

impl GameState {
    /// `TWorldView::NormalClick` (0x005964b0) gives the army overlay first
    /// refusal. A civilian can preempt a fleet marker only outside its own tool.
    pub fn strategic_map_action(
        &self,
        selection: StrategicSelection,
        tile: TileId,
    ) -> StrategicMapAction {
        use StrategicMapAction as Action;
        let nation = self.turn.active_nation;
        let army = self.army_map_cursor_state(nation, None, tile, 0, selection.has_target());
        if army != ArmyMapCursorState::None {
            return Action::Army(army);
        }

        if !matches!(selection, StrategicSelection::Civilian(_)) {
            let civilian = self.unselected_civilian_action(tile);
            if civilian != CivilianTileAction::None {
                return Action::Civilian(civilian);
            }
        }

        let navy = self.navy_map_action(tile, selection.navy());
        if navy != NavyMapAction::None {
            return Action::Navy(navy);
        }
        match selection {
            StrategicSelection::Civilian(Some(unit)) => {
                Action::Civilian(self.civilian_tile_action(unit, tile))
            }
            StrategicSelection::Civilian(None) => {
                Action::Civilian(self.unselected_civilian_action(tile))
            }
            StrategicSelection::Army(source) => {
                Action::Army(self.army_map_cursor_state(nation, Some(source), tile, 0, true))
            }
            StrategicSelection::Navy(_) | StrategicSelection::None => Action::Navy(navy),
        }
    }

    /// Re-evaluate the live tile on press, without trusting a previous frame's hover.
    pub(crate) fn resolve_strategic_click(
        &mut self,
        selection: StrategicSelection,
        tile: TileId,
    ) -> Change<StrategicMapClick> {
        use StrategicMapAction as Action;
        use StrategicMapClick as Click;
        match self.strategic_map_action(selection, tile) {
            Action::Army(action) => self.apply_army_map_action(selection.army(), tile, action),
            Action::Navy(action) => self.apply_navy_map_action(tile, selection.navy(), action),
            Action::Civilian(CivilianTileAction::SelectUnit(unit)) => {
                self.activate_civilian_selection(unit);
                Change::Changed(Click::SelectCivilian(Some(unit)))
            }
            Action::Civilian(CivilianTileAction::ShowOrderReport(unit)) => {
                Change::Unchanged(Click::CivilianReport(unit))
            }
            Action::Civilian(action) => {
                let Some(unit) = selection.civilian() else {
                    return Change::Unchanged(Click::Ignored);
                };
                if self.civilian_unit(unit).is_none() {
                    return Change::Unchanged(Click::SelectCivilian(None));
                }
                match self.apply_civilian_order(unit, tile, action) {
                    Ok(()) => Change::Changed(Click::CivilianOrderIssued(action)),
                    Err(reason) => Change::Unchanged(Click::CivilianOrderRejected(unit, reason)),
                }
            }
        }
    }
}
