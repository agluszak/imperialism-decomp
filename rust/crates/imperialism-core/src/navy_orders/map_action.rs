//! Resolve naval map interactions in the same priority order for hover and click.

use super::*;

/// A marker takes precedence over any order the selected fleet could issue here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyMapAction {
    None,
    Blocked,
    InspectForce,
    Intelligence(NationId),
    SelectZone(Option<OceanZoneId>),
    Roster,
    Patrol,
    SailToPort(OceanZoneId),
    SailToSea(OceanZoneId),
    Blockade(OceanZoneId),
    Marines(ProvinceId),
}

/// Only a successful order advances to the next unit. A stale marker still
/// consumes the click, even when there is no longer a report to display.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyTileClick {
    Ignored,
    StaleMarker,
    SelectZone {
        zone: OceanZoneId,
        force: Option<TaskForceId>,
    },
    Report(FleetReportKind),
    Roster(TaskForceId),
    Submitted,
}

impl GameState {
    /// `GetMapContextActionCode` followed by `TTaskForce::MouseCodeForTarget`
    /// when the pointer is over an unmarked tile and a fleet is selected.
    pub fn navy_map_action(
        &self,
        tile: TileId,
        force: Option<TaskForceId>,
        selected_zone: Option<OceanZoneId>,
    ) -> NavyMapAction {
        use NavyMapAction as Action;

        let record = &self.map[tile];
        match record.action.map(TileAction::retail) {
            Some(2 | 4..=6) => return Action::InspectForce,
            Some(marker @ 7..=13) => {
                return Action::Intelligence(NationId::new((marker - 7) as u8));
            }
            Some(14..=21) => {
                let zone = self.zone_for_sea_tile(tile);
                return if zone == selected_zone {
                    Action::Roster
                } else {
                    Action::SelectZone(zone)
                };
            }
            _ => {}
        }

        let Some(force) = force else {
            return Action::None;
        };
        let Some(entry) = self.task_force(force) else {
            return Action::Blocked;
        };
        if record.terrain != TerrainKind::Water {
            return match record.province {
                Some(province)
                    if self.navy_province_is_valid_target(force, province)
                        && self.map.provinces[province]
                            .owner()
                            .is_some_and(|owner| self.war_stamp_stale(entry.nation, owner)) =>
                {
                    Action::Marines(province)
                }
                _ => Action::Blocked,
            };
        }

        let Some(zone) = self.zone_for_sea_tile(tile) else {
            return Action::Blocked;
        };
        if !self.navy_zone_is_valid_target(force, zone) {
            return Action::Blocked;
        }
        let ZoneKind::PortZone(port) = &self.ocean.zones[usize::from(zone.get())] else {
            return if zone == entry.location {
                Action::Blocked
            } else {
                Action::SailToSea(zone)
            };
        };
        if zone == entry.location {
            return Action::Patrol;
        }
        let player = self.turn.active_nation;
        match self.map[port.port_tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
        {
            Some(owner) if owner == player => Action::SailToPort(zone),
            Some(owner)
                if port.zone.primary_neighbors.first() == Some(&entry.location)
                    && self.war_stamp_stale(owner, player) =>
            {
                Action::Blockade(zone)
            }
            _ => Action::Blocked,
        }
    }

    /// `TNavyMgr::DoTileClick` consumes selection and report clicks before orders.
    pub fn navy_do_tile_click(
        &mut self,
        tile: TileId,
        force: Option<TaskForceId>,
        selected_zone: Option<OceanZoneId>,
    ) -> NavyTileClick {
        use NavyMapAction as Action;
        use NavyTileClick as Click;

        let order = match self.navy_map_action(tile, force, selected_zone) {
            Action::None | Action::Blocked => return Click::Ignored,
            Action::SelectZone(Some(zone)) => {
                let force = self.demand_task_force_for_zone(zone, self.turn.active_nation);
                return Click::SelectZone { zone, force };
            }
            Action::SelectZone(None) => return Click::StaleMarker,
            Action::Roster => return force.map(Click::Roster).unwrap_or(Click::StaleMarker),
            Action::InspectForce => {
                return self
                    .task_forces_in_retail_order()
                    .find(|(_, entry)| entry.order_marker == Some(tile))
                    .map(|(id, _)| Click::Report(FleetReportKind::Friendly(id)))
                    .unwrap_or(Click::StaleMarker);
            }
            Action::Intelligence(nation) => {
                let Some(zone) = self.zone_for_sea_tile(tile) else {
                    return Click::StaleMarker;
                };
                // GetMapContextActionCode counts all forces of this nation, including
                // those outside the clicked zone. Resolve it on click, never on hover.
                if let Some(index) = self.map[tile].invasion_force_index
                    && let Some((force, entry)) = self
                        .task_forces_in_retail_order()
                        .filter(|(_, entry)| entry.nation == nation)
                        .nth(usize::from(index))
                    && matches!(entry.target, TaskForceTarget::Province(_))
                {
                    return Click::Report(FleetReportKind::Invasion { zone, force });
                }
                return Click::Report(FleetReportKind::Intelligence { zone, nation });
            }
            Action::Patrol => NavyOrder::Patrol,
            Action::SailToPort(zone) | Action::SailToSea(zone) => NavyOrder::Sail(zone),
            Action::Blockade(zone) => NavyOrder::Blockade(zone),
            Action::Marines(province) => NavyOrder::Marines(province),
        };
        let force = force.expect("a naval order requires a selected force");
        if self.submit_navy_order(force, order) {
            Click::Submitted
        } else {
            Click::Ignored
        }
    }
}
