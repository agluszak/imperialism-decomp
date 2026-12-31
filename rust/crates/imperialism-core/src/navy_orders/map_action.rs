//! Resolve naval map interactions in the same priority order for hover and click.

use super::*;

/// An empty zone can remain focused after its force is released. While a force
/// is selected, its live location determines the map context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyFocus {
    Zone(OceanZoneId),
    Force(TaskForceId),
}

impl NavyFocus {
    pub const fn force(self) -> Option<TaskForceId> {
        match self {
            Self::Zone(_) => None,
            Self::Force(force) => Some(force),
        }
    }

    pub fn zone(self, game: &GameState) -> Option<OceanZoneId> {
        match self {
            Self::Zone(zone) => Some(zone),
            Self::Force(force) => Some(game.task_force(force)?.location),
        }
    }
}

/// The roster points to an existing order or focuses a fleet for new orders.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NavyRosterTarget {
    Focus(NavyFocus),
    Order(Option<TileId>),
}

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

impl GameState {
    /// Start a new focus after the previous force has been released or committed.
    pub(crate) fn focus_navy_zone(&mut self, zone: OceanZoneId) -> NavyFocus {
        self.demand_task_force_for_zone(zone, self.turn.active_nation)
            .map_or(NavyFocus::Zone(zone), NavyFocus::Force)
    }

    /// `TOcean::AssembleUIForce` reuses only the selected temporary force.
    /// Switching zones releases its ships but keeps its aggression setting.
    fn switch_navy_zone(&mut self, focus: Option<NavyFocus>, zone: OceanZoneId) -> NavyFocus {
        let nation = self.turn.active_nation;
        if let Some(NavyFocus::Force(id)) = focus
            && let Some(force) = self.task_force_mut(id)
            && force.nation == nation
            && force.order == TaskForceOrder::None
        {
            if force.location != zone {
                force.ships.clear();
                force.flagship = None;
                force.location = zone;
            }
            self.fill_task_force_from_loose_ships(zone, nation, Some(id));
            return NavyFocus::Force(id);
        }
        self.focus_navy_zone(zone)
    }

    /// `TViewMgr::MakeNavyRosterDialog` resolves the selected ship on dismissal.
    /// Only uncommitted ships can be assembled for orders.
    pub(crate) fn select_navy_roster_ship(
        &mut self,
        current: Option<NavyFocus>,
        ship: ShipId,
    ) -> Option<NavyRosterTarget> {
        let entry = self.ship(ship)?;
        if entry.nation != self.turn.active_nation {
            return None;
        }
        let (focus, zone) = if let Some(id) = self.task_force_of_ship(ship) {
            let force = self.task_force(id)?;
            if force.order != TaskForceOrder::None {
                return Some(NavyRosterTarget::Order(force.order_marker));
            }
            (Some(NavyFocus::Force(id)), force.location)
        } else {
            (current, entry.location)
        };
        Some(NavyRosterTarget::Focus(self.switch_navy_zone(focus, zone)))
    }

    /// `GetMapContextActionCode` followed by `TTaskForce::MouseCodeForTarget`
    /// when the pointer is over an unmarked tile and a fleet is selected.
    pub fn navy_map_action(&self, tile: TileId, focus: Option<NavyFocus>) -> NavyMapAction {
        use NavyMapAction as Action;

        let record = &self.map[tile];
        match record.action.map(TileAction::retail) {
            Some(2 | 4..=6) => return Action::InspectForce,
            Some(marker @ 7..=13) => {
                return Action::Intelligence(NationId::new((marker - 7) as u8));
            }
            Some(14..=21) => {
                let zone = self.zone_for_sea_tile(tile);
                // Retail also requests the roster cursor when both zones are absent.
                return if zone == focus.and_then(|focus| focus.zone(self)) {
                    Action::Roster
                } else {
                    Action::SelectZone(zone)
                };
            }
            _ => {}
        }

        let Some(force) = focus.and_then(NavyFocus::force) else {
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
    pub(crate) fn apply_navy_map_action(
        &mut self,
        tile: TileId,
        focus: Option<NavyFocus>,
        action: NavyMapAction,
    ) -> Change<StrategicMapClick> {
        use NavyMapAction as Action;
        use StrategicMapClick as Click;

        let force = focus.and_then(NavyFocus::force);
        let order = match action {
            Action::None | Action::Blocked => return Change::Unchanged(Click::Ignored),
            Action::SelectZone(Some(zone)) => {
                return Change::Changed(Click::SelectZone(self.switch_navy_zone(focus, zone)));
            }
            Action::SelectZone(None) => return Change::Unchanged(Click::StaleMarker),
            Action::Roster => {
                return Change::Unchanged(
                    force
                        .filter(|&id| self.task_force(id).is_some())
                        .map_or(Click::StaleMarker, Click::Roster),
                );
            }
            Action::InspectForce => {
                return Change::Unchanged(
                    self.task_forces_in_retail_order()
                        .find(|(_, entry)| entry.order_marker == Some(tile))
                        .map(|(id, _)| Click::FleetReport(FleetReportKind::Friendly(id)))
                        .unwrap_or(Click::StaleMarker),
                );
            }
            Action::Intelligence(nation) => {
                let Some(zone) = self.zone_for_sea_tile(tile) else {
                    return Change::Unchanged(Click::StaleMarker);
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
                    return Change::Unchanged(Click::FleetReport(FleetReportKind::Invasion {
                        zone,
                        force,
                    }));
                }
                return Change::Unchanged(Click::FleetReport(FleetReportKind::Intelligence {
                    zone,
                    nation,
                }));
            }
            Action::Patrol => NavyOrder::Patrol,
            Action::SailToPort(zone) | Action::SailToSea(zone) => NavyOrder::Sail(zone),
            Action::Blockade(zone) => NavyOrder::Blockade(zone),
            Action::Marines(province) => NavyOrder::Marines(province),
        };
        let Some(force) = force else {
            return Change::Unchanged(Click::Ignored);
        };
        // A refused order can still release a force that lost its last ship.
        Change::Changed(if self.submit_navy_order(force, order) {
            Click::OrdersIssued
        } else {
            Click::Ignored
        })
    }
}
