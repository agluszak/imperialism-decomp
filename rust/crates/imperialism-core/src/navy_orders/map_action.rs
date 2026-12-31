//! Resolve naval map interactions in the same priority order for hover and click.

use super::*;
use crate::diplomacy_phase::war_stamp_stale;
use crate::navy_orders::player::{
    demand_task_force_for_zone, navy_province_is_valid_target, navy_zone_is_valid_target,
    submit_navy_order, zone_for_sea_tile,
};
use crate::navy_orders::roster::fill_task_force_from_loose_ships;
use bevy_ecs::prelude::{Res, World};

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

    pub fn zone(self, navy: &Navy) -> Option<OceanZoneId> {
        match self {
            Self::Zone(zone) => Some(zone),
            Self::Force(force) => Some(navy.find_task_force(force)?.location),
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

/// Start a new focus after the previous force has been released or committed.
pub(crate) fn focus_navy_zone(zone: OceanZoneId, world: &mut World) -> NavyFocus {
    demand_task_force_for_zone(zone, world.resource::<TurnState>().active_nation, world)
        .map_or(NavyFocus::Zone(zone), NavyFocus::Force)
}

/// `TOcean::AssembleUIForce` reuses only the selected temporary force.
/// Switching zones releases its ships but keeps its aggression setting.
fn switch_navy_zone(focus: Option<NavyFocus>, zone: OceanZoneId, world: &mut World) -> NavyFocus {
    let nation = world.resource::<TurnState>().active_nation;
    if let Some(NavyFocus::Force(id)) = focus
        && let Some(location) = world.access(|navy: Navy| {
            navy.find_task_force(id)
                .filter(|force| force.nation == nation && force.order == TaskForceOrder::None)
                .map(|force| force.location)
        })
    {
        if location != zone {
            crate::navy::empty_task_force_into(id, zone, world);
        }
        fill_task_force_from_loose_ships(zone, nation, Some(id), world);
        return NavyFocus::Force(id);
    }
    focus_navy_zone(zone, world)
}

/// `TViewMgr::MakeNavyRosterDialog` resolves the selected ship on dismissal.
/// Only uncommitted ships can be assembled for orders.
pub(crate) fn select_navy_roster_ship(
    current: Option<NavyFocus>,
    ship: ShipId,
    world: &mut World,
) -> Option<NavyRosterTarget> {
    let (focus, zone) = match world.access(|turn: Res<TurnState>, navy: Navy| {
        let entry = navy.find_ship(ship)?;
        if entry.nation != turn.active_nation {
            return None;
        }
        let Some(id) = navy.task_force_of_ship(ship) else {
            return Some(Ok((current, entry.location)));
        };
        let force = navy.task_force(id);
        Some(if force.order == TaskForceOrder::None {
            Ok((Some(NavyFocus::Force(id)), force.location))
        } else {
            Err(force.order_marker)
        })
    })? {
        Ok(uncommitted) => uncommitted,
        Err(marker) => return Some(NavyRosterTarget::Order(marker)),
    };
    Some(NavyRosterTarget::Focus(switch_navy_zone(
        focus, zone, world,
    )))
}

/// `GetMapContextActionCode` followed by `TTaskForce::MouseCodeForTarget`
/// when the pointer is over an unmarked tile and a fleet is selected.
pub fn navy_map_action(
    tile: TileId,
    focus: Option<NavyFocus>,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    navy: &Navy,
) -> NavyMapAction {
    use NavyMapAction as Action;

    let record = &map[tile];
    match record.action.map(TileAction::retail) {
        Some(2 | 4..=6) => return Action::InspectForce,
        Some(marker @ 7..=13) => {
            return Action::Intelligence(NationId::new((marker - 7) as u8));
        }
        Some(14..=21) => {
            let zone = zone_for_sea_tile(tile, map, ocean);
            // Retail also requests the roster cursor when both zones are absent.
            return if zone == focus.and_then(|focus| focus.zone(navy)) {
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
    let Some(entry) = navy.find_task_force(force) else {
        return Action::Blocked;
    };
    if record.terrain != TerrainKind::Water {
        return match record.province {
            Some(province)
                if navy_province_is_valid_target(force, province, provinces, navy)
                    && provinces.province(province).owner.is_some_and(|owner| {
                        war_stamp_stale(entry.nation, owner, turn, diplomacy)
                    }) =>
            {
                Action::Marines(province)
            }
            _ => Action::Blocked,
        };
    }

    let Some(zone) = zone_for_sea_tile(tile, map, ocean) else {
        return Action::Blocked;
    };
    if !navy_zone_is_valid_target(force, zone, ocean, navy) {
        return Action::Blocked;
    }
    let ZoneKind::PortZone(port) = &ocean.zones[usize::from(zone.get())] else {
        return if zone == entry.location {
            Action::Blocked
        } else {
            Action::SailToSea(zone)
        };
    };
    if zone == entry.location {
        return Action::Patrol;
    }
    let player = turn.active_nation;
    match map[port.port_tile]
        .owner_nation
        .and_then(TileOwnerTag::nation)
    {
        Some(owner) if owner == player => Action::SailToPort(zone),
        Some(owner)
            if port.zone.primary_neighbors.first() == Some(&entry.location)
                && war_stamp_stale(owner, player, turn, diplomacy) =>
        {
            Action::Blockade(zone)
        }
        _ => Action::Blocked,
    }
}

/// `TNavyMgr::DoTileClick` consumes selection and report clicks before orders.
pub(crate) fn apply_navy_map_action(
    tile: TileId,
    focus: Option<NavyFocus>,
    action: NavyMapAction,
    world: &mut World,
) -> StrategicMapClick {
    use NavyMapAction as Action;
    use StrategicMapClick as Click;

    let force = focus.and_then(NavyFocus::force);
    let order = match action {
        Action::None | Action::Blocked => return Click::Ignored,
        Action::SelectZone(Some(zone)) => {
            return Click::SelectZone(switch_navy_zone(focus, zone, world));
        }
        Action::SelectZone(None) => return Click::StaleMarker,
        Action::Roster => {
            return world.access(|navy: Navy| {
                force
                    .filter(|&id| navy.find_task_force(id).is_some())
                    .map_or(Click::StaleMarker, Click::Roster)
            });
        }
        Action::InspectForce => {
            return world.access(|navy: Navy| {
                navy.task_forces()
                    .rev()
                    .find(|(_, entry)| entry.order_marker == Some(tile))
                    .map(|(id, _)| Click::FleetReport(FleetReportKind::Friendly(id)))
                    .unwrap_or(Click::StaleMarker)
            });
        }
        Action::Intelligence(nation) => {
            let Some(zone) = world.access(|map: Res<MapMgr>, ocean: Res<Ocean>| {
                zone_for_sea_tile(tile, &map, &ocean)
            }) else {
                return Click::StaleMarker;
            };
            // GetMapContextActionCode counts all forces of this nation, including
            // those outside the clicked zone. Resolve it on click, never on hover.
            if let Some(force) = world.access(|map: Res<MapMgr>, navy: Navy| {
                let index = map[tile].invasion_force_index?;
                navy.task_forces()
                    .rev()
                    .filter(|(_, entry)| entry.nation == nation)
                    .nth(usize::from(index))
                    .filter(|(_, entry)| matches!(entry.target, TaskForceTarget::Province(_)))
                    .map(|(force, _)| force)
            }) {
                return Click::FleetReport(FleetReportKind::Invasion { zone, force });
            }
            return Click::FleetReport(FleetReportKind::Intelligence { zone, nation });
        }
        Action::Patrol => NavyOrder::Patrol,
        Action::SailToPort(zone) | Action::SailToSea(zone) => NavyOrder::Sail(zone),
        Action::Blockade(zone) => NavyOrder::Blockade(zone),
        Action::Marines(province) => NavyOrder::Marines(province),
    };
    let Some(force) = force else {
        return Click::Ignored;
    };
    // A refused order can still release a force that lost its last ship.
    if submit_navy_order(force, order, world) {
        Click::OrdersIssued
    } else {
        Click::Ignored
    }
}
