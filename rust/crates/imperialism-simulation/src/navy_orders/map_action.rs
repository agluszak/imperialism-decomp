//! Resolve naval map interactions in the same priority order for hover and click.

use super::*;
use crate::diplomacy_phase::war_stamp_stale;
use crate::navy_orders::player::{
    demand_task_force_for_zone, navy_province_is_valid_target, navy_zone_is_valid_target,
    submit_navy_order, zone_for_sea_tile,
};
use crate::navy_orders::roster::fill_task_force_from_loose_ships;
use imperialism_model::{
    DiplomacyState, FleetMembers, FleetRoster, JoinsOrder, MapMgr, MemberOf, NationId, Ocean,
    OceanZoneId, OrderMarker, Owner, ProvinceEntities, ProvinceId, SeaZone, ShipId, ShipType,
    TaskForceId, TaskForceOrder, TaskForceTarget, TerrainKind, TileAction, TileId, TileOwnerTag,
    TurnState, ZoneKind,
};

/// An empty zone can remain focused after its force is released. While a force
/// is selected, its live location determines the map context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyFocus {
    Zone(OceanZoneId),
    Force(Entity),
}

impl NavyFocus {
    pub const fn force(self) -> Option<Entity> {
        match self {
            Self::Zone(_) => None,
            Self::Force(force) => Some(force),
        }
    }

    pub fn zone(self, forces: &Query<&SeaZone, With<TaskForceId>>) -> Option<OceanZoneId> {
        match self {
            Self::Zone(zone) => Some(zone),
            Self::Force(force) => Some(forces.get(force).ok()?.0),
        }
    }
}

/// What decides where a selected fleet can sail.
pub type FocusedFleet = (
    &'static Owner,
    &'static SeaZone,
    Option<&'static FleetMembers>,
);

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
    if let Some(NavyFocus::Force(force)) = focus
        && world.get::<Owner>(force) == Some(&Owner(nation))
        && world.get::<TaskForceOrder>(force) == Some(&TaskForceOrder::None)
    {
        if world.get::<SeaZone>(force) != Some(&SeaZone(zone)) {
            crate::navy::empty_task_force_into(force, zone, world);
        }
        fill_task_force_from_loose_ships(zone, nation, Some(force), world);
        return NavyFocus::Force(force);
    }
    focus_navy_zone(zone, world)
}

/// `TViewMgr::MakeNavyRosterDialog` resolves the selected ship on dismissal.
/// Only uncommitted ships can be assembled for orders.
pub(crate) fn select_navy_roster_ship(
    current: Option<NavyFocus>,
    ship: Entity,
    world: &mut World,
) -> Option<NavyRosterTarget> {
    let player = Owner(world.resource::<TurnState>().active_nation);
    if world.get::<ShipId>(ship).is_none() || world.get::<Owner>(ship) != Some(&player) {
        return None;
    }
    let (focus, place) = match world.get::<MemberOf>(ship).map(MemberOf::get) {
        None => (current, ship),
        Some(force) if world.get::<TaskForceOrder>(force) == Some(&TaskForceOrder::None) => {
            (Some(NavyFocus::Force(force)), force)
        }
        Some(force) => {
            let marker = world.get::<OrderMarker>(force).expect("the force exists");
            return Some(NavyRosterTarget::Order(marker.0));
        }
    };
    let zone = world.get::<SeaZone>(place).expect("a fleet has a zone").0;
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
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    forces: &Query<FocusedFleet, With<TaskForceId>>,
    ships: &Query<(&ShipType, &JoinsOrder)>,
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
            let focused = focus.and_then(|focus| match focus {
                NavyFocus::Zone(zone) => Some(zone),
                NavyFocus::Force(force) => Some(forces.get(force).ok()?.1.0),
            });
            return if zone == focused {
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
    let Ok((owner, &SeaZone(location), members)) = forces.get(force) else {
        return Action::Blocked;
    };
    let range = members.and_then(|members| slowest_selected_speed(members, ships));
    if record.terrain != TerrainKind::Water {
        return match record.province {
            Some(province)
                if navy_province_is_valid_target(range, province, map)
                    && provinces.read(province, owners).0.is_some_and(|target| {
                        war_stamp_stale(owner.0, target, turn, diplomacy)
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
    if !navy_zone_is_valid_target(location, range, zone, ocean) {
        return Action::Blocked;
    }
    let ZoneKind::PortZone(port) = &ocean.zones[usize::from(zone.get())] else {
        return if zone == location {
            Action::Blocked
        } else {
            Action::SailToSea(zone)
        };
    };
    if zone == location {
        return Action::Patrol;
    }
    let player = turn.active_nation;
    match map[port.port_tile]
        .owner_nation
        .and_then(TileOwnerTag::nation)
    {
        Some(owner) if owner == player => Action::SailToPort(zone),
        Some(owner)
            if port.zone.primary_neighbors.first() == Some(&location)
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
            return force
                .filter(|&force| world.get::<TaskForceId>(force).is_some())
                .map_or(Click::StaleMarker, Click::Roster);
        }
        Action::InspectForce => {
            return world.access(
                |roster: Res<FleetRoster>, markers: Query<(Entity, &OrderMarker)>| {
                    markers
                        .iter_many(roster.task_forces().rev())
                        .flatten()
                        .find(|(_, marker)| marker.0 == Some(tile))
                        .map(|(force, _)| Click::FleetReport(FleetReportKind::Friendly(force)))
                        .unwrap_or(Click::StaleMarker)
                },
            );
        }
        Action::Intelligence(nation) => {
            let Some(zone) = world.access(|map: Res<MapMgr>, ocean: Res<Ocean>| {
                zone_for_sea_tile(tile, &map, &ocean)
            }) else {
                return Click::StaleMarker;
            };
            // GetMapContextActionCode counts all forces of this nation, including
            // those outside the clicked zone. Resolve it on click, never on hover.
            if let Some(force) = world.access(
                |map: Res<MapMgr>,
                 roster: Res<FleetRoster>,
                 forces: Query<(Entity, &Owner, &TaskForceTarget)>| {
                    let index = map[tile].invasion_force_index?;
                    forces
                        .iter_many(roster.task_forces().rev())
                        .flatten()
                        .filter(|(_, owner, _)| owner.0 == nation)
                        .nth(usize::from(index))
                        .filter(|(.., target)| matches!(target, TaskForceTarget::Province(_)))
                        .map(|(force, ..)| force)
                },
            ) {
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
