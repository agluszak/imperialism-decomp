//! Resolve naval map interactions in the same priority order for hover and click.

use super::*;
use crate::diplomacy_phase::war_stamp_stale;
use crate::navy_orders::player::{
    OrderFleet, navy_province_is_valid_target, navy_zone_is_valid_target, zone_for_sea_tile,
};
use crate::navy_orders::roster::FleetAssembly;
use crate::strategic_map::{MapClickResolved, MapPointer};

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

    pub fn zone(self, locate: impl FnOnce(Entity) -> Option<OceanZoneId>) -> Option<OceanZoneId> {
        match self {
            Self::Zone(zone) => Some(zone),
            Self::Force(force) => locate(force),
        }
    }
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

impl NavyMapAction {
    fn order(self) -> Option<NavyOrder> {
        match self {
            Self::Patrol => Some(NavyOrder::Patrol),
            Self::SailToPort(zone) | Self::SailToSea(zone) => Some(NavyOrder::Sail(zone)),
            Self::Blockade(zone) => Some(NavyOrder::Blockade(zone)),
            Self::Marines(province) => Some(NavyOrder::Marines(province)),
            _ => None,
        }
    }

    /// `GetMapContextActionCode` also requests the roster cursor when both
    /// the docked marker's zone and the current focus are absent.
    pub fn marker(
        tile: TileId,
        focused: Option<OceanZoneId>,
        map: &MapMgr,
        ocean: &Ocean,
    ) -> Option<Self> {
        match map[tile].action?.retail() {
            2 | 4..=6 => Some(Self::InspectForce),
            marker @ 7..=13 => Some(Self::Intelligence(NationId::new((marker - 7) as u8))),
            14..=21 => {
                let zone = zone_for_sea_tile(tile, map, ocean);
                Some(if zone == focused {
                    Self::Roster
                } else {
                    Self::SelectZone(zone)
                })
            }
            _ => None,
        }
    }
}

/// `TTaskForce::MouseCodeForTarget` on unmarked tiles. Only a selected
/// fleet needs a range calculation and only a landing needs a province.
pub(crate) fn navy_cursor(
    In(mut cursor): In<MapPointer>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    ocean: Res<Ocean>,
    diplomacy: Res<DiplomacyState>,
    forces: Query<(&Owner, &SeaZone, Option<&FleetMembers>), With<TaskForceId>>,
    ships: Query<(&ShipType, &JoinsOrder)>,
) -> MapPointer {
    if cursor.action.is_some() {
        return cursor;
    }
    let tile = cursor.tile;
    let focus = cursor.from.navy();
    let force = focus.and_then(NavyFocus::force);
    let fleet = force.and_then(|id| forces.get(id).ok());
    let zone = focus.and_then(|focus| focus.zone(|_| fleet.map(|(_, zone, _)| zone.0)));
    let action =
        if let Some(marker) = NavyMapAction::marker(tile, zone, &map, &ocean) {
            marker
        } else if let Some((owner, location, members)) = fleet {
            let range = members.and_then(|members| {
                slowest_selected_speed(ships.iter_many(members.iter()).flatten())
            });
            let record = &map[tile];
            if record.terrain != TerrainKind::Water {
                match record.province {
                    Some(province)
                        if navy_province_is_valid_target(range, province, &map)
                            && owners.get(provinces[province]).unwrap().0.is_some_and(
                                |target| war_stamp_stale(owner.0, target, &turn, &diplomacy),
                            ) =>
                    {
                        NavyMapAction::Marines(province)
                    }
                    _ => NavyMapAction::Blocked,
                }
            } else {
                sea_target(tile, location.0, range, &turn, &map, &ocean, &diplomacy)
            }
        } else if force.is_some() {
            NavyMapAction::Blocked
        } else {
            return cursor;
        };
    cursor.action = Some(StrategicMapAction::Navy(action));
    cursor
}

fn sea_target(
    tile: TileId,
    location: OceanZoneId,
    range: Option<i32>,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
) -> NavyMapAction {
    use NavyMapAction as Action;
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

#[derive(Event)]
pub(crate) struct NavyMapOrder {
    pub from: StrategicSelection,
    pub tile: TileId,
    pub action: NavyMapAction,
}

/// `TNavyMgr::DoTileClick` consumes selection and report clicks before orders.
pub(crate) fn navy_map_order(
    event: On<NavyMapOrder>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    mut assembly: FleetAssembly,
    markers: Query<(Entity, &Owner, &OrderMarker, &TaskForceTarget)>,
    mut commands: Commands,
) {
    use NavyMapAction as Action;
    use StrategicMapClick as Click;
    let NavyMapOrder { from, tile, action } = *event;
    let force = from.navy_force();
    if let (Some(force), Some(order)) = (force, action.order()) {
        commands.trigger(OrderFleet {
            force,
            order,
            tile: Some(tile),
        });
        return;
    }
    let click = match action {
        Action::SelectZone(Some(zone)) => {
            Click::SelectZone(assembly.focus(zone, turn.active_nation, from.navy()))
        }
        Action::SelectZone(None) => Click::StaleMarker,
        Action::Roster => force
            .filter(|&id| markers.contains(id))
            .map_or(Click::StaleMarker, Click::Roster),
        Action::InspectForce => markers
            .iter_many(assembly.forces_newest_first())
            .matched()
            .find(|(_, _, marker, _)| marker.0 == Some(tile))
            .map_or(Click::StaleMarker, |(force, ..)| {
                Click::FleetReport(FleetReportKind::Friendly(force))
            }),
        Action::Intelligence(nation) => {
            if let Some(zone) = zone_for_sea_tile(tile, &map, &ocean) {
                // Invasion indices count every force of this nation, in all zones.
                let invasion = map[tile].invasion_force_index.and_then(|index| {
                    markers
                        .iter_many(assembly.forces_newest_first())
                        .matched()
                        .filter(|(_, owner, ..)| owner.0 == nation)
                        .nth(usize::from(index))
                        .filter(|(.., target)| matches!(target, TaskForceTarget::Province(_)))
                });
                Click::FleetReport(match invasion {
                    Some((force, ..)) => FleetReportKind::Invasion { zone, force },
                    None => FleetReportKind::Intelligence { zone, nation },
                })
            } else {
                Click::StaleMarker
            }
        }
        _ => Click::Ignored,
    };
    commands.trigger(MapClickResolved { from, tile, click });
}
