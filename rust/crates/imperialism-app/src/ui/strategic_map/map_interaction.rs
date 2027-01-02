//! The camera survives a screen change. The order selection belongs to the open map.

use bevy::ecs::system::SystemParam;
use bevy::prelude::*;
use imperialism_model::*;
use imperialism_simulation::*;
use std::ops::{BitOr, BitOrAssign};

/// Retail strategic-map edge-scroll bits (`TMapDialog` cursor-edge mask).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct MapEdges(u8);

impl MapEdges {
    pub(crate) const TOP: Self = Self(0x01);
    pub(crate) const BOTTOM: Self = Self(0x02);
    pub(crate) const RIGHT: Self = Self(0x04);
    pub(crate) const LEFT: Self = Self(0x08);

    pub(crate) const fn empty() -> Self {
        Self(0)
    }

    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub(crate) const fn row_delta(self) -> i32 {
        if self.contains(Self::TOP) {
            -1
        } else if self.contains(Self::BOTTOM) {
            1
        } else {
            0
        }
    }

    pub(crate) const fn column_delta(self) -> i32 {
        if self.contains(Self::RIGHT) {
            1
        } else if self.contains(Self::LEFT) {
            -1
        } else {
            0
        }
    }
}

impl BitOr for MapEdges {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for MapEdges {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// Retail `DOOG` upper-left map cell coordinates.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct OceanViewport {
    pub origin: IVec2,
}

impl OceanViewport {
    pub(crate) fn center_on(&mut self, tile: TileId, geometry: &MapGeometry) {
        let (row, column) = geometry.row_column(tile);
        self.set_upper_left(
            IVec2::new(i32::from(column) - 0x10, i32::from(row) - 0x0e),
            geometry,
        );
    }

    pub(crate) fn nudge(&mut self, edges: MapEdges, geometry: &MapGeometry) {
        if edges.contains(MapEdges::TOP) {
            self.origin.y -= 4;
        } else if edges.contains(MapEdges::BOTTOM) {
            self.origin.y += 4;
        }
        if edges.contains(MapEdges::RIGHT) {
            self.origin.x += 4;
        } else if edges.contains(MapEdges::LEFT) {
            self.origin.x -= 4;
        }
        self.set_upper_left(self.origin, geometry);
    }

    pub(crate) fn set_upper_left(&mut self, origin: IVec2, geometry: &MapGeometry) {
        self.origin.x = if geometry.wraps_horizontally() {
            origin.x.rem_euclid(i32::from(STRATEGIC_MAP_WIDTH))
        } else {
            origin.x.clamp(0, 0x4c)
        };
        self.origin.y = origin.y.clamp(0, 0x20);
    }

    pub(crate) fn center_tile(self, geometry: &MapGeometry) -> TileId {
        geometry
            .tile(
                (self.origin.y + 0x0e) as u16,
                (self.origin.x + 0x10).rem_euclid(i32::from(STRATEGIC_MAP_WIDTH)) as u16,
            )
            .expect("retail ocean center is inside the map")
    }
}

#[derive(Resource, Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StrategicView {
    Detailed { origin: TileId },
    Overview(OceanViewport),
}

impl Default for StrategicView {
    fn default() -> Self {
        Self::Detailed {
            origin: TileId::new(1),
        }
    }
}

impl StrategicView {
    pub(crate) fn is_overview(self) -> bool {
        matches!(self, Self::Overview(_))
    }

    pub(crate) fn detailed_origin(self, map: &MapMgr) -> TileId {
        match self {
            Self::Detailed { origin } => origin,
            Self::Overview(ocean) => {
                map.viewport_origin_centered_on(ocean.center_tile(&map.geometry()))
            }
        }
    }

    pub(super) fn toggle_zoom(&mut self, map: &MapMgr) {
        *self = match *self {
            Self::Detailed { origin } => {
                let mut ocean = OceanViewport::default();
                ocean.center_on(detailed_center_tile(origin, map), &map.geometry());
                Self::Overview(ocean)
            }
            Self::Overview(_) => Self::Detailed {
                origin: self.detailed_origin(map),
            },
        };
    }

    pub(in crate::ui) fn center_on(&mut self, tile: TileId, map: &MapMgr) {
        match self {
            Self::Detailed { origin } => {
                *origin = map.viewport_origin_centered_on(tile);
            }
            Self::Overview(ocean) => ocean.center_on(tile, &map.geometry()),
        }
    }

    pub(super) fn set_upper_left(&mut self, upper_left: IVec2, map: &MapMgr) {
        match self {
            Self::Detailed { origin } => {
                *origin = map.viewport_origin_from_upper_left(upper_left.x, upper_left.y);
            }
            Self::Overview(ocean) => ocean.set_upper_left(upper_left, &map.geometry()),
        }
    }

    pub(super) fn scroll(&mut self, edges: MapEdges, map: &MapMgr) {
        match self {
            Self::Detailed { origin } => {
                *origin =
                    map.scrolled_viewport_origin(*origin, edges.row_delta(), edges.column_delta());
            }
            Self::Overview(ocean) => ocean.nudge(edges, &map.geometry()),
        }
    }
}

/// A fresh order cycle starts on each strategic map root.
#[derive(Component, Default, Deref, Debug, Eq, PartialEq)]
#[require(crate::ui::cursor::RequestedCursor)]
pub(in crate::ui) struct MapSelection(pub StrategicSelection);

/// Only selection commands coordinate both inputs. Readers subscribe to
/// the selection or the viewport independently.
#[derive(SystemParam)]
pub(in crate::ui) struct MapInteraction<'w, 's> {
    pub selection: Single<'w, 's, &'static mut MapSelection>,
    pub view: ResMut<'w, StrategicView>,
}

impl MapInteraction<'_, '_> {
    pub(super) fn center_on(&mut self, tile: TileId, map: &MapMgr) {
        let mut next = *self.view;
        next.center_on(tile, map);
        self.view.set_if_neq(next);
    }

    /// Show the selection that core moved to. Civilians need the detailed map.
    pub(super) fn show(&mut self, next: StrategicSelection, map: &MapMgr) {
        if matches!(next, StrategicSelection::Civilian(_))
            && !matches!(self.selection.0, StrategicSelection::Civilian(_))
            && self.view.is_overview()
        {
            self.view.toggle_zoom(map);
        }
        self.selection.set_if_neq(MapSelection(next));
    }

    /// The order cycle leaves the camera alone when no unit is left.
    pub(super) fn show_cycle(
        &mut self,
        commands: &mut Commands,
        (next, completion): StrategicCycle,
        map: &MapMgr,
    ) {
        self.show(next, map);
        if next != StrategicSelection::None {
            commands.trigger(CenterSelection);
        }
        if let Some(completion) = completion {
            crate::ui::turn_messages::queue_completion(commands, completion);
        }
    }
}

pub(super) fn register(app: &mut App) {
    app.add_observer(show_next)
        .add_observer(show_next_cycle)
        .add_observer(center_selection);
}

fn show_next(
    next: On<SelectionChanged>,
    mut map: MapInteraction,
    map_state: Res<MapMgr>,
    mut commands: Commands,
) {
    map.show(next.selection, &map_state);
    if let Some(tile) = next.marker {
        map.center_on(tile, &map_state);
    } else if next.center && next.selection != StrategicSelection::None {
        commands.trigger(CenterSelection);
    }
}

pub(in crate::ui) fn show_next_cycle(
    cycle: On<SelectionCycled>,
    mut commands: Commands,
    mut map: MapInteraction,
    map_state: Res<MapMgr>,
) {
    map.show_cycle(&mut commands, cycle.0, &map_state);
}

#[derive(Event)]
pub(super) struct CenterSelection;

fn center_selection(
    _: On<CenterSelection>,
    mut map: MapInteraction,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    civilians: Query<&CivilianLocation>,
    zones: Query<&SeaZone, With<TaskForceId>>,
) {
    let tile = match map.selection.0 {
        StrategicSelection::Civilian(unit) => unit
            .and_then(|unit| civilians.get(unit).ok())
            .and_then(|location| location.tile()),
        StrategicSelection::Army(province) => map_state.provinces[province].city_tile,
        StrategicSelection::Navy(focus) => focus
            .and_then(|focus| focus.zone(|id| zones.get(id).ok().map(|zone| zone.0)))
            .and_then(|zone| navy_zone_center_tile(zone, &ocean)),
        StrategicSelection::None => map_state.representative_tile_index_for_nation(
            turn.active_nation,
            nations
                .nation(turn.active_nation)
                .and_then(|entity| homes.get(entity).ok())
                .and_then(|home| home.0),
            false,
        ),
    };
    if let Some(tile) = tile {
        map.center_on(tile, &map_state);
    }
}

pub(crate) fn detailed_center_tile(origin: TileId, map: &MapMgr) -> TileId {
    let geometry = map.geometry();
    let (row, column) = geometry.row_column(origin);
    geometry
        .tile(row + 4, (column + 4) % STRATEGIC_MAP_WIDTH)
        .expect("retail detailed-map center is inside the map")
}

pub(crate) fn navy_zone_center_tile(zone: OceanZoneId, ocean: &Ocean) -> Option<TileId> {
    let zone = ocean.zones.get(usize::from(zone.get()))?;
    match zone {
        imperialism_model::ZoneKind::PortZone(port) => {
            port.zone.target_tile.or(Some(port.port_tile))
        }
        imperialism_model::ZoneKind::Zone(zone) => zone.target_tile.or(zone.active_tile),
    }
}

#[cfg(test)]
pub(super) fn test_map(
    world: &mut World,
) -> bevy::ecs::system::SystemState<MapInteraction<'static, 'static>> {
    world.init_resource::<StrategicView>();
    world.spawn(MapSelection::default());
    bevy::ecs::system::SystemState::new(world)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{beginning_of_game_with, strategic_map_beginning_context};

    fn session() -> GameSnapshot {
        beginning_of_game_with(strategic_map_beginning_context())
    }

    #[test]
    fn zoom_transfers_retail_dialog_centers_and_civilian_transition_only() {
        let session = session();
        let mut world = session.clone().start();
        world.add_observer(center_selection);
        let mut state = test_map(&mut world);
        let mut map = state.get_mut(&mut world).unwrap();
        map.view.set_upper_left(IVec2::new(10, 10), &session.map);
        let StrategicView::Detailed {
            origin: origin_before,
        } = *map.view
        else {
            panic!("loaded origin is detailed");
        };
        let zone = OceanZoneId::new(0);
        map.selection.0 = StrategicSelection::Navy(Some(NavyFocus::Zone(zone)));
        world.trigger(CenterSelection);
        let map = state.get_mut(&mut world).unwrap();
        assert_eq!(
            map.selection.0,
            StrategicSelection::Navy(Some(NavyFocus::Zone(zone)))
        );
        let center = navy_zone_center_tile(zone, &session.ocean).expect("zone 0 has a center tile");
        let StrategicView::Detailed { origin } = *map.view else {
            panic!("navy center stays on the detailed map");
        };
        assert_eq!(origin, session.map.viewport_origin_centered_on(center));
        assert_ne!(origin, origin_before);
    }
}
