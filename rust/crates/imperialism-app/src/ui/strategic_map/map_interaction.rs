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

    pub(super) fn show_centered(
        &mut self,
        next: StrategicSelection,
        turn: &TurnState,
        map: &MapMgr,
        ocean: &Ocean,
        nations: &NationEntities,
        homes: &Query<&HomeTile>,
        civilians: &Query<&CivilianLocation>,
        zones: &Query<&SeaZone, With<TaskForceId>>,
    ) {
        self.show(next, map);
        self.center_selection(turn, map, ocean, nations, homes, civilians, zones);
    }

    /// The order cycle leaves the camera alone when no unit is left.
    pub(in crate::ui) fn show_cycle(
        &mut self,
        commands: &mut Commands,
        (next, completion): StrategicCycle,
        turn: &TurnState,
        map: &MapMgr,
        ocean: &Ocean,
        nations: &NationEntities,
        homes: &Query<&HomeTile>,
        civilians: &Query<&CivilianLocation>,
        zones: &Query<&SeaZone, With<TaskForceId>>,
    ) {
        self.show(next, map);
        if next != StrategicSelection::None {
            self.center_selection(turn, map, ocean, nations, homes, civilians, zones);
        }
        if let Some(completion) = completion {
            crate::ui::turn_messages::queue_completion(commands, completion);
        }
    }

    pub(super) fn center_selection(
        &mut self,
        turn: &TurnState,
        map: &MapMgr,
        ocean: &Ocean,
        nations: &NationEntities,
        homes: &Query<&HomeTile>,
        civilians: &Query<&CivilianLocation>,
        zones: &Query<&SeaZone, With<TaskForceId>>,
    ) {
        let tile = match self.selection.0 {
            StrategicSelection::Civilian(unit) => unit
                .and_then(|unit| civilians.get(unit).ok())
                .and_then(|location| location.tile()),
            StrategicSelection::Army(province) => map.provinces[province].city_tile,
            StrategicSelection::Navy(focus) => focus
                .and_then(|focus| focus.zone(zones))
                .and_then(|zone| navy_zone_center_tile(zone, ocean)),
            StrategicSelection::None => map.representative_tile_index_for_nation(
                turn.active_nation,
                nations
                    .get(turn.active_nation, homes)
                    .and_then(|home| home.0),
                false,
            ),
        };
        if let Some(tile) = tile {
            self.center_on(tile, map);
        }
    }
}

/// Gives an order to the units selected on the open map and hands the outcome to
/// `show`. An order can change any unit, so it needs the whole world.
pub(super) fn order_from_map<T, M>(
    commands: &mut Commands,
    order: impl FnOnce(StrategicSelection, &mut World) -> Option<T> + Send + 'static,
    show: impl IntoSystem<In<T>, (), M> + Send + 'static,
) where
    T: Send + 'static,
    M: 'static,
{
    commands.queue(move |world: &mut World| {
        let mut maps = world.query::<&MapSelection>();
        let Ok(&MapSelection(selection)) = maps.single(world) else {
            return;
        };
        if let Some(outcome) = order(selection, world) {
            world
                .run_system_cached_with(show, outcome)
                .expect("the map is open");
        }
    });
}

pub(super) fn show_next(
    In(next): In<StrategicSelection>,
    mut map: MapInteraction,
    map_state: Res<MapMgr>,
) {
    map.show(next, &map_state);
}

pub(super) fn show_next_centered(
    In(next): In<StrategicSelection>,
    mut map: MapInteraction,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    civilians: Query<&CivilianLocation>,
    zones: Query<&SeaZone, With<TaskForceId>>,
) {
    map.show_centered(
        next, &turn, &map_state, &ocean, &nations, &homes, &civilians, &zones,
    );
}

pub(in crate::ui) fn show_next_cycle(
    In(cycle): In<StrategicCycle>,
    mut commands: Commands,
    mut map: MapInteraction,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    civilians: Query<&CivilianLocation>,
    zones: Query<&SeaZone, With<TaskForceId>>,
) {
    map.show_cycle(
        &mut commands,
        cycle,
        &turn,
        &map_state,
        &ocean,
        &nations,
        &homes,
        &civilians,
        &zones,
    );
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
        let mut world = World::new();
        let mut state = test_map(&mut world);
        let mut map = state.get_mut(&mut world).unwrap();
        map.view.set_upper_left(IVec2::new(10, 10), &session.map);
        let StrategicView::Detailed { origin } = *map.view else {
            panic!("loaded origin is detailed");
        };
        let detailed_center = detailed_center_tile(origin, &session.map);

        map.view.toggle_zoom(&session.map);
        let StrategicView::Overview(ocean) = *map.view else {
            panic!("toggle zoom from detailed enters overview");
        };
        assert_eq!(ocean.center_tile(&session.map.geometry()), detailed_center);

        map.view.scroll(MapEdges::RIGHT, &session.map);
        let StrategicView::Overview(ocean) = *map.view else {
            panic!("scroll keeps overview");
        };
        let ocean_center = ocean.center_tile(&session.map.geometry());
        map.view.toggle_zoom(&session.map);
        let StrategicView::Detailed { origin } = *map.view else {
            panic!("toggle zoom from overview enters detailed");
        };
        let (ocean_row, ocean_column) = session.map.geometry().row_column(ocean_center);
        let (detailed_row, detailed_column) = session
            .map
            .geometry()
            .row_column(detailed_center_tile(origin, &session.map));
        assert_eq!(detailed_column, ocean_column);
        assert_eq!(detailed_row, ocean_row + 1);

        map.show(StrategicSelection::Army(ProvinceId::new(1)), &session.map);
        map.view.toggle_zoom(&session.map);
        map.show(StrategicSelection::Civilian(None), &session.map);
        assert!(
            !map.view.is_overview(),
            "switching into civilian from overview forces detailed"
        );
        map.view.toggle_zoom(&session.map);
        map.show(StrategicSelection::Civilian(None), &session.map);
        assert!(
            map.view.is_overview(),
            "already-civilian select leaves overview in place"
        );
    }

    #[test]
    fn ocean_upper_left_wraps_or_clamps_like_retail() {
        let mut ocean = OceanViewport::default();
        ocean.set_upper_left(IVec2::new(-4, -4), &MapGeometry::new(MapTopology::Wrapping));
        assert_eq!(ocean.origin, IVec2::new(104, 0));
        ocean.set_upper_left(IVec2::new(100, 60), &MapGeometry::new(MapTopology::Bounded));
        assert_eq!(ocean.origin, IVec2::new(0x4c, 0x20));
    }

    #[test]
    fn a_zone_without_a_task_force_still_centers_the_map() {
        let session = session();
        let mut world = World::new();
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
        session.clone().start().access(
            |turn: Res<TurnState>,
             map_state: Res<MapMgr>,
             ocean: Res<Ocean>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             civilians: Query<&CivilianLocation>,
             zones: Query<&SeaZone, With<TaskForceId>>| {
                map.show_centered(
                    StrategicSelection::Navy(Some(NavyFocus::Zone(zone))),
                    &turn,
                    &map_state,
                    &ocean,
                    &nations,
                    &homes,
                    &civilians,
                    &zones,
                )
            },
        );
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
