//! The camera survives a screen change. The order selection belongs to the open map.

use bevy::ecs::system::SystemParam;
use bevy::prelude::*;
use imperialism_core::*;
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

    pub(crate) fn detailed_origin(self, game: &GameState) -> TileId {
        match self {
            Self::Detailed { origin } => origin,
            Self::Overview(ocean) => game
                .map()
                .viewport_origin_centered_on(ocean.center_tile(&game.map().geometry())),
        }
    }

    pub(super) fn toggle_zoom(&mut self, game: &GameState) {
        *self = match *self {
            Self::Detailed { origin } => {
                let mut ocean = OceanViewport::default();
                ocean.center_on(detailed_center_tile(game, origin), &game.map().geometry());
                Self::Overview(ocean)
            }
            Self::Overview(_) => Self::Detailed {
                origin: self.detailed_origin(game),
            },
        };
    }

    pub(in crate::ui) fn center_on(&mut self, game: &GameState, tile: TileId) {
        match self {
            Self::Detailed { origin } => {
                *origin = game.map().viewport_origin_centered_on(tile);
            }
            Self::Overview(ocean) => ocean.center_on(tile, &game.map().geometry()),
        }
    }

    pub(super) fn set_upper_left(&mut self, game: &GameState, upper_left: IVec2) {
        match self {
            Self::Detailed { origin } => {
                *origin = game
                    .map()
                    .viewport_origin_from_upper_left(upper_left.x, upper_left.y);
            }
            Self::Overview(ocean) => ocean.set_upper_left(upper_left, &game.map().geometry()),
        }
    }

    pub(super) fn scroll(&mut self, game: &GameState, edges: MapEdges) {
        match self {
            Self::Detailed { origin } => {
                *origin = game.map().scrolled_viewport_origin(
                    *origin,
                    edges.row_delta(),
                    edges.column_delta(),
                );
            }
            Self::Overview(ocean) => ocean.nudge(edges, &game.map().geometry()),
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
    pub(super) fn center_on(&mut self, game: &GameState, tile: TileId) {
        let mut next = *self.view;
        next.center_on(game, tile);
        self.view.set_if_neq(next);
    }

    pub(super) fn select(&mut self, game: &mut GameState, next: StrategicSelection) {
        if let Some(focus) = self.selection.navy()
            && next.navy() != Some(focus)
        {
            game.release_navy_focus(focus);
        }
        self.show_tool(game, next);
    }

    fn show_tool(&mut self, game: &GameState, next: StrategicSelection) {
        if matches!(next, StrategicSelection::Civilian(_))
            && !matches!(self.selection.0, StrategicSelection::Civilian(_))
            && self.view.is_overview()
        {
            self.view.toggle_zoom(game);
        }
        self.selection.set_if_neq(MapSelection(next));
    }

    pub(crate) fn cycle_selection(&mut self, game: &mut GameState, commands: &mut Commands) {
        let result = game.cycle_strategic_selection(self.selection.0);
        self.show_selection(game, commands, result);
    }

    pub(super) fn show_selection(
        &mut self,
        game: &GameState,
        commands: &mut Commands,
        (next, completion): (StrategicSelection, Option<CivilianCompletion>),
    ) {
        self.show_tool(game, next);
        if next != StrategicSelection::None {
            self.center_selection(game);
        }
        if let Some(completion) = completion {
            crate::ui::turn_messages::queue_completion(commands, completion);
        }
    }

    pub(super) fn center_selection(&mut self, game: &GameState) {
        let tile = match self.selection.0 {
            StrategicSelection::Civilian(unit) => unit
                .and_then(|id| game.civilian_unit(id))
                .and_then(|unit| unit.location().tile()),
            StrategicSelection::Army(province) => game.map().provinces[province].city_tile(),
            StrategicSelection::Navy(focus) => focus
                .and_then(|focus| focus.zone(game))
                .and_then(|zone| navy_zone_center_tile(game, zone)),
            StrategicSelection::None => {
                game.representative_tile_for_nation(game.turn().active_nation)
            }
        };
        if let Some(tile) = tile {
            self.center_on(game, tile);
        }
    }

    pub(super) fn select_navy(&mut self, game: &mut GameState, focus: NavyFocus) {
        self.select(game, StrategicSelection::Navy(Some(focus)));
        self.center_selection(game);
    }

    pub(super) fn select_army(&mut self, game: &mut GameState, province: ProvinceId) {
        self.select(game, StrategicSelection::Army(province));
        game.apply_army_province_selection(Some(province));
        self.center_selection(game);
    }
}

pub(crate) fn detailed_center_tile(game: &GameState, origin: TileId) -> TileId {
    let geometry = game.map().geometry();
    let (row, column) = geometry.row_column(origin);
    geometry
        .tile(row + 4, (column + 4) % STRATEGIC_MAP_WIDTH)
        .expect("retail detailed-map center is inside the map")
}

pub(crate) fn navy_zone_center_tile(state: &GameState, zone: OceanZoneId) -> Option<TileId> {
    let zone = state.ocean().zones.get(usize::from(zone.get()))?;
    match zone {
        imperialism_core::ZoneKind::PortZone(port) => {
            port.zone.target_tile.or(Some(port.port_tile))
        }
        imperialism_core::ZoneKind::Zone(zone) => zone.target_tile.or(zone.active_tile),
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
    use crate::ui::session::GameSession;
    use crate::ui::test_support::{beginning_of_game_with, strategic_map_beginning_context};

    fn session() -> GameSession {
        GameSession::new(beginning_of_game_with(strategic_map_beginning_context()))
    }

    #[test]
    fn zoom_transfers_retail_dialog_centers_and_civilian_transition_only() {
        let mut session = session();
        let mut world = World::new();
        let mut state = test_map(&mut world);
        let mut map = state.get_mut(&mut world).unwrap();
        map.view.set_upper_left(session.game(), IVec2::new(10, 10));
        let StrategicView::Detailed { origin } = *map.view else {
            panic!("loaded origin is detailed");
        };
        let detailed_center = detailed_center_tile(session.game(), origin);

        map.view.toggle_zoom(session.game());
        let StrategicView::Overview(ocean) = *map.view else {
            panic!("toggle zoom from detailed enters overview");
        };
        assert_eq!(
            ocean.center_tile(&session.game().map().geometry()),
            detailed_center
        );

        map.view.scroll(session.game(), MapEdges::RIGHT);
        let StrategicView::Overview(ocean) = *map.view else {
            panic!("scroll keeps overview");
        };
        let ocean_center = ocean.center_tile(&session.game().map().geometry());
        map.view.toggle_zoom(session.game());
        let StrategicView::Detailed { origin } = *map.view else {
            panic!("toggle zoom from overview enters detailed");
        };
        let (ocean_row, ocean_column) = session.game().map().geometry().row_column(ocean_center);
        let (detailed_row, detailed_column) = session
            .game()
            .map()
            .geometry()
            .row_column(detailed_center_tile(session.game(), origin));
        assert_eq!(detailed_column, ocean_column);
        assert_eq!(detailed_row, ocean_row + 1);

        session.edit(|game| map.select(game, StrategicSelection::Army(ProvinceId::new(1))));
        map.view.toggle_zoom(session.game());
        session.edit(|game| map.select(game, StrategicSelection::Civilian(None)));
        assert!(
            !map.view.is_overview(),
            "switching into civilian from overview forces detailed"
        );
        map.view.toggle_zoom(session.game());
        session.edit(|game| map.select(game, StrategicSelection::Civilian(None)));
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
        let mut session = session();
        let mut world = World::new();
        let mut state = test_map(&mut world);
        let mut map = state.get_mut(&mut world).unwrap();
        map.view.set_upper_left(session.game(), IVec2::new(10, 10));
        let StrategicView::Detailed {
            origin: origin_before,
        } = *map.view
        else {
            panic!("loaded origin is detailed");
        };
        let zone = OceanZoneId::new(0);
        session.edit(|game| map.select_navy(game, NavyFocus::Zone(zone)));
        assert_eq!(
            map.selection.0,
            StrategicSelection::Navy(Some(NavyFocus::Zone(zone)))
        );
        let center = navy_zone_center_tile(session.game(), zone).expect("zone 0 has a center tile");
        let StrategicView::Detailed { origin } = *map.view else {
            panic!("navy center stays on the detailed map");
        };
        assert_eq!(
            origin,
            session.game().map().viewport_origin_centered_on(center)
        );
        assert_ne!(origin, origin_before);
    }

    #[test]
    fn selection_cannot_carry_a_foreign_payload() {
        let mut session = session();
        let mut world = World::new();
        let mut state = test_map(&mut world);
        let mut map = state.get_mut(&mut world).unwrap();
        session.edit(|game| {
            map.select(
                game,
                StrategicSelection::Civilian(Some(CivilianUnitId::from_serialized(1))),
            )
        });
        session.edit(|game| map.select(game, StrategicSelection::Army(ProvinceId::new(1))));
        assert_eq!(map.selection.civilian(), None);
        assert_eq!(map.selection.army(), Some(ProvinceId::new(1)));
        assert_eq!(map.selection.navy(), None);
    }
}
