//! One owner for strategic-map selection and viewport.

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StrategicSelection {
    None,
    Civilian(Option<CivilianUnitId>),
    Army(Option<ProvinceId>),
    Navy {
        zone: Option<OceanZoneId>,
        force: Option<TaskForceId>,
    },
}

impl Default for StrategicSelection {
    fn default() -> Self {
        Self::Civilian(None)
    }
}

impl StrategicSelection {
    pub(crate) fn civilian(self) -> Option<CivilianUnitId> {
        match self {
            Self::Civilian(unit) => unit,
            _ => None,
        }
    }

    pub(crate) fn army(self) -> Option<ProvinceId> {
        match self {
            Self::Army(province) => province,
            _ => None,
        }
    }

    pub(crate) fn navy_zone(self) -> Option<OceanZoneId> {
        match self {
            Self::Navy { zone, .. } => zone,
            _ => None,
        }
    }

    pub(crate) fn navy_force(self) -> Option<TaskForceId> {
        match self {
            Self::Navy { force, .. } => force,
            _ => None,
        }
    }

    pub(crate) fn has_target(self) -> bool {
        match self {
            Self::Civilian(unit) => unit.is_some(),
            Self::Army(province) => province.is_some(),
            Self::Navy { force, .. } => force.is_some(),
            Self::None => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

/// Presentation selection and camera for the strategic map. Separate from
/// [`crate::ui::GameSession`] so scrolling and mode changes do not mark gameplay changed.
#[derive(Resource, Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct StrategicMapSession {
    pub selection: StrategicSelection,
    pub view: StrategicView,
}

impl StrategicMapSession {
    pub(crate) fn from_origin(origin: TileId) -> Self {
        Self {
            selection: StrategicSelection::Civilian(None),
            view: StrategicView::Detailed { origin },
        }
    }

    pub(super) fn select(&mut self, game: &GameState, next: StrategicSelection) {
        if matches!(next, StrategicSelection::Civilian(_))
            && !matches!(self.selection, StrategicSelection::Civilian(_))
            && self.view.is_overview()
        {
            self.view.toggle_zoom(game);
        }
        self.selection = next;
    }

    /// Finish the current pass in civilian, army, navy order, then wrap.
    /// Later orders become eligible only when re-entering their list.
    pub(crate) fn cycle_selection(&mut self, game: &mut GameState, commands: &mut Commands) {
        let nation = game.turn().active_nation;
        if MajorNationId::from_nation(nation)
            .is_some_and(|major| game.nations().major(major).economy.diplomacy_eligible)
        {
            let from_civilians = matches!(self.selection, StrategicSelection::Civilian(_));
            if from_civilians {
                if self.try_select_next_civilian(game, commands) {
                    return;
                }
                game.reset_army_cycle(nation);
            }
            if (from_civilians || matches!(self.selection, StrategicSelection::Army(_)))
                && self.try_select_next_army(game)
            {
                return;
            }
            if self.selection != StrategicSelection::None
                && self.try_select_next_navy(game, self.selection.navy_zone())
            {
                return;
            }

            game.reset_civilian_cycle(nation);
            if self.try_select_next_civilian(game, commands) {
                return;
            }
            if !from_civilians {
                game.reset_army_cycle(nation);
                if self.try_select_next_army(game) {
                    return;
                }
            }
        }
        if !self.try_select_next_navy(game, None) {
            self.selection = match self.selection {
                StrategicSelection::Civilian(_) => StrategicSelection::Civilian(None),
                _ => StrategicSelection::None,
            };
        }
    }

    fn try_select_next_civilian(&mut self, game: &mut GameState, commands: &mut Commands) -> bool {
        let Some(id) = Self::idle_civilian_for_cycle(game, commands) else {
            return false;
        };
        self.select(game, StrategicSelection::Civilian(Some(id)));
        game.activate_civilian_selection(id);
        self.center_selection(game);
        true
    }

    pub(super) fn center_selection(&mut self, game: &GameState) {
        let tile = match self.selection {
            StrategicSelection::Civilian(unit) => unit
                .and_then(|id| game.civilian_unit(id))
                .and_then(|unit| unit.location().tile()),
            StrategicSelection::Army(province) => {
                province.and_then(|id| game.map().provinces[id].city_tile())
            }
            StrategicSelection::Navy { zone, .. } => {
                zone.and_then(|zone| navy_zone_center_tile(game, zone))
            }
            StrategicSelection::None => {
                game.representative_tile_for_nation(game.turn().active_nation)
            }
        };
        if let Some(tile) = tile {
            self.view.center_on(game, tile);
        }
    }

    pub(super) fn select_navy(
        &mut self,
        game: &GameState,
        zone: OceanZoneId,
        force: Option<TaskForceId>,
    ) {
        self.selection = StrategicSelection::Navy {
            zone: Some(zone),
            force,
        };
        self.center_selection(game);
    }

    pub(super) fn idle_civilian_for_cycle(
        game: &mut GameState,
        commands: &mut Commands,
    ) -> Option<CivilianUnitId> {
        let (id, _) = game.first_idle_civilian(game.turn().active_nation)?;
        if let Some(completion) = game.take_civilian_completion(id) {
            crate::ui::turn_messages::queue_completion(commands, completion);
        }
        Some(id)
    }

    pub(super) fn select_army(&mut self, game: &mut GameState, province: ProvinceId) {
        self.selection = StrategicSelection::Army(Some(province));
        game.apply_army_province_selection(Some(province));
        self.center_selection(game);
    }

    fn try_select_next_army(&mut self, game: &mut GameState) -> bool {
        let Some(province) =
            game.find_next_selectable_army_province(game.turn().active_nation, None)
        else {
            return false;
        };
        self.select_army(game, province);
        true
    }

    fn try_select_next_navy(
        &mut self,
        game: &mut GameState,
        from_zone: Option<OceanZoneId>,
    ) -> bool {
        let nation = game.turn().active_nation;
        let Some(zone) = game.next_navy_order_zone(nation, from_zone) else {
            return false;
        };
        let force = game.demand_task_force_for_zone(zone, nation);
        self.select_navy(game, zone, force);
        true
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
mod tests {
    use super::*;
    use crate::ui::session::GameSession;
    use crate::ui::test_support::{beginning_of_game_with, strategic_map_beginning_context};

    fn session() -> GameSession {
        GameSession::new(beginning_of_game_with(strategic_map_beginning_context()))
    }

    #[test]
    fn zoom_transfers_retail_dialog_centers_and_civilian_transition_only() {
        let session = session();
        let mut map = StrategicMapSession::from_origin(TileId::new(1));
        map.view.set_upper_left(&session.game, IVec2::new(10, 10));
        let StrategicView::Detailed { origin } = map.view else {
            panic!("loaded origin is detailed");
        };
        let detailed_center = detailed_center_tile(&session.game, origin);

        map.view.toggle_zoom(&session.game);
        let StrategicView::Overview(ocean) = map.view else {
            panic!("toggle zoom from detailed enters overview");
        };
        assert_eq!(
            ocean.center_tile(&session.game.map().geometry()),
            detailed_center
        );

        map.view.scroll(&session.game, MapEdges::RIGHT);
        let StrategicView::Overview(ocean) = map.view else {
            panic!("scroll keeps overview");
        };
        let ocean_center = ocean.center_tile(&session.game.map().geometry());
        map.view.toggle_zoom(&session.game);
        let StrategicView::Detailed { origin } = map.view else {
            panic!("toggle zoom from overview enters detailed");
        };
        let (ocean_row, ocean_column) = session.game.map().geometry().row_column(ocean_center);
        let (detailed_row, detailed_column) = session
            .game
            .map()
            .geometry()
            .row_column(detailed_center_tile(&session.game, origin));
        assert_eq!(detailed_column, ocean_column);
        assert_eq!(detailed_row, ocean_row + 1);

        map.select(&session.game, StrategicSelection::Army(None));
        map.view.toggle_zoom(&session.game);
        map.select(&session.game, StrategicSelection::Civilian(None));
        assert!(
            !map.view.is_overview(),
            "switching into civilian from overview forces detailed"
        );
        map.view.toggle_zoom(&session.game);
        map.select(&session.game, StrategicSelection::Civilian(None));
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
    fn activate_navy_selection_sets_mode_zone_force_and_centers() {
        let session = session();
        let mut map = StrategicMapSession::from_origin(TileId::new(1));
        map.view.set_upper_left(&session.game, IVec2::new(10, 10));
        let StrategicView::Detailed {
            origin: origin_before,
        } = map.view
        else {
            panic!("loaded origin is detailed");
        };
        let zone = OceanZoneId::new(0);
        let force = TaskForceId::new(1);

        map.select_navy(&session.game, zone, Some(force));

        assert_eq!(
            map.selection,
            StrategicSelection::Navy {
                zone: Some(zone),
                force: Some(force),
            }
        );
        let center = navy_zone_center_tile(&session.game, zone).expect("zone 0 has a center tile");
        let StrategicView::Detailed { origin } = map.view else {
            panic!("navy center stays on the detailed map");
        };
        assert_eq!(
            origin,
            session.game.map().viewport_origin_centered_on(center)
        );
        assert_ne!(origin, origin_before);
    }

    #[test]
    fn cycling_back_to_civilians_reactivates_only_deferred_orders() {
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let [sleep, done, later, idle] = [1, 2, 3, 4].map(CivilianUnitId::from_serialized);
        parts.civilian_units.clear();
        for id in [sleep, done, later, idle] {
            parts.civilian_units.insert(
                id,
                CivilianUnitState::new(
                    nation,
                    CivilianUnitKind::Miner,
                    CivilianLocation::OnMap(TileId::new(3487)),
                    CivilianWorkOrder::Idle,
                    nation,
                    0,
                    false,
                )
                .unwrap(),
            );
        }
        let mut game = GameState::from_parts(parts);
        assert!(game.set_civilian_idle_order(sleep, CivilianIdleOrderMode::Sleep));
        assert!(game.set_civilian_idle_order(done, CivilianIdleOrderMode::Done));
        assert!(game.set_civilian_idle_order(later, CivilianIdleOrderMode::Later));

        let mut world = World::new();
        let mut map = StrategicMapSession::default();
        map.cycle_selection(&mut game, &mut world.commands());
        assert_eq!(map.selection.civilian(), Some(idle));
        assert_eq!(
            game.civilian_unit(later).unwrap().order(),
            &CivilianWorkOrder::Later
        );

        // Zone zero is the final zone in the reverse naval cycle.
        map.select_navy(&game, OceanZoneId::new(0), None);
        map.cycle_selection(&mut game, &mut world.commands());
        assert_eq!(map.selection.civilian(), Some(later));
        assert_eq!(
            game.civilian_unit(later).unwrap().order(),
            &CivilianWorkOrder::Idle
        );
        assert_eq!(
            game.civilian_unit(sleep).unwrap().order(),
            &CivilianWorkOrder::Sleep
        );
        assert_eq!(
            game.civilian_unit(done).unwrap().order(),
            &CivilianWorkOrder::Done
        );
    }

    #[test]
    fn selection_cannot_carry_a_foreign_payload() {
        let session = session();
        let mut map = StrategicMapSession::from_origin(TileId::new(1));
        map.select(
            &session.game,
            StrategicSelection::Civilian(Some(CivilianUnitId::from_serialized(1))),
        );
        map.select(
            &session.game,
            StrategicSelection::Army(Some(ProvinceId::new(1))),
        );
        assert_eq!(map.selection.civilian(), None);
        assert_eq!(map.selection.army(), Some(ProvinceId::new(1)));
        assert_eq!(map.selection.navy_zone(), None);
    }
}
