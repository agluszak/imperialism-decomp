use crate::TileId;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

pub const STRATEGIC_MAP_WIDTH: u16 = 108;
pub const STRATEGIC_MAP_HEIGHT: u16 = 60;
pub const STRATEGIC_TILE_COUNT: usize =
    STRATEGIC_MAP_WIDTH as usize * STRATEGIC_MAP_HEIGHT as usize;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MapTopology {
    Wrapping,
    Bounded,
}

impl MapTopology {
    pub const fn wraps_horizontally(self) -> bool {
        matches!(self, Self::Wrapping)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Enum, Eq, Hash, PartialEq, Serialize)]
#[repr(u8)]
pub enum HexDirection {
    NorthEast = 0,
    East = 1,
    SouthEast = 2,
    SouthWest = 3,
    West = 4,
    NorthWest = 5,
}

pub type HexDirectionTable<T> = EnumMap<HexDirection, T>;

impl HexDirection {
    pub const ALL: [Self; 6] = [
        Self::NorthEast,
        Self::East,
        Self::SouthEast,
        Self::SouthWest,
        Self::West,
        Self::NorthWest,
    ];

    fn offset(self, row: i32) -> (i32, i32) {
        let odd = row & 1;
        match self {
            Self::NorthEast => (-1, odd),
            Self::East => (0, 1),
            Self::SouthEast => (1, odd),
            Self::SouthWest => (1, odd - 1),
            Self::West => (0, -1),
            Self::NorthWest => (-1, odd - 1),
        }
    }

    pub(crate) const fn opposite(self) -> Self {
        Self::ALL[(self as usize + 3) % 6]
    }

    pub(crate) const fn next_clockwise(self) -> Self {
        Self::ALL[(self as usize + 1) % 6]
    }

    pub(crate) const fn previous_clockwise(self) -> Self {
        Self::ALL[(self as usize + 5) % 6]
    }

    pub(crate) const fn retail(self) -> u8 {
        self as u8
    }

    pub const fn bit(self) -> u8 {
        1 << self.retail()
    }

    pub(crate) fn from_retail(value: i32) -> Option<Self> {
        Self::ALL.get(usize::try_from(value).ok()?).copied()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapGeometry {
    topology: MapTopology,
}

impl MapGeometry {
    pub const fn new(topology: MapTopology) -> Self {
        Self { topology }
    }

    pub const fn wraps_horizontally(self) -> bool {
        self.topology.wraps_horizontally()
    }

    pub fn tile(self, row: u16, column: u16) -> Option<TileId> {
        if row >= STRATEGIC_MAP_HEIGHT || column >= STRATEGIC_MAP_WIDTH {
            return None;
        }
        Some(TileId::from_index_unchecked(
            row * STRATEGIC_MAP_WIDTH + column,
        ))
    }

    pub const fn row_column(self, tile: TileId) -> (u16, u16) {
        let index = tile.get();
        (index / STRATEGIC_MAP_WIDTH, index % STRATEGIC_MAP_WIDTH)
    }

    pub fn neighbor(self, tile: TileId, direction: HexDirection) -> Option<TileId> {
        let (row, column) = self.row_column(tile);
        self.tile_at(self.step((i32::from(row), i32::from(column)), direction))
    }

    pub(crate) fn tile_at(self, (row, column): (i32, i32)) -> Option<TileId> {
        self.tile(row.try_into().ok()?, column.try_into().ok()?)
    }

    /// Keep off-map positions so a spiral can leave the map and step back on.
    pub(crate) fn step(self, (row, column): (i32, i32), direction: HexDirection) -> (i32, i32) {
        let (dr, dc) = direction.offset(row);
        let mut column = column + dc;
        if self.wraps_horizontally() {
            column = column.rem_euclid(i32::from(STRATEGIC_MAP_WIDTH));
        }
        (row + dr, column)
    }

    pub(crate) fn direction_to(self, source: TileId, destination: TileId) -> Option<HexDirection> {
        HexDirection::ALL
            .into_iter()
            .find(|&direction| self.neighbor(source, direction) == Some(destination))
    }

    pub fn neighbors(self, tile: TileId) -> [Option<TileId>; 6] {
        HexDirection::ALL.map(|direction| self.neighbor(tile, direction))
    }
}

/// Tactical movement uses a bounded grid and marks off-board neighbors with -1.
pub(crate) fn battle_neighbors(tile: i32, width: i32, tile_count: usize) -> [i32; 6] {
    let (row, column) = (tile / width, tile % width);
    HexDirection::ALL.map(|direction| {
        let (dr, dc) = direction.offset(row);
        let next = tile + dr * width + dc;
        if (0..width).contains(&(column + dc)) && (0..tile_count as i32).contains(&next) {
            next
        } else {
            -1
        }
    })
}

/// Port and civilian scans wrap horizontally and clamp at the poles,
/// regardless of the session topology.
pub(crate) fn civilian_sea_scan_neighbor(tile: TileId, direction: HexDirection) -> TileId {
    let geometry = MapGeometry::new(MapTopology::Wrapping);
    let (row, column) = geometry.row_column(tile);
    let (row, column) = geometry.step((i32::from(row), i32::from(column)), direction);
    let row = row.clamp(0, i32::from(STRATEGIC_MAP_HEIGHT) - 1);
    geometry
        .tile_at((row, column))
        .expect("retail sea scan produced a valid tile")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_the_retail_odd_row_neighbor_layout() {
        let geometry = MapGeometry::new(MapTopology::Wrapping);
        let even = geometry.tile(2, 10).unwrap();
        let odd = geometry.tile(3, 10).unwrap();
        assert_eq!(
            geometry.neighbor(even, HexDirection::NorthEast),
            geometry.tile(1, 10)
        );
        assert_eq!(
            geometry.neighbor(even, HexDirection::NorthWest),
            geometry.tile(1, 9)
        );
        assert_eq!(
            geometry.neighbor(odd, HexDirection::NorthEast),
            geometry.tile(2, 11)
        );
        assert_eq!(
            geometry.neighbor(odd, HexDirection::NorthWest),
            geometry.tile(2, 10)
        );
    }

    #[test]
    fn applies_the_retail_horizontal_and_vertical_edge_rules() {
        let wrapping = MapGeometry::new(MapTopology::Wrapping);
        let bounded = MapGeometry::new(MapTopology::Bounded);
        let left = wrapping.tile(2, 0).unwrap();
        assert_eq!(
            wrapping.neighbor(left, HexDirection::West),
            wrapping.tile(2, 107)
        );
        assert_eq!(bounded.neighbor(left, HexDirection::West), None);
        assert_eq!(
            wrapping.neighbor(left, HexDirection::NorthWest),
            wrapping.tile(1, 107)
        );
        let top = wrapping.tile(0, 20).unwrap();
        assert_eq!(wrapping.neighbor(top, HexDirection::NorthEast), None);
    }

    #[test]
    fn civilian_scan_wraps_diagonally_before_clamping_the_row() {
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let top_left = geometry.tile(0, 0).unwrap();
        let bottom_right = geometry.tile(59, 107).unwrap();
        assert_eq!(
            civilian_sea_scan_neighbor(top_left, HexDirection::NorthWest),
            geometry.tile(0, 107).unwrap()
        );
        assert_eq!(
            civilian_sea_scan_neighbor(bottom_right, HexDirection::SouthEast),
            geometry.tile(59, 0).unwrap()
        );
    }
}
