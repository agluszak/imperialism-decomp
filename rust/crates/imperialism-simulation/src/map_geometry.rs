use imperialism_model::{HexDirection, MapGeometry, MapTopology, STRATEGIC_MAP_HEIGHT, TileId};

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
