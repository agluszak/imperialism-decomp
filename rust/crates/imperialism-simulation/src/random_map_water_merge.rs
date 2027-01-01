//! Water-region borders, merges and routes for `TMapMaker::NumberProvincesAndBuildBorders`.
//! Generated maps supply flooded region IDs. Fixed maps renumber their water tags first.
//!
//! Ports:
//! - `BuildCityRegionBorderOverlaySegments` (0x0052c1a0)
//! - `BuildOverlaySpanRecordsFromQuadBorderLinks` (0x0052cae0)
//! - `MergeSmallCityRegionsAndCompactIds` (0x0052d750)

use imperialism_model::{
    HexDirection, MapGeometry, MapMgr, OceanRoute, OceanZoneId, STRATEGIC_MAP_WIDTH, TerrainKind,
    TileId, TileOwnerTag,
};

const OVERLAY_WIDTH: i32 = 2 * STRATEGIC_MAP_WIDTH as i32;

const MERGE_SIZE_THRESHOLD: i32 = 32;

const TINY_REGION_FALLBACK: i32 = 7;

#[derive(Clone, Copy, Default)]
struct Region {
    size: i32,
    absorbed_neighbor: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WaterBorder {
    regions: [i32; 2],
    pub route: OceanRoute,
}

impl WaterBorder {
    pub fn zones(&self) -> [OceanZoneId; 2] {
        self.regions.map(|id| OceanZoneId::new(id as u16))
    }
}

#[derive(Clone, Copy)]
struct BorderPoint {
    regions: [i32; 2],
    row: i32,
    column: i32,
    direction: HexDirection,
}

impl BorderPoint {
    fn distance(self, other: Self) -> i32 {
        let mut dx = (self.column - other.column).rem_euclid(OVERLAY_WIDTH);
        // Retail reflects the wrapped delta at 215, making this asymmetric.
        if dx > OVERLAY_WIDTH / 2 {
            dx = OVERLAY_WIDTH - 1 - dx;
        }
        // sqrt(dx² * dy²) is an exact integer for all overlay coordinates.
        dx * (self.row - other.row).abs()
    }

    fn connect(self, other: Self) -> WaterBorder {
        let (start, end) = if (self.row, self.column) <= (other.row, other.column) {
            (self, other)
        } else {
            (other, self)
        };
        WaterBorder {
            regions: self.regions,
            route: OceanRoute {
                start_column: start.column,
                start_row: start.row,
                end_column: end.column,
                end_row: end.row,
            },
        }
    }
}

/// `TMapMaker::NumberProvincesAndBuildBorders(1)` (0x529f60). Fixed maps can
/// omit intermediate owner tags. Scenario scripts address the final zone ordinals.
pub(crate) fn rebuild_scenario_water_regions(world: &mut MapMgr) -> Vec<WaterBorder> {
    let mut remap = [None; 256];
    let mut next = 0;
    let mut regions = Vec::with_capacity(world.tiles.len());
    for tile in world.tiles.iter() {
        let region = match tile.owner_nation {
            Some(owner) if tile.terrain == TerrainKind::Water && !owner.is_claimed_nation() => {
                *remap[usize::from(owner.get())].get_or_insert_with(|| {
                    let id = next;
                    next += 1;
                    id
                })
            }
            _ => -1,
        };
        regions.push(region);
    }
    let result = merge_regions(&mut regions, world.geometry());
    for (tile, region) in world.tiles.iter_mut().zip(regions) {
        if region >= 0 {
            tile.owner_nation = Some(TileOwnerTag::from_ocean_zone(OceanZoneId::new(
                region as u16,
            )));
        }
    }
    result
}

/// `TMapMaker::MergeSmallCityRegionsAndCompactIds`. Rewrite water labels in
/// place, leaving land (-1) untouched. The region moved down from the last
/// slot was already processed in the descending sweep.
pub(crate) fn merge_regions(regions: &mut [i32], geometry: MapGeometry) -> Vec<WaterBorder> {
    let mut count = regions.iter().copied().max().unwrap_or(-1) + 1;
    if count <= 0 {
        return Vec::new();
    }
    let mut borders = pair_border_points(border_points(regions, geometry));
    let mut groups = vec![Region::default(); count as usize];
    for &id in regions.iter() {
        if id >= 0 {
            groups[id as usize].size += 1;
        }
    }

    for id in (0..count).rev() {
        let size = groups[id as usize].size;
        if size >= MERGE_SIZE_THRESHOLD {
            continue;
        }
        if size > 0 {
            let target = merge_target(id, &groups, &mut borders).or_else(|| {
                if size >= TINY_REGION_FALLBACK {
                    return None;
                }
                // Tiny regions without a span take the first adjacent water region.
                TileId::all()
                    .filter(|tile| regions[usize::from(tile.get())] == id)
                    .flat_map(|tile| geometry.neighbors(tile))
                    .flatten()
                    .map(|tile| regions[usize::from(tile.get())])
                    .find(|&other| other >= 0 && other != id)
            });
            let Some(target) = target else { continue };
            groups[target as usize].size += size;
            groups[target as usize].absorbed_neighbor = true;
            groups[id as usize].size = 0;
            renumber(regions, &mut borders, id, target);
        }
        count -= 1;
        groups[id as usize] = groups[count as usize];
        renumber(regions, &mut borders, count, id);
    }

    // Self-links and zero-length spans participate in scoring until all
    // merges finish. Surviving routes and zone links keep encounter order.
    debug_assert_eq!(count, regions.iter().copied().max().unwrap_or(-1) + 1);
    borders.retain(|border| {
        let route = border.route;
        border.regions[0] != border.regions[1]
            && (route.start_column, route.start_row) != (route.end_column, route.end_row)
    });
    borders
}

fn renumber(regions: &mut [i32], borders: &mut [WaterBorder], from: i32, to: i32) {
    if from == to {
        return;
    }
    let endpoints = borders.iter_mut().flat_map(|border| &mut border.regions);
    for id in regions.iter_mut().chain(endpoints) {
        if *id == from {
            *id = to;
        }
    }
}

/// Select the first highest-scoring span and consume only that span.
fn merge_target(id: i32, groups: &[Region], borders: &mut Vec<WaterBorder>) -> Option<i32> {
    let mut best = None;
    let mut best_score = -1;
    for (index, border) in borders.iter().enumerate() {
        let [a, b] = border.regions;
        let other = if a == id {
            b
        } else if b == id {
            a
        } else {
            continue;
        };
        let neighbor = groups[other as usize];
        let route = border.route;
        let width = (route.end_column - route.start_column).abs();
        let height = route.end_row - route.start_row;
        let mut score = width * height * neighbor.size;
        if groups[id as usize].size + neighbor.size >= MERGE_SIZE_THRESHOLD {
            score += 10_000;
        }
        if !neighbor.absorbed_neighbor {
            score += 5_000;
        }
        if score > best_score {
            best_score = score;
            best = Some((index, other));
        }
    }
    let (index, target) = best?;
    borders.remove(index);
    Some(target)
}

/// `TMapMaker::BuildCityRegionBorderOverlaySegments`. Sweep upper vertices
/// first, then lower vertices. At each vertex three distinct labels mark a
/// junction. Land and off-map edges both terminate a water border.
fn border_points(regions: &[i32], geometry: MapGeometry) -> Vec<BorderPoint> {
    use HexDirection::*;
    let mut points = Vec::new();
    for (offset, across, diagonal, [ab, ac, bc]) in [
        (0, West, NorthWest, [SouthEast, NorthEast, West]),
        (1, East, SouthEast, [NorthWest, SouthWest, East]),
    ] {
        for tile in TileId::all() {
            let neighbor = |direction| {
                geometry
                    .neighbor(tile, direction)
                    .map_or(-1, |other| regions[usize::from(other.get())])
            };
            let a = regions[usize::from(tile.get())];
            let b = neighbor(across);
            let c = neighbor(diagonal);
            if a == b || a == c || b == c {
                continue;
            }

            let (row, column) = geometry.row_column(tile);
            let x = i32::from(column) * 2 + i32::from(row & 1);
            for (left, right, direction) in [(a, b, ab), (a, c, ac), (b, c, bc)] {
                if left >= 0 && right >= 0 {
                    points.push(BorderPoint {
                        regions: [left.min(right), left.max(right)],
                        row: i32::from(row) + offset,
                        column: (x + 2 * offset) % OVERLAY_WIDTH,
                        direction,
                    });
                }
            }
        }
    }
    points
}

/// `TMapMaker::BuildOverlaySpanRecordsFromQuadBorderLinks`. Pair each
/// endpoint with a later endpoint on the same border, preferring directions
/// two to four steps clockwise. Ties keep the earlier point.
fn pair_border_points(mut points: Vec<BorderPoint>) -> Vec<WaterBorder> {
    let mut borders = Vec::new();
    let mut next = 0;
    while let Some(&origin) = points.get(next) {
        next += 1;
        let mut primary: Option<usize> = None;
        let mut fallback: Option<usize> = None;
        for (index, &candidate) in points.iter().enumerate().skip(next) {
            if origin.regions != candidate.regions {
                continue;
            }
            let delta = (candidate.direction.retail() + 6 - origin.direction.retail()) % 6;
            // Only a new primary candidate is measured from the origin.
            // Retail measures the incumbent and fallback in reverse.
            let (best, distance) = if (2..=4).contains(&delta) {
                (&mut primary, origin.distance(candidate))
            } else if primary.is_none() {
                (&mut fallback, candidate.distance(origin))
            } else {
                continue;
            };
            if best.is_none_or(|old| distance < points[old].distance(origin)) {
                *best = Some(index);
            }
        }
        if let Some(index) = primary.or(fallback) {
            borders.push(origin.connect(points.remove(index)));
        }
    }
    borders
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_border_candidates_are_measured_in_the_opposite_direction_to_the_incumbent() {
        let point = |column, row, direction| BorderPoint {
            regions: [0, 1],
            column,
            row,
            direction,
        };
        // The incumbent's reverse distance is 1. The second candidate's
        // forward distance is 0 even though it lies a row farther away.
        let borders = pair_border_points(vec![
            point(2, 2, HexDirection::NorthEast),
            point(3, 3, HexDirection::SouthEast),
            point(3, 4, HexDirection::SouthWest),
        ]);
        assert_eq!(borders.len(), 1);
        assert_eq!(borders[0].route.end_row, 4);
    }

    #[test]
    fn scenario_water_tags_are_numbered_in_tile_order_before_building_routes() {
        let mut world = MapMgr::new(
            imperialism_model::MapTopology::Wrapping,
            vec![imperialism_model::TileState::default(); imperialism_model::STRATEGIC_TILE_COUNT],
        );
        for tile in world.tiles.iter_mut() {
            tile.terrain = TerrainKind::Plains;
            tile.owner_nation = Some(TileOwnerTag::new(1));
        }
        let width = usize::from(STRATEGIC_MAP_WIDTH);
        for row in 10..20 {
            for col in 10..30 {
                let tile = &mut world.tiles[row * width + col];
                tile.terrain = TerrainKind::Water;
                tile.owner_nation = Some(TileOwnerTag::new(if col < 20 { 78 } else { 45 }));
            }
        }
        let borders = rebuild_scenario_water_regions(&mut world);
        let zone_owners: std::collections::BTreeSet<_> = world
            .tiles
            .iter()
            .filter(|tile| tile.terrain == TerrainKind::Water)
            .map(|tile| tile.owner_nation.unwrap().get())
            .collect();
        assert_eq!(zone_owners, [23, 24].into());
        assert_eq!(
            world.tiles[10 * width + 10].owner_nation,
            Some(TileOwnerTag::new(23))
        );
        assert_eq!(
            world.tiles[19 * width + 20].owner_nation,
            Some(TileOwnerTag::new(24))
        );
        assert_eq!(world.tiles[0].owner_nation, Some(TileOwnerTag::new(1)));
        assert!(!borders.is_empty());
        assert!(
            borders
                .iter()
                .all(|border| border.zones() == [OceanZoneId::new(0), OceanZoneId::new(1)])
        );
    }

    #[test]
    fn merges_tiny_isolated_water_region_into_neighbor() {
        let mut regions = vec![-1; imperialism_model::STRATEGIC_TILE_COUNT];
        let row = 10 * usize::from(STRATEGIC_MAP_WIDTH);
        regions[row + 10..row + 40].fill(0);
        regions[row + 40..row + 43].fill(1);
        let after = merge_regions(
            &mut regions,
            MapGeometry::new(imperialism_model::MapTopology::Wrapping),
        );
        assert!(after.is_empty());
        assert_eq!(regions.iter().copied().max(), Some(0));
        assert_eq!(&regions[row + 10..row + 43], &[0; 33]);
        assert_eq!(regions[row + 9], -1);
        assert_eq!(regions[row + 43], -1);
    }
}
