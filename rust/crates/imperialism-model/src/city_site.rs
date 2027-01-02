use crate::{MajorNationId, TileId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapitalSite {
    pub tile: TileId,
    pub nation: MajorNationId,
}

impl CapitalSite {
    pub const fn tile(self) -> TileId {
        self.tile
    }

    pub const fn nation(self) -> MajorNationId {
        self.nation
    }
}

#[cfg(test)]
mod tests {

    use crate::*;

    #[test]
    fn river_walk_tries_both_ends_and_rejects_a_cross_nation_chain() {
        let mut world = MapMgr::new(
            MapTopology::Bounded,
            vec![crate::TileState::default(); crate::STRATEGIC_TILE_COUNT],
        );
        let geometry = world.geometry();
        let start = geometry.tile(10, 10).unwrap();
        let south_east = geometry.neighbor(start, HexDirection::SouthEast).unwrap();
        let water = geometry.neighbor(south_east, HexDirection::East).unwrap();
        let owner = TileOwnerTag::new(6);
        world[start].owner_nation = Some(owner);
        world[start].rendering.river_sprite = crate::RiverSprite::canonical_for_connection(1);
        world[south_east].owner_nation = Some(owner);
        world[south_east].rendering.river_sprite = crate::RiverSprite::canonical_for_connection(6);
        world[water].terrain = TerrainKind::Water;

        assert!(world.river_reaches_sea_without_crossing_nation(start));

        world[south_east].owner_nation = Some(TileOwnerTag::new(5));
        assert!(!world.river_reaches_sea_without_crossing_nation(start));
        assert_eq!(
            world.trace_terrain_flow_to_nearest_sea_tile(start),
            Some(water)
        );
    }
}
