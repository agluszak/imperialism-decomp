use crate::civilian_phase::civilian_sea_scan_neighbor;
use crate::*;
use serde::{Deserialize, Serialize};

const ACTION_STATE_ANCHOR: i16 = 3;
const ACTION_STATE_DOCKED_FLEET: i16 = 14;
pub(crate) const PORT_ZONE_MARKER: Option<TileAction> = TileAction::try_from_retail(-14);

/// Retail's authoritative `TOcean` state.
///
/// The position of each entry in `zones` is its `TZone::contextOrdinal14`.
/// Routes retain their serialized order because it is also their drawing order.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ocean {
    pub zones: Vec<ZoneKind>,
    pub routes: Vec<OceanRoute>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ZoneKind {
    Zone(Zone),
    PortZone(PortZone),
}

impl ZoneKind {
    pub fn zone(&self) -> &Zone {
        match self {
            Self::Zone(zone) => zone,
            Self::PortZone(port) => &port.zone,
        }
    }

    pub(crate) fn zone_mut(&mut self) -> &mut Zone {
        match self {
            Self::Zone(zone) => zone,
            Self::PortZone(port) => &mut port.zone,
        }
    }
}

/// The saved semantic state shared by `TZone` and `TPortZone`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Zone {
    pub display_name: String,
    pub status_code: Option<i16>,
    pub target_tile: Option<TileId>,
    pub seed_owner: Option<TileOwnerTag>,
    pub active_tile: Option<TileId>,
    pub primary_neighbors: Vec<OceanZoneId>,
    pub secondary_neighbors: Vec<ProvinceId>,
}

impl Zone {
    pub(crate) fn add_primary_neighbor(&mut self, neighbor: OceanZoneId) {
        if !self.primary_neighbors.contains(&neighbor) {
            self.primary_neighbors.push(neighbor);
        }
    }

    pub(crate) fn add_secondary_neighbor(&mut self, province: ProvinceId) {
        if !self.secondary_neighbors.contains(&province) {
            self.secondary_neighbors.push(province);
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PortZone {
    pub zone: Zone,
    pub port_tile: TileId,
}

impl PortZone {
    pub(crate) fn contains_tile(&self, tile: TileId) -> bool {
        self.port_tile == tile
            || self.zone.target_tile == Some(tile)
            || self.zone.active_tile == Some(tile)
    }
}

/// One route-line record in doubled-column strategic-map coordinates.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OceanRoute {
    pub start_column: i32,
    pub start_row: i32,
    pub end_column: i32,
    pub end_row: i32,
}

fn has_port_action(tile: &TileState) -> bool {
    tile.action.is_some_and(|action| {
        matches!(
            action.retail(),
            ACTION_STATE_ANCHOR | ACTION_STATE_DOCKED_FLEET
        )
    })
}

impl Ocean {
    /// Retail `TOcean::FindMapActionContextContainingNodeByIndex`.
    pub fn context_containing_province(&self, province: ProvinceId) -> Option<OceanZoneId> {
        self.zones.iter().enumerate().find_map(|(ordinal, zone)| {
            zone.zone()
                .secondary_neighbors
                .contains(&province)
                .then_some(OceanZoneId::new(
                    u16::try_from(ordinal).expect("ocean zone ordinal fits a zone id"),
                ))
        })
    }

    pub(crate) fn port_zones(&self) -> impl DoubleEndedIterator<Item = (OceanZoneId, &PortZone)> {
        self.zones.iter().enumerate().filter_map(|(index, kind)| {
            let ZoneKind::PortZone(port) = kind else {
                return None;
            };
            Some((OceanZoneId::new(index as u16), port))
        })
    }

    /// Newest-first `TOcean::FindFirstPortZoneContextByNation`.
    pub(crate) fn first_port_for_nation(
        &self,
        map: &MapMgr,
        nation: NationId,
    ) -> Option<OceanZoneId> {
        self.port_zones().rev().find_map(|(id, port)| {
            (map[port.port_tile].former_owner_nation == Some(TileOwnerTag::from_nation(nation)))
                .then_some(id)
        })
    }

    /// `TOcean::FindPortZoneBySelectedTile` visits the newest port first.
    pub(crate) fn port_zone_for_tile(&self, tile: TileId) -> Option<OceanZoneId> {
        self.port_zones()
            .rev()
            .find_map(|(id, port)| port.contains_tile(tile).then_some(id))
    }

    /// A marker takes precedence over the underlying water even when the port is missing.
    pub(crate) fn linked_zone_for_tile(&self, map: &MapMgr, tile: TileId) -> Option<OceanZoneId> {
        if has_port_action(&map[tile]) {
            self.port_zone_for_tile(tile)
        } else {
            map[tile].owner_nation?.ocean_zone()
        }
    }

    /// Saves omit links. Discover them in tile and hex direction order, preserving
    /// the first encounter of each neighbor for routing and mission selection.
    /// Returns None when a port has no target or its target is not in a base zone.
    pub fn from_unlinked_zones(
        zones: Vec<ZoneKind>,
        routes: Vec<OceanRoute>,
        map: &MapMgr,
    ) -> Option<Self> {
        let mut ocean = Self { zones, routes };
        let geometry = map.geometry();
        for tile in TileId::all() {
            if has_port_action(&map[tile]) {
                if let Some(port) = ocean.port_zone_for_tile(tile) {
                    ocean.link_port_to_base(map, port)?;
                }
                continue;
            }

            let Some(source) = ocean.base_zone(&map[tile]) else {
                continue;
            };
            let index = usize::from(source.get());
            for neighbor in geometry.neighbors(tile).into_iter().flatten() {
                let tile = &map[neighbor];
                if let Some(province) = tile.province {
                    ocean.zones[index]
                        .zone_mut()
                        .add_secondary_neighbor(province);
                } else if !has_port_action(tile)
                    && let Some(candidate) = ocean.base_zone(tile)
                    && candidate != source
                {
                    ocean.zones[index]
                        .zone_mut()
                        .add_primary_neighbor(candidate);
                }
            }
        }
        Some(ocean)
    }

    fn base_zone(&self, tile: &TileState) -> Option<OceanZoneId> {
        let id = tile.owner_nation?.ocean_zone()?;
        matches!(
            self.zones.get(usize::from(id.get())),
            Some(ZoneKind::Zone(_))
        )
        .then_some(id)
    }

    fn link_port_to_base(&mut self, map: &MapMgr, port: OceanZoneId) -> Option<()> {
        let index = usize::from(port.get());
        let zone = self.zones[index].zone();
        if !zone.primary_neighbors.is_empty() {
            return Some(());
        }
        let target = zone.target_tile?;
        let base = self.base_zone(&map[target])?;
        self.zones[index].zone_mut().add_primary_neighbor(base);
        self.zones[usize::from(base.get())]
            .zone_mut()
            .add_primary_neighbor(port);
        Some(())
    }

    /// Setup and live construction allocate the same stable ordinal. Look up
    /// the previous context before marking the sea tile as an anchor.
    pub(crate) fn add_port(
        &mut self,
        map: &mut MapMgr,
        port_tile: TileId,
        sea_tile: TileId,
        zone_status_rng: &mut RetailLcg,
    ) -> OceanZoneId {
        const PORT_ZONE_HEADLINES: [&str; 4] =
            ["Port of [1]", "Port of [1]", "Port [1]", "Port [1]"];

        let id = OceanZoneId::new(self.zones.len() as u16);
        let linked = self.linked_zone_for_tile(map, sea_tile);
        if let Some(neighbor) = linked.and_then(|id| self.zones.get_mut(usize::from(id.get()))) {
            neighbor.zone_mut().add_primary_neighbor(id);
        }

        map[sea_tile].action = TileAction::try_from_retail(ACTION_STATE_ANCHOR);
        let active_tile = find_nearest_active_port_zone_tile(map, sea_tile, linked);
        let variant = (zone_status_rng.next_sample_15() & 3) as usize;
        let province_name = map[port_tile]
            .province
            .map(|province| map.provinces[province].name.as_str())
            .unwrap_or_default();
        self.zones.push(ZoneKind::PortZone(PortZone {
            zone: Zone {
                display_name: PORT_ZONE_HEADLINES[variant].replace("[1]", province_name),
                status_code: Some(20 + variant as i16),
                target_tile: Some(sea_tile),
                seed_owner: map[port_tile].owner_nation,
                active_tile,
                primary_neighbors: linked.into_iter().collect(),
                secondary_neighbors: Vec::new(),
            },
            port_tile,
        }));
        id
    }
}

impl GameState {
    pub(crate) fn first_port_zone_for_nation(&self, nation: NationId) -> Option<OceanZoneId> {
        self.ocean.first_port_for_nation(&self.map, nation)
    }

    /// `TOcean::EnsurePortZoneForTile` (0x005635e0).
    pub(crate) fn ensure_port_zone_for_tile(&mut self, tile: TileId) {
        if !self.map[tile].flags.has_base_transport()
            || self.ocean.port_zone_for_tile(tile).is_some()
        {
            return;
        }
        let Some(seed_owner) = self.map[tile].owner_nation else {
            return;
        };
        if let Some(nation) = seed_owner.nation() {
            let home = self.nations.home_tile(nation);
            if let Some(representative) = self
                .map
                .representative_tile_index_for_nation(nation, home, false)
            {
                self.map[representative].action = PORT_ZONE_MARKER;
            }
        }

        let Some(sea) = select_port_sea_tile(&self.map, tile, |candidate| {
            HexDirection::ALL
                .map(|direction| Some(civilian_sea_scan_neighbor(candidate, direction)))
        }) else {
            return;
        };
        let ordinal = self
            .ocean
            .add_port(&mut self.map, tile, sea, &mut self.rng.zone_status);
        for nation in self.nations.majors.values_mut() {
            if let Some(auto) = nation.auto.as_mut()
                && auto.zone_targets.len() == usize::from(ordinal.get())
            {
                auto.zone_targets.push(AiTargetState::Unmarked);
            }
        }
    }
}

/// Setup checks ordinary map neighbors. In play the civilian sea scan has
/// different wrapping and vertical edge rules for the adjacent ownership test.
pub(crate) fn select_port_sea_tile(
    world: &MapMgr,
    tile: TileId,
    neighbors: impl Fn(TileId) -> [Option<TileId>; 6],
) -> Option<TileId> {
    let owner = world[tile].owner_nation?;
    let geometry = world.geometry();
    let tile_index = usize::from(tile.get());
    for offset in 0..6 {
        let direction = HexDirection::ALL[(tile_index + offset) % 6];
        let Some(candidate) = geometry.neighbor(tile, direction) else {
            continue;
        };
        if world[candidate].terrain != TerrainKind::Water {
            continue;
        }
        let shared = neighbors(candidate).into_iter().flatten().any(|neighbor| {
            world[neighbor]
                .owner_nation
                .is_some_and(|other| other.is_claimed_nation() && other != owner)
        });
        if !shared {
            return Some(candidate);
        }
    }
    crate::city_site::trace_terrain_flow_to_nearest_sea_tile(world, tile)
}

fn find_nearest_active_port_zone_tile(
    world: &MapMgr,
    origin: TileId,
    expected: Option<OceanZoneId>,
) -> Option<TileId> {
    let geometry = world.geometry();
    let (row, column) = geometry.row_column(origin);
    let mut row = i32::from(row);
    let mut column = i32::from(column);
    // Each hex ring starts one tile farther west. Keep walking through
    // out-of-bounds coordinates so the same ring can re-enter a bounded map.
    for radius in 1..10 {
        step_port_zone_row_column(&mut row, &mut column, HexDirection::West, world.topology);
        for direction in HexDirection::ALL {
            for _ in 0..radius {
                step_port_zone_row_column(&mut row, &mut column, direction, world.topology);
                let (Ok(row), Ok(column)) = (u16::try_from(row), u16::try_from(column)) else {
                    continue;
                };
                let Some(candidate) = geometry.tile(row, column) else {
                    continue;
                };
                let tile = &world[candidate];
                if tile.action.is_none()
                    && tile.owner_nation.and_then(TileOwnerTag::ocean_zone) == expected
                {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn step_port_zone_row_column(
    row: &mut i32,
    column: &mut i32,
    direction: HexDirection,
    topology: MapTopology,
) {
    let odd_row = *row & 1 != 0;
    if direction == HexDirection::West
        || (matches!(direction, HexDirection::SouthWest | HexDirection::NorthWest) && !odd_row)
    {
        *column -= 1;
    } else if direction == HexDirection::East
        || (matches!(direction, HexDirection::NorthEast | HexDirection::SouthEast) && odd_row)
    {
        *column += 1;
    }
    if topology == MapTopology::Wrapping {
        *column = column.rem_euclid(i32::from(STRATEGIC_MAP_WIDTH));
    }
    if matches!(direction, HexDirection::NorthWest | HexDirection::NorthEast) {
        *row -= 1;
    } else if matches!(direction, HexDirection::SouthWest | HexDirection::SouthEast) {
        *row += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_link_to_the_previous_anchor_and_draw_one_status_each() {
        let mut map = MapMgr::new(
            MapTopology::Bounded,
            vec![TileState::default(); STRATEGIC_TILE_COUNT],
        );
        let mut ocean = Ocean::default();
        ocean.zones.push(ZoneKind::Zone(Zone::default()));
        let mut rng = RetailLcg::from_state(1);
        let sea = TileId::new(220);
        let nation = NationId::new(1);
        map[sea].owner_nation = Some(TileOwnerTag::new(23));
        for land in [TileId::new(219), TileId::new(221)] {
            map[land].owner_nation = Some(TileOwnerTag::from_nation(nation));
            map[land].former_owner_nation = map[land].owner_nation;
            ocean.add_port(&mut map, land, sea, &mut rng);
        }

        let [base, first, second] = [0, 1, 2].map(OceanZoneId::new);
        assert_eq!(ocean.zones[0].zone().primary_neighbors, [first]);
        assert_eq!(ocean.zones[1].zone().primary_neighbors, [base, second]);
        assert_eq!(ocean.zones[2].zone().primary_neighbors, [first]);
        assert_eq!(ocean.zones[1].zone().status_code, Some(20));
        assert_eq!(ocean.zones[2].zone().status_code, Some(22));
        assert_eq!(rng.state(), 0x8082_a52f);
        assert_eq!(ocean.first_port_for_nation(&map, nation), Some(second));
        assert_eq!(ocean.linked_zone_for_tile(&map, sea), Some(second));
        map[sea].action = TileAction::try_from_retail(14);
        assert_eq!(ocean.linked_zone_for_tile(&map, sea), Some(second));
        map[sea].action = None;
        assert_eq!(ocean.linked_zone_for_tile(&map, sea), Some(base));
    }

    #[test]
    fn restored_links_keep_first_encounter_order_and_skip_duplicate_markers() {
        let mut map = MapMgr::new(
            MapTopology::Bounded,
            vec![TileState::default(); STRATEGIC_TILE_COUNT],
        );
        let center = TileId::new(220);
        map[center].owner_nation = Some(TileOwnerTag::new(23));
        let [ne, east, se, sw, west, nw] = map.geometry().neighbors(center).map(Option::unwrap);
        map[ne].owner_nation = Some(TileOwnerTag::new(25));
        map[east].owner_nation = Some(TileOwnerTag::new(24));
        map[se].owner_nation = Some(TileOwnerTag::new(25));
        map[sw].province = Some(ProvinceId::new(7));
        map[west].province = Some(ProvinceId::new(3));
        map[nw].province = Some(ProvinceId::new(7));

        let target = TileId::new(0);
        let active = TileId::new(1);
        map[target].owner_nation = map[center].owner_nation;
        map[target].action = TileAction::try_from_retail(3);
        map[active].action = TileAction::try_from_retail(14);
        let mut zones = vec![ZoneKind::Zone(Zone::default()); 3];
        zones.push(ZoneKind::PortZone(PortZone {
            port_tile: TileId::new(2),
            zone: Zone {
                target_tile: Some(target),
                active_tile: Some(active),
                ..Zone::default()
            },
        }));
        let ocean = Ocean::from_unlinked_zones(zones, Vec::new(), &map).unwrap();
        let base = ocean.zones[0].zone();
        assert_eq!(base.primary_neighbors, [3, 2, 1].map(OceanZoneId::new));
        assert_eq!(base.secondary_neighbors, [7, 3].map(ProvinceId::new));
        assert_eq!(
            ocean.zones[3].zone().primary_neighbors,
            [OceanZoneId::new(0)]
        );
    }

    #[test]
    fn active_tile_search_crosses_the_map_edge_only_on_wrapping_maps() {
        for topology in [MapTopology::Bounded, MapTopology::Wrapping] {
            let mut map = MapMgr::new(topology, vec![TileState::default(); STRATEGIC_TILE_COUNT]);
            let geometry = map.geometry();
            let origin = geometry.tile(2, 0).unwrap();
            let across_edge = geometry.tile(1, STRATEGIC_MAP_WIDTH - 1).unwrap();
            let same_edge = geometry.tile(1, 0).unwrap();
            for tile in [across_edge, same_edge] {
                map[tile].owner_nation = Some(TileOwnerTag::new(23));
            }
            let expected = if topology.wraps_horizontally() {
                across_edge
            } else {
                same_edge
            };
            assert_eq!(
                find_nearest_active_port_zone_tile(&map, origin, Some(OceanZoneId::new(0))),
                Some(expected)
            );
        }
    }
}
