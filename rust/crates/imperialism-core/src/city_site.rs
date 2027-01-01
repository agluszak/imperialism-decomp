//! Capital-site selection (`TCitySiteView`) and `TMapMgr::PlaceCity` for random-game start.

use crate::map_geometry::civilian_sea_scan_neighbor;
use crate::military::capitol_province;
use crate::{
    CountryName, Difficulty, GameData, HexDirection, HomeTile, MajorNationId, MapMgr, NationAccess,
    NationEntities, ProvinceEntities, ProvinceName, ResourceKind, ResourceTable, TechnologyState,
    TerrainKind, TileFlags, TileId, TileOwnerTag, TownOf, TownState, TownTile, Towns,
    all_resources,
};
use bevy_ecs::prelude::{Query, Res, World};
use bevy_ecs::relationship::RelationshipTarget;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CitySiteError {
    #[error("tile is not owned by the active nation")]
    NotOwned,
    #[error("terrain cannot host a city")]
    UnsupportedTerrain,
    #[error("tile is not a valid secondary-nation home-site candidate")]
    InvalidHomeSite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapitalSite {
    tile: TileId,
    nation: MajorNationId,
}
impl CapitalSite {
    pub const fn tile(self) -> TileId {
        self.tile
    }

    pub const fn nation(self) -> MajorNationId {
        self.nation
    }
}

/// Neighbor-tile yields and food capacity shown by `TPlaceCityDialog::StuffValues`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapitalSiteReport {
    pub yields: ResourceTable<i16>,
    pub total_food: i16,
    pub sustainable_population: i16,
}

impl CapitalSiteReport {
    pub fn visible_resource_count(self) -> i16 {
        all_resources()
            .filter(|&resource| self.yields[resource] != 0)
            .count() as i16
    }
}

/// Retail difficulties that dispatch the city-site selector (`difficultyLevel > 1`).
pub const fn requires_capital_site_selection(difficulty: Difficulty) -> bool {
    matches!(
        difficulty,
        Difficulty::Normal | Difficulty::Hard | Difficulty::NighOnImpossible
    )
}

/// Terrain kinds accepted by `TCitySiteView::HandleMapClickByInteractionMode`.
pub const fn supports_city_site_terrain(terrain: TerrainKind) -> bool {
    matches!(
        terrain,
        TerrainKind::Plains | TerrainKind::Farmland | TerrainKind::Forest | TerrainKind::Desert
    )
}

/// Sea-neighbor / river-flow check from `TMapMgr::IsValidSecondaryNationHomeTileCandidate`.
pub fn is_valid_secondary_nation_home_tile_candidate(world: &MapMgr, tile: TileId) -> bool {
    let home = &world[tile];
    if !matches!(home.terrain, TerrainKind::Mountain | TerrainKind::Hills) {
        for direction in HexDirection::ALL {
            let neighbor = civilian_sea_scan_neighbor(tile, direction);
            let sea = &world[neighbor];
            if sea.terrain != TerrainKind::Water || sea.action.is_some() {
                continue;
            }
            if HexDirection::ALL.into_iter().all(|sea_direction| {
                let around = &world[civilian_sea_scan_neighbor(neighbor, sea_direction)];
                !home_site_neighbor_conflicts(around.owner_nation, home.owner_nation)
            }) {
                return true;
            }
        }
    }
    world.river_reaches_sea_without_crossing_nation(tile)
}

pub(crate) fn home_site_neighbor_conflicts(
    owner: Option<TileOwnerTag>,
    home: Option<TileOwnerTag>,
) -> bool {
    match owner {
        None => home.is_some(),
        Some(owner) => owner.is_claimed_nation() && Some(owner) != home,
    }
}

/// Validates a capital-site click the way `TCitySiteView::HandleMapClickByInteractionMode` does
/// before opening `ShowNewCityDialog`.
pub fn validate_capital_site_selection(
    nation: MajorNationId,
    tile: TileId,
    map: &MapMgr,
) -> Result<CapitalSite, CitySiteError> {
    let tile_state = &map[tile];
    let active = TileOwnerTag::from_nation(nation.nation());
    if tile_state.owner_nation != Some(active) {
        return Err(CitySiteError::NotOwned);
    }
    if !supports_city_site_terrain(tile_state.terrain) {
        return Err(CitySiteError::UnsupportedTerrain);
    }
    if !is_valid_secondary_nation_home_tile_candidate(map, tile) {
        return Err(CitySiteError::InvalidHomeSite);
    }
    Ok(CapitalSite { tile, nation })
}

/// `TTown::CalculateCityResources` plus the New City dialog's food-sustain math.
pub fn capital_site_report(
    site: CapitalSite,
    map: &MapMgr,
    technology: &TechnologyState,
) -> CapitalSiteReport {
    let university = &technology.university_by_nation[site.nation()];
    let yields = crate::create_random_game::calculate_city_resources(
        map,
        site.tile(),
        site.nation(),
        university,
    );
    let (total_food, sustainable_population) = sustainable_food_population(&yields);
    CapitalSiteReport {
        yields,
        total_food,
        sustainable_population,
    }
}

fn sustainable_food_population(yields: &ResourceTable<i16>) -> (i16, i16) {
    let mut primary_food = yields[ResourceKind::Grain];
    let mut secondary_food = yields[ResourceKind::Fruit];
    let mut alternate_food = yields[ResourceKind::Fish] + yields[ResourceKind::Livestock];
    let total_food = primary_food + secondary_food + alternate_food;
    let mut sustainable_population = 0_i16;
    for unit in 0..total_food {
        let food_pool = if unit % 4 == 1 {
            &mut secondary_food
        } else if unit % 4 == 3 {
            &mut alternate_food
        } else {
            &mut primary_food
        };
        if *food_pool != 0 {
            *food_pool -= 1;
            sustainable_population += 1;
        }
    }
    (total_food, sustainable_population)
}

/// Tile marking from `TMapMgr::PlaceCity` that fits the current [`crate::TileState`] fields.
pub fn place_city(world: &mut MapMgr, tile: TileId, owner_nation: TileOwnerTag) {
    world[tile].flags = TileFlags::PLACED_CITY_STATE;
    flood_fill_region_marker(world, tile, owner_nation);
}

/// Confirm the New City dialog. Retail follows with `StartNextPhase()` through
/// season advance, technology, and the newspaper.
pub(crate) fn place_capital(site: CapitalSite, world: &mut World) {
    let owner = TileOwnerTag::from_nation(site.nation().nation());
    place_city(&mut world.resource_mut::<MapMgr>(), site.tile(), owner);
    bind_home_city_tile(site.nation(), Some(site.tile()), world);
}

/// Introductory/Easy path: no city-site selector; bind the frog-city marker.
pub(crate) fn keep_home_city(nation: MajorNationId, world: &mut World) {
    bind_home_city_tile(nation, None, world);
}

/// Turns the FrogCity marker, a nation's first town, into its capital. The
/// marker stays where it is unless the capital is founded on another tile.
fn bind_home_city_tile(nation: MajorNationId, tile: Option<TileId>, world: &mut World) {
    let country = world.resource::<NationEntities>().nation(nation);
    let country = country.expect("the nation is in the game");
    let town = world
        .get::<Towns>(country)
        .and_then(|towns| towns.collection().first().copied())
        .expect("great power capital placement requires its FrogCity marker");
    let mut town = world.entity_mut(town);
    let tile = tile.unwrap_or_else(|| town.get::<TownTile>().expect("a town stands on a tile").0);
    let mut state = town.get_mut::<TownState>().expect("a town has its state");
    state.name = "FrogCity".to_owned();
    state.owner_nation = nation.nation();
    // Relinking moves the marker to the end of the ordered town list.
    town.insert((TownTile(tile), TownOf(country)));
    world.nation_mut::<HomeTile>(nation).0 = Some(tile);
}

/// `TSimMgr::NameCapitals` (0x581c00) renames the province at each country's
/// home tile. The great power's separate FrogCity town keeps its own name.
pub(crate) fn name_capitals(
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    nations: Res<NationEntities>,
    country_names: Query<&CountryName>,
    homes: Query<&HomeTile>,
    data: Res<GameData>,
    mut names: Query<&mut ProvinceName>,
) {
    let Some((prefix, suffix)) = data.capital_name_affixes.as_deref() else {
        return;
    };
    for nation in nations.ids() {
        if let Some(province) = capitol_province(nation, &map, &nations, &homes) {
            provinces.write(province, &mut names).0 =
                format!("{prefix}{}{suffix}", nations.read(nation, &country_names).0);
        }
    }
}

fn flood_fill_region_marker(world: &mut MapMgr, tile: TileId, owner_nation: TileOwnerTag) {
    let geometry = world.geometry();
    let marker = world.allocate_region_marker();
    world[tile].region = Some(marker);
    for neighbor in geometry.neighbors(tile).into_iter().flatten() {
        let neighbor_state = &mut world[neighbor];
        if neighbor_state.owner_nation == Some(owner_nation) && neighbor_state.region.is_none() {
            neighbor_state.region = Some(marker);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::civilian_phase::rebuild_nation_resource_yields;
    use crate::test_support::{
        OPTIONS, civilian_records, nation_records, normal_start, province_records, random_start,
        unit_records,
    };
    use crate::turn_flow::{answer, begin_campaign};
    use crate::*;
    use bevy_ecs::prelude::Res;

    fn assert_opening_civilians(
        world: &bevy_ecs::world::World,
        nation: MajorNationId,
        count: usize,
    ) {
        let civilians = civilian_records(world);
        let units: Vec<_> = civilians
            .entries()
            .filter(|(_, unit)| unit.nation == nation.nation())
            .map(|(_, unit)| unit)
            .collect();
        assert_eq!(units.len(), count);
        assert!(
            units
                .iter()
                .all(|unit| unit.order == CivilianWorkOrder::Idle)
        );
        assert!(units.iter().all(|unit| unit.location.tile().is_some()));
        let expected_kinds = match count {
            2 => vec![CivilianUnitKind::Prospector, CivilianUnitKind::Engineer],
            5 => vec![
                CivilianUnitKind::Prospector,
                CivilianUnitKind::Engineer,
                CivilianUnitKind::Prospector,
                CivilianUnitKind::Miner,
                CivilianUnitKind::Farmer,
            ],
            _ => panic!("unexpected opening civilian count {count}"),
        };
        let kinds: Vec<_> = units.iter().map(|unit| unit.unit_type).collect();
        assert_eq!(kinds, expected_kinds);
        let trader = world.city::<OutputCounts>(nation).ship_order_count_by_type[ShipType::Trader];
        assert_eq!(trader, if count == 5 { 8 } else { 2 });
    }

    #[test]
    fn name_capitals_targets_home_provinces_for_present_majors_and_minors() {
        let mut state = normal_start().clone();
        state.data = GameData::default().with_capital_name_affixes("", " City");
        state
            .nations
            .majors
            .retain(|id, _| matches!(id.get(), 0 | 6));
        state
            .nations
            .minors
            .retain(|id, _| matches!(id.get(), 7 | 22));
        for (slot, home, province, name) in [
            (0, 6, 3, "Zimm"),
            (6, 4, 1, "Testland"),
            (7, 3, 5, "Idolon"),
            (22, 1, 2, "Sindel"),
        ] {
            let country = state.nations.common_mut(NationId::new(slot)).unwrap();
            country.display_name.0 = name.to_owned();
            country.home_tile.0 = Some(TileId::new(home));
            state.map[TileId::new(home)].province = Some(ProvinceId::new(province));
        }
        for province in ProvinceId::all().take(7) {
            state.provinces[province].name = "Kept".to_owned();
        }
        let rng = state.rng;
        let world = &mut state.start();
        world.run_system_cached(name_capitals).unwrap();
        let provinces = province_records(world);
        let names = ProvinceId::all()
            .take(7)
            .map(|id| provinces[id].name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "Kept",
                "Testland City",
                "Sindel City",
                "Zimm City",
                "Kept",
                "Idolon City",
                "Kept"
            ]
        );
        assert_eq!(*world.resource::<RngState>(), rng);
    }

    #[test]
    fn confirm_capital_site_places_city_and_enters_technology_advances_phase() {
        let mut state = normal_start().clone();
        assert_eq!(state.turn.phase, crate::PhaseCode::CAPITAL_SELECTION);
        assert_eq!(
            state.nations.majors[&MajorNationId::new(6)]
                .common
                .home_tile
                .0,
            None
        );

        let tile = TileId::all()
            .find(|&tile| {
                let t = &state.map[tile];
                t.owner_nation == Some(TileOwnerTag::new(6))
                    && supports_city_site_terrain(t.terrain)
            })
            .expect("human owns some city-capable terrain");

        // Force a valid sea neighbor so the candidate check is deterministic.
        let geometry = state.map.geometry();
        let sea = geometry
            .neighbors(tile)
            .into_iter()
            .flatten()
            .next()
            .expect("interior tiles still have neighbors on a wrapping map");
        state.map[sea].terrain = TerrainKind::Water;
        state.map[sea].owner_nation = Some(TileOwnerTag::new(0x17));
        state.map[sea].action = None;
        for direction in HexDirection::ALL {
            let around = civilian_sea_scan_neighbor(sea, direction);
            state.map[around].owner_nation = Some(TileOwnerTag::new(6));
        }

        let site =
            validate_capital_site_selection(MajorNationId::new(6), tile, &state.map).unwrap();
        let mut story_ids = vec![1; 360];
        story_ids[0] = -1003;
        state.data =
            GameData::from_news_story_ids(story_ids).with_capital_name_affixes("Capital of ", "!");
        let world = &mut state.start();
        let stop = answer(TurnAnswer::CapitalSite(site), OPTIONS, world).unwrap();
        let province = world.resource::<MapMgr>()[tile].province.unwrap();
        assert_eq!(
            province_records(world)[province].name,
            "Capital of Testland!"
        );

        assert!(matches!(
            (stop, world.resource::<TurnState>().phase),
            (
                crate::TurnStop::TechnologyAdvance,
                crate::PhaseCode::NEWSPAPER
            ) | (crate::TurnStop::Newspaper, crate::PhaseCode::RETURN_TO_MAP)
        ));
        assert_eq!(world.resource::<TurnState>().economic_turn, 1);
        assert_eq!(
            nation_records(world).majors[&MajorNationId::new(6)]
                .towns
                .get(&tile)
                .unwrap()
                .name,
            "FrogCity"
        );
        assert!(world.resource::<MapMgr>()[tile].flags.is_city());
        if let Some(province) = world.resource::<MapMgr>()[tile].province
            && let Some(capital) = world.resource::<MapMgr>().provinces[province].city_tile
            && world.resource::<MapMgr>()[capital]
                .flags
                .has_base_transport()
        {
            assert!(
                world.resource::<MapMgr>()[capital]
                    .flags
                    .contains(TileFlags::PROVINCE_CAPITAL_FORTIFICATION),
                "InitialMilitia fortifies each owned province capital with base transport"
            );
        }
        assert_eq!(
            world.nation::<HomeTile>(MajorNationId::new(6)).0,
            Some(tile)
        );
        assert!(
            world.resource::<MapMgr>()[tile].region.is_some(),
            "PlaceCity flood-fills a region"
        );
        assert_eq!(
            nation_records(world).majors[&MajorNationId::new(6)]
                .towns
                .keys()
                .next()
                .copied(),
            Some(tile)
        );
        assert_opening_civilians(world, MajorNationId::new(6), 2);
        assert!(
            unit_records(world)
                .entries()
                .any(|(_, unit)| unit.nation == MajorNationId::new(6).nation()),
            "SetHomeCityTileAndDisplayName runs InitialMilitia for the confirmed capital"
        );
        assert!(
            world
                .nation::<UnitNaming>(MajorNationId::new(6))
                .unit_name_counter
                > 1,
            "InitialMilitia names opening units through persistent country counters"
        );
        for nation in (0..MajorNationId::COUNT)
            .map(MajorNationId::new)
            .filter(|nation| world.nation::<HomeTile>(*nation).0.is_some())
        {
            assert_eq!(
                world.resource::<DiplomacyState>().standings[nation.nation()][nation.nation()],
                0x100
            );
        }
    }

    #[test]
    fn easy_path_binds_frog_city_without_selector() {
        let mut state = random_start(Difficulty::Easy);
        let home = state.nations.majors[&MajorNationId::new(6)]
            .towns
            .keys()
            .next()
            .copied()
            .expect("Easy setup places the human Frog City");
        assert_eq!(
            state.nations.majors[&MajorNationId::new(6)]
                .towns
                .get(&home)
                .unwrap()
                .name,
            "FrogCity"
        );
        assert_eq!(state.map[home].owner_nation, Some(TileOwnerTag::new(6)));
        assert!(state.map[home].flags.is_city());
        let mut story_ids = vec![1; 360];
        story_ids[0] = -1003;
        state.data =
            GameData::from_news_story_ids(story_ids).with_capital_name_affixes("", " City");
        let world = &mut state.start();
        let stop = begin_campaign(OPTIONS, world);
        let province = world.resource::<MapMgr>()[home].province.unwrap();
        assert_eq!(province_records(world)[province].name, "Testland City");
        assert!(matches!(
            (stop, world.resource::<TurnState>().phase),
            (
                crate::TurnStop::TechnologyAdvance,
                crate::PhaseCode::NEWSPAPER
            ) | (crate::TurnStop::Newspaper, crate::PhaseCode::RETURN_TO_MAP)
        ));
        assert_eq!(world.resource::<TurnState>().economic_turn, 1);
        assert_eq!(
            world.nation::<HomeTile>(MajorNationId::new(6)).0,
            Some(home)
        );
        assert!(
            unit_records(world)
                .entries()
                .any(|(_, unit)| unit.nation == MajorNationId::new(6).nation()),
            "SetHomeCityTileAndDisplayName runs InitialMilitia for the Easy-path capital"
        );
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             development: Query<&Development>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             autos: Query<&AutoGreatPowerState>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             mut town_states: Query<&mut TownState>,
             patrols: SeaPatrols| {
                rebuild_nation_resource_yields(
                    MajorNationId::new(6),
                    &turn,
                    &map,
                    &provinces,
                    &development,
                    &diplomacy,
                    &nations,
                    &homes,
                    &mut capacities,
                    &mut needs,
                    &autos,
                    &towns,
                    &town_tiles,
                    &mut town_states,
                    &patrols,
                )
            },
        );
        assert_opening_civilians(world, MajorNationId::new(6), 2);
    }

    #[test]
    fn introductory_path_grants_five_human_civilians_and_two_per_ai() {
        let world = &mut random_start(Difficulty::Introductory).start();
        begin_campaign(OPTIONS, world);
        assert_opening_civilians(world, MajorNationId::new(6), 5);
        for nation in MajorNationId::all() {
            if nation == MajorNationId::new(6) || world.nation::<HomeTile>(nation).0.is_none() {
                continue;
            }
            assert_opening_civilians(world, nation, 2);
        }
    }

    #[test]
    fn new_city_food_uses_the_grain_fruit_alternate_rotation() {
        let mut yields = ResourceTable::default();
        yields[ResourceKind::Grain] = 4;
        yields[ResourceKind::Fruit] = 1;
        yields[ResourceKind::Fish] = 1;
        yields[ResourceKind::Livestock] = 1;
        // Rotation is grain, fruit, grain, alternate. Fruit runs out after the
        // first fruit slot, so later fruit beats are skipped.
        assert_eq!(sustainable_food_population(&yields), (7, 6));

        yields = ResourceTable::default();
        yields[ResourceKind::Grain] = 2;
        yields[ResourceKind::Timber] = 3;
        // Only `total_food` beats run, so the second grain slot (unit 2) never happens.
        assert_eq!(sustainable_food_population(&yields), (2, 1));
        let report = CapitalSiteReport {
            yields,
            total_food: 2,
            sustainable_population: 1,
        };
        assert_eq!(report.visible_resource_count(), 2);
    }

    #[test]
    fn home_site_sea_scan_uses_its_retail_edge_wrap_and_owner_test() {
        let owner = TileOwnerTag::new(6);
        let mut world = MapMgr::new(
            MapTopology::Bounded,
            vec![crate::TileState::default(); crate::STRATEGIC_TILE_COUNT],
        );
        for tile in TileId::all() {
            world[tile].owner_nation = Some(owner);
        }
        let candidate = TileId::new(0);
        let wrapped_sea = TileId::new(107);
        world[wrapped_sea].terrain = TerrainKind::Water;

        assert!(is_valid_secondary_nation_home_tile_candidate(
            &world, candidate
        ));

        world[TileId::new(106)].owner_nation = None;
        assert!(!is_valid_secondary_nation_home_tile_candidate(
            &world, candidate
        ));
    }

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
