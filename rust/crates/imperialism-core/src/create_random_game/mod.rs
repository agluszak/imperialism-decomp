use crate::map::BorderInfluenceMode;
use crate::*;
use enum_map::EnumMap;
use indexmap::IndexMap;

mod city_placement;
mod map_post_pass;
mod map_render;
mod missions;
mod nation_setup;
mod sea_zones;
#[cfg(test)]
mod tests;

use city_placement::*;
pub(crate) use city_placement::{calculate_city_resources, english_ordinal};
use map_post_pass::*;
use map_render::*;
use missions::*;
use nation_setup::*;
use sea_zones::*;

/// `g_fScatteredShipsMissionDefaultScore` (0.001f) as IEEE-754 bits.
const SCATTERED_SHIPS_IMPORTANCE_BITS: u32 = 981_668_463;

const ACTION_STATE_ZONE_CENTER: i16 = -16;

const ACTION_STATE_ZONE_NORTH_WEST: i16 = -18;

const ACTION_STATE_ZONE_NORTH_EAST: i16 = -20;

/// Starting treasury by difficulty for human majors (`g_anNationStartingTreasuryByLocale`).
///
/// AI majors force 10000 after construction regardless of this table.
const STARTING_TREASURY_BY_DIFFICULTY: EnumMap<Difficulty, i32> =
    EnumMap::from_array([50_000, 10_000, 10_000, 5_000, 5_000]);

/// Scenario city stock presets (`g_Rebuild_Primary_Nation_Value_00653570`).
///
/// Row index is the difficulty for human majors, or forced Normal for AI majors.
const CITY_STOCK_PRESET_BY_DIFFICULTY: EnumMap<Difficulty, ResourceTable<i16>> =
    EnumMap::from_array([
        ResourceTable::from_array([
            20, 20, 40, 30, 30, 10, 0, 20, 20, 20, 20, 20, 0, 10, 10, 10, 10, 10, 5, 0, 5, 0, 0,
        ]),
        ResourceTable::from_array([
            5, 5, 10, 5, 5, 2, 0, 20, 10, 15, 8, 10, 0, 5, 5, 0, 0, 10, 5, 0, 5, 0, 0,
        ]),
        ResourceTable::from_array([
            0, 0, 0, 0, 0, 0, 0, 20, 10, 24, 8, 19, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0, 0,
        ]),
        ResourceTable::from_array([
            0, 0, 0, 0, 0, 0, 0, 15, 6, 16, 6, 12, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0,
        ]),
        ResourceTable::from_array([
            0, 0, 0, 0, 0, 0, 0, 15, 6, 16, 6, 12, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0,
        ]),
    ]);

/// Production-order values forced by `ApplyScenarioRelationPresetAndSpawnFrogCity`.
const SCENARIO_FORCED_PRODUCTION: ProductionTable<i16> =
    ProductionTable::from_array([0, 0, 0, 0, 0, 0, 0, 999, 999, 999, 999, 0, 0, 999, 999, 0]);

/// `TCity::ICity` starter capacity retained by human Introductory/Easy cities
/// before `ApplyScenarioRelationPresetAndSpawnFrogCity` forces the other slots.
const LOW_DIFFICULTY_HUMAN_PRODUCTION: ProductionTable<i16> =
    ProductionTable::from_array([2, 1, 2, 1, 2, 1, 0, 999, 999, 999, 999, 0, 0, 999, 999, 0]);

/// Localized retail strings consumed while an accepted random map becomes a game.
///
/// Nation names are the localized `0x2715` table in slot order. Province entries start
/// with the first name assigned by `GenerateProvinceNames`; each nation's separate
/// capital-city name is not part of this operation. Zone templates and fallback names
/// retain their direct C++ table order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RandomGameNames {
    /// PREPLUT %R selects the nation grammar for setup names and unnamed seas.
    pub name_nation: NationId,
    pub localized_nation_names: NationTable<String>,
    pub province_names_by_nation: NationTable<Vec<String>>,
    pub zone_headline_templates: Vec<String>,
    pub fallback_ocean_names: Vec<String>,
}

/// Builds the Normal start-boundary [`GameState`] from the retained preview.
///
/// Retail Accept does not regenerate the map. It commits setup options and rebuilds
/// nation/city state on top of the preview already produced by the setup screen.
/// The returned state matches the capital-selection-ready boundary for Normal+
/// (`phase_code = 2`, human capital not yet placed).
pub fn create_random_game(
    preview: &RandomSetupPreview,
    human_nation: MajorNationId,
    difficulty: Difficulty,
    country_name: &str,
    localized_names: bool,
    runtime_seed: u32,
    names: &RandomGameNames,
) -> GameState {
    let mut map_lcg = RetailLcg::from_state(preview.final_map_lcg);
    let mut post = apply_tile_post_passes(&preview.map, preview.topology, &mut map_lcg);
    let minister_profiles = choose_minister_profiles(&preview.map, human_nation);
    let mut nations = bootstrap_nations(
        &preview.map,
        human_nation,
        difficulty,
        minister_profiles,
        country_name,
        localized_names.then_some(&names.localized_nation_names),
    );
    let technology = TechnologyState::for_random_start(runtime_seed);
    let mut world = MapMgr::new(preview.topology, post.tiles);
    for (index, generated) in preview.map.provinces().iter().enumerate() {
        world.provinces[ProvinceId::new(index as u16)].region_class = Some(generated.region_class);
    }
    world.map_data_ready = true;
    world.scenario_tag = preview.scenario_tag.clone();
    world.pending_river_mouth_tile = post.pending_river_mouth_tile;
    // Fresh-map BuildOrLoadGlobalMapStateForSession runs this mode-0 cache pass
    // once, in tile order, immediately after its final AssignPictToTile pass.
    for tile in TileId::all() {
        world.update_tile_neighbor_border_influence_counters(tile, BorderInfluenceMode::FreshMap);
    }
    let mut ocean_zones = initialize_sea_zone_map_markers(&mut world, preview.sea_zone_marker_crt);
    initialize_sea_zone_neighbors(&mut ocean_zones, &world, &preview.map.ocean_zone_links);
    generate_base_zone_status_codes(
        &mut ocean_zones,
        preview.scenario_tag.as_bytes(),
        runtime_seed,
    );
    // Fresh-map construction ends by reseeding CRT from the clock. Setup/bootstrap consumes one
    // draw from that reseeded stream before the first random minor-home selection.
    let mut crt_rand = RetailCrtRng::from_state(runtime_seed);
    let _ = crt_rand.next_rand();

    // Append ports to the same zone list that the initial missions address.
    let mut ocean = Ocean {
        zones: ocean_zones,
        routes: preview.map.ocean_routes.clone(),
    };
    let mut mission_queues: MajorNationTable<Vec<MissionState>> =
        MajorNationTable::from_fn(|_| Vec::new());
    // Nation names and port statuses share this clock-seeded LCG and are interleaved by the
    // 6→0 major rebuild followed by the 7→22 minor rebuild.
    let mut zone_status_rng = RetailLcg::from_state(runtime_seed);

    // Accept bootstrap (`RebuildPrimaryNationStateForSlot` 6→0): every AI major and the
    // Introductory/Easy human place Frog City. Human Normal+ keeps the tile-0 marker until the
    // capital-selection screen confirms a site.
    place_initial_frog_cities(
        &mut world,
        &mut post.province_capitals,
        &mut nations,
        human_nation,
        &technology,
        &mut ocean,
        &mut mission_queues,
        difficulty,
        localized_names,
        &mut zone_status_rng,
    );

    let mut military_units = IndexMap::new();
    let mut unit_ids = UnitIdAllocator::default();
    // `TMinor::IMinor` snapshots these map resource counts before choosing and
    // resetting each minor's home tile.
    initialize_minor_trade_state(&world, &mut nations);
    // `RebuildSecondaryNationStateForSlot` for minors 7..22.
    bootstrap_minors(
        &mut world,
        &mut post.province_capitals,
        &mut nations,
        &mut crt_rand,
        &mut military_units,
        &mut unit_ids,
        difficulty,
        &mut ocean,
        localized_names,
        &mut zone_status_rng,
    );
    let diplomacy = DiplomacyState::for_random_start(human_nation, difficulty, &mut crt_rand);

    initialize_ai_targets(&mut nations, &mission_queues, ocean.zones.len());
    let mut object_ids = ObjectIdAllocator::default();
    let missions = flatten_mission_queues(&mut mission_queues)
        .into_iter()
        .map(|mission| (object_ids.mission(), mission))
        .collect();
    let mut provinces = build_province_state(
        &preview.map,
        &world,
        &post.province_capitals,
        &post.province_resource_presence_masks,
        &mut nations,
    );
    generate_province_names(
        &mut provinces,
        preview.scenario_tag.as_bytes(),
        runtime_seed,
        localized_names,
        names,
    );
    world.provinces = provinces;
    generate_zone_display_names(
        &mut ocean.zones,
        &world,
        preview.scenario_tag.as_bytes(),
        runtime_seed,
        localized_names,
        names,
    );
    let mut pending = PendingWorkState::default();
    pending.queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
        audience: None,
        story_code: Technology::HighPressureSteamEngine as i32,
    });
    pending.queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
        audience: None,
        story_code: Technology::SeedDrill as i32,
    });

    GameState {
        turn: TurnState {
            scenario_map: None,
            economic_turn: 0,
            diplomacy_year_term_raw: 1914,
            selected_asset_set: 0,
            phase: crate::PhaseCode::CAPITAL_SELECTION,
            turn_flow_status_flags: 0,
            phase_state_by_decade: TurnState::DEFAULT_COUNCILS,
            difficulty,
            active_nation: human_nation.nation(),
            last_turn_alert_tick: 0,
            turn_cooldown_defer_counter: 0,
            music_poll_count: 0,
            music_muted: false,
        },
        unit_ids,
        map: world,
        ocean,
        rng: RngState {
            crt_rand,
            map_generation: RetailLcg::from_state(map_lcg.state()),
            // `GenerateProvinceNames` hashes the scenario tag then reseeds zone status from
            // `ClockDerivedPrngSeed()` (= runtime seed under the test harness).
            zone_status: RetailLcg::from_state(runtime_seed),
        },
        market: TradeMarketState::default(),
        technology,
        diplomacy,
        nations,
        military_units,
        civilian_units: Default::default(),
        object_ids,
        ships: Default::default(),
        admirals: Default::default(),
        task_forces: Default::default(),
        missions,
        news: NewsState::default(),
        pending,
        battle_reports: Vec::new(),
        continuation: crate::turn_flow::TurnContinuation::None,
        data: GameData::default(),
    }
}

/// Builds the retail scenario-start boundary on the fixed map, then executes `sN.scn`.
pub fn create_scenario_game(
    mut world: MapMgr,
    scenario: ScenarioMapId,
    instructions: &[ScenarioInstruction],
    human_nation: MajorNationId,
    difficulty: Difficulty,
    runtime_seed: u32,
    nation_names: &NationTable<String>,
) -> GameState {
    world.map_data_ready = true;

    let minister_profiles = choose_scenario_minister_profiles(&world, human_nation);
    let mut nations = Nations::new(
        MajorNationId::all()
            .map(|nation| {
                let owned = ProvinceId::all()
                    .filter(|&province| world.provinces[province].owner() == Some(nation.nation()))
                    .count();
                (
                    nation,
                    major_nation(
                        nation,
                        difficulty,
                        minister_profiles[nation],
                        owned,
                        nation_names[nation.nation()].clone(),
                    ),
                )
            })
            .collect::<IndexMap<_, _>>(),
        MinorNationId::all()
            .map(|nation| {
                (
                    nation,
                    minor_nation(nation, nation_names[nation.nation()].clone()),
                )
            })
            .collect::<IndexMap<_, _>>(),
    );
    for province in ProvinceId::all() {
        if let Some(owner) = world.provinces[province].owner() {
            nations.append_owned_region_during_construction(owner, province);
        }
    }

    for nation in NationId::all() {
        let owner = Some(TileOwnerTag::from_nation(nation));
        let home = TileId::all().rfind(|&tile| {
            world[tile].owner_nation == owner
                && world[tile].flags.contains(TileFlags::BASE_TRANSPORT)
        });
        let Some(home) = home else { continue };
        let common = nations
            .common_mut(nation)
            .expect("scenario home nation is present");
        common.home_tile = Some(home);
        if let Some(major) = MajorNationId::from_nation(nation) {
            let state = nations.major_mut(major);
            state.towns.clear();
            state
                .towns
                .insert(home, TownState::for_frog_city(home, nation));
        }
    }

    let water = crate::random_map_water_merge::rebuild_scenario_water_regions(&mut world);
    let mut zones =
        initialize_sea_zone_map_markers(&mut world, RetailCrtRng::from_state(runtime_seed));
    initialize_sea_zone_neighbors(&mut zones, &world, &water.zone_links);

    initialize_minor_trade_state(&world, &mut nations);
    let mut crt_rand = RetailCrtRng::from_state(runtime_seed);
    let diplomacy = DiplomacyState::for_random_start(human_nation, difficulty, &mut crt_rand);
    let technology = TechnologyState::for_random_start(runtime_seed);
    let mut state = GameState {
        turn: TurnState {
            scenario_map: Some(scenario),
            economic_turn: 0,
            diplomacy_year_term_raw: 1914,
            // TScenarioChooser::StartGame selects the picture library by slot.
            selected_asset_set: match scenario.index() {
                0 | 13 | 14 | 16.. => 1,
                1 => 3,
                3 => 2,
                _ => 0,
            },
            phase: PhaseCode::CAPITAL_SELECTION,
            turn_flow_status_flags: 0,
            phase_state_by_decade: TurnState::DEFAULT_COUNCILS,
            difficulty,
            active_nation: human_nation.nation(),
            last_turn_alert_tick: 0,
            turn_cooldown_defer_counter: 0,
            music_poll_count: 0,
            music_muted: false,
        },
        unit_ids: UnitIdAllocator::default(),
        map: world,
        ocean: Ocean {
            zones,
            routes: water.routes,
        },
        rng: RngState {
            crt_rand,
            map_generation: RetailLcg::from_state(runtime_seed),
            zone_status: RetailLcg::from_state(runtime_seed),
        },
        market: TradeMarketState::default(),
        technology,
        diplomacy,
        nations,
        military_units: IndexMap::new(),
        civilian_units: IndexMap::new(),
        object_ids: ObjectIdAllocator::default(),
        ships: IndexMap::new(),
        admirals: IndexMap::new(),
        task_forces: IndexMap::new(),
        missions: IndexMap::new(),
        news: NewsState::default(),
        pending: PendingWorkState::default(),
        battle_reports: Vec::new(),
        continuation: TurnContinuation::None,
        data: GameData::default(),
    };
    // Nation reconstruction creates each fixed-map home port context before the scenario
    // script runs: primary slots 6..0, then secondary slots 7..22.
    for nation in MajorNationId::all()
        .rev()
        .map(MajorNationId::nation)
        .chain(MinorNationId::all().map(MinorNationId::nation))
    {
        if let Some(home) = state.nations.home_tile(nation) {
            state.ensure_port_zone_for_tile(home);
        }
    }

    // TSimMgr::CreateGreatPower queues defense missions before the script
    // creates armies. ReassessMissions later assigns militia to those missions.
    let provinces = state.map.provinces.as_array();
    let capitals = provinces.each_ref().map(ProvinceState::city_tile);
    let adjacency = provinces
        .each_ref()
        .map(|province| province.adjacency().to_vec());
    let mut queues = MajorNationTable::from_fn(|nation| {
        if nation == human_nation {
            return Vec::new();
        }
        queue_map_action_missions_for_port_zone_candidates(
            &state.map,
            &capitals,
            &adjacency,
            &state.ocean,
            nation,
        )
    });
    initialize_ai_targets(&mut state.nations, &queues, state.ocean.zones.len());
    for mission in flatten_mission_queues(&mut queues) {
        state.missions.insert(state.object_ids.mission(), mission);
    }
    state.apply_scenario_script(instructions);
    state
}
pub use map_post_pass::capital_selection_view_origin;
