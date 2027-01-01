use crate::advisory_missions::queue_initial_map_missions;
use crate::map::BorderInfluenceMode;
use crate::ocean::ensure_port_zone_for_tile;
use crate::recruitment::grant_minor_starting_units;
use crate::scenario::apply_scenario_script;
use crate::*;
use bevy_ecs::prelude::{Query, Res, ResMut};
use enum_map::EnumMap;

pub(crate) mod city_placement;
pub(crate) mod map_post_pass;
pub(crate) mod map_render;
pub(crate) mod nation_setup;
pub(crate) mod sea_zones;
#[cfg(test)]
mod tests;

pub(crate) use city_placement::calculate_city_resources;
use city_placement::*;
use map_post_pass::*;
use map_render::*;
use nation_setup::*;
use sea_zones::*;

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

/// Builds the Normal start-boundary [`GameSnapshot`] from the retained preview.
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
) -> GameSnapshot {
    let mut rng = RngState {
        crt_rand: RetailCrtRng::from_state(runtime_seed),
        map_generation: preview.final_map_lcg,
        zone_status: RetailLcg::from_state(runtime_seed),
    };
    let mut world = apply_tile_post_passes(preview, &mut rng.map_generation);
    let mut nations = bootstrap_nations(
        &world,
        human_nation,
        difficulty,
        country_name,
        localized_names.then_some(&names.localized_nation_names),
    );
    let technology = TechnologyState::for_random_start(runtime_seed);
    let mut ocean = initialize_ocean(
        &mut world,
        preview.sea_zone_marker_crt,
        &preview.map.borders,
    );
    let tag = preview.scenario_tag.as_bytes();
    generate_base_zone_status_codes(&mut ocean.zones, tag, runtime_seed);

    // Setup consumes one CRT draw before choosing minor homes. Nation names
    // and port statuses share the zone LCG in order 6..0, then 7..22.
    rng.next_crt_rand();
    place_initial_frog_cities(
        &mut world,
        &mut nations,
        &technology,
        &mut ocean,
        difficulty,
        localized_names,
        &mut rng.zone_status,
    );
    // TMinor::IMinor counts resource edges before the minor home stamps.
    initialize_minor_trade_state(&world, &mut nations);
    place_minor_homes(
        &mut world,
        &mut nations,
        &mut ocean,
        localized_names,
        &mut rng,
    );
    finish_province_links(&mut world);

    let mut provinces = new_provinces(&world);
    generate_province_names(
        &world,
        &mut provinces,
        tag,
        runtime_seed,
        localized_names,
        names,
    );
    generate_zone_display_names(
        &mut ocean.zones,
        &world,
        &provinces,
        tag,
        runtime_seed,
        localized_names,
        names,
    );
    // GenerateProvinceNames reseeds zone status from the clock.
    rng.zone_status = RetailLcg::from_state(runtime_seed);

    let mut state = start_game(
        world,
        provinces,
        ocean,
        nations,
        technology,
        rng,
        human_nation,
        difficulty,
    );
    for story in [Technology::HighPressureSteamEngine, Technology::SeedDrill] {
        state
            .pending
            .queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
                audience: None,
                story_code: story as i32,
            });
    }
    let mut world = state.start();
    grant_minor_starting_units(&mut world);
    queue_initial_map_missions(&mut world);
    GameSnapshot::take(&mut world)
}

/// Builds the retail scenario-start boundary on the fixed map, then executes `sN.scn`.
pub fn create_scenario_game(
    mut world: MapMgr,
    provinces: ProvinceRecords,
    scenario: ScenarioMapId,
    instructions: &[ScenarioInstruction],
    human_nation: MajorNationId,
    difficulty: Difficulty,
    runtime_seed: u32,
    nation_names: &NationTable<String>,
) -> GameSnapshot {
    world.map_data_ready = true;

    let mut nations = bootstrap_nations(
        &world,
        human_nation,
        difficulty,
        &nation_names[human_nation.nation()],
        Some(nation_names),
    );
    for tile in TileId::all() {
        if world[tile].flags.has_base_transport()
            && let Some(nation) = world[tile].owner_nation.and_then(TileOwnerTag::nation)
        {
            // The last base-transport tile in map order is the nation's home.
            nations
                .common_mut(nation)
                .expect("scenario nation is present")
                .home_tile
                .0 = Some(tile);
        }
    }
    for nation in MajorNationId::all() {
        if let Some(home) = nations.major(nation).common.home_tile.0 {
            bind_home_city_tile(nation, home, &mut nations);
        }
    }

    let water = crate::random_map_water_merge::rebuild_scenario_water_regions(&mut world);
    let rng = RngState {
        crt_rand: RetailCrtRng::from_state(runtime_seed),
        map_generation: RetailLcg::from_state(runtime_seed),
        zone_status: RetailLcg::from_state(runtime_seed),
    };
    let ocean = initialize_ocean(&mut world, rng.crt_rand, &water);
    initialize_minor_trade_state(&world, &mut nations);
    let mut state = start_game(
        world,
        provinces,
        ocean,
        nations,
        TechnologyState::for_random_start(runtime_seed),
        rng,
        human_nation,
        difficulty,
    );
    state.turn.scenario_map = Some(scenario);
    // TScenarioChooser::StartGame selects the picture library by slot.
    state.turn.selected_asset_set = match scenario.index() {
        0 | 13 | 14 | 16.. => 1,
        1 => 3,
        3 => 2,
        _ => 0,
    };
    let mut world = state.start();
    // Nation reconstruction creates each fixed-map home port context before the scenario
    // script runs: primary slots 6..0, then secondary slots 7..22.
    for nation in MajorNationId::all()
        .rev()
        .map(MajorNationId::nation)
        .chain(MinorNationId::all().map(MinorNationId::nation))
    {
        world.access(
            |mut map: ResMut<MapMgr>,
             provinces: Res<ProvinceEntities>,
             names: Query<&ProvinceName>,
             mut ocean: ResMut<Ocean>,
             mut rng: ResMut<RngState>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut autos: Query<&mut AutoGreatPowerState>| {
                if let Some(home) = nations.get(nation, &homes).and_then(|home| home.0) {
                    let province = map[home].province;
                    ensure_port_zone_for_tile(
                        home,
                        province.map_or("", |id| &provinces.read(id, &names).0),
                        &mut map,
                        &mut ocean,
                        &mut rng,
                        &nations,
                        &homes,
                        &mut autos,
                    );
                }
            },
        );
    }

    // The scenario script assigns militia to the defenses queued at startup.
    queue_initial_map_missions(&mut world);
    apply_scenario_script(instructions, &mut world);
    GameSnapshot::take(&mut world)
}

/// Both starts reach capital selection with an ordered province roster and
/// a live ocean. Diplomacy consumes the CRT stream after any home selections.
fn start_game(
    map: MapMgr,
    provinces: ProvinceRecords,
    ocean: Ocean,
    mut nations: NationRecords,
    technology: TechnologyState,
    mut rng: RngState,
    human_nation: MajorNationId,
    difficulty: Difficulty,
) -> GameSnapshot {
    for major in nations.majors.values_mut() {
        if let Some(auto) = &mut major.auto {
            auto.zone_targets
                .resize(ocean.zones.len(), AiTargetState::Unmarked);
        }
    }
    let diplomacy = DiplomacyState::for_random_start(human_nation, difficulty, &mut rng.crt_rand);
    GameSnapshot {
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
        unit_ids: UnitIdAllocator::default(),
        map,
        provinces,
        ocean,
        rng,
        market: TradeMarketState::default(),
        technology,
        diplomacy,
        nations,
        military_units: Default::default(),
        civilian_units: Default::default(),
        object_ids: ObjectIdAllocator::default(),
        navy: Default::default(),
        missions: Default::default(),
        news: NewsState::default(),
        pending: PendingWorkState::default(),
        battle_reports: Default::default(),
        continuation: TurnContinuation::None,
        data: GameData::default(),
    }
}

pub use map_post_pass::capital_selection_view_origin;
