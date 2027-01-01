use super::PROVINCE_COUNT;
use super::conversions::*;
use super::layout::Field;
use super::model::*;
use super::parse::*;
use super::write::{write_city_tasks, write_city_transport_requests, write_navy_mission};
use super::*;
use crate::legacy_stream::{LegacyStream, LegacyWriter};
use bevy_ecs::prelude::{Query, Res, World};
use imperialism_model::*;
use imperialism_simulation::StartGame;
use imperialism_simulation::*;

fn parse_fixture(bytes: &[u8]) -> LegacySaveV62 {
    LegacySaveV62::parse(bytes).expect("complete retail save fixture")
}

fn export_fixture(source: &LegacySaveV62, game: &GameSnapshot) -> LegacySaveV62 {
    LegacySaveV62::from_game_state(
        game,
        source.map_view_origin(),
        &source.city_window_layout(),
        &source.help,
        SavedSettings::default(),
        &source.header.save_label,
    )
}

const RETAIL_FIXTURE: &[u8] =
    include_bytes!("../../../../../fixtures/retail/beginning_of_game.imp");
const MIDGAME_NAVY_FIXTURE: &[u8] =
    include_bytes!("../../../../../fixtures/retail/midgame_navy.imp");
const MIDGAME_CITY_TASKS_FIXTURE: &[u8] =
    include_bytes!("../../../../../fixtures/retail/midgame_city_tasks.imp");
const MIDGAME_TRANSPORT_REQUESTS_FIXTURE: &[u8] =
    include_bytes!("../../../../../fixtures/retail/midgame_transport_requests.imp");
const UNIT_ID_COUNTER_OFFSET_V62: usize = 0x19fc;
const DIPLOMACY_YEAR_TERM_ABSOLUTE_OFFSET_V62: usize = 0x1a1f;
const MARKET_ABSOLUTE_OFFSET_V62: usize = 0x1ac1;
const MARKET_ROW_SERIALIZED_SIZE_V62: usize = 0x9e;
const MARKET_MAXIMUM_OFFER_OFFSET_V62: usize = 0x70;
const TECH_ABSOLUTE_OFFSET_V62: usize = 0x3af9;
const DIPLOMACY_SERIALIZED_SIZE_V62: usize = 5_460;
const TECH_SERIALIZED_SIZE_V62: usize = 1_914;
const TECH_GLOBAL_UNLOCK_FLAGS_OFFSET_V62: usize = 0x180;
const TECH_INDUSTRY_ENABLED_OFFSET_V62: usize = 0x19d;
const TECH_ADVANCED_IRON_WORKING_OFFSET_V62: usize = 0x1a5;
const TECH_MARINE_ENGINEERING_OFFSET_V62: usize = 0x1a8;
const TECH_ORDER_CAP_ROWS_OFFSET_V62: usize = 0x262;
const TECH_ORDER_CAP_ROW_SIZE: usize = 0x1d;
const TECH_SELECTED_SHIP_TYPES_OFFSET_V62: usize = 0x32d;
const TECH_SELECTED_SHIP_TYPES_ROW_SIZE: usize = 14;
const TECH_ABILITY_ACTIVE_ROWS_OFFSET_V62: usize = 0x38f;
const TECH_ABILITY_ACTIVE_ROW_SIZE: usize = 30;
const TECH_ADVANCED_IRON_WORKING_ID: usize = 0x0f;
const TECH_OIL_DRILLING_ID: usize = 0x13;
const TECH_UNIVERSITY_AVAILABILITY_OFFSET_V62: usize = 0x461;
const TECH_UNIVERSITY_AVAILABILITY_ROW_SIZE: usize = 9;
const TECH_FINAL_REQUIREMENT_LEVELS_OFFSET_V62: usize = 0x636;
const TECH_REQUIREMENT_LEVELS_ROW_SIZE: usize = RESOURCE_KIND_COUNT * std::mem::size_of::<i16>();

fn game_context() -> SimulationRng {
    SimulationRng {
        crt_rand: RetailCrtRng::from_state(1),
        map_generation: RetailLcg::from_state(0),
        zone_status: RetailLcg::from_state(3_916_827_792),
    }
}

// A second load constructs the same units again, then restores their IDs.
// Keep comparing the entire game, including the advanced allocator.
fn expected_after_reload(source: &LegacySaveV62) -> GameSnapshot {
    let mut parts = source.game_state_parts(game_context()).unwrap();
    let units = parts.military_units.len() + parts.civilian_units.len();
    parts.unit_ids = UnitIdAllocator::from_retail(parts.unit_ids.current() + units as i32);
    parts.with_loaded_stacks()
}

#[test]
fn map_records_distinguish_scenarios_from_older_saves() {
    let mut bytes = [0; 0x24];
    bytes[0x0f] = 7;
    bytes[0x14..0x16].copy_from_slice(&[0x01, 0x02]);
    bytes[0x1c..0x1e].copy_from_slice(&[0x80, 0x03]);
    let tile = MapFormat::Scenario
        .read_tile(&mut LegacyStream::new(&bytes))
        .unwrap();
    assert_eq!(tile.city_record_index, 0x0102);
    assert_eq!(tile.active_flags, 0x8003);
    assert_eq!(tile.per_tile_visited, 7);

    let mut old = LegacyStream::new(&bytes);
    old.save_version = 0x31;
    let tile = MapFormat::Save.read_tile(&mut old).unwrap();
    assert_eq!(tile.city_record_index, 0x0201);
    assert_eq!(tile.per_tile_visited, 0);

    let mut record = [0; 0xa4 + 2 + 0x20 + 1];
    record[0x84..0x86].copy_from_slice(&[0xff, 0xfe]);
    record[0x9c..0xa0].copy_from_slice(&[1, 2, 3, 4]);
    record[0xa6..0xac].copy_from_slice(b"K\xf6ln\0X");
    record[0xc6] = 9;
    let mut stream = LegacyStream::new(&record);
    let province = MapFormat::Scenario.read_province(&mut stream).unwrap();
    assert_eq!(province.resource_development_by_type[1], -2);
    assert_eq!(province.city_score, 0x01020304);
    assert_eq!(province.name, "Köln");
    assert_eq!(stream.read_u8(), 9);
}

#[test]
fn saves_write_the_live_unit_counter_and_each_load_advances_it() {
    let counter = |bytes: &[u8]| {
        let start = UNIT_ID_COUNTER_OFFSET_V62;
        i32::from_le_bytes(bytes[start..start + 4].try_into().unwrap())
    };
    assert_eq!(counter(RETAIL_FIXTURE), 475);
    let mut session = load_game_from_bytes(RETAIL_FIXTURE, game_context()).unwrap();
    assert_eq!(session.game.military_units.entries().len(), 461);
    assert_eq!(session.game.civilian_units.entries().len(), 14);
    assert_eq!(session.game.unit_ids.current(), 950);

    for (slot, saved, loaded) in [
        (SaveSlot::Numbered(0), 950, 1_425),
        (SaveSlot::Autosave, 1_425, 1_900),
    ] {
        let bytes = write_game_state(
            &session.game,
            session.map_view_origin,
            &session.city_windows,
            &session.help_index,
            session.settings,
            "Unit IDs",
            slot,
        );
        assert_eq!(counter(&bytes), saved);
        assert_eq!(session.game.unit_ids.current(), saved);
        session = load_game_from_bytes(&bytes, game_context()).unwrap();
        assert_eq!(session.game.unit_ids.current(), loaded);
    }

    let world = &mut session.game.start();
    produce_civilian_recruits(MajorNationId::new(0), CivilianUnitKind::Engineer, 1, world);
    assert!(
        GameSnapshot::capture(world)
            .civilian_units
            .get(&CivilianUnitId::from_serialized(1_901))
            .is_some()
    );
}

#[test]
fn malformed_preview_difficulty_keeps_the_slot_and_uses_the_simulation_value() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    // This raw byte would select a missing string block in the retail browser.
    save.header.preview.difficulty = 54;
    let bytes = save.to_bytes();
    let header = peek_save_header(&bytes).unwrap();
    assert_eq!(header.label, save.header.save_label);
    assert_eq!(header.preview.unwrap().difficulty(), None);
    let loaded = load_game_from_bytes(&bytes, game_context()).unwrap();
    assert_eq!(
        loaded.game.turn.difficulty.retail(),
        save.simulation.difficulty
    );
}

#[test]
fn invalid_simulation_difficulty_rejects_the_save_even_with_a_valid_preview() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    save.simulation.difficulty = u8::MAX;
    let bytes = save.to_bytes();
    assert!(
        peek_save_header(&bytes)
            .unwrap()
            .preview
            .unwrap()
            .difficulty()
            .is_some()
    );
    assert!(matches!(
        load_game_from_bytes(&bytes, game_context()),
        Err(LoadGameError::InvalidDifficulty(u8::MAX))
    ));
}

#[test]
fn invalid_magic_and_unsupported_versions_are_rejected_before_decoding() {
    assert!(matches!(
        load_game_from_bytes(b"not a save file!!", game_context()),
        Err(LoadGameError::InvalidMagic)
    ));
    for version in [0x22_u32, 0x3f] {
        let mut bytes = SAVE_MAGIC.to_le_bytes().to_vec();
        bytes.extend(version.to_le_bytes());
        assert!(matches!(
            load_game_from_bytes(&bytes, game_context()),
            Err(LoadGameError::UnsupportedVersion(v)) if v == version
        ));
    }
}

#[test]
fn v61_two_byte_grants_load_and_resave_as_v62() {
    // The only single-player layout change in v62 was widening grantTotalCost.
    // Mark each field so we can remove its upper word even in variable-length
    // country and mission lists without duplicating their serializers.
    let mut save = parse_fixture(RETAIL_FIXTURE);
    const MARK: i32 = 0x1234_fedc;
    for nation in save.major_nations.values_mut() {
        let power = match nation {
            LegacyMajorNationState::Other(power) => power.as_mut(),
            LegacyMajorNationState::Auto(auto) => &mut auto.great_power,
        };
        power.prefix.grant_total_cost = MARK;
    }
    let mut bytes = save.to_bytes();
    let offsets: Vec<_> = bytes
        .windows(4)
        .enumerate()
        .filter_map(|(i, word)| (word == MARK.to_le_bytes()).then_some(i))
        .collect();
    assert_eq!(offsets.len(), MAJOR_NATION_COUNT);
    for offset in offsets.into_iter().rev() {
        bytes.drain(offset + 2..offset + 4);
    }
    bytes[4..8].copy_from_slice(&61_u32.to_le_bytes());
    let imported = LegacySaveV62::parse(&bytes).unwrap();
    assert!(
        imported
            .major_nations
            .values()
            .all(|nation| nation.great_power().prefix.grant_total_cost == 0xfedc)
    );
    let upgraded = imported.to_bytes();
    assert_eq!(upgraded[4..8], SAVE_FORMAT_VERSION.to_le_bytes());
    assert_eq!(
        load_game_from_bytes(&bytes, game_context()).unwrap().game,
        load_game_from_bytes(&upgraded, game_context())
            .unwrap()
            .game,
    );
}

#[test]
fn v35_import_reads_native_tables_and_reconstructs_missing_state() {
    // One computer-controlled power. Nonzero markers at section boundaries
    // check alignment independently of the v62 writer.
    let mut bytes = RETAIL_FIXTURE[..0x19a0].to_vec();
    bytes[4..8].copy_from_slice(&35_u32.to_le_bytes());
    bytes.extend([0, 0, 3, 0, 7, 0]); // language word, quarter, year
    bytes.extend([0; 24]); // simulation scalars
    let mut setup = [0; 60];
    setup[2] = 2; // computer control of the first power
    bytes.extend(setup);
    bytes.push(1);
    bytes.extend([0; NATION_COUNT - 1 + 4]); // other countries absent, standalone role
    bytes.extend(17_i32.to_le_bytes());
    for price in 0..17_i16 {
        let mut row = [0; 160];
        row[2..4].copy_from_slice(&price.to_le_bytes());
        row[20..22].copy_from_slice(&321_i16.to_le_bytes());
        bytes.extend(row);
    }
    bytes.extend([0; 6 * 17]); // empty market histories
    bytes.extend([0; DIPLOMACY_SERIALIZED_SIZE_V62 - NATION_COUNT * NATION_COUNT * 2]);
    let mut tech = [0; TECH_SERIALIZED_SIZE_V62 - 6 * 46 - 4];
    tech[0..2].copy_from_slice(&73_i16.to_le_bytes());
    tech[58..60].copy_from_slice(&41_i16.to_le_bytes());
    tech[104..106].copy_from_slice(&9_i16.to_le_bytes());
    bytes.extend(tech);
    bytes.extend([0; 10]); // map prefix including empty scenario tag
    bytes.resize(
        bytes.len() + STRATEGIC_TILE_COUNT * 36 + PROVINCE_COUNT * 165,
        0,
    );
    bytes.extend([0; 12]); // empty ocean and navy lists
    bytes.extend([0; 126]); // country identity and scalar fields
    bytes.extend(1_u32.to_le_bytes());
    bytes.extend([0; 36]); // one unnamed military unit without a persistent ID
    bytes.extend(0_u32.to_le_bytes()); // owned provinces
    bytes.extend([0; 13 + 10 * 46 + 8 + 16 * 23 * 4 + 13 * 3]); // great power
    bytes.extend([0; 19 * 6 + 1]); // empty queues, no ministers or city
    bytes.extend(0_u32.to_le_bytes()); // towns
    bytes.extend(1_u32.to_le_bytes());
    bytes.extend([0; 17]); // one civilian without a persistent ID
    bytes.extend([0; 23 + 15 + 4]); // enemy flags, budget, empty events
    bytes.extend([0; 12 + 384 + 112 + 4]); // AI tables, empty mission list
    bytes.extend([14, 0, 0, 0, 0, 0]); // help list, no counters or advice level

    let save = LegacySaveV62::parse(&bytes).unwrap();
    assert_eq!(save.simulation.language_code, 0x0065_7573);
    assert_eq!(save.simulation.economic_turn, 31);
    assert_eq!(save.simulation.persistent_unit_id_counter, 10_001);
    assert_eq!(save.simulation.preference_slot_10, None);
    assert_eq!(
        save.simulation.phase_state_by_decade,
        [0, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1]
    );
    assert_eq!(save.animator_idle_frequency, 17);
    let arms = &save.market.rows[TradeCommodity::Arms];
    assert_eq!(arms.price, 16);
    assert_eq!(arms.current_offer_by_nation[NationId::new(0)], 321);
    assert_eq!(save.diplomacy.relation_turn_stamp_matrix[0], -1);
    assert_eq!(save.technology.priority_slots[0], 73);
    assert_eq!(
        save.technology
            .initial_capability_value_by_nation_and_resource[0][0],
        41
    );
    assert_eq!(save.technology.tech_selector, 9);
    assert_eq!(save.technology.active_prerequisite_pair, [25, 0]);
    assert_eq!(save.map.pending_river_mouth_tile, -1);
    let LegacyMajorNationState::Auto(auto) = &save.major_nations[&MajorNationId::new(0)] else {
        panic!("expected computer control");
    };
    assert_eq!(
        auto.great_power.country.military_units[0].persistent_id,
        10_002
    );
    assert_eq!(
        auto.great_power.post_city.civilian_units[0].persistent_id,
        10_003
    );
    assert!(matches!(
        auto.missions.as_slice(),
        [LegacyMission {
            payload: LegacyMissionPayload::ScatteredShips(_),
            ..
        }]
    ));
    assert_eq!(save.help.trade_advice_detail_level, 1);
    assert!(matches!(
        LegacySaveV62::parse(&bytes[..bytes.len() - 1]),
        Err(LoadGameError::Truncated)
    ));
}

#[test]
fn v43_reports_read_short_length_prefixed_captions() {
    let mut bytes = vec![1, 0]; // one record
    bytes.extend([0; 8]);
    for nation in [0, 1] {
        bytes.push(nation);
        bytes.extend(b"\x03\0Ulm\x04\0Land");
        bytes.extend(1_u16.to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(b"\x06\0Cannon");
        bytes.extend(2_i16.to_le_bytes());
        bytes.extend(9_u32.to_le_bytes());
    }
    let mut stream = LegacyStream::new(&bytes);
    stream.save_version = 43;
    let reports = read_army_reports(&mut stream);
    assert!(!stream.is_truncated());
    let side = &reports[0].sides[1];
    assert_eq!(side.nation, 1);
    assert_eq!(side.name, "Ulm");
    assert_eq!(side.overlay, "Land");
    assert_eq!(side.children[0].name, "Cannon");
    assert_eq!(side.children[0].detail_identity, 9);
}

#[test]
fn truncated_saves_are_rejected_before_projection() {
    let bytes = parse_fixture(RETAIL_FIXTURE).to_bytes();
    for end in [
        0,
        7,
        8,
        11,
        MARKET_ABSOLUTE_OFFSET_V62,
        bytes.len() / 2,
        bytes.len() - 32,
        bytes.len() - 1,
    ] {
        assert!(
            matches!(
                load_game_from_bytes(&bytes[..end], game_context()),
                Err(LoadGameError::Truncated)
            ),
            "truncated save ending at byte {end}"
        );
    }
    load_game_from_bytes(&bytes, game_context()).unwrap();
}

#[test]
fn new_mission_class_headers_match_the_windows_archive() {
    let rewritten = parse_fixture(MIDGAME_NAVY_FIXTURE).to_bytes();
    for class in ["TDefendProvinceMission", "TControlSeaZoneMission"] {
        for bytes in [MIDGAME_NAVY_FIXTURE, &rewritten] {
            let start = bytes
                .windows(class.len())
                .position(|window| window == class.as_bytes())
                .unwrap();
            // MFC's new-class tag, schema and class name length.
            assert_eq!(
                &bytes[start - 6..start],
                &[0xff, 0xff, 1, 0, class.len() as u8, 0]
            );
        }
    }
}

#[test]
fn truncated_mission_tag_and_class_name_are_rejected_before_dispatch() {
    let class = b"TDefendProvinceMission";
    let start = MIDGAME_NAVY_FIXTURE
        .windows(class.len())
        .position(|bytes| bytes == class)
        .unwrap();
    // MFC writes a two-byte class tag, schema and name length before the name.
    for end in [start - 5, start - 1, start + 1] {
        assert!(matches!(
            load_game_from_bytes(&MIDGAME_NAVY_FIXTURE[..end], game_context()),
            Err(LoadGameError::Truncated)
        ));
    }
}

#[test]
fn missing_navy_mission_terminator_rejects_the_save() {
    let class = b"TControlSeaZoneMission";
    let start = MIDGAME_NAVY_FIXTURE
        .windows(class.len())
        .position(|bytes| bytes == class)
        .unwrap();
    // The common fields, two zones and four equipage words precede the ship list.
    let ships = start + class.len() + 11 + 4 + 16;
    assert_eq!(&MIDGAME_NAVY_FIXTURE[ships..ships + 4], &[0, 0, 0xff, 0xff]);
    assert!(matches!(
        load_game_from_bytes(&MIDGAME_NAVY_FIXTURE[..ships + 2], game_context()),
        Err(LoadGameError::Truncated)
    ));
}

#[test]
fn malformed_mission_tags_counts_and_ordinals_are_load_errors() {
    let class = b"TDefendProvinceMission";
    let start = MIDGAME_NAVY_FIXTURE
        .windows(class.len())
        .position(|bytes| bytes == class)
        .unwrap();
    let mut bytes = MIDGAME_NAVY_FIXTURE.to_vec();
    bytes[start - 6..start - 4].copy_from_slice(&0x8000_u16.to_le_bytes());
    assert!(matches!(
        load_game_from_bytes(&bytes, game_context()),
        Err(LoadGameError::InvalidRecord("mission class reference"))
    ));
    bytes[start - 6..start - 4].copy_from_slice(&1_u16.to_le_bytes());
    assert!(matches!(
        load_game_from_bytes(&bytes, game_context()),
        Err(LoadGameError::InvalidRecord("mission class tag"))
    ));
    bytes.copy_from_slice(MIDGAME_NAVY_FIXTURE);
    bytes[start] = b'X';
    assert!(
        matches!(load_game_from_bytes(&bytes, game_context()), Err(LoadGameError::UnsupportedMission(name)) if name == "XDefendProvinceMission")
    );

    // Common fields, present location, and five equipage words precede the unit count.
    let count = start + class.len() + 11 + 2 + 20;
    bytes.copy_from_slice(MIDGAME_NAVY_FIXTURE);
    assert_eq!(&bytes[count..count + 2], &[0, 0]);
    bytes[count..count + 2].copy_from_slice(&(-1_i16).to_le_bytes());
    assert!(matches!(
        load_game_from_bytes(&bytes, game_context()),
        Err(LoadGameError::InvalidRecord("army mission unit count"))
    ));
    bytes.splice(count..count + 2, [1, 0, 0, 0]);
    for ordinal in [0_i16, i16::MAX] {
        bytes[count + 2..count + 4].copy_from_slice(&ordinal.to_le_bytes());
        assert!(matches!(
            load_game_from_bytes(&bytes, game_context()),
            Err(LoadGameError::InvalidRecord("army mission unit ordinal"))
        ));
    }

    let class = b"TControlSeaZoneMission";
    let start = MIDGAME_NAVY_FIXTURE
        .windows(class.len())
        .position(|bytes| bytes == class)
        .unwrap();
    let ships = start + class.len() + 11 + 4 + 16;
    let mut bytes = MIDGAME_NAVY_FIXTURE.to_vec();
    bytes[ships..ships + 2].copy_from_slice(&i16::MAX.to_le_bytes());
    assert!(matches!(
        load_game_from_bytes(&bytes, game_context()),
        Err(LoadGameError::InvalidRecord("navy mission ship ordinal"))
    ));
}

#[test]
fn rejects_bad_map_and_simulation_values_before_resuming_play() {
    fn check(field: &str, corrupt: impl FnOnce(&mut LegacySaveV62)) {
        let mut save = parse_fixture(MIDGAME_NAVY_FIXTURE);
        corrupt(&mut save);
        assert!(
            matches!(load_game_from_bytes(&save.to_bytes(), game_context()), Err(LoadGameError::InvalidRecord(bad)) if bad == field),
            "{field}"
        );
    }
    check("active great power", |save| {
        save.simulation.active_nation = 7
    });
    check("military recruitment unit kind", |save| {
        let city = first_great_power_mut(save).city.as_mut().unwrap();
        let recruits = &mut city.production.orders.military_recruitment;
        recruits[MilitaryRecruitmentCategory::LightInfantry]
            .order
            .resource_type_index = i16::from(MilitaryUnitKind::Militia.retail());
    });
    check("ship task type", |save| {
        let city = first_great_power_mut(save).city.as_mut().unwrap();
        city.tasks.push(LegacyCityTask {
            order_slot: 0,
            remaining_attempts: 1,
            requested_amount: 1,
            already_queued: 0,
            ship: Some(LegacyShipConstruction {
                requested_ship_type: -1,
                waiting_for_order_advance: 0,
            }),
        });
    });
    check("ship zone ordinal", |save| {
        save.navy.ships[0].zone_ordinal = i16::MAX
    });
    check("port zone target", |save| {
        save.ocean.port_zones[0].zone.tile_or_terrain_id = -1
    });
    check("map view origin", |save| save.map.view_origin_tile = -1);
    check("ocean zone ordinal", |save| {
        save.ocean.zones[0].context_ordinal = -1
    });
    check("province linked tile count", |save| {
        save.map.provinces[0].linked_region_count = -1
    });
    check("technology research status", |save| {
        save.technology.research_status_by_nation[0][0] = 255
    });
    check("unit counter", |save| {
        save.simulation.persistent_unit_id_counter = i32::MAX
    });
    check("relationship record length", |save| {
        let list = &mut first_great_power_mut(save).prefix.turn_event_queue;
        list.record_size = 2;
        list.records = vec![vec![0, 0]];
    });
    check("diplomacy policy", |save| {
        let list = &mut first_great_power_mut(save).prefix.proposal_queue;
        list.record_size = 4;
        list.records = vec![relationship_record(0x135, 1)];
    });
}

#[test]
fn retail_manual_and_autosave_phases_resume_on_the_strategic_map() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    for saved_phase in [PhaseCode::HOME_PLACEMENT, PhaseCode::RETURN_TO_MAP] {
        save.simulation.turn_state_code = saved_phase.retail() as i16;

        let loaded = load_game_from_bytes(&save.to_bytes(), game_context()).unwrap();

        assert_eq!(loaded.game.turn.phase(), PhaseCode::STRATEGIC_MAP);
    }
}

#[test]
fn rejects_broken_task_force_references_before_entering_the_simulation() {
    let mut save = parse_fixture(MIDGAME_NAVY_FIXTURE);
    let index = save
        .navy
        .task_forces
        .iter()
        .position(|force| !force.ships.is_empty())
        .unwrap();
    let check = |save: &LegacySaveV62| {
        assert!(matches!(
            load_game_from_bytes(&save.to_bytes(), game_context()),
            Err(LoadGameError::InvalidTaskForce { index: bad }) if bad == index
        ));
    };
    let force = &mut save.navy.task_forces[index];
    let order = force.order;
    let marker = force.ingot_tile;
    force.order = 2;
    check(&save);
    save.navy.task_forces[index].order = order;
    save.navy.task_forces[index].ingot_tile = TileId::COUNT as i16;
    check(&save);
    save.navy.task_forces[index].ingot_tile = marker;
    let member = save.navy.task_forces[index].ships[0];
    save.navy.task_forces[index].ships[0][0] = -1;
    check(&save);
    save.navy.task_forces[index].ships[0] = member;
    save.navy.task_forces[index].ships.push(member);
    check(&save);
}

#[test]
fn only_the_ship_count_marks_an_admiral_without_a_ship() {
    let mut save = parse_fixture(MIDGAME_NAVY_FIXTURE);
    let count = save.navy.ships.len() as i16;
    save.navy.admirals.push(LegacyAdmiral {
        nation: 0,
        name: "Nelson".to_owned(),
        experience: 0,
        ship_index: count,
    });
    assert!(load_game_from_bytes(&save.to_bytes(), game_context()).is_ok());
    for ordinal in [-1, count + 1] {
        save.navy.admirals[0].ship_index = ordinal;
        assert!(matches!(
            load_game_from_bytes(&save.to_bytes(), game_context()),
            Err(LoadGameError::InvalidRecord("admiral ship ordinal"))
        ));
    }
}

#[test]
fn rejects_a_ship_that_sails_in_two_task_forces() {
    let mut save = parse_fixture(MIDGAME_NAVY_FIXTURE);
    let force = parse_fixture(MIDGAME_NAVY_FIXTURE)
        .navy
        .task_forces
        .into_iter()
        .find(|force| !force.ships.is_empty())
        .unwrap();
    save.navy.task_forces.push(force);
    assert!(matches!(
        load_game_from_bytes(&save.to_bytes(), game_context()),
        Err(LoadGameError::InvalidNavy(InvalidNavy::SharedShip(_)))
    ));
}

#[test]
fn retail_midgame_navy_round_trips_semantics_and_navy_records() {
    let retail = parse_fixture(MIDGAME_NAVY_FIXTURE);
    assert!(!retail.navy.task_forces.is_empty());
    assert!(
        navy_missions(&retail)
            .iter()
            .any(|mission| !mission.ship_ordinals.is_empty())
    );
    assert!(city_tasks(&retail).is_empty());
    assert!(city_transport_requests(&retail).is_empty());

    let original = retail.game_state(game_context()).unwrap();
    let written = export_fixture(&retail, &original);

    assert_eq!(
        encoded_navy_records(&written),
        encoded_navy_records(&retail)
    );
    let expected = expected_after_reload(&retail);
    assert_eq!(written.game_state(game_context()).unwrap(), expected);
    let loaded = load_game_from_bytes(&written.to_bytes(), game_context())
        .expect("a midgame navy save loads through the public boundary");
    assert_eq!(loaded.game, expected);
}

#[test]
fn attack_and_naval_missions_retain_their_archive_classes_and_payloads() {
    let source = parse_fixture(RETAIL_FIXTURE);
    let mut parts = source.game_state_parts(game_context()).unwrap();
    let attack = AttackMissionState {
        army: ArmyMissionState {
            required_equipage_bits: [1, 2, 3, 4, 5],
            units: Default::default(),
        },
        present_province: None,
        target_province: ProvinceId::new(4),
        amassing_province: Some(ProvinceId::new(2)),
    };
    let navy = NavyMissionState {
        target_zone: None,
        resolved_port_zone: None,
        selected_ship: None,
        task_force: None,
        state: NavyMissionSelection::AssembleAtPort,
        required_equipage_bits: [0; 4],
        ships: Default::default(),
    };
    parts.missions[0].data = MissionData::AttackProvince(attack.clone());
    parts.missions[1].data = MissionData::Invade {
        attack: attack.clone(),
        beachhead: None,
    };
    parts.missions[2].data = MissionData::Beachhead(navy.clone());
    parts.missions[3].data = MissionData::BlockadePort {
        navy: navy.clone(),
        port_zone: OceanZoneId::new(1),
    };
    let mut expected = parts.missions.clone();
    expected[1].data = MissionData::Invade {
        attack,
        beachhead: Some(navy),
    };

    let bytes = export_fixture(&source, &parts.with_loaded_stacks()).to_bytes();
    for class in [
        "TAttackProvinceMission",
        "TInvadeMission",
        "TBeachheadMission",
        "TBlockadePortMission",
    ] {
        assert!(
            bytes
                .windows(class.len())
                .any(|name| name == class.as_bytes()),
            "missing {class}"
        );
    }
    let loaded = parse_fixture(&bytes)
        .game_state_parts(game_context())
        .unwrap();
    assert!(loaded.missions.iter().eq(expected.iter()));
}

#[test]
fn turn_flow_status_flags_project_and_persist_through_v62() {
    let mut retail = parse_fixture(RETAIL_FIXTURE);
    retail.simulation.turn_flow_status_flags = 0x1051;
    let state = retail.game_state(game_context()).unwrap();
    assert_eq!(state.turn.turn_flow_status_flags, 0x1051);

    let written = export_fixture(&retail, &state);
    assert_eq!(written.simulation.turn_flow_status_flags, 0x1051);
    assert_eq!(
        parse_fixture(&written.to_bytes())
            .simulation
            .turn_flow_status_flags,
        0x1051
    );
}

fn navy_missions(save: &LegacySaveV62) -> Vec<&LegacyNavyMission> {
    save.major_nations
        .values()
        .filter_map(|nation| match nation {
            LegacyMajorNationState::Auto(auto) => Some(&auto.missions),
            LegacyMajorNationState::Other(_) => None,
        })
        .flatten()
        .filter_map(|mission| match &mission.payload {
            LegacyMissionPayload::Invade { beachhead, .. } => Some(beachhead),
            LegacyMissionPayload::ControlSeaZone(navy)
            | LegacyMissionPayload::Escort(navy)
            | LegacyMissionPayload::ScatteredShips(navy)
            | LegacyMissionPayload::Beachhead(navy)
            | LegacyMissionPayload::BlockadePort { navy, .. } => Some(navy),
            LegacyMissionPayload::DefendProvince(_) | LegacyMissionPayload::AttackProvince(_) => {
                None
            }
        })
        .collect()
}

fn encoded_navy_records(save: &LegacySaveV62) -> Vec<u8> {
    let mut writer = LegacyWriter::new();
    save.navy.write(&mut writer);
    for mission in navy_missions(save) {
        write_navy_mission(&mut writer, mission);
    }
    writer.into_bytes()
}

#[test]
fn export_restores_the_retail_city_order_recipes() {
    // All 47 orders carry their own product and recipe fields. Retail
    // restores these verbatim, including divisors in TUnitOrder::MaxOrder.
    fn encoded_orders(save: &LegacySaveV62) -> Vec<u8> {
        let mut writer = LegacyWriter::new();
        for nation in save.major_nations.values() {
            if let Some(city) = &nation.great_power().city {
                city.production.orders.write(&mut writer);
            }
        }
        writer.into_bytes()
    }

    let retail = parse_fixture(RETAIL_FIXTURE);
    let game = retail.game_state(game_context()).unwrap();
    let written = export_fixture(&retail, &game);
    assert_eq!(encoded_orders(&written), encoded_orders(&retail));
}

#[test]
fn retail_midgame_city_tasks_round_trip_semantics_and_task_records() {
    let retail = parse_fixture(MIDGAME_CITY_TASKS_FIXTURE);
    assert!(retail.navy.task_forces.is_empty());
    assert!(!city_tasks(&retail).is_empty());
    assert!(city_transport_requests(&retail).is_empty());

    let original = retail.game_state(game_context()).unwrap();
    let written = export_fixture(&retail, &original);

    assert_eq!(encoded_city_tasks(&written), encoded_city_tasks(&retail));
    let expected = expected_after_reload(&retail);
    assert_eq!(written.game_state(game_context()).unwrap(), expected);
    let loaded = load_game_from_bytes(&written.to_bytes(), game_context())
        .expect("a midgame city-task save loads through the public boundary");
    assert_eq!(loaded.game, expected);
}

fn city_tasks(save: &LegacySaveV62) -> Vec<&LegacyCityTask> {
    save.major_nations
        .values()
        .filter_map(|nation| nation.great_power().city.as_ref())
        .flat_map(|city| &city.tasks)
        .collect()
}

fn encoded_city_tasks(save: &LegacySaveV62) -> Vec<u8> {
    let mut writer = LegacyWriter::new();
    for city in save
        .major_nations
        .values()
        .filter_map(|nation| nation.great_power().city.as_ref())
    {
        write_city_tasks(&mut writer, &city.tasks);
    }
    writer.into_bytes()
}

#[test]
fn retail_midgame_transport_requests_round_trip_semantics_and_records() {
    let retail = parse_fixture(MIDGAME_TRANSPORT_REQUESTS_FIXTURE);
    assert!(retail.navy.task_forces.is_empty());
    assert!(city_tasks(&retail).is_empty());
    assert!(!city_transport_requests(&retail).is_empty());

    let original = retail.game_state(game_context()).unwrap();
    let written = export_fixture(&retail, &original);

    assert_eq!(
        encoded_city_transport_requests(&written),
        encoded_city_transport_requests(&retail)
    );
    let expected = expected_after_reload(&retail);
    assert_eq!(written.game_state(game_context()).unwrap(), expected);
    let loaded = load_game_from_bytes(&written.to_bytes(), game_context())
        .expect("a midgame transport-request save loads through the public boundary");
    assert_eq!(loaded.game, expected);
}

fn city_transport_requests(save: &LegacySaveV62) -> Vec<&LegacyCityTransportRequest> {
    save.major_nations
        .values()
        .filter_map(|nation| nation.great_power().city.as_ref())
        .flat_map(|city| &city.transport_requests)
        .collect()
}

fn encoded_city_transport_requests(save: &LegacySaveV62) -> Vec<u8> {
    let mut writer = LegacyWriter::new();
    for city in save
        .major_nations
        .values()
        .filter_map(|nation| nation.great_power().city.as_ref())
    {
        write_city_transport_requests(&mut writer, &city.transport_requests);
    }
    writer.into_bytes()
}

fn push_be_i16(bytes: &mut Vec<u8>, value: i16) {
    bytes.extend_from_slice(&value.to_be_bytes());
}

fn nonzero_steel_order_payload() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(66);
    // Retail overwrites this first constructor product with the second
    // product word, so keep them deliberately different.
    for value in [99_i16, 3, 2, 11] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    for resource in 0..RESOURCE_KIND_COUNT {
        let tracked =
            if resource == ResourceKind::Coal as usize || resource == ResourceKind::Iron as usize {
                3_i16
            } else {
                0_i16
            };
        bytes.extend_from_slice(&tracked.to_le_bytes());
    }
    bytes.extend_from_slice(&27_i32.to_le_bytes());
    for value in [5_i16, 4, 3, 2] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes
}

#[test]
fn decodes_nonzero_item_order_field_sequence() {
    let bytes = nonzero_steel_order_payload();
    let mut stream = LegacyStream::new(&bytes);

    let state = LegacyItemOrder::read(&mut stream);

    assert_eq!(state.order.resource_type_index, 11);
    assert_eq!(state.order.quantity, 3);
    assert_eq!(state.order.limiting_constraint, 2);
    assert_eq!(state.order.tracking_slots[ResourceKind::Coal], 3);
    assert_eq!(state.order.tracking_slots[ResourceKind::Iron], 3);
    assert_eq!(state.order.accumulated_value, 27);
    assert_eq!(state.requested_quantity, 5);
}

fn valid_diplomacy_payload() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DIPLOMACY_SERIALIZED_SIZE_V62);
    for index in 0..NATION_COUNT * NATION_COUNT {
        push_be_i16(&mut bytes, if index == 0 { 0x1234 } else { 90 });
    }
    for _ in 0..NATION_COUNT * NATION_COUNT {
        push_be_i16(&mut bytes, DiplomaticRelationship::Peace.retail());
    }
    for index in 0..NATION_COUNT * NATION_COUNT {
        push_be_i16(&mut bytes, if index == 0 { 7 } else { -1 });
    }
    for index in 0..PROVINCE_COUNT {
        push_be_i16(&mut bytes, if index == 0 { 0x2345 } else { 0 });
    }
    bytes.extend(std::iter::once(6).chain(std::iter::repeat_n(0xff, PROVINCE_COUNT - 1)));
    bytes.extend_from_slice(&0x3456_i16.to_le_bytes());
    for index in 0..NATION_COUNT * NATION_COUNT {
        push_be_i16(
            &mut bytes,
            if index == 1 {
                DiplomaticMissionLevel::Embassy.retail()
            } else {
                DiplomaticMissionLevel::None.retail()
            },
        );
    }
    push_be_i16(&mut bytes, 6);
    push_be_i16(&mut bytes, -1);
    push_be_i16(&mut bytes, 1);
    push_be_i16(&mut bytes, 2);
    push_be_i16(&mut bytes, 3);
    for index in 0..MINOR_NATION_COUNT {
        push_be_i16(&mut bytes, if index == 0 { 5 } else { -1 });
    }
    for _ in 0..MINOR_NATION_COUNT {
        push_be_i16(&mut bytes, -1);
    }
    assert_eq!(bytes.len(), DIPLOMACY_SERIALIZED_SIZE_V62);
    bytes
}

#[test]
fn reads_phase_six_inputs_from_their_exact_v62_offsets() {
    let mut bytes = RETAIL_FIXTURE.to_vec();
    bytes[DIPLOMACY_YEAR_TERM_ABSOLUTE_OFFSET_V62..DIPLOMACY_YEAR_TERM_ABSOLUTE_OFFSET_V62 + 2]
        .copy_from_slice(&(-1234_i16).to_le_bytes());
    let category = 6;
    let nation_slot = 22;
    let maximum_offset = MARKET_ABSOLUTE_OFFSET_V62
        + category * MARKET_ROW_SERIALIZED_SIZE_V62
        + MARKET_MAXIMUM_OFFER_OFFSET_V62
        + nation_slot * std::mem::size_of::<i16>();
    assert_eq!(maximum_offset, 0x1f11);
    bytes[maximum_offset..maximum_offset + 2].copy_from_slice(&321_i16.to_be_bytes());
    bytes[TECH_ABSOLUTE_OFFSET_V62 + TECH_ADVANCED_IRON_WORKING_OFFSET_V62] = 1;
    bytes[TECH_ABSOLUTE_OFFSET_V62 + TECH_MARINE_ENGINEERING_OFFSET_V62] = 1;
    assert_eq!(
        TECH_ABSOLUTE_OFFSET_V62 + TECH_ADVANCED_IRON_WORKING_OFFSET_V62,
        0x3c9e
    );
    assert_eq!(
        TECH_ABSOLUTE_OFFSET_V62 + TECH_MARINE_ENGINEERING_OFFSET_V62,
        0x3ca1
    );

    let save = parse_fixture(&bytes);
    let state = save.game_state(game_context()).unwrap();
    assert_eq!(state.turn.diplomacy_year_term_raw, -1234);
    assert!(state.technology.industry_enabled_by_slot[IndustryCapabilitySlot::Armory]);
    assert!(state.technology.industry_enabled_by_slot[IndustryCapabilitySlot::PowerPlant]);
    assert_eq!(
        state.market.rows[TradeCommodity::Oil].maximum_offer_by_nation[NationId::new(22)],
        321
    );
}

#[test]
fn technology_decoder_reads_retail_resource_type_fields() {
    let mut bytes = [0_u8; TECH_SERIALIZED_SIZE_V62];
    bytes[TECH_ADVANCED_IRON_WORKING_OFFSET_V62] = 1;
    bytes[TECH_MARINE_ENGINEERING_OFFSET_V62] = 1;
    bytes[4 * std::mem::size_of::<i16>()..5 * std::mem::size_of::<i16>()]
        .copy_from_slice(&17_i16.to_be_bytes());
    bytes[TECH_GLOBAL_UNLOCK_FLAGS_OFFSET_V62 + TECH_OIL_DRILLING_ID] = 1;
    bytes[TECH_INDUSTRY_ENABLED_OFFSET_V62
        + usize::from(IndustryCapabilitySlot::OilRefinery.retail())] = 1;
    bytes[TECH_ABILITY_ACTIVE_ROWS_OFFSET_V62
        + 2 * TECH_ABILITY_ACTIVE_ROW_SIZE
        + MilitaryUnitKind::SiegeArtillery as usize] = 1;
    bytes[TECH_ORDER_CAP_ROWS_OFFSET_V62
        + 2 * TECH_ORDER_CAP_ROW_SIZE
        + TECH_ADVANCED_IRON_WORKING_ID] = 2;
    bytes[TECH_ORDER_CAP_ROWS_OFFSET_V62 + 3 * TECH_ORDER_CAP_ROW_SIZE + TECH_OIL_DRILLING_ID] = 2;
    bytes[TECH_ORDER_CAP_ROWS_OFFSET_V62 + 4 * TECH_ORDER_CAP_ROW_SIZE + 4] = 1;
    bytes[TECH_SELECTED_SHIP_TYPES_OFFSET_V62
        + 2 * TECH_SELECTED_SHIP_TYPES_ROW_SIZE
        + ShipType::ArmoredCruiser as usize] = 1;
    bytes[TECH_UNIVERSITY_AVAILABILITY_OFFSET_V62
        + TECH_UNIVERSITY_AVAILABILITY_ROW_SIZE
        + CivilianUnitKind::Driller as usize] = 1;
    let requirement_offset = TECH_FINAL_REQUIREMENT_LEVELS_OFFSET_V62
        + TECH_REQUIREMENT_LEVELS_ROW_SIZE
        + ResourceKind::Oil as usize * std::mem::size_of::<i16>();
    bytes[requirement_offset..requirement_offset + 2].copy_from_slice(&3_i16.to_be_bytes());
    let mut stream = LegacyStream::new(&bytes);
    let technology = read_technology_state(&mut stream);
    assert_eq!(technology.priority_slots[4], 17);
    assert_eq!(
        technology.per_technology_unlock_flags[TECH_OIL_DRILLING_ID],
        1
    );
    assert_eq!(
        technology.resource_type_enabled[usize::from(IndustryCapabilitySlot::OilRefinery.retail())],
        1
    );
    assert_eq!(
        technology.ability_active_by_nation[2][MilitaryUnitKind::SiegeArtillery as usize],
        1
    );
    assert_eq!(
        technology.research_status_by_nation[2][TECH_ADVANCED_IRON_WORKING_ID],
        2
    );
    assert_eq!(
        technology.research_status_by_nation[3][TECH_OIL_DRILLING_ID],
        2
    );
    assert_eq!(technology.research_status_by_nation[4][4], 1);
    assert_eq!(
        technology.selected_resource_type_by_nation[2][ShipType::ArmoredCruiser as usize],
        1
    );
    assert_eq!(
        technology.university_recruitment_availability[1][CivilianUnitKind::Driller as usize],
        1
    );
    assert_eq!(
        technology.capability_value_by_nation_and_resource[1][ResourceKind::Oil as usize],
        3
    );
}

#[test]
fn technology_round_trip_preserves_independent_university_and_industry_rows() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    let nation = MajorNationId::new(0);
    save.technology.research_status_by_nation[0][Technology::BessemerConverter as usize] = 1;
    save.technology.research_status_by_nation[0][Technology::OilDrilling as usize] = 0;
    save.technology.university_recruitment_availability[0][CivilianUnitKind::Driller as usize] = 1;
    save.technology.capability_value_by_nation_and_resource[0][ResourceKind::Oil as usize] = 3;
    save.technology.resource_type_enabled
        [usize::from(IndustryCapabilitySlot::PowerPlant.retail())] = 1;

    let parts = save.game_state_parts(game_context()).unwrap();
    let game = parts.with_loaded_stacks();
    let technology = &game.technology;
    assert_eq!(technology.fort_level_cap(nation), FortLevel::Two);
    assert!(!technology.researched(nation, Technology::OilDrilling));
    let university = &technology.university_by_nation[nation];
    assert!(university.available[CivilianUnitKind::Driller]);
    assert_eq!(
        university.requirement_levels[ResourceKind::Oil],
        UniversityRequirementLevel::Three
    );
    assert_eq!(technology.naval_production_capacity(7, 4), 4);

    let written = export_fixture(&save, &game);
    let loaded = parse_fixture(&written.to_bytes())
        .game_state(game_context())
        .unwrap();
    assert_eq!(&loaded.technology, technology);
}

#[test]
fn projects_advanced_production_unlock_from_the_exact_v62_flag() {
    let mut bytes = RETAIL_FIXTURE.to_vec();
    let offset = TECH_ABSOLUTE_OFFSET_V62 + TECH_GLOBAL_UNLOCK_FLAGS_OFFSET_V62;
    bytes[offset + TECH_OIL_DRILLING_ID] = 0;
    let locked = parse_fixture(&bytes).game_state(game_context()).unwrap();
    assert!(!locked.technology.advanced_production_unlocked());

    bytes[offset + TECH_OIL_DRILLING_ID] = 1;
    let unlocked = parse_fixture(&bytes).game_state(game_context()).unwrap();
    assert!(unlocked.technology.advanced_production_unlocked());
}

#[test]
fn market_shorts_match_when_projecting_directly_or_through_bytes() {
    let source = parse_fixture(RETAIL_FIXTURE);
    let mut parts = source.game_state_parts(game_context()).unwrap();
    let row = &mut parts.market.rows[TradeCommodity::Arms];
    row.price = 32_768;
    row.offer_count = -32_769;
    let save = export_fixture(&source, &parts.with_loaded_stacks());
    let game = save.game_state(game_context()).unwrap();
    let row = &game.market.rows[TradeCommodity::Arms];
    assert_eq!((row.price, row.offer_count), (-32_768, 32_767));
    assert_eq!(&game.market, &parse_fixture(&save.to_bytes()).market);
}

#[test]
fn trade_current_offer_decoder_keeps_signed_nation_slots() {
    const MARKET_CURRENT_OFFER_OFFSET_V62: usize = 0x14;
    let mut bytes = [0_u8; MARKET_ROW_SERIALIZED_SIZE_V62];
    bytes[..2].copy_from_slice(&i16::MIN.to_le_bytes());
    bytes[MARKET_CURRENT_OFFER_OFFSET_V62..MARKET_CURRENT_OFFER_OFFSET_V62 + 2]
        .copy_from_slice(&(-3_i16).to_be_bytes());
    bytes[MARKET_CURRENT_OFFER_OFFSET_V62 + 22 * 2..MARKET_CURRENT_OFFER_OFFSET_V62 + 22 * 2 + 2]
        .copy_from_slice(&4_i16.to_be_bytes());

    let mut stream = LegacyStream::new(&bytes);
    let row = read_trade_market_row(&mut stream);
    assert_eq!(row.previous_price, i32::from(i16::MIN));
    assert_eq!(row.current_offer_by_nation[NationId::new(0)], -3);
    assert_eq!(row.current_offer_by_nation[NationId::new(22)], 4);
}

#[test]
fn trade_maximum_decoder_keeps_all_nation_slots() {
    let mut bytes = [0_u8; MARKET_ROW_SERIALIZED_SIZE_V62];
    bytes[MARKET_MAXIMUM_OFFER_OFFSET_V62..MARKET_MAXIMUM_OFFER_OFFSET_V62 + 2]
        .copy_from_slice(&17_i16.to_be_bytes());
    bytes[MARKET_MAXIMUM_OFFER_OFFSET_V62 + 22 * 2..MARKET_MAXIMUM_OFFER_OFFSET_V62 + 22 * 2 + 2]
        .copy_from_slice(&222_i16.to_be_bytes());

    let mut stream = LegacyStream::new(&bytes);
    let row = read_trade_market_row(&mut stream);
    assert_eq!(row.maximum_offer_by_nation[NationId::new(0)], 17);
    assert_eq!(row.maximum_offer_by_nation[NationId::new(22)], 222);
}

#[test]
fn reads_the_exact_v62_diplomacy_payload_and_endianness() {
    let bytes = valid_diplomacy_payload();
    let mut stream = LegacyStream::new(&bytes);
    let diplomacy = LegacyDiplomacyState::read(&mut stream);

    assert_eq!(diplomacy.relation_standing_scores[0], 0x1234);
    assert_eq!(diplomacy.relation_turn_stamp_matrix[0], 7);
    assert_eq!(diplomacy.relation_code_matrix[0], 0x2345);
    assert_eq!(diplomacy.pending_policy_code_matrix[0], 6);
    assert_eq!(diplomacy.last_diplomatic_effort_turn, 0x3456);
    assert_eq!(
        diplomacy.relation_side_effect_matrix[1],
        DiplomaticMissionLevel::Embassy.retail()
    );
    assert_eq!(diplomacy.congress_leadership, [6, -1]);
    assert_eq!(diplomacy.congress_support, [1, 2, 3]);
    assert_eq!(diplomacy.special_relation_source_slots[0], 5);
}

fn first_great_power_mut(save: &mut LegacySaveV62) -> &mut LegacyGreatPowerState {
    match &mut save.major_nations[0] {
        LegacyMajorNationState::Auto(nation) => &mut nation.great_power,
        LegacyMajorNationState::Other(nation) => nation,
    }
}

#[test]
fn country_form_survives_load_and_resave_for_localized_templates() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    save.simulation.language_code = u32::from_le_bytes(*b"fra\0");
    let nation = *save.major_nations.keys().next().unwrap();
    first_great_power_mut(&mut save).country.alternate_identity = "mNord".into();
    let session = load_game_from_bytes(&save.to_bytes(), game_context()).unwrap();
    let exported = LegacySaveV62::from_game_state(
        &session.game,
        session.map_view_origin,
        &session.city_windows,
        &session.help_index,
        session.settings,
        "Forms",
    );
    assert_eq!(
        exported.major_nations[&nation]
            .great_power()
            .country
            .alternate_identity,
        "mNord"
    );
}

fn relationship_record(value: i16, source: i16) -> Vec<u8> {
    [value.to_le_bytes(), source.to_le_bytes()].concat()
}

#[test]
fn relationship_queues_round_trip_in_stable_source_order_without_rng_draws() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    let prefix = &mut first_great_power_mut(&mut save).prefix;
    prefix.turn_event_queue.records = vec![
        relationship_record(-7, 2),
        relationship_record(9, 0),
        relationship_record(-8, 2),
    ];
    prefix.proposal_queue.records = vec![
        relationship_record(0x134, 5),
        relationship_record(0x12d, 1),
        relationship_record(0x12e, 5),
    ];
    let mut rng = game_context();
    rng.seed_crt(0x1234_5678);

    let mut parts = save.game_state_parts(rng).unwrap();
    let nation = MajorNationId::new(0);
    let pending = &mut parts.pending.nations[nation];
    assert_eq!(
        pending.turn_events,
        vec![
            DiplomacyNotice {
                source: NationId::new(0),
                code: 9,
            },
            DiplomacyNotice {
                source: NationId::new(2),
                code: -7,
            },
            DiplomacyNotice {
                source: NationId::new(2),
                code: -8,
            },
        ]
    );
    assert_eq!(
        pending.proposals,
        vec![
            DiplomacyProposal {
                source: NationId::new(1),
                policy: DiplomacyPolicy::JoinEmpire,
            },
            DiplomacyProposal {
                source: NationId::new(5),
                policy: DiplomacyPolicy::BuildEmbassy,
            },
            DiplomacyProposal {
                source: NationId::new(5),
                policy: DiplomacyPolicy::Alliance,
            },
        ]
    );
    // Exercise the writer's ordering independently of the loader.
    pending.turn_events.rotate_left(1);
    pending.proposals.rotate_left(1);
    let state = parts.with_loaded_stacks();
    let written = LegacySaveV62::from_game_state(
        &state,
        save.map_view_origin(),
        &save.city_window_layout(),
        &save.help,
        SavedSettings::default(),
        &save.header.save_label,
    );
    let encoded = parse_fixture(&written.to_bytes());
    let prefix = &encoded.major_nations[&nation].great_power().prefix;
    assert_eq!(
        prefix.turn_event_queue.records,
        [
            relationship_record(9, 0),
            relationship_record(-7, 2),
            relationship_record(-8, 2)
        ]
    );
    assert_eq!(
        prefix.proposal_queue.records,
        [
            relationship_record(0x12d, 1),
            relationship_record(0x134, 5),
            relationship_record(0x12e, 5)
        ]
    );
    assert_eq!(state.rng, rng);
}

#[test]
fn projects_exact_fixture_phase_ten_inputs_and_ocean() {
    let save = parse_fixture(RETAIL_FIXTURE);
    assert_eq!(save.ocean.zones.len(), 60);
    assert_eq!(save.ocean.port_zones.len(), 23);
    let state = save.game_state(game_context()).unwrap();
    let expected_mission_queued = [[22, 66], [42, 65], [26, 64], [21, 63], [8, 62], [11, 61]];
    let expected_provinces = [
        [79, 80, 89, 90, 91, 100, 101, 111],
        [32, 43, 44, 45, 55, 56, 57, 58],
        [42, 53, 54, 66, 67, 68, 74, 75],
        [1, 2, 9, 10, 18, 19, 28, 29],
        [26, 27, 38, 39, 40, 41, 51, 52],
        [85, 86, 87, 97, 98, 107, 108, 109],
    ];
    for (slot, (expected_zones, expected_provinces)) in expected_mission_queued
        .into_iter()
        .zip(expected_provinces)
        .enumerate()
    {
        let major = state.nations.major(MajorNationId::new(slot as u8));
        let auto = major.auto.as_ref().unwrap();
        let targets = &auto.zone_targets;
        assert_eq!(targets.len(), 83);
        let mut expected_targets = vec![AiTargetState::Unmarked; 83];
        for ordinal in expected_zones {
            expected_targets[ordinal] = AiTargetState::MissionQueued;
        }
        assert_eq!(targets, &expected_targets);

        let province_targets = &auto.province_targets;
        for province in ProvinceId::all() {
            let expected = if expected_provinces.contains(&province.get()) {
                AiTargetState::MissionQueued
            } else {
                AiTargetState::Unmarked
            };
            assert_eq!(province_targets[province], expected);
        }
        assert_eq!(major.economy.military_budget.army_movement_budget, 15);
    }
    let human = state.nations.major(MajorNationId::new(6));
    assert!(human.auto.is_none());
    assert_eq!(human.economy.military_budget.army_movement_budget, 15);
    for province in ProvinceId::all() {
        assert_eq!(
            state.provinces[province].development_stage,
            ProvinceDevelopmentStage::None
        );
        assert!(
            MajorNationId::all()
                .all(|nation| !state.provinces[province].explored_by_majors[nation])
        );
    }
    assert_eq!(state.ocean.zones.len(), 83);
    for saved in &save.ocean.zones {
        let ZoneKind::Zone(zone) = &state.ocean.zones[saved.context_ordinal as usize] else {
            panic!("saved base zone projected as a port zone")
        };
        assert_projected_zone(zone, saved);
    }
    for saved in &save.ocean.port_zones {
        let ZoneKind::PortZone(port) = &state.ocean.zones[saved.zone.context_ordinal as usize]
        else {
            panic!("saved port zone projected as a base zone")
        };
        assert_projected_zone(&port.zone, &saved.zone);
        assert_eq!(port.port_tile.get(), saved.port_tile_index as u16);
        assert_eq!(port.zone.primary_neighbors.len(), 1);
        let linked = usize::from(port.zone.primary_neighbors[0].get());
        let ZoneKind::Zone(linked_zone) = &state.ocean.zones[linked] else {
            panic!("port zone linked to another port zone")
        };
        assert!(
            linked_zone
                .primary_neighbors
                .contains(&OceanZoneId::new(saved.zone.context_ordinal as u16))
        );
        let tile = usize::from(port.port_tile.get());
        assert_eq!(
            state.map[port.port_tile]
                .former_owner_nation
                .and_then(TileOwnerTag::nation)
                .unwrap()
                .get(),
            save.map.tiles[tile].former_owner_nation as u8,
        );
    }
    assert_eq!(state.ocean.routes.len(), save.ocean.route_segments.len());
    for (route, &[start_row, start_column, end_row, end_column]) in
        state.ocean.routes.iter().zip(&save.ocean.route_segments)
    {
        assert_eq!(
            *route,
            OceanRoute {
                start_column,
                start_row,
                end_column,
                end_row,
            }
        );
    }
}

fn assert_projected_zone(zone: &Zone, saved: &LegacyZone) {
    assert_eq!(zone.display_name, saved.display_name);
    assert_eq!(
        zone.status_code,
        (saved.status_code != -1).then_some(saved.status_code)
    );
    assert_eq!(
        zone.target_tile.map(TileId::get),
        (saved.tile_or_terrain_id != -1).then_some(saved.tile_or_terrain_id as u16)
    );
    assert_eq!(
        zone.seed_owner.map(TileOwnerTag::get),
        (saved.seed_nation_id != -1).then_some(saved.seed_nation_id as u8)
    );
    assert_eq!(
        zone.active_tile.map(TileId::get),
        (saved.active_tile_index != -1).then_some(saved.active_tile_index as u16)
    );
}

#[test]
fn interior_order_metrics_keep_retail_slots_and_big_endian_values() {
    // First interior minister's complete order table in beginning_of_game.imp.
    let mut bytes = RETAIL_FIXTURE.to_vec();
    let metrics = (0_i16..61).flat_map(i16::to_be_bytes).collect::<Vec<_>>();
    let block = 0x4eb78..0x4eb78 + metrics.len();
    bytes[block.clone()].copy_from_slice(&metrics);
    let mut save = parse_fixture(&bytes);
    let raw = first_great_power_mut(&mut save)
        .ministers
        .interior
        .as_ref()
        .unwrap();
    assert_eq!(
        (raw.opaque_order_metric_33, raw.opaque_order_metric_52),
        (33, 52)
    );
    assert_eq!(&save.to_bytes()[block], metrics.as_slice());

    let game = save.game_state(game_context()).unwrap();
    let minister = &game
        .nations
        .major(MajorNationId::new(0))
        .economy
        .interior_civilian;
    let demand = &minister.city_order_demand;
    assert_eq!(minister.resource_order_metrics[ResourceKind::Gold], 22);
    assert_eq!(demand.training.into_array(), [23, 24]);
    assert_eq!(
        demand.military_recruitment.into_array(),
        [25, 26, 27, 28, 29, 30, 31, 32]
    );
    assert_eq!(
        demand.civilian_recruitment.into_array(),
        [34, 35, 36, 37, 38, 39, 40, 41, 42]
    );
    assert_eq!(demand.ships.into_array(), [43, 44, 45, 46, 47, 48, 49, 50]);
    assert_eq!(demand.transport_capacity, 51);
    assert_eq!(demand.expansions.into_array(), [53, 54, 55, 56, 57, 58, 59]);
    assert_eq!(demand.population_growth, 60);
}

#[test]
fn retail_projection_preserves_minister_identity_and_direct_state() {
    let save = parse_fixture(RETAIL_FIXTURE);
    let state = save.game_state(game_context()).unwrap();
    let exported = export_fixture(&save, &state);
    assert_eq!(
        &exported.simulation.game_setup.defense_minister_policy_ids[..6],
        &save.simulation.game_setup.defense_minister_policy_ids[..6]
    );
    assert_eq!(
        state
            .nations
            .major(MajorNationId::new(2))
            .auto
            .as_ref()
            .unwrap()
            .defense_minister,
        DefenseMinisterPersonality::Bully,
    );
    assert_eq!(
        save.simulation.game_setup.foreign_minister_policy_ids,
        [1, 4, 2, 4, 3, 5, 3]
    );
    assert_eq!(
        state
            .nations
            .majors()
            .map(|nation| nation.economy.ministers.foreign_minister_personality)
            .collect::<Vec<_>>(),
        [
            ForeignMinisterPersonality::Trader,
            ForeignMinisterPersonality::Bill,
            ForeignMinisterPersonality::Textile,
            ForeignMinisterPersonality::Bill,
            ForeignMinisterPersonality::Diplomat,
            ForeignMinisterPersonality::Ted,
            ForeignMinisterPersonality::Base,
        ]
    );
    assert_eq!(
        state
            .nations
            .majors()
            .map(|nation| nation.economy.ministers.foreign_minister_skill_index)
            .collect::<Vec<_>>(),
        [0, 4, 0, 4, 0, 5, 0]
    );
    assert!(state.nations.majors().enumerate().all(|(index, nation)| {
        let expansions = if index < 6 {
            ExpansionOrderTable::from_array([2, 1, 2, 0, 2, 0, 0])
        } else {
            ExpansionOrderTable::default()
        };
        let mut expected_interior = InteriorCivilianState::default();
        expected_interior.city_order_demand.expansions = expansions;
        nation.economy.development_grant_by_nation == DevelopmentGrants::default()
            && nation.economy.ministers.defense_minister_skill_index == 0
            && nation.economy.interior_civilian == expected_interior
    }));
    assert_eq!(
        state
            .nations
            .majors()
            .map(|nation| nation.towns.keys().next().copied())
            .collect::<Vec<_>>(),
        [3_494, 2_992, 2_862, 1_563, 1_420, 4_555, 1_685].map(|tile| Some(TileId::new(tile)))
    );
    assert_eq!(
        state
            .nations
            .major(MajorNationId::new(6))
            .economy
            .ministers
            .foreign_minister_personality,
        ForeignMinisterPersonality::Base,
        "the human constructs the base minister even though setup policy 3 names Diplomat"
    );
}

#[test]
fn projects_mission_holds_and_ordered_pending_development_actions() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    first_great_power_mut(&mut save)
        .ministers
        .interior
        .as_mut()
        .unwrap()
        .pending_development_actions = vec![34, 7];

    let state = save.game_state(game_context()).unwrap();
    let held_mission_indices = state
        .missions
        .entries()
        .enumerate()
        .filter_map(|(index, (_, mission))| mission.held.then_some(index))
        .collect::<Vec<_>>();
    assert_eq!(held_mission_indices, [62, 63, 64]);
    let interior_civilian = serde_json::to_value(
        &state
            .nations
            .major(MajorNationId::new(0))
            .economy
            .interior_civilian,
    )
    .unwrap();
    assert_eq!(
        interior_civilian["pending_development_actions"],
        serde_json::json!([
            {"kind": "industry", "slot": "lumber_mill"},
            {"kind": "land_unit", "unit_type": "artillery"}
        ])
    );
    assert_eq!(
        interior_civilian["average_development_order_allocation"],
        serde_json::json!(0)
    );
    assert_eq!(
        serde_json::to_value(state.missions.entries().nth(62).expect("fixture mission").1).unwrap()
            ["held"],
        serde_json::json!(true)
    );
}

#[test]
fn retail_projection_preserves_country_and_province_semantics() {
    let save = parse_fixture(RETAIL_FIXTURE);
    let state = save.game_state(game_context()).unwrap();

    let nation_zero = &state.nations.major(MajorNationId::new(0)).common;
    assert_eq!(nation_zero.status, CountryStatus::Independent);
    assert_eq!(
        nation_zero.owned_regions.0,
        [79, 80, 89, 90, 91, 100, 101, 111]
            .map(ProvinceId::new)
            .to_vec()
    );

    let province_zero = &state.provinces[ProvinceId::new(0)];
    let province_zero_land = &state.map.provinces[ProvinceId::new(0)];
    assert_eq!(province_zero.owner, Some(NationId::new(12)));
    assert_eq!(province_zero_land.former_owner, Some(NationId::new(12)));
    assert_eq!(
        province_zero_land.adjacency,
        [8, 1, 17].map(ProvinceId::new)
    );
    assert_eq!(province_zero_land.region_class, Some(0));
    assert_eq!(province_zero.fort_level, FortLevel::None);
    assert_eq!(province_zero_land.city_tile, Some(TileId::new(695)));
    assert_eq!(
        province_zero.resource_development_by_type,
        ResourceTable::default()
    );
    assert_eq!(province_zero.city_score, 0);

    let province_seventy_nine = &state.provinces[ProvinceId::new(79)];
    let province_seventy_nine_land = &state.map.provinces[ProvinceId::new(79)];
    assert_eq!(province_seventy_nine.owner, Some(NationId::new(0)));
    assert_eq!(
        province_seventy_nine_land.adjacency,
        [71, 72, 80, 78, 89, 90].map(ProvinceId::new)
    );
    assert_eq!(province_seventy_nine_land.region_class, Some(4));
    assert_eq!(province_seventy_nine.fort_level, FortLevel::None);
    assert_eq!(
        province_seventy_nine_land.city_tile,
        Some(TileId::new(3_706))
    );
    assert_eq!(
        province_seventy_nine.resource_development_by_type,
        ResourceTable::default()
    );
    assert_eq!(province_seventy_nine.city_score, 0);

    for province in 120..PROVINCE_COUNT {
        assert_eq!(
            state.provinces[ProvinceId::new(province as u16)],
            ProvinceRecord::default()
        );
        assert_eq!(
            state.map.provinces[ProvinceId::new(province as u16)],
            ProvinceLand::default()
        );
    }

    let world = &mut state.start();
    let mut share_region_class = |other| {
        world.access(
            |map: Res<MapMgr>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>| {
                do_nation_territories_share_region_class(
                    NationId::new(0),
                    NationId::new(other),
                    &map,
                    &nations,
                    &statuses,
                    &holdings,
                )
            },
        )
    };
    assert!(share_region_class(19));
    assert!(!share_region_class(1));
    let mut border_linked = |other| {
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>| {
                are_nations_border_linked(
                    NationId::new(0),
                    NationId::new(other),
                    &map,
                    &provinces,
                    &owners,
                    &nations,
                    &holdings,
                )
            },
        )
    };
    assert!(border_linked(19));
    assert!(!border_linked(1));
}

#[test]
fn country_status_projection_decodes_retail_encodings() {
    for (encoded, expected) in [
        (-1, CountryStatus::Independent),
        (100, CountryStatus::ProtectorateOf(NationId::new(0))),
        (122, CountryStatus::ProtectorateOf(NationId::new(22))),
        (200, CountryStatus::ColonyOf(NationId::new(0))),
        (222, CountryStatus::ColonyOf(NationId::new(22))),
    ] {
        assert_eq!(country_status_from_retail(encoded).unwrap(), expected);
    }
}

#[test]
fn preserves_and_projects_the_one_based_scenario_map_index() {
    const SCENARIO_MAP_OFFSET: usize = 60;
    let mut bytes = [0_u8; SCENARIO_MAP_OFFSET + std::mem::size_of::<i16>()];

    bytes[SCENARIO_MAP_OFFSET..].copy_from_slice(&1_i16.to_le_bytes());
    let setup = read_game_setup(&mut LegacyStream::new(&bytes));
    assert_eq!(setup.scenario_map_index_plus_one, 1);

    bytes[SCENARIO_MAP_OFFSET..].copy_from_slice(&(-1_i16).to_le_bytes());
    let setup = read_game_setup(&mut LegacyStream::new(&bytes));
    assert_eq!(setup.scenario_map_index_plus_one, -1);

    let mut save = parse_fixture(RETAIL_FIXTURE);
    save.simulation.game_setup.scenario_map_index_plus_one = 1;
    assert_eq!(
        save.game_state(game_context()).unwrap().turn.scenario_map,
        Some(ScenarioMapId::new(0))
    );
    save.simulation.game_setup.scenario_map_index_plus_one = -1;
    assert_eq!(
        save.game_state(game_context()).unwrap().turn.scenario_map,
        None
    );
}

#[test]
fn semantic_projection_preserves_inactive_pending_action_payload() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    let prefix = &mut first_great_power_mut(&mut save).prefix;
    let action = PendingActionKind::NavyGrowthReward as usize;
    prefix.pending_action_status[action] = 0;
    prefix.pending_action_payload_by_action[action] = 0;

    let state = save.game_state(game_context()).unwrap();
    assert_eq!(
        state
            .nations
            .majors()
            .next()
            .unwrap()
            .economy
            .pending_actions
            .0[PendingActionKind::NavyGrowthReward]
            .payload(),
        Some(0)
    );
}

#[test]
fn navy_growth_handled_reward_levels_round_trip_through_retail_save() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    let prefix = &mut first_great_power_mut(&mut save).prefix;
    let action = PendingActionKind::NavyGrowthReward as usize;
    prefix.pending_action_status[action] = 0x34;
    prefix.pending_action_payload_by_action[action] = 1;

    let state = save.game_state(game_context()).unwrap();
    let pending = state
        .nations
        .major(MajorNationId::new(0))
        .economy
        .pending_actions
        .0[PendingActionKind::NavyGrowthReward];
    assert_eq!(pending.status(), PendingActionStatus::from_retail(0x34));
    assert_eq!(pending.growth_reward_level(), Some(1));
    assert_eq!(pending.payload(), Some(1));

    let bytes = LegacySaveV62::from_game_state(
        &state,
        TileId::new(1),
        &CityWindowLayout::default(),
        &HelpIndex::default(),
        SavedSettings::default(),
        "- Autosave -",
    )
    .to_bytes();
    let round_tripped =
        load_game_from_bytes(&bytes, game_context()).expect("rust-written save loads");
    let pending = round_tripped
        .game
        .nations
        .major(MajorNationId::new(0))
        .economy
        .pending_actions
        .0[PendingActionKind::NavyGrowthReward];
    assert_eq!(pending.status(), PendingActionStatus::from_retail(0x34));
    assert_eq!(pending.growth_reward_level(), Some(1));

    let mut save = parse_fixture(&bytes);
    first_great_power_mut(&mut save)
        .prefix
        .pending_action_status[action] = 0x39;
    first_great_power_mut(&mut save)
        .prefix
        .pending_action_payload_by_action[action] = 6;
    let level_six = save.game_state(game_context()).unwrap();
    let pending = level_six
        .nations
        .major(MajorNationId::new(0))
        .economy
        .pending_actions
        .0[PendingActionKind::NavyGrowthReward];
    assert_eq!(pending.status(), PendingActionStatus::from_retail(0x39));
    assert_eq!(pending.growth_reward_level(), Some(6));
}

#[test]
fn deal_book_projection_reconstructs_retail_sorted_load_order() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    let list = &mut first_great_power_mut(&mut save)
        .prefix
        .diplomacy_tracked_slots[0];
    let record = |kind: i16, nation: i16, amount: i16, eligibility: i16, price: i32| {
        let mut bytes = Vec::with_capacity(12);
        bytes.extend_from_slice(&kind.to_le_bytes());
        bytes.extend_from_slice(&nation.to_le_bytes());
        bytes.extend_from_slice(&amount.to_le_bytes());
        bytes.extend_from_slice(&eligibility.to_le_bytes());
        bytes.extend_from_slice(&price.to_le_bytes());
        bytes
    };
    list.records = vec![record(1, 8, 11, 1, 123), record(0, 0, 22, 0, 456)];

    let state = save.game_state(game_context()).unwrap();
    assert_eq!(
        state
            .nations
            .major(MajorNationId::new(0))
            .economy
            .deal_book
            .0[TradeCommodity::Cotton],
        vec![
            TradeDealBookEntry {
                kind: DealBookEntryKind::Accept,
                nation: NationId::new(0),
                amount: 22,
                unit_price: 456,
            },
            TradeDealBookEntry {
                kind: DealBookEntryKind::Offer,
                nation: NationId::new(8),
                amount: 11,
                unit_price: 123,
            },
        ]
    );
}

#[test]
fn fixture_dto_write_round_trips_projected_game_state() {
    let source = parse_fixture(RETAIL_FIXTURE);
    let original = source.game_state(game_context()).unwrap();
    let bytes = source.to_bytes();
    let round_tripped = parse_fixture(&bytes).game_state(game_context()).unwrap();
    assert_eq!(round_tripped, original);
}

fn rebuild_autosave(source: &LegacySaveV62) -> Vec<u8> {
    assert_eq!(source.animator_idle_frequency, 2);
    let bytes = LegacySaveV62::from_game_state(
        &source.game_state(game_context()).unwrap(),
        TileId::new(1),
        &CityWindowLayout::default(),
        &HelpIndex::default(),
        SavedSettings::default(),
        "- Autosave -",
    )
    .to_bytes();
    assert_eq!(
        parse_fixture(&bytes).animator_idle_frequency,
        source.animator_idle_frequency
    );
    bytes
}

#[test]
fn midgame_autosaves_use_the_installed_animator_frequency() {
    for fixture in [
        MIDGAME_NAVY_FIXTURE,
        MIDGAME_CITY_TASKS_FIXTURE,
        MIDGAME_TRANSPORT_REQUESTS_FIXTURE,
    ] {
        rebuild_autosave(&parse_fixture(fixture));
    }
}

#[test]
fn game_state_write_round_trips_semantically_through_the_parser() {
    let source = parse_fixture(RETAIL_FIXTURE);
    let bytes = rebuild_autosave(&source);
    let round_tripped =
        load_game_from_bytes(&bytes, game_context()).expect("rust-written save loads");
    assert_eq!(round_tripped.game, expected_after_reload(&source));
}

#[test]
fn reload_preserves_each_nations_unit_order_and_first_idle_civilian() {
    let mut parts = parse_fixture(RETAIL_FIXTURE)
        .game_state_parts(game_context())
        .unwrap();
    // IndexMap equality ignores iteration order. Make order differ from ID order
    // and append recruits to an earlier nation's roster after the other nations.
    parts.civilian_units.swap_indices(0, 1);
    parts.military_units.swap_indices(0, 1);
    let world = &mut parts.with_loaded_stacks().start();
    produce_civilian_recruits(MajorNationId::new(0), CivilianUnitKind::Engineer, 2, world);
    let game = GameSnapshot::capture(world);
    let bytes = write_game_state(
        &game,
        TileId::new(1),
        &CityWindowLayout::default(),
        &HelpIndex::default(),
        SavedSettings::default(),
        "Order",
        SaveSlot::Numbered(0),
    );
    let reloaded = load_game_from_bytes(&bytes, game_context()).unwrap().game;
    let reloaded_world = &mut reloaded.clone().start();
    for nation in NationId::all() {
        let civilians = |state: &GameSnapshot| {
            state
                .civilian_units
                .entries()
                .filter(|(_, unit)| unit.nation == nation)
                .map(|(id, _)| id)
                .collect::<Vec<_>>()
        };
        let military = |state: &GameSnapshot| {
            state
                .military_units
                .entries()
                .filter(|(_, unit)| unit.nation == nation)
                .map(|(id, _)| id)
                .collect::<Vec<_>>()
        };
        assert_eq!(civilians(&game), civilians(&reloaded));
        assert_eq!(military(&game), military(&reloaded));
        let first_idle = |world: &mut World| {
            world.access(
                |civilians: StandingCivilians,
                 work: CurrentWork,
                 ids: bevy_ecs::prelude::Query<&CivilianUnitId>| {
                    let civilian = first_idle_civilian(nation, &civilians, &work)?;
                    ids.get(civilian).ok().copied()
                },
            )
        };
        assert_eq!(first_idle(world), first_idle(reloaded_world));
    }
}

#[test]
fn full_width_western_town_name_survives_load_and_resave() {
    let mut source = parse_fixture(RETAIL_FIXTURE);
    let name = "123456789012345é";
    first_great_power_mut(&mut source)
        .post_city
        .towns
        .push(LegacyTown {
            name: name.into(),
            tile_index: 42,
            opaque_fields: [0; 2],
            created_turn: 1,
            owner_nation: 0,
            resource_yield_by_type: ResourceTable::default(),
            transport_linked: 0,
            enabled: 1,
            has_adjacent_city: 0,
            active: 1,
        });
    let mut bytes = source.to_bytes();
    for _ in 0..2 {
        assert!(
            bytes
                .windows(TOWN_NAME_LENGTH)
                .any(|field| field == b"123456789012345\xe9")
        );
        let session = load_game_from_bytes(&bytes, game_context()).unwrap();
        let town = &session.game.nations.major(MajorNationId::new(0)).towns[&TileId::new(42)];
        assert_eq!(town.name, name);
        bytes = write_game_state(
            &session.game,
            session.map_view_origin,
            &session.city_windows,
            &session.help_index,
            SavedSettings::default(),
            "Town",
            SaveSlot::Autosave,
        );
    }
}

#[test]
fn city_window_layout_round_trips_without_entering_game_state() {
    let source = parse_fixture(RETAIL_FIXTURE);
    let map_view_origin = TileId::new(2_345);
    let mut city_windows = CityWindowLayout::default();
    city_windows[MajorNationId::new(0)][CityFacilitySlot::Shipyard] =
        Some(CityWindowPosition { left: 12, top: 34 });

    let bytes = LegacySaveV62::from_game_state(
        &source.game_state(game_context()).unwrap(),
        map_view_origin,
        &city_windows,
        &HelpIndex::default(),
        SavedSettings::default(),
        "- Autosave -",
    )
    .to_bytes();
    let loaded = load_game_from_bytes(&bytes, game_context()).expect("rust-written save loads");

    assert_eq!(loaded.game, expected_after_reload(&source));
    assert_eq!(loaded.map_view_origin, map_view_origin);
    assert_eq!(loaded.city_windows, city_windows);
}

#[test]
fn report_ids_preserve_their_province_or_zone() {
    use BattleReportKind::*;
    use LandBattleOutcome::*;

    let province = ProvinceId::new(4);
    let zone = OceanZoneId::new(9);
    for (raw, kind) in [
        ((0, 4), Land(province, Fought)),
        ((1, 9), SeaBattle(zone)),
        ((2, 9), MerchantInterception(zone)),
        ((3, 4), Land(province, Preempted)),
        ((4, 4), Land(province, UncontestedTakeover)),
    ] {
        assert_eq!(battle_report_kind_from_retail(raw.0, raw.1), Some(kind));
        assert_eq!(battle_report_kind_to_retail(kind), raw);
    }
}

#[test]
fn merchant_report_rows_keep_their_ship_or_commodity_identity_on_load() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    let row = |resource_type, detail_identity| LegacyBattleReportChild {
        resource_type,
        stock_or_required: 1,
        name: String::new(),
        strength_bucket: 0,
        detail_identity,
    };
    save.army_reports = vec![LegacyBattleReport {
        participant_index: 0,
        displayed_participant: 0,
        kind: 2,
        node_id: 0,
        sides: [0, 1].map(|nation| LegacyBattleReportSide {
            nation,
            name: String::new(),
            overlay: String::new(),
            children: if nation == 0 {
                vec![row(3, BATTLE_REPORT_NAVY_IDENTITY)]
            } else {
                vec![
                    row(1, BATTLE_REPORT_RUPT_IDENTITY),
                    row(1, BATTLE_REPORT_MERC_IDENTITY),
                    row(1, BATTLE_REPORT_ITEM_IDENTITY),
                ]
            },
        }),
    }];
    let loaded = load_game_from_bytes(&save.to_bytes(), game_context()).unwrap();
    let sides = &loaded.game.battle_reports[0].sides;
    assert_eq!(
        sides[BattleReportSideSlot::Left].children[0].kind,
        BattleReportUnitKind::Ship(ShipType::Frigate)
    );
    let goods = BattleReportUnitKind::Resource(ResourceKind::Wool);
    assert_eq!(
        sides[BattleReportSideSlot::Right]
            .children
            .iter()
            .map(|row| row.kind)
            .collect::<Vec<_>>(),
        [goods, BattleReportUnitKind::Ship(ShipType::Trader), goods]
    );
}

#[test]
fn retained_battle_report_sides_keep_captions_through_load_and_resave() {
    let mut save = parse_fixture(RETAIL_FIXTURE);
    let report = |kind, node_id, label: &str| LegacyBattleReport {
        participant_index: u8::MAX,
        displayed_participant: BattleReportSideSlot::Right.retail(),
        kind,
        node_id,
        sides: [0, 1].map(|nation| LegacyBattleReportSide {
            nation,
            name: format!("{label} caption {nation}"),
            overlay: format!("{label} summary {nation}"),
            children: Vec::new(),
        }),
    };
    let land = 0;
    let mut invalid_unit = report(land, 0, "Invalid military type");
    invalid_unit.sides[0]
        .children
        .push(LegacyBattleReportChild {
            resource_type: i16::MAX,
            stock_or_required: 0,
            name: String::new(),
            strength_bucket: 1,
            detail_identity: 0,
        });
    save.army_reports = vec![
        report(-1, 0, "Unknown kind"),
        report(land, -1, "Invalid location"),
        invalid_unit,
        report(land, 0, "Kept"),
    ];
    let loaded = load_game_from_bytes(&save.to_bytes(), game_context()).unwrap();
    let game = loaded.game;
    let [report] = game.battle_reports.as_slice() else {
        panic!("one supported report");
    };
    assert_eq!(
        report.sides[BattleReportSideSlot::Left]
            .caption
            .as_ref()
            .unwrap()
            .name,
        "Kept caption 0"
    );
    assert_eq!(
        report.sides[BattleReportSideSlot::Right]
            .caption
            .as_ref()
            .unwrap()
            .overlay,
        "Kept summary 1"
    );
    assert_eq!(report.participant, None);
    assert_eq!(report.displayed_side, BattleReportSideSlot::Right);

    let bytes = LegacySaveV62::from_game_state(
        &game,
        TileId::new(1),
        &CityWindowLayout::default(),
        &HelpIndex::default(),
        SavedSettings::default(),
        "- Autosave -",
    )
    .to_bytes();
    let loaded = load_game_from_bytes(&bytes, game_context()).expect("rust-written save loads");

    assert_eq!(loaded.game, expected_after_reload(&save));
    assert_eq!(&loaded.game.battle_reports, &game.battle_reports);
}

#[test]
fn cached_overlay_anchor_round_trips_through_save_and_load() {
    let save = parse_fixture(RETAIL_FIXTURE);
    let parts = save.game_state_parts(game_context()).unwrap();
    let world = &mut parts.with_loaded_stacks().start();
    let nation = NationId::new(0);
    let anchor = world
        .access(
            |map: Res<MapMgr>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut anchors: Query<&mut OverlayAnchor>| {
                overlay_anchor_for_nation(nation, &map, &nations, &homes, &mut anchors)
            },
        )
        .expect("the active nation has an overlay anchor");
    let game = GameSnapshot::capture(world);
    let bytes = LegacySaveV62::from_game_state(
        &game,
        TileId::new(1),
        &CityWindowLayout::default(),
        &save.help,
        SavedSettings::default(),
        "- Autosave -",
    )
    .to_bytes();
    let loaded = load_game_from_bytes(&bytes, game_context()).expect("rust-written save loads");
    assert_eq!(
        loaded
            .game
            .nations
            .common(nation)
            .unwrap()
            .overlay_anchor_tile,
        OverlayAnchor(Some(anchor))
    );
}

#[test]
fn eliminated_major_slot_stays_absent_through_save_and_load() {
    let eliminated = MajorNationId::new(0);
    let mut save = parse_fixture(RETAIL_FIXTURE);
    save.simulation.nation_availability[usize::from(eliminated.get())] = 0;
    save.simulation.nation_count -= 1;
    save.major_nations.shift_remove(&eliminated);

    let state = parse_fixture(&save.to_bytes())
        .game_state(game_context())
        .unwrap();
    assert!(!state.nations.try_major(eliminated).is_some());
    assert!(state.nations.try_major(MajorNationId::new(1)).is_some());

    let bytes = LegacySaveV62::from_game_state(
        &state,
        TileId::new(1),
        &CityWindowLayout::default(),
        &HelpIndex::default(),
        SavedSettings::default(),
        "- Autosave -",
    )
    .to_bytes();
    let round_tripped = parse_fixture(&bytes).game_state(game_context()).unwrap();
    assert!(!round_tripped.nations.try_major(eliminated).is_some());
}

#[test]
fn protectorate_keeps_its_slot_without_city_or_ministers_after_an_elimination() {
    let eliminated = MajorNationId::new(0);
    let protectorate = MajorNationId::new(1);
    let player = MajorNationId::new(6);
    let mut save = parse_fixture(RETAIL_FIXTURE);
    save.simulation.nation_availability[usize::from(eliminated.get())] = 0;
    save.major_nations.shift_remove(&eliminated);
    save.simulation.nation_count -= 2;

    // TAutoGreatPower::BecomeProtectorateOf leaves a country record with a
    // zero presence byte between the deal book and the town list.
    let LegacyMajorNationState::Auto(auto) = save.major_nations.get_mut(&protectorate).unwrap()
    else {
        panic!("fixture's second great power is automated")
    };
    auto.missions.clear();
    let power = &mut auto.great_power;
    power.country.encoded_country_status = 106;
    power.ministers = LegacyGreatPowerMinisters::default();
    power.city = None;
    power.post_city.civilian_units.clear();

    let loaded = load_game_from_bytes(&save.to_bytes(), game_context()).unwrap();
    let nations = &loaded.game.nations;
    assert!(!nations.try_major(eliminated).is_some());
    let subject = nations.major(protectorate);
    assert_eq!(
        subject.common.status,
        CountryStatus::ProtectorateOf(player.nation())
    );
    assert_eq!(subject.city, CityState::inactive());
    assert_eq!(subject.economy.foreign_trade, ForeignTradeState::inactive());
    assert_eq!(
        loaded.city_windows[protectorate],
        ProductionTable::default()
    );

    let bytes = write_game_state(
        &loaded.game,
        loaded.map_view_origin,
        &loaded.city_windows,
        &loaded.help_index,
        loaded.settings,
        "- Autosave -",
        SaveSlot::Autosave,
    );
    let written = parse_fixture(&bytes);
    assert_eq!(
        written.simulation.nation_count,
        save.simulation.nation_count
    );
    assert!(!written.major_nations.contains_key(&eliminated));
    let subject = written.major_nations[&protectorate].great_power();
    assert!(subject.city.is_none());
    assert!(subject.ministers.foreign.is_none());
    assert!(subject.ministers.interior.is_none());
    assert!(subject.ministers.defense.is_none());
    assert!(written.major_nations[&player].great_power().city.is_some());
    let reloaded = load_game_from_bytes(&bytes, game_context()).unwrap();
    assert_eq!(reloaded.game, expected_after_reload(&save));
}

#[test]
fn eliminated_minor_slot_stays_absent_through_save_and_load() {
    let eliminated = MinorNationId::new(7);
    let mut save = parse_fixture(RETAIL_FIXTURE);
    save.simulation.nation_availability[usize::from(eliminated.get())] = 0;
    save.simulation.nation_count -= 1;
    save.minor_nations.shift_remove(&eliminated);

    let state = parse_fixture(&save.to_bytes())
        .game_state(game_context())
        .unwrap();
    assert!(state.nations.minor(eliminated).is_none());
    assert!(state.nations.minor(MinorNationId::new(8)).is_some());

    let bytes = LegacySaveV62::from_game_state(
        &state,
        TileId::new(1),
        &CityWindowLayout::default(),
        &HelpIndex::default(),
        SavedSettings::default(),
        "- Autosave -",
    )
    .to_bytes();
    let round_tripped = parse_fixture(&bytes).game_state(game_context()).unwrap();
    assert!(round_tripped.nations.minor(eliminated).is_none());
    assert!(round_tripped.nations.minor(MinorNationId::new(8)).is_some());
}

#[test]
fn slot_headers_use_elapsed_years_and_standalone_session_word() {
    let source = parse_fixture(RETAIL_FIXTURE);
    let mut parts = source.game_state_parts(game_context()).unwrap();
    parts.turn.economic_turn = 43;
    let state = parts.with_loaded_stacks();
    for (slot, phase, mode) in [
        (SaveSlot::Numbered(7), 4, 0x6f),
        (SaveSlot::Autosave, 0x12, 0xf),
    ] {
        let bytes = write_game_state(
            &state,
            source.map_view_origin(),
            &source.city_window_layout(),
            &source.help,
            SavedSettings::default(),
            "Test",
            slot,
        );
        assert_eq!(i32::from_le_bytes(bytes[8..12].try_into().unwrap()), 0);
        assert_eq!(
            peek_save_header(&bytes)
                .unwrap()
                .preview
                .unwrap()
                .economic_year_offset,
            10
        );
        let save = parse_fixture(&bytes);
        assert_eq!(save.simulation.language_code.to_le_bytes(), *b"enu\0");
        assert_eq!(
            save.simulation.game_setup.nation_control_modes,
            source.simulation.game_setup.nation_control_modes
        );
        for (written, retail) in save.market_history.iter().zip(&source.market_history) {
            assert_eq!(written.record_size, retail.record_size);
        }
        assert_eq!(save.simulation.turn_state_code, phase);
        assert_eq!(save.simulation.mode, mode);
        let loaded = load_game_from_bytes(&bytes, game_context()).unwrap();
        assert_eq!(loaded.game.turn.phase(), PhaseCode::STRATEGIC_MAP);
        assert_eq!(loaded.game.turn.economic_turn, 43);
    }
}

#[test]
fn management_visits_and_advice_history_survive_a_v62_save() {
    let mut session = load_game_from_bytes(RETAIL_FIXTURE, game_context()).unwrap();
    visit_management_screen(
        ManagementScreen::Diplomacy,
        &mut session.game.turn,
        &mut session.game.diplomacy,
    );
    session.settings = SavedSettings {
        language_code: u32::from_le_bytes(*b"fra\0"),
        automatic_help: Some(true),
    };
    let history = &mut session.help_index;
    history.cycle_trade_advice();
    for _ in 0..2 {
        assert!(!history.record_civilian_completion(CivilianCompletion::Rail));
    }
    let bytes = LegacySaveV62::from_game_state(
        &session.game,
        session.map_view_origin,
        &session.city_windows,
        history,
        session.settings,
        "Advice",
    )
    .to_bytes();
    let mut reloaded = load_game_from_bytes(&bytes, game_context()).unwrap();
    assert_eq!(
        reloaded.game.diplomacy.last_diplomatic_effort_turn,
        session.game.turn.economic_turn as i16
    );
    assert_eq!(reloaded.help_index, *history);
    assert_eq!(reloaded.settings, session.settings);
    assert!(
        reloaded
            .help_index
            .record_civilian_completion(CivilianCompletion::Rail)
    );
}

#[test]
fn list_bounds_follow_the_retail_version_before_allocating_entries() {
    // One entry with an empty name and no children must fit exactly. One byte
    // less must reject the count, even before decoding its first field.
    fn check<T: Field, E>(version: u32, width: usize, count: &[u8])
    where
        Vec<T>: Field<E>,
    {
        let mut bytes = count.to_vec();
        bytes.resize(bytes.len() + width, 0);
        for short in [false, true] {
            let mut stream = LegacyStream::new(&bytes[..bytes.len() - usize::from(short)]);
            stream.save_version = version;
            let entries = <Vec<T> as Field<E>>::read(&mut stream);
            assert_eq!(stream.is_truncated(), short);
            assert_eq!(entries.len(), usize::from(!short));
        }
    }

    use super::layout::{Native, ShortList};
    let short = &1_u16.to_le_bytes();
    let long = &1_u32.to_le_bytes();
    check::<LegacyZone, ShortList>(62, 13, short);
    check::<LegacyPortZone, ShortList>(62, 15, short);
    check::<LegacyAdmiral, ShortList>(62, 7, short);
    check::<LegacyTaskForce, ShortList>(62, 19, short);
    check::<LegacyShip, ShortList>(62, 19, short);
    check::<LegacyTown, Native>(62, 76, long);
    check::<LegacyMilitaryUnit, Native>(45, 36, long);
    check::<LegacyMilitaryUnit, Native>(46, 40, long);
    check::<LegacyCivilianUnit, Native>(45, 17, long);
    check::<LegacyCivilianUnit, Native>(46, 21, long);
    check::<LegacyBattleReport, ShortList>(43, 22, short);
    check::<LegacyBattleReport, ShortList>(44, 588, short);
    check::<LegacyBattleReportChild, ShortList>(43, 12, short);
    check::<LegacyBattleReportChild, ShortList>(44, 42, short);
}
