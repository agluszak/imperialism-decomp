//! Native transition differentials for city/transport phase orchestration.

use imperialism_core::*;
use imperialism_testkit::{
    assert_game_state_eq, compare_native, load_save_backed_state, run_native,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct NationCase {
    nation: MajorNationId,
}

#[derive(Debug, Deserialize)]
struct EmptyCase {}

#[derive(Debug, Deserialize)]
struct RegionDevelopmentResult {
    provinces: ProvinceDevelopment,
}

#[derive(Debug, Deserialize)]
struct ProvinceDevelopment {
    province: ProvinceId,
    owner: NationId,
    dev_stage: i8,
    last_turn: i16,
    dev_counts: [i16; 10],
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn owned_region_development() {
    let native =
        run_native::<NationCase, RegionDevelopmentResult>("owned_region_development").unwrap();
    let mut state = load_save_backed_state(native.before).unwrap();
    state.advance_owned_region_development_counters_and_handle_events(native.case.nation);

    let expected = native.result.provinces;
    let province = &state.map().provinces[expected.province];
    assert_eq!(province.owner(), Some(expected.owner));
    assert_eq!(province.development_stage().retail(), expected.dev_stage);
    assert_eq!(province.last_turn_tick, expected.last_turn);
    assert_eq!(
        ResourceKind::CITY_PRODUCTION.map(|item| province.resource_development_by_type()[item]),
        expected.dev_counts,
    );
    assert_game_state_eq(&load_save_backed_state(native.after).unwrap(), &state).unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn city_and_transport_phase() {
    compare_native("city_and_transport_phase", |state, _: EmptyCase| {
        state.do_city_and_transport();
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_growth_pending() {
    compare_native("navy_growth_pending", |state, _: EmptyCase| {
        state.do_city_and_transport();
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_growth_selected_general() {
    compare_native("army_growth_selected_general", |state, _: EmptyCase| {
        let nation = MajorNationId::from_nation(state.turn().active_nation)
            .expect("active nation is a great power");
        state.activate_slot_and_update_ui(nation, MilitaryUnitKind::GeneralEra2);
        state.do_city_and_transport();
    })
    .unwrap();
}
