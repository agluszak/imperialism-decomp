//! Native transition differentials for city/transport phase orchestration.

use super::{EmptyCase, NationCase};
use imperialism_core::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct RegionDevelopmentResult {
    provinces: ProvinceDevelopment,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ProvinceDevelopment {
    province: ProvinceId,
    owner: NationId,
    dev_stage: i8,
    last_turn: i16,
    dev_counts: [i16; 10],
}

oracle!(owned_region_development, |name| {
    let native = imperialism_testkit::run_native::<NationCase, RegionDevelopmentResult>(name)?;
    let id = native.result.provinces.province;
    native.compare(|state, case| {
        imperialism_core::advance_owned_region_development_counters_and_handle_events(
            case.nation,
            &state.turn,
            &mut state.map,
            &state.technology,
            &mut state.nations,
        );
        let province = &state.map.provinces[id];
        RegionDevelopmentResult {
            provinces: ProvinceDevelopment {
                province: id,
                owner: province.owner().expect("owned province"),
                dev_stage: province.development_stage().retail(),
                last_turn: province.last_turn_tick,
                dev_counts: ResourceKind::CITY_PRODUCTION
                    .map(|item| province.resource_development_by_type()[item]),
            },
        }
    })
});

native!(
    [city_and_transport_phase, navy_growth_pending],
    |state, _: EmptyCase| {
        state.run(do_city_and_transport);
    }
);

native!(army_growth_selected_general, |state, _: EmptyCase| {
    let nation = MajorNationId::from_nation(state.turn.active_nation)
        .expect("active nation is a great power");
    activate_slot_and_update_ui(
        nation,
        MilitaryUnitKind::GeneralEra2,
        &mut state.technology,
        &mut state.nations,
        &mut state.military_units,
    );
    state.run(do_city_and_transport);
});
