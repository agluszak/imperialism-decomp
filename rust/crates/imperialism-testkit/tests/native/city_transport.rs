//! Native transition differentials for city/transport phase orchestration.

use super::{EmptyCase, NationCase};
use bevy_ecs::system::RunSystemOnce;
use imperialism_model::*;
use imperialism_simulation::*;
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
    native.compare(|world, case| {
        let entity = world
            .resource::<NationEntities>()
            .nation(case.nation)
            .unwrap();
        world
            .run_system_once_with(differential::advance_owned_regions, entity)
            .unwrap();
        let province = &GameSnapshot::capture(world).provinces[id];
        RegionDevelopmentResult {
            provinces: ProvinceDevelopment {
                province: id,
                owner: province.owner.expect("owned province"),
                dev_stage: province.development_stage.retail(),
                last_turn: province.last_turn_tick,
                dev_counts: ResourceKind::CITY_PRODUCTION
                    .map(|item| province.resource_development_by_type[item]),
            },
        }
    })
});

native!(
    [city_and_transport_phase, navy_growth_pending],
    |world, _: EmptyCase| {
        world.run_schedule(RetailStep::City);
    }
);

native!(army_growth_selected_general, |world, _: EmptyCase| {
    let player = world.resource::<TurnState>().active_major_nation();
    let entity = world.resource::<NationEntities>().nation(player).unwrap();
    world.trigger(ActivateLandUnit {
        entity,
        kind: MilitaryUnitKind::GeneralEra2,
    });
    world.flush();
    world.run_schedule(RetailStep::City);
});
