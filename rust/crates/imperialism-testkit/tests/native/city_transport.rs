//! Native transition differentials for city/transport phase orchestration.

use super::{EmptyCase, NationCase};
use bevy_ecs::prelude::{Query, Res, ResMut};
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
    let nation = MajorNationId::from_nation(world.resource::<TurnState>().active_nation)
        .expect("active nation is a great power");
    world.access(
        |mut technology: ResMut<TechnologyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut treasuries: Query<&mut Treasury>,
         eligible: Query<&DiplomacyEligible>,
         credits: Query<&Credit>,
         mut city_orders: Query<&mut CityOrders>,
         mut stockpiles: Query<&mut Stockpile>,
         mut units: UpgradableUnits| {
            activate_slot_and_update_ui(
                nation,
                MilitaryUnitKind::GeneralEra2,
                &mut technology,
                &nations,
                &statuses,
                &mut treasuries,
                &eligible,
                &credits,
                &mut city_orders,
                &mut stockpiles,
                &mut units,
            )
        },
    );
    world.run_schedule(RetailStep::City);
});
