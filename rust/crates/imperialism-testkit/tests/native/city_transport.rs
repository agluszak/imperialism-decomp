//! Native transition differentials for city/transport phase orchestration.

use super::{EmptyCase, NationCase};
use bevy_ecs::prelude::{Query, Res, ResMut};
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
        world.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Res<ProvinceEntities>,
             mut development: Query<&mut Development>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             homes: Query<&HomeTile>,
             mut pending_actions: Query<&mut PendingActions>,
             production: Query<&Production>| {
                imperialism_simulation::advance_owned_region_development_counters_and_handle_events(
                    case.nation,
                    &turn,
                    &mut map,
                    &provinces,
                    &mut development,
                    &technology,
                    &nations,
                    &holdings,
                    &homes,
                    &mut pending_actions,
                    &production,
                )
            },
        );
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
        do_city_and_transport(world);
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
    do_city_and_transport(world);
});
