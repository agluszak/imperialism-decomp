//! Native transition differentials for transport capacity and needs.

use super::NationCase;
use bevy_ecs::prelude::{Query, Res};
use imperialism_model::*;
use imperialism_simulation::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct DirectTransportCase {
    nation: MajorNationId,
    resource: ResourceKind,
    requested: i16,
}

native!(direct_transport, |world, case: DirectTransportCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut capacities: Query<&mut NationCapacities>,
         mut needs: Query<&mut TransportNeeds>,
         mut stockpiles: Query<&mut Stockpile>| {
            imperialism_simulation::direct_transport(
                case.nation,
                case.resource,
                case.requested,
                &nations,
                &mut capacities,
                &mut needs,
                &mut stockpiles,
            )
        },
    )
});

native!(transport_need_allocation, |world, case: NationCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut capacities: Query<&mut NationCapacities>,
         mut needs: Query<&mut TransportNeeds>| {
            allocate_transport_needs(case.nation, &nations, &mut capacities, &mut needs)
        },
    );
});

native!(transported_items_phase, |world, case: NationCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut ledgers: Query<&mut TradeLedger>,
         mut stockpiles: Query<&mut Stockpile>| {
            settle_transported_items(case.nation, &nations, &mut ledgers, &mut stockpiles)
        },
    );
});

native!(
    [rolling_stock, rolling_stock_insufficient_resources],
    |world, case: NationCase| {
        world.access(
            |nations: Res<NationEntities>,
             mut capacities: Query<&mut NationCapacities>,
             mut stockpiles: Query<&mut Stockpile>| {
                increase_rolling_stock(case.nation, &nations, &mut capacities, &mut stockpiles)
            },
        )
    }
);

native!(merchant_marine, |world, case: NationCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut stock, mut capacities) = world
        .query::<(&mut Stockpile, &mut NationCapacities)>()
        .get_mut(world, entity)
        .unwrap();
    stock.increase_merchant_marine(&mut capacities)
});
