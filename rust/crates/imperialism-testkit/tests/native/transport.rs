//! Native transition differentials for transport capacity and needs.

use super::NationCase;
use imperialism_model::*;
use imperialism_simulation::differential::transport_directly;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct DirectTransportCase {
    nation: MajorNationId,
    resource: ResourceKind,
    requested: i16,
}

native!(direct_transport, |world, case: DirectTransportCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut capacities, mut needs, mut stock) = world
        .entity_mut(entity)
        .into_components_mut::<(&mut NationCapacities, &mut TransportNeeds, &mut Stockpile)>()
        .unwrap();
    transport_directly(
        case.resource,
        case.requested,
        &mut capacities,
        &mut needs,
        &mut stock,
    )
});

native!(transport_need_allocation, |world, case: NationCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut capacities, mut needs) = world
        .entity_mut(entity)
        .into_components_mut::<(&mut NationCapacities, &mut TransportNeeds)>()
        .unwrap();
    needs.allocate_transport_needs(&mut capacities);
});

native!(transported_items_phase, |world, case: NationCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut ledger, mut stock) = world
        .entity_mut(entity)
        .into_components_mut::<(&mut TradeLedger, &mut Stockpile)>()
        .unwrap();
    ledger.settle_transported_items(&mut stock);
});

native!(
    [rolling_stock, rolling_stock_insufficient_resources],
    |world, case: NationCase| {
        let entity = world
            .resource::<NationEntities>()
            .nation(case.nation)
            .unwrap();
        let (mut stock, mut capacities) = world
            .entity_mut(entity)
            .into_components_mut::<(&mut Stockpile, &mut NationCapacities)>()
            .unwrap();
        stock.increase_rolling_stock(&mut capacities)
    }
);

native!(merchant_marine, |world, case: NationCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut stock, mut capacities) = world
        .entity_mut(entity)
        .into_components_mut::<(&mut Stockpile, &mut NationCapacities)>()
        .unwrap();
    stock.increase_merchant_marine(&mut capacities)
});
