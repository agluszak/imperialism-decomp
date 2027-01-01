//! Native transition differentials for transport capacity and needs.

use super::NationCase;
use imperialism_core::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct DirectTransportCase {
    nation: MajorNationId,
    resource: ResourceKind,
    requested: i16,
}

native!(direct_transport, |world, case: DirectTransportCase| {
    imperialism_core::direct_transport(
        case.nation,
        case.resource,
        case.requested,
        &mut world.resource_mut(),
    )
});

native!(transport_need_allocation, |world, case: NationCase| {
    allocate_transport_needs(case.nation, &mut world.resource_mut());
});

native!(transported_items_phase, |world, case: NationCase| {
    settle_transported_items(case.nation, &mut world.resource_mut());
});

native!(
    [rolling_stock, rolling_stock_insufficient_resources],
    |world, case: NationCase| { increase_rolling_stock(case.nation, &mut world.resource_mut()) }
);

native!(merchant_marine, |world, case: NationCase| {
    increase_merchant_marine(case.nation, &mut world.resource_mut())
});
