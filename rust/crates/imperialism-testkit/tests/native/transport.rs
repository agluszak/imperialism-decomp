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

native!(direct_transport, |state, case: DirectTransportCase| {
    imperialism_core::direct_transport(
        case.nation,
        case.resource,
        case.requested,
        &mut state.nations,
    )
});

native!(transport_need_allocation, |state, case: NationCase| {
    allocate_transport_needs(case.nation, &mut state.nations);
});

native!(transported_items_phase, |state, case: NationCase| {
    settle_transported_items(case.nation, &mut state.nations);
});

native!(
    [rolling_stock, rolling_stock_insufficient_resources],
    |state, case: NationCase| { increase_rolling_stock(case.nation, &mut state.nations) }
);

native!(merchant_marine, |state, case: NationCase| {
    increase_merchant_marine(case.nation, &mut state.nations)
});
