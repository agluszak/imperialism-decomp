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
    state.direct_transport(case.nation, case.resource, case.requested)
});

native!(transport_need_allocation, |state, case: NationCase| {
    state.allocate_transport_needs(case.nation);
});

native!(transported_items_phase, |state, case: NationCase| {
    state.settle_transported_items(case.nation);
});

native!(
    [rolling_stock, rolling_stock_insufficient_resources],
    |state, case: NationCase| { state.increase_rolling_stock(case.nation) }
);

native!(merchant_marine, |state, case: NationCase| {
    state.increase_merchant_marine(case.nation)
});
