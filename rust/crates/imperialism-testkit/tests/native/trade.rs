//! Native transition differentials for trade settlement and capacity.

use super::NationCase;
use imperialism_core::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct TradeSettlement {
    resource: ResourceKind,
    amount: i16,
    price: i16,
}

#[derive(Debug, Deserialize)]
struct MajorTradeSettlementCase {
    nation: MajorNationId,
    settlements: Vec<TradeSettlement>,
}

#[derive(Debug, Deserialize)]
struct PurchasedItemsPhaseCase {
    nation: MajorNationId,
    purchases: Vec<TradeSettlement>,
}

#[derive(Debug, Deserialize)]
struct TradePolicyStepCase {
    source: MajorNationId,
    target: NationId,
}

#[derive(Debug, Deserialize)]
struct TradePolicySetCase {
    nation: MajorNationId,
    target: NationId,
    policy: TradePolicyScore,
}

native!(
    major_trade_settlement,
    |state, case: MajorTradeSettlementCase| {
        for settlement in case.settlements {
            state.purchase_item(
                case.nation,
                settlement.resource,
                settlement.amount,
                settlement.price,
            );
        }
    }
);

native!(
    purchased_items_phase,
    |state, case: PurchasedItemsPhaseCase| {
        state.remember_trade_bids(case.nation);
        for purchase in case.purchases {
            state.purchase_item(
                case.nation,
                purchase.resource,
                purchase.amount,
                purchase.price,
            );
        }
        state.commit_purchased_items(case.nation);
    }
);

native!(recall_trade_bids, |state, case: NationCase| {
    state.recall_trade_bids(case.nation);
});

native!(player_trade_phase_reset, |state, case: NationCase| {
    state.reset_player_trade_phase(case.nation);
});

native!(
    ai_capital_selection_trade_bids,
    |state, case: NationCase| {
        state.prepare_capital_trade_bids(case.nation);
    }
);

native!(trade_capacity_refresh, |state, case: NationCase| {
    state.refresh_merchant_capacity(case.nation);
});

native!(trade_market_price, |state, (): ()| {
    state.recalculate_trade_prices();
});

native!(trade_policy_step, |state, case: TradePolicyStepCase| {
    state.decrement_trade_policy_score(case.source, case.target);
});

native!(trade_policy_set, |state, case: TradePolicySetCase| {
    state.set_trade_policy(case.nation, case.target, case.policy);
});

// DrainRankedDealsWithHumanAutoAccept exercises settlement under automatic acceptance.
native!(
    [trade_phase, trade_phase_sell_only, second_turn_trade_phase],
    |state, (): ()| {
        let mut progress = state.begin_trade_phase();
        while let TradeProgress::Offer(offer) = progress {
            progress = state.reply_to_trade_offer(offer.amount, false);
        }
    }
);
