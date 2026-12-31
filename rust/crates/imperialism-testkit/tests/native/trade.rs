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
            purchase_item(
                case.nation,
                settlement.resource,
                settlement.amount,
                settlement.price,
                &mut state.nations,
            );
        }
    }
);

native!(
    purchased_items_phase,
    |state, case: PurchasedItemsPhaseCase| {
        remember_trade_bids(case.nation, &mut state.nations);
        for purchase in case.purchases {
            purchase_item(
                case.nation,
                purchase.resource,
                purchase.amount,
                purchase.price,
                &mut state.nations,
            );
        }
        commit_purchased_items(case.nation, &mut state.nations);
    }
);

native!(recall_trade_bids, |state, case: NationCase| {
    imperialism_core::recall_trade_bids(case.nation, &mut state.nations);
});

native!(player_trade_phase_reset, |state, case: NationCase| {
    reset_player_trade_phase(case.nation, &mut state.nations);
});

native!(
    ai_capital_selection_trade_bids,
    |state, case: NationCase| {
        prepare_capital_trade_bids(
            case.nation,
            &state.turn,
            &mut state.rng,
            &state.market,
            &state.technology,
            &state.diplomacy,
            &mut state.nations,
        );
    }
);

native!(trade_capacity_refresh, |state, case: NationCase| {
    refresh_merchant_capacity(case.nation, &mut state.nations);
});

native!(trade_market_price, |state, (): ()| {
    recalculate_trade_prices(&mut state.market);
});

native!(trade_policy_step, |state, case: TradePolicyStepCase| {
    decrement_trade_policy_score(case.source, case.target, &mut state.nations);
});

native!(trade_policy_set, |state, case: TradePolicySetCase| {
    set_trade_policy(case.nation, case.target, case.policy, &mut state.nations);
});

// DrainRankedDealsWithHumanAutoAccept exercises settlement under automatic acceptance.
native!(
    [trade_phase, trade_phase_sell_only, second_turn_trade_phase],
    |state, (): ()| {
        let mut progress = begin_trade_phase(
            &state.turn,
            &mut state.map,
            &state.ocean,
            &mut state.rng,
            &mut state.market,
            &state.technology,
            &mut state.diplomacy,
            &mut state.nations,
            &mut state.military_units,
            &mut state.civilian_units,
            &mut state.pending,
            &mut state.continuation,
        );
        while let TradeProgress::Offer(offer) = progress {
            progress = reply_to_trade_offer(
                offer.amount,
                false,
                &mut state.rng,
                &mut state.market,
                &state.technology,
                &mut state.diplomacy,
                &mut state.nations,
                &mut state.continuation,
            );
        }
    }
);
