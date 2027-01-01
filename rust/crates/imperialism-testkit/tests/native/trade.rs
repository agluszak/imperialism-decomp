//! Native transition differentials for trade settlement and capacity.

use super::NationCase;
use bevy_ecs::prelude::*;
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
    |world, case: MajorTradeSettlementCase| {
        for settlement in case.settlements {
            purchase_item(
                case.nation,
                settlement.resource,
                settlement.amount,
                settlement.price,
                &mut world.resource_mut(),
            );
        }
    }
);

native!(
    purchased_items_phase,
    |world, case: PurchasedItemsPhaseCase| {
        remember_trade_bids(case.nation, &mut world.resource_mut());
        for purchase in case.purchases {
            purchase_item(
                case.nation,
                purchase.resource,
                purchase.amount,
                purchase.price,
                &mut world.resource_mut(),
            );
        }
        commit_purchased_items(case.nation, &mut world.resource_mut());
    }
);

native!(recall_trade_bids, |world, case: NationCase| {
    imperialism_core::recall_trade_bids(case.nation, &mut world.resource_mut());
});

native!(player_trade_phase_reset, |world, case: NationCase| {
    reset_player_trade_phase(case.nation, &mut world.resource_mut());
});

native!(
    ai_capital_selection_trade_bids,
    |world, case: NationCase| {
        world.access(
            |turn: Res<TurnState>,
             market: Res<TradeMarketState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut rng: ResMut<RngState>| {
                prepare_capital_trade_bids(
                    case.nation,
                    &turn,
                    &mut rng,
                    &market,
                    &technology,
                    &diplomacy,
                    &mut nations,
                )
            },
        );
    }
);

native!(trade_capacity_refresh, |world, case: NationCase| {
    refresh_merchant_capacity(case.nation, &mut world.resource_mut());
});

native!(trade_market_price, |world, (): ()| {
    recalculate_trade_prices(&mut world.resource_mut());
});

native!(trade_policy_step, |world, case: TradePolicyStepCase| {
    decrement_trade_policy_score(case.source, case.target, &mut world.resource_mut());
});

native!(trade_policy_set, |world, case: TradePolicySetCase| {
    set_trade_policy(
        case.nation,
        case.target,
        case.policy,
        &mut world.resource_mut(),
    );
});

// DrainRankedDealsWithHumanAutoAccept exercises settlement under automatic acceptance.
native!(
    [trade_phase, trade_phase_sell_only, second_turn_trade_phase],
    |world, (): ()| {
        let mut progress = world.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut units: Armies,
             (mut civilians, mut commands): (CivilianPlaces, Commands),
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut units,
                    &mut civilians,
                    &mut commands,
                    &mut pending,
                    &mut continuation,
                )
            },
        );
        while let TradeProgress::Offer(offer) = progress {
            progress = world.access(
                |mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut continuation: ResMut<TurnContinuation>,
                 mut rng: ResMut<RngState>| {
                    reply_to_trade_offer(
                        offer.amount,
                        false,
                        &mut rng,
                        &mut market,
                        &technology,
                        &mut diplomacy,
                        &mut nations,
                        &mut continuation,
                    )
                },
            );
        }
    }
);
