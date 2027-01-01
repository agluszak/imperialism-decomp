//! Native transition differentials for trade settlement and capacity.

use super::NationCase;
use bevy_ecs::prelude::*;
use bevy_ecs::system::RunSystemOnce;
use imperialism_model::*;
use imperialism_simulation::*;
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

fn settle(world: &mut World, nation: MajorNationId, transactions: Vec<TradeSettlement>) {
    let entity = world.resource::<NationEntities>().nation(nation).unwrap();
    let mut accounts = world.query::<TradeAccounts>();
    let mut account = accounts.get_mut(world, entity).unwrap();
    for transaction in transactions {
        account.purchase(transaction.resource, transaction.amount, transaction.price);
    }
}

native!(
    major_trade_settlement,
    |world, case: MajorTradeSettlementCase| {
        settle(world, case.nation, case.settlements);
    }
);

native!(
    purchased_items_phase,
    |world, case: PurchasedItemsPhaseCase| {
        let entity = world
            .resource::<NationEntities>()
            .nation(case.nation)
            .unwrap();
        world
            .get_mut::<TradeLedger>(entity)
            .unwrap()
            .remember_trade_bids();
        settle(world, case.nation, case.purchases);
        let (mut ledger, mut stock) = world
            .query::<(&mut TradeLedger, &mut Stockpile)>()
            .get_mut(world, entity)
            .unwrap();
        ledger.settle_purchased_items(&mut stock);
    }
);

native!(recall_trade_bids, |world, case: NationCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut ledger, mut aid, stock) = world
        .query::<(&mut TradeLedger, &mut AidAllocation, &Stockpile)>()
        .get_mut(world, entity)
        .unwrap();
    imperialism_simulation::recall_trade_bids(&mut ledger, &mut aid, stock);
});

native!(player_trade_phase_reset, |world, case: NationCase| {
    world
        .run_system_once_with(reset_player_trade_phase, case.nation)
        .unwrap();
});

native!(
    ai_capital_selection_trade_bids,
    |world, case: NationCase| {
        world
            .run_system_once_with(prepare_capital_trade_bids, case.nation)
            .unwrap();
    }
);

native!(trade_capacity_refresh, |world, case: NationCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut capacities, counts) = world
        .query::<(&mut NationCapacities, &OutputCounts)>()
        .get_mut(world, entity)
        .unwrap();
    set_merchant_capacity(&mut capacities, counts);
});

native!(trade_market_price, |world, (): ()| {
    world.resource_mut::<TradeMarket>().recalculate_prices();
});

native!(trade_policy_step, |world, case: TradePolicyStepCase| {
    world.access(
        |nations: Res<NationEntities>,
         treasuries: Query<&Treasury>,
         mut trade_policies: Query<&mut TradePolicies>| {
            decrement_trade_policy_score(
                case.source,
                case.target,
                &nations,
                &treasuries,
                &mut trade_policies,
            )
        },
    );
});

native!(trade_policy_set, |world, case: TradePolicySetCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut trade_policies: Query<&mut TradePolicies>,
         mut foreign_policies: Query<&mut ForeignPolicies>,
         credits: Query<&Credit>| {
            set_trade_policy(
                case.nation,
                case.target,
                case.policy,
                &nations,
                &mut treasuries,
                &mut trade_policies,
                &mut foreign_policies,
                &credits,
            )
        },
    );
});

// DrainRankedDealsWithHumanAutoAccept exercises settlement under automatic acceptance.
native!(
    [trade_phase, trade_phase_sell_only, second_turn_trade_phase],
    |world, (): ()| {
        world.run_schedule(RetailStep::Trade);
        while let Some(offer) = pending_trade_offer(world.resource()) {
            reply_to_trade_offer(world, offer.amount, false);
        }
    }
);
