//! Native transition differentials for trade settlement and capacity.

use super::NationCase;
use bevy_ecs::prelude::*;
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

native!(
    major_trade_settlement,
    |world, case: MajorTradeSettlementCase| {
        for settlement in case.settlements {
            world.access(
                |nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut capacities: Query<&mut NationCapacities>,
                 mut ledgers: Query<&mut TradeLedger>,
                 mut budgets: Query<&mut BudgetPool>| {
                    purchase_item(
                        case.nation,
                        settlement.resource,
                        settlement.amount,
                        settlement.price,
                        &nations,
                        &mut treasuries,
                        &mut capacities,
                        &mut ledgers,
                        &mut budgets,
                    )
                },
            );
        }
    }
);

native!(
    purchased_items_phase,
    |world, case: PurchasedItemsPhaseCase| {
        world.access(
            |nations: Res<NationEntities>, mut ledgers: Query<&mut TradeLedger>| {
                remember_trade_bids(case.nation, &nations, &mut ledgers)
            },
        );
        for purchase in case.purchases {
            world.access(
                |nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut capacities: Query<&mut NationCapacities>,
                 mut ledgers: Query<&mut TradeLedger>,
                 mut budgets: Query<&mut BudgetPool>| {
                    purchase_item(
                        case.nation,
                        purchase.resource,
                        purchase.amount,
                        purchase.price,
                        &nations,
                        &mut treasuries,
                        &mut capacities,
                        &mut ledgers,
                        &mut budgets,
                    )
                },
            );
        }
        world.access(
            |nations: Res<NationEntities>,
             mut ledgers: Query<&mut TradeLedger>,
             mut stockpiles: Query<&mut Stockpile>| {
                commit_purchased_items(case.nation, &nations, &mut ledgers, &mut stockpiles)
            },
        );
    }
);

native!(recall_trade_bids, |world, case: NationCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut ledgers: Query<&mut TradeLedger>,
         mut aid: Query<&mut AidAllocation>,
         stockpiles: Query<&Stockpile>| {
            imperialism_simulation::recall_trade_bids(
                case.nation,
                &nations,
                &mut ledgers,
                &mut aid,
                &stockpiles,
            )
        },
    );
});

native!(player_trade_phase_reset, |world, case: NationCase| {
    world.access(
        |nations: Res<NationEntities>,
         eligible: Query<&DiplomacyEligible>,
         mut capacities: Query<&mut NationCapacities>,
         mut ledgers: Query<&mut TradeLedger>,
         mut aid: Query<&mut AidAllocation>,
         mut budgets: Query<&mut BudgetPool>,
         stockpiles: Query<&Stockpile>,
         output_counts: Query<&OutputCounts>| {
            reset_player_trade_phase(
                case.nation,
                &nations,
                &eligible,
                &mut capacities,
                &mut ledgers,
                &mut aid,
                &mut budgets,
                &stockpiles,
                &output_counts,
            )
        },
    );
});

native!(
    ai_capital_selection_trade_bids,
    |world, case: NationCase| {
        world.access(
            |turn: Res<TurnState>,
             mut rng: ResMut<SimulationRng>,
             market: Res<TradeMarket>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             treasuries: Query<&Treasury>,
             ministers: Query<&Ministers>,
             mut foreign_trade: Query<&mut ForeignTradeState>,
             capacities: Query<&NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             mut pending_ships: Query<&mut PendingShip>,
             autos: Query<&AutoGreatPowerState>,
             stockpiles: Query<&Stockpile>| {
                prepare_capital_trade_bids(
                    case.nation,
                    &turn,
                    &mut rng,
                    &market,
                    &technology,
                    &diplomacy,
                    &nations,
                    &treasuries,
                    &ministers,
                    &mut foreign_trade,
                    &capacities,
                    &mut ledgers,
                    &mut pending_ships,
                    &autos,
                    &stockpiles,
                )
            },
        );
    }
);

native!(trade_capacity_refresh, |world, case: NationCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut capacities: Query<&mut NationCapacities>,
         output_counts: Query<&OutputCounts>| {
            refresh_merchant_capacity(case.nation, &nations, &mut capacities, &output_counts)
        },
    );
});

native!(trade_market_price, |world, (): ()| {
    recalculate_trade_prices(&mut world.resource_mut());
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
        let mut progress = begin_trade_phase(world);
        while let TradeProgress::Offer(offer) = progress {
            progress = world.access(
                |mut rng: ResMut<SimulationRng>,
                 mut market: ResMut<TradeMarket>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 (statuses, mut treasuries, eligible, ministers): (
                    Query<&CountryStatus>,
                    Query<&mut Treasury>,
                    Query<&DiplomacyEligible>,
                    Query<&Ministers>,
                ),
                 (mut foreign_trade, mut capacities, mut ledgers, mut deal_books): (
                    Query<&mut ForeignTradeState>,
                    Query<&mut NationCapacities>,
                    Query<&mut TradeLedger>,
                    Query<&mut DealBook>,
                ),
                 (mut aid, mut budgets, mut autos, mut minor_trade): (
                    Query<&mut AidAllocation>,
                    Query<&mut BudgetPool>,
                    Query<&mut AutoGreatPowerState>,
                    Query<&mut MinorTradeState>,
                ),
                 mut stockpiles: Query<&mut Stockpile>,
                 mut continuation: ResMut<TurnContinuation>| {
                    reply_to_trade_offer(
                        offer.amount,
                        false,
                        &mut rng,
                        &mut market,
                        &technology,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &ministers,
                        &mut foreign_trade,
                        &mut capacities,
                        &mut ledgers,
                        &mut deal_books,
                        &mut aid,
                        &mut budgets,
                        &mut autos,
                        &mut minor_trade,
                        &mut stockpiles,
                        &mut continuation,
                    )
                },
            );
        }
    }
);
