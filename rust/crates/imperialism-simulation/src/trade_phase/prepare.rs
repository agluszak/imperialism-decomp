use super::*;
use crate::diplomacy_phase::is_auto;
use crate::trade::{
    add_aid_allocation, recall_trade_bids, refresh_merchant_capacity, remember_trade_bids,
};
use crate::trade_phase::ai_bids::{do_usual_subsidy_rule, set_ai_trade_bids};
use crate::*;
use bevy_ecs::prelude::{Query, Res, ResMut, World};
use imperialism_model::*;

// The capital-selection pass dispatches by the presence of a minister. During
// normal trade the Board of Trade uses diplomacy eligibility instead.
#[derive(Clone, Copy)]
enum TradeControl {
    Player,
    Minister,
}

pub(super) fn prepare_nations_for_trade(phase: &mut TradePhase, world: &mut World) {
    world.access(
        |nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         eligible: Query<&DiplomacyEligible>,
         mut capacities: Query<&mut NationCapacities>,
         mut ledgers: Query<&mut TradeLedger>,
         mut aid: Query<&mut AidAllocation>,
         mut budgets: Query<&mut BudgetPool>,
         stockpiles: Query<&Stockpile>,
         output_counts: Query<&OutputCounts>| {
            for nation in MajorNationId::all() {
                if !nation_is_eligible_for_optional_phase(nation.nation(), &nations, &statuses) {
                    continue;
                }
                if is_human(nation, &nations, &eligible) {
                    reset_player_trade_phase(
                        nation,
                        &nations,
                        &eligible,
                        &mut capacities,
                        &mut ledgers,
                        &mut aid,
                        &mut budgets,
                        &stockpiles,
                        &output_counts,
                    );
                } else {
                    reset_trade_ledger(
                        nation,
                        TradeControl::Minister,
                        &nations,
                        &mut capacities,
                        &mut ledgers,
                        &mut aid,
                        &mut budgets,
                        &stockpiles,
                        &output_counts,
                    );
                }
            }
        },
    );

    world.access(
        |map: Res<MapMgr>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut aid: Query<&mut AidAllocation>,
         mut minor_trade: Query<&mut MinorTradeState>| {
            prepare_minor_supply(
                phase,
                &map,
                &diplomacy,
                &nations,
                &mut treasuries,
                &mut aid,
                &mut minor_trade,
            );
        },
    );

    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         market: Res<TradeMarket>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         treasuries: Query<&Treasury>,
         eligible: Query<&DiplomacyEligible>,
         ministers: Query<&Ministers>,
         mut foreign_trade: Query<&mut ForeignTradeState>,
         capacities: Query<&NationCapacities>,
         mut ledgers: Query<&mut TradeLedger>,
         mut pending_ships: Query<&mut PendingShip>,
         stockpiles: Query<&Stockpile>| {
            for nation in MajorNationId::all() {
                if !nation_is_eligible_for_optional_phase(nation.nation(), &nations, &statuses) {
                    continue;
                }
                if is_human(nation, &nations, &eligible) {
                    if turn.phase == PhaseCode::CAPITAL_SELECTION {
                        prepare_trade_bids(
                            nation,
                            TradeControl::Player,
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
                            &stockpiles,
                        );
                    }
                } else {
                    prepare_trade_bids(
                        nation,
                        TradeControl::Minister,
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
                        &stockpiles,
                    );
                }
            }
        },
    );
}

/// Restore the player’s remembered orders before matching trade deals.
pub fn reset_player_trade_phase(
    nation: MajorNationId,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    stockpiles: &Query<&Stockpile>,
    output_counts: &Query<&OutputCounts>,
) {
    assert!(
        is_human(nation, nations, eligible),
        "player trade phase requires a diplomacy-eligible major nation"
    );
    reset_trade_ledger(
        nation,
        TradeControl::Player,
        nations,
        capacities,
        ledgers,
        aid,
        budgets,
        stockpiles,
        output_counts,
    );
}

pub(crate) fn reset_capital_trade_ledger(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &Query<&AutoGreatPowerState>,
    stockpiles: &Query<&Stockpile>,
    output_counts: &Query<&OutputCounts>,
) {
    reset_trade_ledger(
        nation,
        capital_trade_control(nation, nations, autos),
        nations,
        capacities,
        ledgers,
        aid,
        budgets,
        stockpiles,
        output_counts,
    );
}

pub fn prepare_capital_trade_bids(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut SimulationRng,
    market: &TradeMarket,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    ministers: &Query<&Ministers>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    pending_ships: &mut Query<&mut PendingShip>,
    autos: &Query<&AutoGreatPowerState>,
    stockpiles: &Query<&Stockpile>,
) {
    prepare_trade_bids(
        nation,
        capital_trade_control(nation, nations, autos),
        turn,
        rng,
        market,
        technology,
        diplomacy,
        nations,
        treasuries,
        ministers,
        foreign_trade,
        capacities,
        ledgers,
        pending_ships,
        stockpiles,
    );
}

fn capital_trade_control(
    nation: MajorNationId,
    nations: &NationEntities,
    autos: &Query<&AutoGreatPowerState>,
) -> TradeControl {
    if is_auto(nation, nations, autos) {
        TradeControl::Minister
    } else {
        TradeControl::Player
    }
}

/// Retail `TGreatPower::ResetDiplomacyNeedScoresAndClearAidAllocationMatrix`
/// and the `TAutoGreatPower` override.
fn reset_trade_ledger(
    nation: MajorNationId,
    control: TradeControl,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    stockpiles: &Query<&Stockpile>,
    output_counts: &Query<&OutputCounts>,
) {
    refresh_merchant_capacity(nation, nations, capacities, output_counts);

    nations.write(nation, ledgers).unfilled_trade_offer_count = 0;
    nations.write(nation, budgets).budget_pool_base = 0;
    nations.write(nation, budgets).budget_pool_delta = 0;
    match control {
        TradeControl::Player => recall_trade_bids(nation, nations, ledgers, aid, stockpiles),
        TradeControl::Minister => {
            nations.write(nation, ledgers).item_potentials = ResourceTable::default();
            nations.write(nation, aid).aid_allocation_by_minor_nation = Default::default();
        }
    }
}

/// Retail `TGreatPower::ResetDiplomacyNeedSlots7012AndRefreshIfModeGateMatches`
/// and the `TAutoGreatPower` override.
fn prepare_trade_bids(
    nation: MajorNationId,
    control: TradeControl,
    turn: &TurnState,
    rng: &mut SimulationRng,
    market: &TradeMarket,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    ministers: &Query<&Ministers>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    pending_ships: &mut Query<&mut PendingShip>,
    stockpiles: &Query<&Stockpile>,
) {
    match control {
        TradeControl::Minister => {
            set_ai_trade_bids(
                nation,
                turn,
                rng,
                market,
                technology,
                diplomacy,
                nations,
                treasuries,
                ministers,
                foreign_trade,
                capacities,
                ledgers,
                pending_ships,
                stockpiles,
            );
            do_usual_subsidy_rule(
                nation, rng, market, technology, nations, capacities, ledgers, stockpiles,
            );
        }
        TradeControl::Player if turn.difficulty == Difficulty::Introductory => {
            for resource in [
                ResourceKind::Food,
                ResourceKind::Cotton,
                ResourceKind::Wool,
                ResourceKind::Timber,
            ] {
                set_trade_potential(nation, resource, -1, nations, capacities, ledgers);
            }
            remember_trade_bids(nation, nations, ledgers);
        }
        TradeControl::Player => {}
    }
}

fn prepare_minor_supply(
    phase: &mut TradePhase,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    aid: &mut Query<&mut AidAllocation>,
    minor_trade: &mut Query<&mut MinorTradeState>,
) {
    for mut trade in minor_trade.iter_mut() {
        *trade = MinorTradeState {
            thresholds: trade.thresholds,
            primary_manufactured_request: trade.primary_manufactured_request,
            ..Default::default()
        };
        trade.current_supply[ResourceKind::Food] = 2;
    }

    // Per-minor edge order is unchanged when we visit all owners together.
    for (minor, tile) in map.minor_resource_tiles() {
        if !nations.contains(minor) {
            continue;
        }
        for resource in tile.edge_resources.into_iter().flatten() {
            let amount = if let Some(company) = tile.secondary_owner_nation {
                let amount = tile.development.developed_yield(resource);
                phase.company_yield[minor][resource][company] += amount;
                amount
            } else if tile.gate != 0x0f {
                nations
                    .write(minor, minor_trade)
                    .independent_resource_counts[resource] += 1;
                1
            } else {
                continue;
            };
            nations.write(minor, minor_trade).current_supply[resource] += amount;
        }
    }

    // Finish each company total before rounding its precious-metal grant.
    for minor in MinorNationId::all() {
        if !nations.contains(minor) {
            continue;
        }
        for major in MajorNationId::all() {
            for (resource, scale) in ResourceKind::PRECIOUS_METALS {
                let amount = phase.company_yield[minor][resource][major];
                if amount != 0 {
                    let standing = diplomacy.standings[minor.nation()][major.nation()];
                    add_aid_allocation(
                        major,
                        minor,
                        resource,
                        i32::from(standing) * i32::from(amount) * scale / 255,
                        nations,
                        treasuries,
                        aid,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use crate::trade_phase::deals::purchase_minor_item;

    #[test]
    fn capital_and_trade_use_different_control_and_introductory_bid_rules() {
        use ResourceKind::*;
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let major = game.nations.major_mut(nation);
        major.auto = Some(Default::default());
        major.economy.diplomacy_eligible.0 = true;
        major.economy.ledger.remembered_trade_offers_by_resource[Timber] = -1;
        major.economy.ledger.item_potentials[Food] = 3;
        major.economy.budget.budget_pool_base = 10;
        major.economy.budget.budget_pool_delta = 15;
        game.turn.difficulty = Difficulty::Introductory;

        let world = &mut game.start();
        world.access(
            |nations: Res<NationEntities>,
             mut capacities: Query<&mut NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             mut aid: Query<&mut AidAllocation>,
             mut budgets: Query<&mut BudgetPool>,
             autos: Query<&AutoGreatPowerState>,
             stockpiles: Query<&Stockpile>,
             output_counts: Query<&OutputCounts>| {
                reset_capital_trade_ledger(
                    nation,
                    &nations,
                    &mut capacities,
                    &mut ledgers,
                    &mut aid,
                    &mut budgets,
                    &autos,
                    &stockpiles,
                    &output_counts,
                )
            },
        );

        assert_eq!(
            world.nation::<TradeLedger>(nation).item_potentials,
            ResourceTable::default()
        );
        assert_eq!(
            world
                .nation::<TradeLedger>(nation)
                .unfilled_trade_offer_count,
            0
        );
        assert_eq!(world.nation::<BudgetPool>(nation).budget_pool_base, 0);
        assert_eq!(world.nation::<BudgetPool>(nation).budget_pool_delta, 0);

        prepare_nations_for_trade(&mut TradePhase::default(), world);

        assert_eq!(
            world.nation::<TradeLedger>(nation).item_potentials[Timber],
            -1
        );
        assert_eq!(world.nation::<TradeLedger>(nation).item_potentials[Food], 0);
        assert_eq!(
            world
                .nation::<TradeLedger>(nation)
                .unfilled_trade_offer_count,
            1
        );

        world.resource_mut::<TurnState>().phase = PhaseCode::CAPITAL_SELECTION;
        prepare_nations_for_trade(&mut TradePhase::default(), world);

        let mut expected = ResourceTable::default();
        for resource in [Food, Cotton, Wool, Timber] {
            expected[resource] = -1;
        }
        assert_eq!(
            world.nation::<TradeLedger>(nation).item_potentials,
            expected
        );
        assert_eq!(
            world
                .nation::<TradeLedger>(nation)
                .remembered_trade_offers_by_resource,
            expected
        );
    }

    #[test]
    fn interleaved_minor_tiles_keep_local_supply_foreign_yields_and_bid_draws_separate() {
        use ResourceKind::*;
        let mut game = game_state();
        let minor = MinorNationId::new(7);
        let colony = MinorNationId::new(12);
        let first = MajorNationId::new(0);
        let second = MajorNationId::new(4);
        for id in [colony, minor] {
            let mut trade = MinorTradeState {
                primary_manufactured_request: Some(TradeCommodity::Hardware),
                primary_request_fulfilled: 2,
                secondary_request_fulfilled: 3,
                thresholds: MinorTradeThresholds {
                    general_offer_price: i16::MAX,
                    random_offer_price: i16::MAX,
                    primary_manufactured_price: i16::MAX,
                    coal_offer_price: i16::MAX,
                    ..Default::default()
                },
                ..Default::default()
            };
            trade.current_supply[Gold] = 100;
            trade.grant_deltas[Gold] = 10;
            game.nations.minors.insert(
                id,
                MinorNation {
                    common: NationCommonState::from_parts(
                        String::new(),
                        if id == colony {
                            CountryStatus::ColonyOf(first.nation())
                        } else {
                            CountryStatus::Independent
                        },
                        Vec::new(),
                        0,
                        None,
                        NationTable::default(),
                    ),
                    consortium_members: Consortium([id; 4]),
                    trade,
                },
            );
        }
        for (index, (owner, company, gate, resources)) in [
            (7, None, 0, [Cotton, Coal]),
            (12, Some(second), 0, [Gems, Timber]),
            (7, Some(first), 15, [Cotton, Gold]),
            (12, None, 15, [Gems, Coal]),
            (7, Some(second), 0, [Cotton, Coal]),
            (7, None, 0, [Timber, Timber]),
            (8, Some(second), 0, [Coal, Gold]),  // absent minor
            (1, Some(second), 0, [Coal, Gold]),  // major
            (23, Some(second), 0, [Coal, Gold]), // ocean
        ]
        .into_iter()
        .enumerate()
        {
            let tile = &mut game.map.tiles[index];
            tile.owner_nation = Some(TileOwnerTag::new(owner));
            tile.secondary_owner_nation = company;
            tile.gate = gate;
            tile.edge_resources = resources.map(Some);
            tile.development.surface = DevelopmentLevel::new(2);
            tile.development.extractive = DevelopmentLevel::new(3);
        }
        // Surface cotton on the mixed tiles above has packed offset 0x32
        // (Fuel row, yield zero). Only these two surface-only edges pay out.
        for (index, company) in [(9, first), (10, second)] {
            let tile = &mut game.map.tiles[index];
            tile.owner_nation = Some(TileOwnerTag::new(7));
            tile.secondary_owner_nation = Some(company);
            tile.edge_resources = [Some(Cotton), None];
            tile.development.surface = DevelopmentLevel::new(2);
        }
        game.diplomacy.standings[minor.nation()][first.nation()] = 255;
        game.diplomacy.standings[minor.nation()][second.nation()] = 255;
        game.diplomacy.standings[colony.nation()][second.nation()] = 128;
        let mut expected = game.rng;
        let mut phase = TradePhase::default();
        let world = &mut game.start();
        prepare_nations_for_trade(&mut phase, world);

        assert_eq!(*world.resource::<SimulationRng>(), expected);
        let trade = &world.nation::<MinorTradeState>(minor);
        assert_eq!(trade.current_supply[Food], 2);
        assert_eq!(phase.company_yield[minor][Cotton][first], 3);
        assert_eq!(phase.company_yield[minor][Cotton][second], 3);
        assert_eq!(trade.current_supply[Cotton], 7);
        assert_eq!(trade.current_supply[Coal], 7);
        assert_eq!(trade.current_supply[Gold], 3);
        assert_eq!(trade.independent_resource_counts[Cotton], 1);
        assert_eq!(trade.independent_resource_counts[Timber], 2);
        assert_eq!(trade.grant_deltas[Gold], 0);
        assert_eq!(trade.primary_request_fulfilled, 0);
        assert_eq!(trade.secondary_request_fulfilled, 0);
        assert_eq!(
            world.nation::<MinorTradeState>(colony).current_supply[Gems],
            3
        );
        assert_eq!(
            world.nation::<MinorTradeState>(colony).current_supply[Coal],
            0
        );
        assert_eq!(world.nation::<Treasury>(first).0, 1600);
        assert_eq!(world.nation::<Treasury>(second).0, 1752);
        assert_eq!(
            world
                .nation::<AidAllocation>(second)
                .aid_allocation_by_minor_nation[colony][Gems],
            752
        );

        // Independent random offer, then reroll the previous Hardware request.
        // The colony skips the random offer and draws only a manufactured good.
        world.access(
            |turn: Res<TurnState>,
             mut rng: ResMut<SimulationRng>,
             mut market: ResMut<TradeMarket>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut minor_trade: Query<&mut MinorTradeState>| {
                set_minors_trade_bids(
                    &phase,
                    &turn,
                    &mut rng,
                    &mut market,
                    &nations,
                    &statuses,
                    &mut minor_trade,
                )
            },
        );
        for draw in [41, 67, 34, 0] {
            assert_eq!(expected.next_crt_rand() % 100, draw);
        }
        assert_eq!(*world.resource::<SimulationRng>(), expected);
        let trade = &world.nation::<MinorTradeState>(minor);
        assert_eq!(trade.offers[Cotton], 6);
        assert_eq!(trade.offers[Coal], 6);
        assert_eq!(
            trade.primary_manufactured_request,
            Some(TradeCommodity::Furniture)
        );
        assert_eq!(
            world
                .nation::<MinorTradeState>(colony)
                .primary_manufactured_request,
            Some(TradeCommodity::Clothing)
        );

        world.access(
            |diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut aid: Query<&mut AidAllocation>,
             mut minor_trade: Query<&mut MinorTradeState>| {
                purchase_minor_item(
                    minor,
                    Coal,
                    -2,
                    100,
                    &phase,
                    &diplomacy,
                    &nations,
                    &mut treasuries,
                    &mut aid,
                    &mut minor_trade,
                )
            },
        );
        assert_eq!(
            world
                .nation::<AidAllocation>(first)
                .aid_allocation_by_minor_nation[minor][Coal],
            0
        );
        assert_eq!(
            world
                .nation::<AidAllocation>(second)
                .aid_allocation_by_minor_nation[minor][Coal],
            200
        );
        assert_eq!(
            world.nation::<MinorTradeState>(minor).grant_deltas[Coal],
            -2
        );
    }
}
