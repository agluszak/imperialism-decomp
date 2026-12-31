use super::*;
use crate::diplomacy_phase::is_auto;
use crate::trade::{
    add_aid_allocation, recall_trade_bids, refresh_merchant_capacity, remember_trade_bids,
};
use crate::trade_phase::ai_bids::{do_usual_subsidy_rule, set_ai_trade_bids};
use crate::*;

// The capital-selection pass dispatches by the presence of a minister. During
// normal trade the Board of Trade uses diplomacy eligibility instead.
#[derive(Clone, Copy)]
enum TradeControl {
    Player,
    Minister,
}

pub(super) fn prepare_nations_for_trade(
    phase: &mut TradePhase,
    turn: &TurnState,
    map: &MapMgr,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations) {
            continue;
        }
        if is_human(nation, nations) {
            reset_player_trade_phase(nation, nations);
        } else {
            reset_trade_ledger(nation, TradeControl::Minister, nations);
        }
    }

    prepare_minor_supply(phase, map, diplomacy, nations);

    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations) {
            continue;
        }
        if is_human(nation, nations) {
            if turn.phase == PhaseCode::CAPITAL_SELECTION {
                prepare_trade_bids(
                    nation,
                    TradeControl::Player,
                    turn,
                    rng,
                    market,
                    technology,
                    diplomacy,
                    nations,
                );
            }
        } else {
            prepare_trade_bids(
                nation,
                TradeControl::Minister,
                turn,
                rng,
                market,
                technology,
                diplomacy,
                nations,
            );
        }
    }
}

/// Restore the player’s remembered orders before matching trade deals.
pub fn reset_player_trade_phase(nation: MajorNationId, nations: &mut Nations) {
    assert!(
        is_human(nation, nations),
        "player trade phase requires a diplomacy-eligible major nation"
    );
    reset_trade_ledger(nation, TradeControl::Player, nations);
}

pub(crate) fn reset_capital_trade_ledger(nation: MajorNationId, nations: &mut Nations) {
    reset_trade_ledger(nation, capital_trade_control(nation, nations), nations);
}

pub fn prepare_capital_trade_bids(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    prepare_trade_bids(
        nation,
        capital_trade_control(nation, nations),
        turn,
        rng,
        market,
        technology,
        diplomacy,
        nations,
    );
}

fn capital_trade_control(nation: MajorNationId, nations: &Nations) -> TradeControl {
    if is_auto(nation, nations) {
        TradeControl::Minister
    } else {
        TradeControl::Player
    }
}

/// Retail `TGreatPower::ResetDiplomacyNeedScoresAndClearAidAllocationMatrix`
/// and the `TAutoGreatPower` override.
fn reset_trade_ledger(nation: MajorNationId, control: TradeControl, nations: &mut Nations) {
    refresh_merchant_capacity(nation, nations);
    let economy = &mut nations.major_mut(nation).economy;
    economy.unfilled_trade_offer_count = 0;
    economy.budget_pool_base = 0;
    economy.budget_pool_delta = 0;
    match control {
        TradeControl::Player => recall_trade_bids(nation, nations),
        TradeControl::Minister => {
            economy.item_potentials = ResourceTable::default();
            economy.aid_allocation_by_minor_nation = Default::default();
        }
    }
}

/// Retail `TGreatPower::ResetDiplomacyNeedSlots7012AndRefreshIfModeGateMatches`
/// and the `TAutoGreatPower` override.
fn prepare_trade_bids(
    nation: MajorNationId,
    control: TradeControl,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    match control {
        TradeControl::Minister => {
            set_ai_trade_bids(nation, turn, rng, market, technology, diplomacy, nations);
            do_usual_subsidy_rule(nation, rng, market, technology, nations);
        }
        TradeControl::Player if turn.difficulty == Difficulty::Introductory => {
            for resource in [
                ResourceKind::Food,
                ResourceKind::Cotton,
                ResourceKind::Wool,
                ResourceKind::Timber,
            ] {
                set_trade_potential(nation, resource, -1, nations);
            }
            remember_trade_bids(nation, nations);
        }
        TradeControl::Player => {}
    }
}

fn prepare_minor_supply(
    phase: &mut TradePhase,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    if nations.minors.is_empty() {
        return;
    }

    for state in nations.minors.values_mut() {
        state.trade = MinorTradeState {
            thresholds: state.trade.thresholds,
            primary_manufactured_request: state.trade.primary_manufactured_request,
            ..Default::default()
        };
        state.trade.current_supply[ResourceKind::Food] = 2;
    }

    // Per-minor edge order is unchanged when we visit all owners together.
    for (minor, tile) in map.minor_resource_tiles() {
        let Some(state) = nations.minors.get_mut(&minor) else {
            continue;
        };
        for resource in tile.edge_resources.into_iter().flatten() {
            let amount = if let Some(company) = tile.secondary_owner_nation {
                let amount = tile.development.developed_yield(resource);
                phase.company_yield[minor][resource][company] += amount;
                amount
            } else if tile.gate != 0x0f {
                state.trade.independent_resource_counts[resource] += 1;
                1
            } else {
                continue;
            };
            state.trade.current_supply[resource] += amount;
        }
    }

    // Finish each company total before rounding its precious-metal grant.
    for minor in MinorNationId::all() {
        if !nations.minors.contains_key(&minor) {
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
        major.economy.diplomacy_eligible = true;
        major.economy.remembered_trade_offers_by_resource[Timber] = -1;
        major.economy.item_potentials[Food] = 3;
        major.economy.budget_pool_base = 10;
        major.economy.budget_pool_delta = 15;
        game.turn.difficulty = Difficulty::Introductory;

        reset_capital_trade_ledger(nation, &mut game.nations);
        let economy = &game.nations.major(nation).economy;
        assert_eq!(economy.item_potentials, ResourceTable::default());
        assert_eq!(economy.unfilled_trade_offer_count, 0);
        assert_eq!(economy.budget_pool_base, 0);
        assert_eq!(economy.budget_pool_delta, 0);

        prepare_nations_for_trade(
            &mut TradePhase::default(),
            &game.turn,
            &game.map,
            &mut game.rng,
            &game.market,
            &game.technology,
            &game.diplomacy,
            &mut game.nations,
        );
        let economy = &game.nations.major(nation).economy;
        assert_eq!(economy.item_potentials[Timber], -1);
        assert_eq!(economy.item_potentials[Food], 0);
        assert_eq!(economy.unfilled_trade_offer_count, 1);

        game.turn.phase = PhaseCode::CAPITAL_SELECTION;
        prepare_nations_for_trade(
            &mut TradePhase::default(),
            &game.turn,
            &game.map,
            &mut game.rng,
            &game.market,
            &game.technology,
            &game.diplomacy,
            &mut game.nations,
        );
        let economy = &game.nations.major(nation).economy;
        let mut expected = ResourceTable::default();
        for resource in [Food, Cotton, Wool, Timber] {
            expected[resource] = -1;
        }
        assert_eq!(economy.item_potentials, expected);
        assert_eq!(economy.remembered_trade_offers_by_resource, expected);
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
                    consortium_members: [id; 4],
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
        prepare_nations_for_trade(
            &mut phase,
            &game.turn,
            &game.map,
            &mut game.rng,
            &game.market,
            &game.technology,
            &game.diplomacy,
            &mut game.nations,
        );

        assert_eq!(game.rng, expected);
        let trade = &game.nations.minors[&minor].trade;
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
        assert_eq!(game.nations.minors[&colony].trade.current_supply[Gems], 3);
        assert_eq!(game.nations.minors[&colony].trade.current_supply[Coal], 0);
        assert_eq!(game.nations.major(first).common.treasury, 1600);
        assert_eq!(game.nations.major(second).common.treasury, 1752);
        assert_eq!(
            game.nations
                .major(second)
                .economy
                .aid_allocation_by_minor_nation[colony][Gems],
            752
        );

        // Independent random offer, then reroll the previous Hardware request.
        // The colony skips the random offer and draws only a manufactured good.
        set_minors_trade_bids(
            &phase,
            &game.turn,
            &mut game.rng,
            &mut game.market,
            &mut game.nations,
        );
        for draw in [41, 67, 34, 0] {
            assert_eq!(expected.next_crt_rand() % 100, draw);
        }
        assert_eq!(game.rng, expected);
        let trade = &game.nations.minors[&minor].trade;
        assert_eq!(trade.offers[Cotton], 6);
        assert_eq!(trade.offers[Coal], 6);
        assert_eq!(
            trade.primary_manufactured_request,
            Some(TradeCommodity::Furniture)
        );
        assert_eq!(
            game.nations.minors[&colony]
                .trade
                .primary_manufactured_request,
            Some(TradeCommodity::Clothing)
        );

        purchase_minor_item(
            minor,
            Coal,
            -2,
            100,
            &phase,
            &game.diplomacy,
            &mut game.nations,
        );
        assert_eq!(
            game.nations
                .major(first)
                .economy
                .aid_allocation_by_minor_nation[minor][Coal],
            0
        );
        assert_eq!(
            game.nations
                .major(second)
                .economy
                .aid_allocation_by_minor_nation[minor][Coal],
            200
        );
        assert_eq!(game.nations.minors[&minor].trade.grant_deltas[Coal], -2);
    }
}
