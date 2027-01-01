//! Trade preparation, in the order of TTradeMgr::StartTradePhase.
use super::ai_bids::MinisterBids;
use crate::military_phase::eligible_great_power;
use crate::trade::{add_aid_allocation, recall_trade_bids, set_merchant_capacity};
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;

#[derive(QueryData)]
#[query_data(mutable)]
pub struct TradeReset {
    capacities: &'static mut NationCapacities,
    output: &'static OutputCounts,
    ledger: &'static mut TradeLedger,
    aid: &'static mut AidAllocation,
    budget: &'static mut BudgetPool,
    stock: &'static Stockpile,
}

impl TradeResetItem<'_, '_> {
    fn reset(&mut self, player: bool) {
        set_merchant_capacity(&mut self.capacities, self.output);
        self.ledger.unfilled_trade_offer_count = 0;
        self.budget.budget_pool_base = 0;
        self.budget.budget_pool_delta = 0;
        if player {
            recall_trade_bids(&mut self.ledger, &mut self.aid, self.stock);
        } else {
            self.ledger.item_potentials = ResourceTable::default();
            self.aid.aid_allocation_by_minor_nation = Default::default();
        }
    }
}

pub(super) fn reset_major_ledgers(
    mut powers: Query<(&CountryStatus, &DiplomacyEligible, TradeReset)>,
) {
    for (status, player, mut accounts) in &mut powers {
        if eligible_great_power(status) {
            accounts.reset(player.0);
        }
    }
}

#[cfg(feature = "oracle")]
pub fn reset_player_trade_phase(
    In(nation): In<MajorNationId>,
    mut powers: Query<(&NationId, &DiplomacyEligible, TradeReset)>,
) {
    let (_, player, mut accounts) = powers
        .iter_mut()
        .find(|(id, ..)| **id == nation.nation())
        .expect("player must be present");
    assert!(
        player.0,
        "player trade phase requires a diplomacy-eligible major nation"
    );
    accounts.reset(true);
}

pub(super) fn prepare_minor_supply(
    mut phase: ResMut<TradePhase>,
    map: Res<MapMgr>,
    diplomacy: Res<DiplomacyState>,
    mut minors: Query<(&NationId, &mut MinorTradeState)>,
    mut investors: Query<(&NationId, &mut Treasury, &mut AidAllocation)>,
) {
    let mut supply = MinorNationTable::default();
    for (&id, mut trade) in &mut minors {
        *trade = MinorTradeState {
            thresholds: trade.thresholds,
            primary_manufactured_request: trade.primary_manufactured_request,
            ..Default::default()
        };
        trade.current_supply[ResourceKind::Food] = 2;
        supply[MinorNationId::new(id.get())] = Some(trade);
    }

    // Visit all owners together while preserving each minor's edge order.
    for (minor, tile) in map.minor_resource_tiles() {
        let Some(trade) = &mut supply[minor] else {
            continue;
        };
        for resource in tile.edge_resources.into_iter().flatten() {
            let amount = if let Some(company) = tile.secondary_owner_nation {
                let amount = tile.development.developed_yield(resource);
                phase.company_yield[minor][resource][company] += amount;
                amount
            } else if tile.gate != 0x0f {
                trade.independent_resource_counts[resource] += 1;
                1
            } else {
                continue;
            };
            trade.current_supply[resource] += amount;
        }
    }

    // Round each concession once. Eliminated investors still contribute
    // supply, but only surviving powers are paid, before the ministers bid.
    for (&id, mut treasury, mut aid) in &mut investors {
        let major = MajorNationId::from_nation(id).expect("only great powers collect aid");
        for minor in MinorNationId::all() {
            for (resource, scale) in ResourceKind::PRECIOUS_METALS {
                let amount = phase.company_yield[minor][resource][major];
                if amount != 0 {
                    let standing = diplomacy.standings[minor.nation()][id];
                    add_aid_allocation(
                        minor,
                        resource,
                        i32::from(standing) * i32::from(amount) * scale / 255,
                        &mut treasury,
                        &mut aid,
                    );
                }
            }
        }
    }
}

pub(super) fn prepare_major_bids(
    turn: Res<TurnState>,
    mut rng: ResMut<SimulationRng>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Query<&NationId>,
    mut powers: Query<(&NationId, &CountryStatus, &DiplomacyEligible, MinisterBids)>,
) {
    let mut ministers = MajorNationTable::default();
    for (&id, status, player, mut bids) in &mut powers {
        if !eligible_great_power(status) {
            continue;
        }
        if player.0 {
            if turn.phase == PhaseCode::CAPITAL_SELECTION
                && turn.difficulty == Difficulty::Introductory
            {
                bids.introductory_orders();
            }
        } else {
            let major = MajorNationId::from_nation(id).expect("only great powers have ministers");
            ministers[major] = Some(bids);
        }
    }
    // A minister's priority rolls and subsidies form one contiguous stream.
    let (ore, wars) = bid_conditions(&market, &diplomacy, nations.iter().copied());
    for major in MajorNationId::all() {
        if let Some(bids) = &mut ministers[major] {
            bids.place_bids(
                turn.economic_turn,
                &mut rng,
                &market,
                technology.researched(major, Technology::OilDrilling),
                ore,
                wars[major],
            );
        }
    }
}

// Read the live population once. Defunct countries can retain both
// market history and diplomatic relations in the saved tables.
fn bid_conditions(
    market: &TradeMarket,
    diplomacy: &DiplomacyState,
    nations: impl Iterator<Item = NationId>,
) -> (bool, MajorNationTable<bool>) {
    let mut ore = false;
    let mut wars = MajorNationTable::default();
    for id in nations {
        ore |= MinorNationId::try_new(id.get()).is_some()
            && (market.rows[TradeCommodity::Coal].maximum_offer_by_nation[id] != 0
                || market.rows[TradeCommodity::Iron].maximum_offer_by_nation[id] != 0);
        for major in MajorNationId::all() {
            wars[major] |= at_war(major.nation(), id, diplomacy);
        }
    }
    (ore, wars)
}

// Capital selection dispatches by the presence of a minister. The normal
// Board of Trade uses diplomacy eligibility, independent of the subclass.
pub(crate) fn prepare_opening_trade() -> ScheduleConfigs<ScheduleSystem> {
    (
        (
            active_power.pipe(reset_capital_trade_ledger),
            active_power.pipe(prepare_capital_trade_bids),
        )
            .chain()
            .run_if(|turn: Res<TurnState>| {
                MajorNationId::from_nation(turn.active_nation).is_some()
            }),
        |mut turn: ResMut<TurnState>| turn.phase = PhaseCode::SEASON_ADVANCE,
    )
        .chain()
}

fn active_power(turn: Res<TurnState>) -> MajorNationId {
    MajorNationId::from_nation(turn.active_nation)
        .expect("capital selection requires a great power")
}

fn reset_capital_trade_ledger(
    In(nation): In<MajorNationId>,
    mut powers: Query<(&NationId, Has<AutoGreatPowerState>, TradeReset)>,
) {
    let (_, auto, mut accounts) = powers
        .iter_mut()
        .find(|(id, ..)| **id == nation.nation())
        .expect("active great power must be present");
    accounts.reset(!auto);
}

pub fn prepare_capital_trade_bids(
    In(nation): In<MajorNationId>,
    turn: Res<TurnState>,
    mut rng: ResMut<SimulationRng>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Query<&NationId>,
    mut powers: Query<(&NationId, Has<AutoGreatPowerState>, MinisterBids)>,
) {
    let (_, auto, mut bids) = powers
        .iter_mut()
        .find(|(id, ..)| **id == nation.nation())
        .expect("active great power must be present");
    if auto {
        let (ore, wars) = bid_conditions(&market, &diplomacy, nations.iter().copied());
        bids.place_bids(
            turn.economic_turn,
            &mut rng,
            &market,
            technology.researched(nation, Technology::OilDrilling),
            ore,
            wars[nation],
        );
    } else if turn.difficulty == Difficulty::Introductory {
        bids.introductory_orders();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use crate::trade_phase::bids::set_minors_trade_bids;
    use crate::trade_phase::{ResolveTrade, TradeDecision, TradeStep};
    use crate::{NationAccess, StartGame};
    use bevy_ecs::system::RunSystemOnce;

    fn prepare(world: &mut World) {
        Schedule::default()
            .add_systems(
                (
                    reset_major_ledgers,
                    prepare_minor_supply,
                    prepare_major_bids,
                )
                    .chain(),
            )
            .run(world);
    }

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
        world
            .run_system_once_with(reset_capital_trade_ledger, nation)
            .unwrap();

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

        prepare(world);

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
        prepare(world);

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
        let world = &mut game.start();
        prepare(world);
        let phase = world.resource::<TradePhase>();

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
        world.run_system_once(set_minors_trade_bids).unwrap();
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

        world.insert_resource(TradeStep::Decided(
            crate::trade_phase::LiveOffer::new(
                PendingTradeOffer {
                    buyer: first.nation(),
                    seller: minor.nation(),
                    amount: 2,
                    price: 100,
                    commodity: TradeCommodity::Coal,
                },
                world.resource(),
            ),
            TradeDecision {
                amount: 2,
                shortfall: false,
            },
        ));
        world.run_schedule(ResolveTrade);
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
