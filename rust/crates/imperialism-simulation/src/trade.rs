use bevy_ecs::query::QueryData;
use imperialism_model::*;

/// One player order on a Board of Trade commodity row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlayerTradeOrder {
    None,
    Buy,
    Sell(i16),
}

impl PlayerTradeOrder {
    fn from_potential(value: i16) -> Self {
        if value < 0 {
            Self::Buy
        } else if value > 0 {
            Self::Sell(value)
        } else {
            Self::None
        }
    }
}

/// Player intent, resolved against the live ledger when applied. In particular,
/// changing a sale quantity must never start a sale or replace a newer bid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TradeOrderEdit {
    ToggleBid,
    ToggleOffer,
    SetOfferQuantity(i16),
    StepOffer(i16),
}

/// One commodity on the trade board.
pub struct TradeRowStatus {
    pub unlocked: bool,
    pub stock: i16,
    pub price: i32,
    pub order: PlayerTradeOrder,
}

pub fn trade_row_status(
    commodity: TradeCommodity,
    market: &TradeMarket,
    technology: &TechnologyState,
    ledger: &TradeLedger,
    stock: &Stockpile,
) -> TradeRowStatus {
    TradeRowStatus {
        unlocked: trade_commodity_unlocked(commodity, technology),
        stock: stock[commodity.resource()],
        price: market.rows[commodity].price,
        order: player_trade_order(commodity, ledger),
    }
}

/// Only live bids occupy one of the four slots. Recalled bids count even
/// when the unfilled-offer counter wraps.
pub fn can_add_trade_bid(capacities: &NationCapacities, ledger: &TradeLedger) -> bool {
    capacities.trade_offer > 0
        && all_trade_commodities()
            .filter(|&row| ledger.item_potentials[row.resource()] < 0)
            .count()
            < 4
}

pub fn player_trade_order(commodity: TradeCommodity, ledger: &TradeLedger) -> PlayerTradeOrder {
    PlayerTradeOrder::from_potential(ledger.item_potentials[commodity.resource()])
}

pub fn trade_commodity_unlocked(commodity: TradeCommodity, technology: &TechnologyState) -> bool {
    !matches!(commodity, TradeCommodity::Oil | TradeCommodity::Fuel)
        || technology.advanced_production_unlocked()
}

/// A single side of a market transaction. The merchant charge for delivery
/// to a minor is separate from the buyer's normal freight charge.
#[derive(QueryData)]
#[query_data(mutable)]
pub struct TradeAccounts {
    pub ledger: &'static mut TradeLedger,
    pub treasury: &'static mut Treasury,
    pub capacities: &'static mut NationCapacities,
    pub budget: &'static mut BudgetPool,
}

impl TradeAccountsItem<'_, '_> {
    pub fn purchase(&mut self, resource: ResourceKind, amount: i16, price: i16) {
        let cost = i32::from(price) * i32::from(amount);
        self.ledger.purchased_items_by_resource[resource] += amount;
        self.treasury.0 -= cost;
        if amount > 0 {
            self.capacities.available_merchant -= amount;
            self.budget.budget_pool_delta -= cost;
        } else {
            self.budget.budget_pool_base -= cost;
            if is_special_nation_interaction_resource(resource) {
                self.ledger.special_resource_trade_balance -= i32::from(amount);
            }
        }
    }
}

pub fn set_merchant_capacity(capacities: &mut NationCapacities, counts: &OutputCounts) {
    let capacity = counts.merchant_capacity();
    capacities.trade_offer = capacity;
    capacities.available_merchant = capacity;
}

/// Restores the remembered trade bids, constrained by current city stock,
/// and clears the preceding aid allocations.
pub fn recall_trade_bids(ledger: &mut TradeLedger, aid: &mut AidAllocation, stock: &Stockpile) {
    for resource in all_resources() {
        let bid = ledger.remembered_trade_offers_by_resource[resource];
        if bid == -1 {
            ledger.unfilled_trade_offer_count = ledger.unfilled_trade_offer_count.wrapping_add(1);
        }
        ledger.item_potentials[resource] = bid.min(stock[resource]);
    }
    aid.aid_allocation_by_minor_nation = Default::default();
}

/// Both precious metals and sales of raw goods include concessions in
/// the minor's supply after the investor is eliminated. Only surviving
/// powers collect the profits (`TMinor::InitializeTradeStatus`, `PurchaseItem`).
pub fn add_aid_allocation(
    minor_nation: MinorNationId,
    resource: ResourceKind,
    amount: i32,
    treasury: &mut Treasury,
    aid: &mut AidAllocation,
) {
    treasury.0 += amount;
    aid.aid_allocation_by_minor_nation[minor_nation][resource] += amount;
    aid.aid_allocation_total += amount;
}

/// A great power pays for policies and reserves grants from the same funds.
#[derive(QueryData)]
#[query_data(mutable)]
pub struct DiplomacyAccount {
    pub treasury: &'static mut Treasury,
    pub policies: &'static mut ForeignPolicies,
    pub credit: &'static Credit,
}

impl DiplomacyAccountItem<'_, '_> {
    /// Check the net cost before changing either the grant or the treasury.
    pub fn set_grant(&mut self, target: NationId, grant: Option<DiplomacyGrant>) -> bool {
        let current = self.policies.diplomacy_grants_by_nation[target];
        if current == grant {
            return true;
        }
        let refund = current.map_or(0, |grant| grant.amount);
        let cost = grant.map_or(0, |grant| grant.amount);
        if grant.is_some()
            && refund - cost + self.credit.available_diplomacy_budget(self.treasury.0) < 0
        {
            return false;
        }
        self.treasury.0 += self.policies.cancel_pending_grant(target) - cost;
        self.policies.grant_total_cost += cost;
        self.policies.diplomacy_grants_by_nation[target] = grant;
        true
    }

    /// The preceding reservations were paid out. Clear policy orders and
    /// reserve each recurring grant again in country slot order.
    pub fn reset_commitments(&mut self) {
        self.policies.diplomacy_policy_by_nation = Default::default();
        for target in NationId::all() {
            if let Some(grant) = self.policies.diplomacy_grants_by_nation[target].take()
                && grant.recurring
            {
                self.set_grant(target, Some(grant));
            }
        }
    }

    pub fn set_trade_policy(
        &mut self,
        source: MajorNationId,
        target: NationId,
        policy: TradePolicyScore,
        trade: &mut TradePolicies,
    ) {
        if target != source.nation() {
            trade.0[target] = policy;
        }
        if policy == TradePolicyScore::BOYCOTT {
            self.set_grant(target, None);
        }
    }
}

const fn is_special_nation_interaction_resource(resource: ResourceKind) -> bool {
    matches!(
        resource,
        ResourceKind::Clothing
            | ResourceKind::Furniture
            | ResourceKind::Hardware
            | ResourceKind::Arms
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use crate::{CloseTradeBoard, EditTradeOrder, NationAccess, OpenTradeBoard, StartGame};
    use bevy_ecs::prelude::World;

    #[test]
    fn board_edits_resolve_against_current_orders_and_capacity() {
        use TradeOrderEdit::*;
        let mut game = game_state();
        let nation = game.turn.active_major_nation();
        let row = TradeCommodity::Timber;
        let major = game.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Timber] = 8;
        major.economy.capacities.trade_offer = 4;
        let mut world = game.start();
        let edit = |edit| EditTradeOrder {
            commodity: row,
            edit,
        };
        let order = |world: &World| player_trade_order(row, world.nation::<TradeLedger>(nation));
        world.trigger(edit(ToggleOffer));
        assert_eq!(order(&world), PlayerTradeOrder::Sell(4));
        world.trigger(edit(StepOffer(-1)));
        assert_eq!(order(&world), PlayerTradeOrder::Sell(3));
        world.trigger(edit(SetOfferQuantity(0)));
        assert_eq!(order(&world), PlayerTradeOrder::None);
        world.trigger(edit(ToggleBid));
        assert_eq!(order(&world), PlayerTradeOrder::Buy);
        let before = GameSnapshot::capture(&world);
        for stale in [SetOfferQuantity(2), SetOfferQuantity(0), StepOffer(-1)] {
            world.trigger(edit(stale));
        }
        assert_eq!(GameSnapshot::capture(&world), before);
        world.nation_mut::<NationCapacities>(nation).trade_offer = 0;
        world.trigger(edit(ToggleBid));
        assert_eq!(order(&world), PlayerTradeOrder::None);
        world.trigger(edit(ToggleBid));
        world.trigger(edit(ToggleOffer));
        assert_eq!(order(&world), PlayerTradeOrder::None);
    }

    #[test]
    fn recalled_sales_can_step_down_above_capacity_without_being_clamped() {
        use TradeOrderEdit::*;
        let mut game = game_state();
        let nation = game.turn.active_major_nation();
        let major = game.nations.major_mut(nation);
        major.economy.capacities.trade_offer = 4;
        major.city.stockpile[ResourceKind::Fabric] = 3;
        let mut world = game.start();
        let edit = |edit| EditTradeOrder {
            commodity: TradeCommodity::Fabric,
            edit,
        };
        let sale = |world: &World| {
            world.nation::<TradeLedger>(nation).item_potentials[ResourceKind::Fabric]
        };
        world.trigger(edit(ToggleOffer));
        world.trigger(edit(SetOfferQuantity(9)));
        assert_eq!(sale(&world), 3);
        world.trigger(edit(SetOfferQuantity(1)));
        world.trigger(edit(StepOffer(-1)));
        assert_eq!(sale(&world), 1);

        world.nation_mut::<Stockpile>(nation)[ResourceKind::Fabric] = 10;
        world
            .nation_mut::<TradeLedger>(nation)
            .remembered_trade_offers_by_resource[ResourceKind::Fabric] = 10;
        world
            .nation_mut::<OutputCounts>(nation)
            .ship_order_count_by_type[ShipType::Trader] = 1;
        world.trigger(OpenTradeBoard);
        assert_eq!(sale(&world), 10);
        world.trigger(edit(StepOffer(-1)));
        world.trigger(edit(StepOffer(1)));
        assert_eq!(sale(&world), 9);

        *world.nation_mut::<OutputCounts>(nation) = OutputCounts::default();
        world.trigger(OpenTradeBoard);
        world.trigger(edit(ToggleOffer));
        assert_eq!(sale(&world), 0);
    }

    #[test]
    fn only_current_bids_count_toward_the_four_bid_limit() {
        use TradeCommodity::*;
        let mut game = game_state();
        let nation = game.turn.active_major_nation();
        let power = game.nations.major_mut(nation);
        power.economy.ledger.item_potentials[ResourceKind::Cotton] = -1;
        power.economy.ledger.unfilled_trade_offer_count = i16::MAX;
        power.city.output_counts.ship_order_count_by_type[ShipType::Trader] = 1;
        let mut world = game.start();
        world.trigger(CloseTradeBoard);
        world
            .nation_mut::<TradeLedger>(nation)
            .clear_trade_offer(ResourceKind::Cotton);
        world.trigger(OpenTradeBoard);
        let ledger = world.nation::<TradeLedger>(nation);
        assert_eq!(ledger.unfilled_trade_offer_count, i16::MIN);
        assert_eq!(player_trade_order(Cotton, ledger), PlayerTradeOrder::Buy);

        let toggle = |commodity| EditTradeOrder {
            commodity,
            edit: TradeOrderEdit::ToggleBid,
        };
        let available = |world: &World| {
            can_add_trade_bid(
                world.nation::<NationCapacities>(nation),
                world.nation::<TradeLedger>(nation),
            )
        };
        for commodity in [Wool, Timber, Coal] {
            assert!(available(&world));
            world.trigger(toggle(commodity));
        }
        assert!(!available(&world));
        let before = GameSnapshot::capture(&world);
        world.trigger(toggle(Iron));
        assert_eq!(before, GameSnapshot::capture(&world));
        world.trigger(toggle(Cotton));
        assert!(available(&world));
        world.trigger(toggle(Iron));
        assert_eq!(
            player_trade_order(Iron, world.nation::<TradeLedger>(nation)),
            PlayerTradeOrder::Buy
        );
    }

    #[test]
    fn player_trade_orders_reject_locked_advanced_production_rows() {
        let mut game = game_state();
        let nation = game.turn.active_major_nation();
        game.nations.major_mut(nation).city.stockpile[ResourceKind::Fuel] = 4;
        game.nations.majors[&nation].economy.capacities.trade_offer = 4;
        let before = game.clone();
        let mut world = game.start();
        let oil = EditTradeOrder {
            commodity: TradeCommodity::Oil,
            edit: TradeOrderEdit::ToggleBid,
        };
        let fuel = EditTradeOrder {
            commodity: TradeCommodity::Fuel,
            edit: TradeOrderEdit::ToggleOffer,
        };
        world.trigger(oil);
        world.trigger(fuel);
        assert_eq!(GameSnapshot::capture(&world), before);
        world
            .resource_mut::<TechnologyState>()
            .global_unlocks_by_technology[Technology::OilDrilling] = true;
        world.trigger(oil);
        world.trigger(fuel);
        let ledger = world.nation::<TradeLedger>(nation);
        assert_eq!(
            player_trade_order(TradeCommodity::Oil, ledger),
            PlayerTradeOrder::Buy
        );
        assert_eq!(
            player_trade_order(TradeCommodity::Fuel, ledger),
            PlayerTradeOrder::Sell(4)
        );
    }

    #[test]
    fn diplomacy_grant_settlement_replaces_or_rejects_grants() {
        let nation = MajorNationId::new(6);
        let target = NationId::new(8);
        let mut game = game_state();
        let state = &mut game.nations.majors[&nation];
        state.common.treasury.0 = 10_000;
        let major = &mut state.economy;
        major.credit.diplomacy_budget_base = 50_000;
        let recurring_ten_thousand = DiplomacyGrant {
            amount: 10_000,
            recurring: true,
        };
        let mut world = game.start();
        let entity = world.resource::<NationEntities>().nation(nation).unwrap();
        let mut accounts = world.query::<DiplomacyAccount>();
        let mut account = accounts.get_mut(&mut world, entity).unwrap();
        assert!(account.set_grant(target, Some(recurring_ten_thousand)));
        assert_eq!(account.treasury.0, 0);
        assert_eq!(account.policies.grant_total_cost, 10_000);
        assert_eq!(
            account.policies.diplomacy_grants_by_nation[target],
            Some(recurring_ten_thousand)
        );

        let before_rejected = GameSnapshot::capture(&world);
        let mut account = accounts.get_mut(&mut world, entity).unwrap();
        assert!(!account.set_grant(
            NationId::new(9),
            Some(DiplomacyGrant {
                amount: 1_000,
                recurring: false,
            }),
        ));
        assert_eq!(GameSnapshot::capture(&world), before_rejected);

        let mut account = accounts.get_mut(&mut world, entity).unwrap();
        assert!(account.set_grant(
            target,
            Some(DiplomacyGrant {
                amount: 3_000,
                recurring: true,
            }),
        ));
        assert_eq!(account.treasury.0, 7_000);
        assert_eq!(account.policies.grant_total_cost, 3_000);
        assert!(account.set_grant(target, None));
        assert_eq!(account.treasury.0, 10_000);
        assert_eq!(account.policies.grant_total_cost, 0);
        assert_eq!(account.policies.diplomacy_grants_by_nation[target], None);
    }

    #[test]
    fn decrements_trade_policy_score_through_the_retail_steps() {
        for (score, treasury, expected) in [
            (100, 0, 95),
            (95, 0, 90),
            (90, 0, 75),
            (75, 10_000, 75),
            (75, 10_001, 50),
            (300, 50_000, 300),
        ] {
            assert_eq!(
                TradePolicyScore::new(score).decrement_step(treasury),
                TradePolicyScore::new(expected)
            );
        }
    }
}
