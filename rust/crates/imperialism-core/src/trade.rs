use crate::market::all_trade_commodities;
use crate::*;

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

/// Read-only access to the board. Borrowing the game keeps the shared bid
/// limit valid across all rows without maintaining a second ledger.
pub struct TradeBoard<'a> {
    game: &'a GameState,
    nation: MajorNationId,
    pub capacity: i16,
    pub can_add_bid: bool,
}

pub struct TradeRowStatus {
    pub unlocked: bool,
    pub stock: i16,
    pub price: i32,
    pub order: PlayerTradeOrder,
}

impl TradeBoard<'_> {
    pub fn row(&self, commodity: TradeCommodity) -> TradeRowStatus {
        TradeRowStatus {
            unlocked: self.game.trade_commodity_unlocked(commodity),
            stock: self.game.nations.major(self.nation).city.stockpile[commodity.resource()],
            price: self.game.market.rows[commodity].price,
            order: self.game.player_trade_order(self.nation, commodity),
        }
    }

    pub fn shortage(&self, commodity: TradeCommodity) -> bool {
        self.game.trade_shortage(self.nation, commodity)
    }
}

impl GameState {
    pub fn open_trade_board(&mut self, nation: MajorNationId) {
        self.refresh_merchant_capacity(nation);
        self.recall_player_trade_orders(nation);
    }

    fn trade_capacity(&self, nation: MajorNationId) -> i16 {
        self.nations.major(nation).economy.capacities.trade_offer
    }

    pub fn trade_board(&self, nation: MajorNationId) -> TradeBoard<'_> {
        let capacity = self.trade_capacity(nation);
        TradeBoard {
            game: self,
            nation,
            capacity,
            can_add_bid: capacity > 0 && self.has_free_trade_bid(nation),
        }
    }

    /// The board requires merchants for new orders. It still permits
    /// cancellation of a remembered bid after the last ship is lost.
    pub fn edit_trade_order(
        &mut self,
        nation: MajorNationId,
        commodity: TradeCommodity,
        edit: TradeOrderEdit,
    ) -> Result<(), OrderRefused> {
        use PlayerTradeOrder::{Buy, None, Sell};
        use TradeOrderEdit::*;
        if !self.trade_commodity_unlocked(commodity) {
            return Err(OrderRefused);
        }
        let order = match (edit, self.player_trade_order(nation, commodity)) {
            (ToggleBid, Buy) | (ToggleOffer, Sell(_)) => None,
            (ToggleBid, _) if self.trade_capacity(nation) > 0 => Buy,
            (ToggleOffer, _) => Sell(self.maximum_trade_offer(nation, commodity)),
            (SetOfferQuantity(0), Sell(_)) => None,
            (SetOfferQuantity(quantity), Sell(_)) if quantity > 0 => Sell(quantity),
            (StepOffer(delta), Sell(_)) => {
                return self.step_player_trade_offer(nation, commodity, delta);
            }
            _ => return Err(OrderRefused),
        };
        self.set_player_trade_order(nation, commodity, order)
    }

    /// Recalculates the world's seventeen market commodity prices in retail order.
    pub fn recalculate_trade_prices(&mut self) {
        self.market.recalculate_prices();
    }

    pub fn player_trade_order(
        &self,
        nation: MajorNationId,
        commodity: TradeCommodity,
    ) -> PlayerTradeOrder {
        PlayerTradeOrder::from_potential(
            self.nations.majors[&nation].economy.item_potentials[commodity.resource()],
        )
    }

    pub fn trade_commodity_unlocked(&self, commodity: TradeCommodity) -> bool {
        !matches!(commodity, TradeCommodity::Oil | TradeCommodity::Fuel)
            || self.technology.advanced_production_unlocked()
    }

    /// The board counts current bids, independently of the trade phase's
    /// saved unfilled-offer counter. A recalled bid still occupies a slot.
    pub fn has_free_trade_bid(&self, nation: MajorNationId) -> bool {
        all_trade_commodities()
            .filter(|&row| self.player_trade_order(nation, row) == PlayerTradeOrder::Buy)
            .count()
            < 4
    }

    pub fn maximum_trade_offer(&self, nation: MajorNationId, commodity: TradeCommodity) -> i16 {
        let major = self.nations.major(nation);
        major.city.stockpile[commodity.resource()].min(major.economy.capacities.trade_offer)
    }

    /// Returns whether the ledger changed. A rejected or repeated order is a no-op.
    pub fn set_player_trade_order(
        &mut self,
        nation: MajorNationId,
        commodity: TradeCommodity,
        order: PlayerTradeOrder,
    ) -> Result<(), OrderRefused> {
        assert!(
            self.nations.major(nation).economy.diplomacy_eligible,
            "player trade order requires a diplomacy-eligible major nation"
        );
        if order != PlayerTradeOrder::None && !self.trade_commodity_unlocked(commodity) {
            return Err(OrderRefused);
        }
        let value = match order {
            PlayerTradeOrder::None => 0,
            PlayerTradeOrder::Buy => {
                if self.player_trade_order(nation, commodity) != PlayerTradeOrder::Buy
                    && !self.has_free_trade_bid(nation)
                {
                    return Err(OrderRefused);
                }
                -1
            }
            PlayerTradeOrder::Sell(requested) => {
                let maximum = self.maximum_trade_offer(nation, commodity);
                if maximum <= 0 {
                    return Err(OrderRefused);
                }
                requested.clamp(1, maximum)
            }
        };
        let resource = commodity.resource();
        let economy = &mut self.nations.majors[&nation].economy;
        let old = economy.item_potentials[resource];
        economy.set_item_potential(resource, value);
        if economy.item_potentials[resource] == old {
            return Err(OrderRefused);
        }
        Ok(())
    }

    /// A recalled sale can exceed capacity. Decrease it one unit at a time
    /// without re-clamping it to the current maximum.
    pub fn step_player_trade_offer(
        &mut self,
        nation: MajorNationId,
        commodity: TradeCommodity,
        delta: i16,
    ) -> Result<(), OrderRefused> {
        assert!(matches!(delta, -1 | 1), "trade offer step must be -1 or 1");
        assert!(
            self.nations.major(nation).economy.diplomacy_eligible,
            "player trade order requires a diplomacy-eligible major nation"
        );
        let PlayerTradeOrder::Sell(quantity) = self.player_trade_order(nation, commodity) else {
            return Err(OrderRefused);
        };
        if !self.trade_commodity_unlocked(commodity)
            || (delta < 0 && quantity == 1)
            || (delta > 0 && quantity >= self.maximum_trade_offer(nation, commodity))
        {
            return Err(OrderRefused);
        }
        self.nations.majors[&nation].economy.item_potentials[commodity.resource()] += delta;
        Ok(())
    }

    pub fn purchase_item(
        &mut self,
        nation: MajorNationId,
        resource: ResourceKind,
        amount: i16,
        price: i16,
    ) {
        let MajorNation {
            common, economy, ..
        } = &mut self.nations.majors[&nation];
        settle_purchase(common, economy, resource, amount, price);
    }

    pub fn remember_trade_bids(&mut self, nation: MajorNationId) {
        self.nations.majors[&nation].economy.remember_trade_bids();
    }

    pub fn commit_purchased_items(&mut self, nation: MajorNationId) {
        let MajorNation { economy, city, .. } = &mut self.nations.majors[&nation];
        economy.settle_purchased_items(city);
    }

    /// Spends three lumber and one fabric to add one merchant-capacity unit.
    ///
    pub fn increase_merchant_marine(&mut self, nation: MajorNationId) -> bool {
        let MajorNation {
            economy: major,
            city,
            ..
        } = &mut self.nations.majors[&nation];
        city.increase_merchant_marine(major)
    }

    /// Replaces a major nation's merchant capacity with its city's current
    /// industry allocation score.
    pub fn refresh_merchant_capacity(&mut self, nation: MajorNationId) {
        let capacity = self.nations.majors[&nation].city.merchant_capacity();
        let major = &mut self.nations.majors[&nation].economy;
        major.capacities.trade_offer = capacity;
        major.capacities.available_merchant = capacity;
    }

    /// Restores the remembered trade bids, constrained by current city stock,
    /// and clears the preceding aid allocations.
    pub fn recall_trade_bids(&mut self, nation: MajorNationId) {
        let MajorNation {
            economy: major,
            city,
            ..
        } = &mut self.nations.majors[&nation];
        for resource in all_resources() {
            let bid = major.remembered_trade_offers_by_resource[resource];
            if bid == -1 {
                major.unfilled_trade_offer_count = major.unfilled_trade_offer_count.wrapping_add(1);
            }
            major.item_potentials[resource] = bid.min(city.stockpile[resource]);
        }
        major.aid_allocation_by_minor_nation = Default::default();
    }

    /// Restores the player's Board of Trade ledger and applies its no-merchant branch.
    pub fn recall_player_trade_orders(&mut self, nation: MajorNationId) {
        assert!(
            self.nations.majors[&nation].economy.diplomacy_eligible,
            "player trade orders require a diplomacy-eligible major nation"
        );
        self.recall_trade_bids(nation);
        let major = &mut self.nations.majors[&nation].economy;
        if major.capacities.trade_offer == 0 {
            for commodity in all_trade_commodities() {
                let resource = commodity.resource();
                if major.item_potentials[resource] > 0 {
                    major.item_potentials[resource] = 0;
                }
            }
        }
    }

    /// Both precious metals and sales of raw goods include concessions in
    /// the minor's supply after the investor is eliminated. Only surviving
    /// powers collect the profits (`TMinor::InitializeTradeStatus`, `PurchaseItem`).
    pub fn add_aid_allocation(
        &mut self,
        nation: MajorNationId,
        minor_nation: MinorNationId,
        resource: ResourceKind,
        amount: i32,
    ) {
        let Some(MajorNation {
            common,
            economy: major,
            ..
        }) = self.nations.majors.get_mut(&nation)
        else {
            return;
        };
        common.treasury += amount;
        major.aid_allocation_by_minor_nation[minor_nation][resource] += amount;
        major.aid_allocation_total += amount;
    }

    /// Sets one current diplomatic grant, refunding the replaced amount before
    /// charging the replacement.
    pub fn set_diplomacy_grant(
        &mut self,
        nation: MajorNationId,
        target: NationId,
        grant: Option<DiplomacyGrant>,
    ) -> bool {
        let MajorNation {
            common,
            economy: major,
            ..
        } = &mut self.nations.majors[&nation];
        let current = major.diplomacy_grants_by_nation[target];
        if current == grant {
            return true;
        }
        let current_amount = current.map_or(0, |grant| grant.amount);
        let proposed_amount = grant.map_or(0, |grant| grant.amount);
        if grant.is_some()
            && current_amount - proposed_amount + major.available_diplomacy_budget(common.treasury)
                < 0
        {
            return false;
        }

        common.treasury += major.cancel_pending_grant(target) - proposed_amount;
        major.grant_total_cost += proposed_amount;
        major.diplomacy_grants_by_nation[target] = grant;
        true
    }

    /// Clears current diplomacy policies and one-time grants, then posts each
    /// recurring grant through the ordinary treasury path.
    pub fn reset_diplomacy_commitments(&mut self, nation: MajorNationId) {
        for target in NationId::all() {
            let recurring_grant = {
                let major = &mut self.nations.majors[&nation].economy;
                major.diplomacy_policy_by_nation[target] = None;
                // Payment already settled the reservation in give_grant_to.
                major.diplomacy_grants_by_nation[target]
                    .take()
                    .filter(|grant| grant.recurring)
            };

            if let Some(grant) = recurring_grant {
                let _ = self.set_diplomacy_grant(nation, target, Some(grant));
            }
        }
    }

    /// Applies one recovered decrement to a bilateral trade-policy score.
    pub fn decrement_trade_policy_score(&mut self, nation: MajorNationId, target: NationId) {
        let common = &mut self.nations.majors[&nation].common;
        let next = common.trade_policy_by_nation[target].decrement_step(common.treasury);
        common.trade_policy_by_nation[target] = next;
    }

    /// Sets one bilateral trade policy and clears its grant for a boycott.
    pub fn set_trade_policy(
        &mut self,
        nation: MajorNationId,
        target: NationId,
        policy: TradePolicyScore,
    ) {
        let common = &mut self.nations.majors[&nation].common;
        if target != nation.nation() {
            common.trade_policy_by_nation[target] = policy;
        }

        if policy == TradePolicyScore::BOYCOTT {
            self.set_diplomacy_grant(nation, target, None);
        }
    }
}

fn settle_purchase(
    common: &mut NationCommonState,
    major: &mut GreatPowerState,
    resource: ResourceKind,
    amount: i16,
    price: i16,
) {
    major.purchased_items_by_resource[resource] += amount;
    let cost = i32::from(price) * i32::from(amount);
    common.treasury -= cost;

    if amount > 0 {
        major.capacities.available_merchant -= amount;
        major.budget_pool_delta -= cost;
    } else {
        major.budget_pool_base -= cost;
        if is_special_nation_interaction_resource(resource) {
            major.special_resource_trade_balance -= i32::from(amount);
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

    #[test]
    fn board_edits_resolve_against_current_orders_and_capacity() {
        use TradeOrderEdit::*;
        let mut game = game_state();
        let nation = MajorNationId::new(6);
        let row = TradeCommodity::Timber;
        let major = game.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Timber] = 8;
        major.economy.capacities.trade_offer = 4;
        assert!(game.edit_trade_order(nation, row, ToggleOffer).is_ok());
        assert_eq!(
            game.trade_board(nation).row(row).order,
            PlayerTradeOrder::Sell(4)
        );
        assert!(game.edit_trade_order(nation, row, StepOffer(-1)).is_ok());
        assert!(
            game.edit_trade_order(nation, row, SetOfferQuantity(0))
                .is_ok()
        );
        assert!(game.edit_trade_order(nation, row, ToggleBid).is_ok());
        let before = game.clone();
        for edit in [SetOfferQuantity(2), SetOfferQuantity(0), StepOffer(-1)] {
            assert!(game.edit_trade_order(nation, row, edit).is_err());
        }
        assert_eq!(game, before);
        game.nations
            .major_mut(nation)
            .economy
            .capacities
            .trade_offer = 0;
        assert!(game.edit_trade_order(nation, row, ToggleBid).is_ok());
        assert!(game.edit_trade_order(nation, row, ToggleBid).is_err());
        assert!(game.edit_trade_order(nation, row, ToggleOffer).is_err());
        assert_eq!(
            game.trade_board(nation).row(row).order,
            PlayerTradeOrder::None
        );
    }

    #[test]
    fn recalled_sales_can_step_down_above_capacity_without_being_clamped() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        let fabric = TradeCommodity::Fabric;
        let major = game.nations.major_mut(nation);
        major.economy.capacities.trade_offer = 4;
        major.city.stockpile[ResourceKind::Fabric] = 3;
        assert!(
            game.set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(9))
                .is_ok()
        );
        assert_eq!(
            game.player_trade_order(nation, fabric),
            PlayerTradeOrder::Sell(3)
        );
        assert!(
            game.set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(4))
                .is_err()
        );
        assert!(
            game.set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(0))
                .is_ok()
        );
        assert_eq!(
            game.player_trade_order(nation, fabric),
            PlayerTradeOrder::Sell(1)
        );
        assert!(game.step_player_trade_offer(nation, fabric, -1).is_err());

        let major = game.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Fabric] = 10;
        major.economy.remembered_trade_offers_by_resource[ResourceKind::Fabric] = 10;
        game.recall_player_trade_orders(nation);
        assert!(game.step_player_trade_offer(nation, fabric, -1).is_ok());
        assert!(game.step_player_trade_offer(nation, fabric, 1).is_err());
        assert_eq!(
            game.player_trade_order(nation, fabric),
            PlayerTradeOrder::Sell(9)
        );

        game.nations
            .major_mut(nation)
            .economy
            .capacities
            .trade_offer = 0;
        game.recall_player_trade_orders(nation);
        assert_eq!(
            game.player_trade_order(nation, fabric),
            PlayerTradeOrder::None
        );
        assert!(
            game.set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(1))
                .is_err()
        );
    }

    #[test]
    fn only_current_bids_count_toward_the_four_bid_limit() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        // Capacity gates idle controls, but a bid can exist without merchant ships.
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::Buy)
                .is_ok()
        );
        game.remember_trade_bids(nation);
        let economy = &mut game.nations.major_mut(nation).economy;
        economy.capacities.trade_offer = 4;
        economy.unfilled_trade_offer_count = i16::MAX;
        game.recall_player_trade_orders(nation);
        assert_eq!(
            game.nations
                .major(nation)
                .economy
                .unfilled_trade_offer_count,
            i16::MIN
        );
        for commodity in [
            TradeCommodity::Wool,
            TradeCommodity::Timber,
            TradeCommodity::Coal,
        ] {
            assert!(game.has_free_trade_bid(nation));
            assert!(
                game.set_player_trade_order(nation, commodity, PlayerTradeOrder::Buy)
                    .is_ok()
            );
        }
        assert!(!game.trade_board(nation).can_add_bid);
        let before = game.clone();
        assert!(
            game.edit_trade_order(nation, TradeCommodity::Iron, TradeOrderEdit::ToggleBid)
                .is_err()
        );
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Iron, PlayerTradeOrder::Buy)
                .is_err()
        );
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::Buy)
                .is_err()
        );
        assert_eq!(before, game);
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::None)
                .is_ok()
        );
        assert!(game.trade_board(nation).can_add_bid);
        assert!(
            game.edit_trade_order(nation, TradeCommodity::Iron, TradeOrderEdit::ToggleBid)
                .is_ok()
        );
        assert_eq!(
            game.player_trade_order(nation, TradeCommodity::Iron),
            PlayerTradeOrder::Buy
        );
    }

    #[test]
    fn player_trade_orders_reject_locked_advanced_production_rows() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        game.nations.city_mut(nation).stockpile[ResourceKind::Fuel] = 4;
        game.nations.majors[&nation].economy.capacities.trade_offer = 4;
        let before = game.clone();
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Oil, PlayerTradeOrder::Buy)
                .is_err()
        );
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Fuel, PlayerTradeOrder::Sell(4))
                .is_err()
        );
        assert_eq!(game, before);

        game.technology.global_unlocks_by_technology[Technology::OilDrilling] = true;
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Oil, PlayerTradeOrder::Buy)
                .is_ok()
        );
        assert!(
            game.set_player_trade_order(nation, TradeCommodity::Fuel, PlayerTradeOrder::Sell(4))
                .is_ok()
        );
        assert_eq!(
            game.player_trade_order(nation, TradeCommodity::Fuel),
            PlayerTradeOrder::Sell(4)
        );
    }

    #[test]
    fn diplomacy_grant_settlement_replaces_or_rejects_grants() {
        let nation = MajorNationId::new(6);
        let target = NationId::new(8);
        let mut game = game_state();
        let state = &mut game.nations.majors[&nation];
        state.common.treasury = 10_000;
        let major = &mut state.economy;
        major.diplomacy_budget_base = 50_000;
        let recurring_ten_thousand = DiplomacyGrant {
            amount: 10_000,
            recurring: true,
        };
        assert!(game.set_diplomacy_grant(nation, target, Some(recurring_ten_thousand)));

        let state = &game.nations.majors[&nation];
        let major = &state.economy;
        assert_eq!(state.common.treasury, 0);
        assert_eq!(major.grant_total_cost, 10_000);
        assert_eq!(
            major.diplomacy_grants_by_nation[target],
            Some(recurring_ten_thousand)
        );

        let before_rejected = game.clone();
        assert!(!game.set_diplomacy_grant(
            nation,
            NationId::new(9),
            Some(DiplomacyGrant {
                amount: 1_000,
                recurring: false,
            }),
        ));
        assert_eq!(game, before_rejected);

        assert!(game.set_diplomacy_grant(
            nation,
            target,
            Some(DiplomacyGrant {
                amount: 3_000,
                recurring: true,
            }),
        ));
        assert!(game.set_diplomacy_grant(nation, target, None));
        let state = &game.nations.majors[&nation];
        let major = &state.economy;
        assert_eq!(state.common.treasury, 10_000);
        assert_eq!(major.grant_total_cost, 0);
        assert_eq!(major.diplomacy_grants_by_nation[target], None);
    }

    #[test]
    fn decrements_trade_policy_score_through_the_retail_steps() {
        let nation = MajorNationId::new(6);
        let target = NationId::new(0);
        let mut game = game_state();

        for (score, treasury, expected) in [
            (100, 0, 95),
            (95, 0, 90),
            (90, 0, 75),
            (75, 10_000, 75),
            (75, 10_001, 50),
            (300, 50_000, 300),
        ] {
            let common = &mut game.nations.majors[&nation].common;
            common.trade_policy_by_nation[target] = TradePolicyScore::new(score);
            common.treasury = treasury;

            game.decrement_trade_policy_score(nation, target);

            assert_eq!(
                game.nations.majors[&nation].common.trade_policy_by_nation[target],
                TradePolicyScore::new(expected)
            );
        }
    }
}
