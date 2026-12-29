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

impl GameState {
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

    /// Applies one retail Board of Trade order without settling any trade.
    pub fn set_player_trade_order(
        &mut self,
        nation: MajorNationId,
        commodity: TradeCommodity,
        order: PlayerTradeOrder,
    ) -> PlayerTradeOrder {
        assert!(
            self.nations.majors[&nation].economy.diplomacy_eligible,
            "player trade order requires a diplomacy-eligible major nation"
        );

        let resource = commodity.resource();
        let current = self.player_trade_order(nation, commodity);
        if order != PlayerTradeOrder::None
            && matches!(commodity, TradeCommodity::Oil | TradeCommodity::Fuel)
            && !self.technology.advanced_production_unlocked()
        {
            return current;
        }
        let value = match order {
            PlayerTradeOrder::None => 0,
            PlayerTradeOrder::Buy => {
                let bid_count = all_trade_commodities()
                    .filter(|&row| self.player_trade_order(nation, row) == PlayerTradeOrder::Buy)
                    .count();
                if current != PlayerTradeOrder::Buy && bid_count >= 4 {
                    return current;
                }
                -1
            }
            PlayerTradeOrder::Sell(requested) => {
                let major = &self.nations.majors[&nation];
                let maximum =
                    major.city.stockpile[resource].min(major.economy.capacities.trade_offer);
                if maximum <= 0 {
                    return current;
                }
                requested.clamp(1, maximum)
            }
        };

        let major = &mut self.nations.majors[&nation].economy;
        major.set_item_potential(resource, value);
        PlayerTradeOrder::from_potential(major.item_potentials[resource])
    }

    /// Steps one selected Board of Trade offer without re-clamping a recalled order.
    pub fn step_player_trade_offer(
        &mut self,
        nation: MajorNationId,
        commodity: TradeCommodity,
        delta: i16,
    ) -> PlayerTradeOrder {
        assert!(matches!(delta, -1 | 1), "trade offer step must be -1 or 1");
        assert!(
            self.nations.majors[&nation].economy.diplomacy_eligible,
            "player trade order requires a diplomacy-eligible major nation"
        );

        if matches!(commodity, TradeCommodity::Oil | TradeCommodity::Fuel)
            && !self.technology.advanced_production_unlocked()
        {
            return self.player_trade_order(nation, commodity);
        }
        let PlayerTradeOrder::Sell(quantity) = self.player_trade_order(nation, commodity) else {
            return self.player_trade_order(nation, commodity);
        };
        let resource = commodity.resource();
        let major = &self.nations.majors[&nation];
        let maximum = major.city.stockpile[resource].min(major.economy.capacities.trade_offer);
        let next = if delta < 0 && quantity > 1 {
            quantity - 1
        } else if delta > 0 && quantity < maximum {
            quantity + 1
        } else {
            quantity
        };
        self.nations.majors[&nation].economy.item_potentials[resource] = next;
        PlayerTradeOrder::Sell(next)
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
        let stockpile = city.stockpile;

        for resource in all_resources() {
            let bid = major.remembered_trade_offers_by_resource[resource];
            if bid == -1 {
                major.unfilled_trade_offer_count += 1;
            }
            major.item_potentials[resource] = bid.min(stockpile[resource]);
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
    fn player_trade_orders_preserve_retail_modes_and_limits() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        game.nations.city_mut(nation).stockpile[ResourceKind::Fabric] = 3;
        game.nations.majors[&nation].economy.capacities.trade_offer = 0;
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::Buy),
            PlayerTradeOrder::Buy
        );
        game.set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::None);
        game.nations.majors[&nation].economy.capacities.trade_offer = 4;
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Fabric, PlayerTradeOrder::Sell(9)),
            PlayerTradeOrder::Sell(3)
        );
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Fabric, PlayerTradeOrder::Sell(0)),
            PlayerTradeOrder::Sell(1)
        );

        game.nations.city_mut(nation).stockpile[ResourceKind::Fabric] = 10;
        game.nations.majors[&nation]
            .economy
            .remembered_trade_offers_by_resource[ResourceKind::Fabric] = 10;
        game.recall_player_trade_orders(nation);
        assert_eq!(
            game.step_player_trade_offer(nation, TradeCommodity::Fabric, -1),
            PlayerTradeOrder::Sell(9)
        );
        assert_eq!(
            game.step_player_trade_offer(nation, TradeCommodity::Fabric, 1),
            PlayerTradeOrder::Sell(9)
        );
        game.nations.majors[&nation].economy.capacities.trade_offer = 0;
        game.recall_player_trade_orders(nation);
        assert_eq!(
            game.player_trade_order(nation, TradeCommodity::Fabric),
            PlayerTradeOrder::None
        );
        game.nations.majors[&nation].economy.capacities.trade_offer = 4;

        for commodity in [
            TradeCommodity::Cotton,
            TradeCommodity::Wool,
            TradeCommodity::Timber,
            TradeCommodity::Coal,
        ] {
            assert_eq!(
                game.set_player_trade_order(nation, commodity, PlayerTradeOrder::Buy),
                PlayerTradeOrder::Buy
            );
        }
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Iron, PlayerTradeOrder::Buy),
            PlayerTradeOrder::None
        );
        game.set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::None);
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Iron, PlayerTradeOrder::Buy),
            PlayerTradeOrder::Buy
        );
    }

    #[test]
    fn player_trade_orders_reject_locked_advanced_production_rows() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        game.nations.city_mut(nation).stockpile[ResourceKind::Fuel] = 4;
        game.nations.majors[&nation].economy.capacities.trade_offer = 4;

        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Oil, PlayerTradeOrder::Buy),
            PlayerTradeOrder::None
        );
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Fuel, PlayerTradeOrder::Sell(4)),
            PlayerTradeOrder::None
        );

        game.technology.global_unlocks_by_technology[Technology::OilDrilling] = true;
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Oil, PlayerTradeOrder::Buy),
            PlayerTradeOrder::Buy
        );
        assert_eq!(
            game.set_player_trade_order(nation, TradeCommodity::Fuel, PlayerTradeOrder::Sell(4)),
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
