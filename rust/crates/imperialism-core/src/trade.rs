use crate::market::all_trade_commodities;
use crate::trade_phase::advice::trade_shortage;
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

/// Read-only access to the board. Borrowing the ledgers keeps the shared bid
/// limit valid across all rows without maintaining a second ledger.
pub struct TradeBoard<'a> {
    market: &'a TradeMarketState,
    technology: &'a TechnologyState,
    nations: &'a Nations,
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
            unlocked: trade_commodity_unlocked(commodity, self.technology),
            stock: self.nations.major(self.nation).city.stockpile[commodity.resource()],
            price: self.market.rows[commodity].price,
            order: player_trade_order(self.nation, commodity, self.nations),
        }
    }

    pub fn shortage(&self, commodity: TradeCommodity) -> bool {
        trade_shortage(self.nation, commodity, self.nations)
    }
}

pub fn open_trade_board(nation: MajorNationId, nations: &mut Nations) {
    refresh_merchant_capacity(nation, nations);
    recall_player_trade_orders(nation, nations);
}

fn trade_capacity(nation: MajorNationId, nations: &Nations) -> i16 {
    nations.major(nation).economy.capacities.trade_offer
}

pub fn trade_board<'a>(
    nation: MajorNationId,
    market: &'a TradeMarketState,
    technology: &'a TechnologyState,
    nations: &'a Nations,
) -> TradeBoard<'a> {
    let capacity = trade_capacity(nation, nations);
    TradeBoard {
        market,
        technology,
        nations,
        nation,
        capacity,
        can_add_bid: capacity > 0 && has_free_trade_bid(nation, nations),
    }
}

/// The board requires merchants for new orders. It still permits
/// cancellation of a remembered bid after the last ship is lost.
pub fn edit_trade_order(
    nation: MajorNationId,
    commodity: TradeCommodity,
    edit: TradeOrderEdit,
    technology: &TechnologyState,
    nations: &mut Nations,
) -> Result<(), OrderRefused> {
    use PlayerTradeOrder::{Buy, None, Sell};
    use TradeOrderEdit::*;
    if !trade_commodity_unlocked(commodity, technology) {
        return Err(OrderRefused);
    }
    let order = match (edit, player_trade_order(nation, commodity, nations)) {
        (ToggleBid, Buy) | (ToggleOffer, Sell(_)) => None,
        (ToggleBid, _) if trade_capacity(nation, nations) > 0 => Buy,
        (ToggleOffer, _) => Sell(maximum_trade_offer(nation, commodity, nations)),
        (SetOfferQuantity(0), Sell(_)) => None,
        (SetOfferQuantity(quantity), Sell(_)) if quantity > 0 => Sell(quantity),
        (StepOffer(delta), Sell(_)) => {
            return step_player_trade_offer(nation, commodity, delta, technology, nations);
        }
        _ => return Err(OrderRefused),
    };
    set_player_trade_order(nation, commodity, order, technology, nations)
}

/// Recalculates the world's seventeen market commodity prices in retail order.
pub fn recalculate_trade_prices(market: &mut TradeMarketState) {
    market.recalculate_prices();
}

pub fn player_trade_order(
    nation: MajorNationId,
    commodity: TradeCommodity,
    nations: &Nations,
) -> PlayerTradeOrder {
    PlayerTradeOrder::from_potential(
        nations.majors[&nation].economy.item_potentials[commodity.resource()],
    )
}

pub fn trade_commodity_unlocked(commodity: TradeCommodity, technology: &TechnologyState) -> bool {
    !matches!(commodity, TradeCommodity::Oil | TradeCommodity::Fuel)
        || technology.advanced_production_unlocked()
}

/// The board counts current bids, independently of the trade phase's
/// saved unfilled-offer counter. A recalled bid still occupies a slot.
pub fn has_free_trade_bid(nation: MajorNationId, nations: &Nations) -> bool {
    all_trade_commodities()
        .filter(|&row| player_trade_order(nation, row, nations) == PlayerTradeOrder::Buy)
        .count()
        < 4
}

pub fn maximum_trade_offer(
    nation: MajorNationId,
    commodity: TradeCommodity,
    nations: &Nations,
) -> i16 {
    let major = nations.major(nation);
    major.city.stockpile[commodity.resource()].min(major.economy.capacities.trade_offer)
}

/// Returns whether the ledger changed. A rejected or repeated order is a no-op.
pub fn set_player_trade_order(
    nation: MajorNationId,
    commodity: TradeCommodity,
    order: PlayerTradeOrder,
    technology: &TechnologyState,
    nations: &mut Nations,
) -> Result<(), OrderRefused> {
    assert!(
        nations.major(nation).economy.diplomacy_eligible,
        "player trade order requires a diplomacy-eligible major nation"
    );
    if order != PlayerTradeOrder::None && !trade_commodity_unlocked(commodity, technology) {
        return Err(OrderRefused);
    }
    let value = match order {
        PlayerTradeOrder::None => 0,
        PlayerTradeOrder::Buy => {
            if player_trade_order(nation, commodity, nations) != PlayerTradeOrder::Buy
                && !has_free_trade_bid(nation, nations)
            {
                return Err(OrderRefused);
            }
            -1
        }
        PlayerTradeOrder::Sell(requested) => {
            let maximum = maximum_trade_offer(nation, commodity, nations);
            if maximum <= 0 {
                return Err(OrderRefused);
            }
            requested.clamp(1, maximum)
        }
    };
    let resource = commodity.resource();
    let economy = &mut nations.majors[&nation].economy;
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
    nation: MajorNationId,
    commodity: TradeCommodity,
    delta: i16,
    technology: &TechnologyState,
    nations: &mut Nations,
) -> Result<(), OrderRefused> {
    assert!(matches!(delta, -1 | 1), "trade offer step must be -1 or 1");
    assert!(
        nations.major(nation).economy.diplomacy_eligible,
        "player trade order requires a diplomacy-eligible major nation"
    );
    let PlayerTradeOrder::Sell(quantity) = player_trade_order(nation, commodity, nations) else {
        return Err(OrderRefused);
    };
    if !trade_commodity_unlocked(commodity, technology)
        || (delta < 0 && quantity == 1)
        || (delta > 0 && quantity >= maximum_trade_offer(nation, commodity, nations))
    {
        return Err(OrderRefused);
    }
    nations.majors[&nation].economy.item_potentials[commodity.resource()] += delta;
    Ok(())
}

pub fn purchase_item(
    nation: MajorNationId,
    resource: ResourceKind,
    amount: i16,
    price: i16,
    nations: &mut Nations,
) {
    let MajorNation {
        common, economy, ..
    } = &mut nations.majors[&nation];
    settle_purchase(common, economy, resource, amount, price);
}

pub fn remember_trade_bids(nation: MajorNationId, nations: &mut Nations) {
    nations.majors[&nation].economy.remember_trade_bids();
}

pub fn commit_purchased_items(nation: MajorNationId, nations: &mut Nations) {
    let MajorNation { economy, city, .. } = &mut nations.majors[&nation];
    economy.settle_purchased_items(city);
}

/// Spends three lumber and one fabric to add one merchant-capacity unit.
///
pub fn increase_merchant_marine(nation: MajorNationId, nations: &mut Nations) -> bool {
    let MajorNation {
        economy: major,
        city,
        ..
    } = &mut nations.majors[&nation];
    city.increase_merchant_marine(major)
}

/// Replaces a major nation's merchant capacity with its city's current
/// industry allocation score.
pub fn refresh_merchant_capacity(nation: MajorNationId, nations: &mut Nations) {
    let capacity = nations.majors[&nation].city.merchant_capacity();
    let major = &mut nations.majors[&nation].economy;
    major.capacities.trade_offer = capacity;
    major.capacities.available_merchant = capacity;
}

/// Restores the remembered trade bids, constrained by current city stock,
/// and clears the preceding aid allocations.
pub fn recall_trade_bids(nation: MajorNationId, nations: &mut Nations) {
    let MajorNation {
        economy: major,
        city,
        ..
    } = &mut nations.majors[&nation];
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
pub fn recall_player_trade_orders(nation: MajorNationId, nations: &mut Nations) {
    assert!(
        nations.majors[&nation].economy.diplomacy_eligible,
        "player trade orders require a diplomacy-eligible major nation"
    );
    recall_trade_bids(nation, nations);
    let major = &mut nations.majors[&nation].economy;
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
    nation: MajorNationId,
    minor_nation: MinorNationId,
    resource: ResourceKind,
    amount: i32,
    nations: &mut Nations,
) {
    let Some(MajorNation {
        common,
        economy: major,
        ..
    }) = nations.majors.get_mut(&nation)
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
    nation: MajorNationId,
    target: NationId,
    grant: Option<DiplomacyGrant>,
    nations: &mut Nations,
) -> bool {
    let MajorNation {
        common,
        economy: major,
        ..
    } = &mut nations.majors[&nation];
    let current = major.diplomacy_grants_by_nation[target];
    if current == grant {
        return true;
    }
    let current_amount = current.map_or(0, |grant| grant.amount);
    let proposed_amount = grant.map_or(0, |grant| grant.amount);
    if grant.is_some()
        && current_amount - proposed_amount + major.available_diplomacy_budget(common.treasury) < 0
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
pub fn reset_diplomacy_commitments(nation: MajorNationId, nations: &mut Nations) {
    for target in NationId::all() {
        let recurring_grant = {
            let major = &mut nations.majors[&nation].economy;
            major.diplomacy_policy_by_nation[target] = None;
            // Payment already settled the reservation in give_grant_to.
            major.diplomacy_grants_by_nation[target]
                .take()
                .filter(|grant| grant.recurring)
        };

        if let Some(grant) = recurring_grant {
            let _ = set_diplomacy_grant(nation, target, Some(grant), nations);
        }
    }
}

/// Applies one recovered decrement to a bilateral trade-policy score.
pub fn decrement_trade_policy_score(
    nation: MajorNationId,
    target: NationId,
    nations: &mut Nations,
) {
    let common = &mut nations.majors[&nation].common;
    let next = common.trade_policy_by_nation[target].decrement_step(common.treasury);
    common.trade_policy_by_nation[target] = next;
}

/// Sets one bilateral trade policy and clears its grant for a boycott.
pub fn set_trade_policy(
    nation: MajorNationId,
    target: NationId,
    policy: TradePolicyScore,
    nations: &mut Nations,
) {
    let common = &mut nations.majors[&nation].common;
    if target != nation.nation() {
        common.trade_policy_by_nation[target] = policy;
    }

    if policy == TradePolicyScore::BOYCOTT {
        set_diplomacy_grant(nation, target, None, nations);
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
        assert!(
            edit_trade_order(
                nation,
                row,
                ToggleOffer,
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert_eq!(
            trade_board(nation, &game.market, &game.technology, &game.nations)
                .row(row)
                .order,
            PlayerTradeOrder::Sell(4)
        );
        assert!(
            edit_trade_order(
                nation,
                row,
                StepOffer(-1),
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert!(
            edit_trade_order(
                nation,
                row,
                SetOfferQuantity(0),
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert!(
            edit_trade_order(nation, row, ToggleBid, &game.technology, &mut game.nations).is_ok()
        );
        let before = game.clone();
        for edit in [SetOfferQuantity(2), SetOfferQuantity(0), StepOffer(-1)] {
            assert!(
                edit_trade_order(nation, row, edit, &game.technology, &mut game.nations).is_err()
            );
        }
        assert_eq!(game, before);
        game.nations
            .major_mut(nation)
            .economy
            .capacities
            .trade_offer = 0;
        assert!(
            edit_trade_order(nation, row, ToggleBid, &game.technology, &mut game.nations).is_ok()
        );
        assert!(
            edit_trade_order(nation, row, ToggleBid, &game.technology, &mut game.nations).is_err()
        );
        assert!(
            edit_trade_order(
                nation,
                row,
                ToggleOffer,
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
        assert_eq!(
            trade_board(nation, &game.market, &game.technology, &game.nations)
                .row(row)
                .order,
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
            set_player_trade_order(
                nation,
                fabric,
                PlayerTradeOrder::Sell(9),
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert_eq!(
            player_trade_order(nation, fabric, &game.nations),
            PlayerTradeOrder::Sell(3)
        );
        assert!(
            set_player_trade_order(
                nation,
                fabric,
                PlayerTradeOrder::Sell(4),
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
        assert!(
            set_player_trade_order(
                nation,
                fabric,
                PlayerTradeOrder::Sell(0),
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert_eq!(
            player_trade_order(nation, fabric, &game.nations),
            PlayerTradeOrder::Sell(1)
        );
        assert!(
            step_player_trade_offer(nation, fabric, -1, &game.technology, &mut game.nations)
                .is_err()
        );

        let major = game.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Fabric] = 10;
        major.economy.remembered_trade_offers_by_resource[ResourceKind::Fabric] = 10;
        recall_player_trade_orders(nation, &mut game.nations);
        assert!(
            step_player_trade_offer(nation, fabric, -1, &game.technology, &mut game.nations)
                .is_ok()
        );
        assert!(
            step_player_trade_offer(nation, fabric, 1, &game.technology, &mut game.nations)
                .is_err()
        );
        assert_eq!(
            player_trade_order(nation, fabric, &game.nations),
            PlayerTradeOrder::Sell(9)
        );

        game.nations
            .major_mut(nation)
            .economy
            .capacities
            .trade_offer = 0;
        recall_player_trade_orders(nation, &mut game.nations);
        assert_eq!(
            player_trade_order(nation, fabric, &game.nations),
            PlayerTradeOrder::None
        );
        assert!(
            set_player_trade_order(
                nation,
                fabric,
                PlayerTradeOrder::Sell(1),
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
    }

    #[test]
    fn only_current_bids_count_toward_the_four_bid_limit() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        // Capacity gates idle controls, but a bid can exist without merchant ships.
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Cotton,
                PlayerTradeOrder::Buy,
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        remember_trade_bids(nation, &mut game.nations);
        let economy = &mut game.nations.major_mut(nation).economy;
        economy.capacities.trade_offer = 4;
        economy.unfilled_trade_offer_count = i16::MAX;
        recall_player_trade_orders(nation, &mut game.nations);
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
            assert!(has_free_trade_bid(nation, &game.nations));
            assert!(
                set_player_trade_order(
                    nation,
                    commodity,
                    PlayerTradeOrder::Buy,
                    &game.technology,
                    &mut game.nations
                )
                .is_ok()
            );
        }
        assert!(!trade_board(nation, &game.market, &game.technology, &game.nations).can_add_bid);
        let before = game.clone();
        assert!(
            edit_trade_order(
                nation,
                TradeCommodity::Iron,
                TradeOrderEdit::ToggleBid,
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Iron,
                PlayerTradeOrder::Buy,
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Cotton,
                PlayerTradeOrder::Buy,
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
        assert_eq!(before, game);
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Cotton,
                PlayerTradeOrder::None,
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert!(trade_board(nation, &game.market, &game.technology, &game.nations).can_add_bid);
        assert!(
            edit_trade_order(
                nation,
                TradeCommodity::Iron,
                TradeOrderEdit::ToggleBid,
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert_eq!(
            player_trade_order(nation, TradeCommodity::Iron, &game.nations),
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
            set_player_trade_order(
                nation,
                TradeCommodity::Oil,
                PlayerTradeOrder::Buy,
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Fuel,
                PlayerTradeOrder::Sell(4),
                &game.technology,
                &mut game.nations
            )
            .is_err()
        );
        assert_eq!(game, before);

        game.technology.global_unlocks_by_technology[Technology::OilDrilling] = true;
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Oil,
                PlayerTradeOrder::Buy,
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Fuel,
                PlayerTradeOrder::Sell(4),
                &game.technology,
                &mut game.nations
            )
            .is_ok()
        );
        assert_eq!(
            player_trade_order(nation, TradeCommodity::Fuel, &game.nations),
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
        assert!(set_diplomacy_grant(
            nation,
            target,
            Some(recurring_ten_thousand),
            &mut game.nations
        ));

        let state = &game.nations.majors[&nation];
        let major = &state.economy;
        assert_eq!(state.common.treasury, 0);
        assert_eq!(major.grant_total_cost, 10_000);
        assert_eq!(
            major.diplomacy_grants_by_nation[target],
            Some(recurring_ten_thousand)
        );

        let before_rejected = game.clone();
        assert!(!set_diplomacy_grant(
            nation,
            NationId::new(9),
            Some(DiplomacyGrant {
                amount: 1_000,
                recurring: false,
            }),
            &mut game.nations
        ));
        assert_eq!(game, before_rejected);

        assert!(set_diplomacy_grant(
            nation,
            target,
            Some(DiplomacyGrant {
                amount: 3_000,
                recurring: true,
            }),
            &mut game.nations
        ));
        assert!(set_diplomacy_grant(nation, target, None, &mut game.nations));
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

            decrement_trade_policy_score(nation, target, &mut game.nations);

            assert_eq!(
                game.nations.majors[&nation].common.trade_policy_by_nation[target],
                TradePolicyScore::new(expected)
            );
        }
    }
}
