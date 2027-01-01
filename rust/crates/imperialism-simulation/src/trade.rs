use crate::*;
use bevy_ecs::prelude::Query;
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
    nation: MajorNationId,
    commodity: TradeCommodity,
    market: &TradeMarket,
    technology: &TechnologyState,
    nations: &NationEntities,
    ledgers: &Query<&TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) -> TradeRowStatus {
    TradeRowStatus {
        unlocked: trade_commodity_unlocked(commodity, technology),
        stock: nations.read(nation, stockpiles)[commodity.resource()],
        price: market.rows[commodity].price,
        order: player_trade_order(nation, commodity, nations, ledgers),
    }
}

pub fn open_trade_board(
    nation: MajorNationId,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    aid: &mut Query<&mut AidAllocation>,
    stockpiles: &Query<&Stockpile>,
    output_counts: &Query<&OutputCounts>,
) {
    refresh_merchant_capacity(nation, nations, capacities, output_counts);
    recall_player_trade_orders(
        nation,
        nations,
        eligible,
        &capacities.as_readonly(),
        ledgers,
        aid,
        stockpiles,
    );
}

pub fn trade_capacity(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
) -> i16 {
    nations.read(nation, capacities).trade_offer
}

pub fn can_add_trade_bid(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    ledgers: &Query<&TradeLedger>,
) -> bool {
    trade_capacity(nation, nations, capacities) > 0 && has_free_trade_bid(nation, nations, ledgers)
}

/// The board requires merchants for new orders. It still permits
/// cancellation of a remembered bid after the last ship is lost.
pub fn edit_trade_order(
    nation: MajorNationId,
    commodity: TradeCommodity,
    edit: TradeOrderEdit,
    technology: &TechnologyState,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) -> Result<(), OrderRefused> {
    use PlayerTradeOrder::{Buy, None, Sell};
    use TradeOrderEdit::*;
    if !trade_commodity_unlocked(commodity, technology) {
        return Err(OrderRefused);
    }
    let order = match (
        edit,
        player_trade_order(nation, commodity, nations, &ledgers.as_readonly()),
    ) {
        (ToggleBid, Buy) | (ToggleOffer, Sell(_)) => None,
        (ToggleBid, _) if trade_capacity(nation, nations, capacities) > 0 => Buy,
        (ToggleOffer, _) => Sell(maximum_trade_offer(
            nation, commodity, nations, capacities, stockpiles,
        )),
        (SetOfferQuantity(0), Sell(_)) => None,
        (SetOfferQuantity(quantity), Sell(_)) if quantity > 0 => Sell(quantity),
        (StepOffer(delta), Sell(_)) => {
            return step_player_trade_offer(
                nation, commodity, delta, technology, nations, eligible, capacities, ledgers,
                stockpiles,
            );
        }
        _ => return Err(OrderRefused),
    };
    set_player_trade_order(
        nation, commodity, order, technology, nations, eligible, capacities, ledgers, stockpiles,
    )
}

/// Recalculates the world's seventeen market commodity prices in retail order.
pub fn recalculate_trade_prices(market: &mut TradeMarket) {
    market.recalculate_prices();
}

pub fn player_trade_order(
    nation: MajorNationId,
    commodity: TradeCommodity,
    nations: &NationEntities,
    ledgers: &Query<&TradeLedger>,
) -> PlayerTradeOrder {
    PlayerTradeOrder::from_potential(
        nations.read(nation, ledgers).item_potentials[commodity.resource()],
    )
}

pub fn trade_commodity_unlocked(commodity: TradeCommodity, technology: &TechnologyState) -> bool {
    !matches!(commodity, TradeCommodity::Oil | TradeCommodity::Fuel)
        || technology.advanced_production_unlocked()
}

/// The board counts current bids, independently of the trade phase's
/// saved unfilled-offer counter. A recalled bid still occupies a slot.
pub fn has_free_trade_bid(
    nation: MajorNationId,
    nations: &NationEntities,
    ledgers: &Query<&TradeLedger>,
) -> bool {
    all_trade_commodities()
        .filter(|&row| player_trade_order(nation, row, nations, ledgers) == PlayerTradeOrder::Buy)
        .count()
        < 4
}

pub fn maximum_trade_offer(
    nation: MajorNationId,
    commodity: TradeCommodity,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    stockpiles: &Query<&Stockpile>,
) -> i16 {
    nations.read(nation, stockpiles)[commodity.resource()]
        .min(nations.read(nation, capacities).trade_offer)
}

/// Returns whether the ledger changed. A rejected or repeated order is a no-op.
pub fn set_player_trade_order(
    nation: MajorNationId,
    commodity: TradeCommodity,
    order: PlayerTradeOrder,
    technology: &TechnologyState,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) -> Result<(), OrderRefused> {
    assert!(
        nations.read(nation, eligible).0,
        "player trade order requires a diplomacy-eligible major nation"
    );
    if order != PlayerTradeOrder::None && !trade_commodity_unlocked(commodity, technology) {
        return Err(OrderRefused);
    }
    let value = match order {
        PlayerTradeOrder::None => 0,
        PlayerTradeOrder::Buy => {
            if player_trade_order(nation, commodity, nations, &ledgers.as_readonly())
                != PlayerTradeOrder::Buy
                && !has_free_trade_bid(nation, nations, &ledgers.as_readonly())
            {
                return Err(OrderRefused);
            }
            -1
        }
        PlayerTradeOrder::Sell(requested) => {
            let maximum = maximum_trade_offer(nation, commodity, nations, capacities, stockpiles);
            if maximum <= 0 {
                return Err(OrderRefused);
            }
            requested.clamp(1, maximum)
        }
    };
    let resource = commodity.resource();

    let old = nations.read(nation, ledgers).item_potentials[resource];
    nations.write(nation, ledgers).set_item_potential(
        resource,
        value,
        nations.read(nation, capacities),
    );
    if nations.read(nation, ledgers).item_potentials[resource] == old {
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
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) -> Result<(), OrderRefused> {
    assert!(matches!(delta, -1 | 1), "trade offer step must be -1 or 1");
    assert!(
        nations.read(nation, eligible).0,
        "player trade order requires a diplomacy-eligible major nation"
    );
    let PlayerTradeOrder::Sell(quantity) =
        player_trade_order(nation, commodity, nations, &ledgers.as_readonly())
    else {
        return Err(OrderRefused);
    };
    if !trade_commodity_unlocked(commodity, technology)
        || (delta < 0 && quantity == 1)
        || (delta > 0
            && quantity >= maximum_trade_offer(nation, commodity, nations, capacities, stockpiles))
    {
        return Err(OrderRefused);
    }
    nations.write(nation, ledgers).item_potentials[commodity.resource()] += delta;
    Ok(())
}

pub fn purchase_item(
    nation: MajorNationId,
    resource: ResourceKind,
    amount: i16,
    price: i16,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    budgets: &mut Query<&mut BudgetPool>,
) {
    let cost = i32::from(price) * i32::from(amount);
    nations.write(nation, treasuries).0 -= cost;
    let mut ledger = nations.write(nation, ledgers);
    ledger.purchased_items_by_resource[resource] += amount;
    if amount > 0 {
        nations.write(nation, capacities).available_merchant -= amount;
        nations.write(nation, budgets).budget_pool_delta -= cost;
    } else {
        nations.write(nation, budgets).budget_pool_base -= cost;
        if is_special_nation_interaction_resource(resource) {
            ledger.special_resource_trade_balance -= i32::from(amount);
        }
    }
}

pub fn remember_trade_bids(
    nation: MajorNationId,
    nations: &NationEntities,
    ledgers: &mut Query<&mut TradeLedger>,
) {
    nations.write(nation, ledgers).remember_trade_bids();
}

pub fn commit_purchased_items(
    nation: MajorNationId,
    nations: &NationEntities,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &mut Query<&mut Stockpile>,
) {
    nations
        .write(nation, ledgers)
        .settle_purchased_items(&mut nations.write(nation, stockpiles));
}

/// Spends three lumber and one fabric to add one merchant-capacity unit.
///
pub fn increase_merchant_marine(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    stockpiles: &mut Query<&mut Stockpile>,
) -> bool {
    nations
        .write(nation, stockpiles)
        .increase_merchant_marine(&mut nations.write(nation, capacities))
}

/// Replaces a major nation's merchant capacity with its city's current
/// industry allocation score.
pub fn refresh_merchant_capacity(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    output_counts: &Query<&OutputCounts>,
) {
    set_merchant_capacity(
        &mut nations.write(nation, capacities),
        nations.read(nation, output_counts),
    );
}

pub(crate) fn set_merchant_capacity(capacities: &mut NationCapacities, counts: &OutputCounts) {
    let capacity = counts.merchant_capacity();
    capacities.trade_offer = capacity;
    capacities.available_merchant = capacity;
}

/// Restores the remembered trade bids, constrained by current city stock,
/// and clears the preceding aid allocations.
pub fn recall_trade_bids(
    nation: MajorNationId,
    nations: &NationEntities,
    ledgers: &mut Query<&mut TradeLedger>,
    aid: &mut Query<&mut AidAllocation>,
    stockpiles: &Query<&Stockpile>,
) {
    for resource in all_resources() {
        let bid = nations
            .read(nation, ledgers)
            .remembered_trade_offers_by_resource[resource];
        if bid == -1 {
            nations.write(nation, ledgers).unfilled_trade_offer_count = nations
                .write(nation, ledgers)
                .unfilled_trade_offer_count
                .wrapping_add(1);
        }
        nations.write(nation, ledgers).item_potentials[resource] =
            bid.min(nations.read(nation, stockpiles)[resource]);
    }
    nations.write(nation, aid).aid_allocation_by_minor_nation = Default::default();
}

/// Restores the player's Board of Trade ledger and applies its no-merchant branch.
pub fn recall_player_trade_orders(
    nation: MajorNationId,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    aid: &mut Query<&mut AidAllocation>,
    stockpiles: &Query<&Stockpile>,
) {
    assert!(
        nations.read(nation, eligible).0,
        "player trade orders require a diplomacy-eligible major nation"
    );
    recall_trade_bids(nation, nations, ledgers, aid, stockpiles);

    if nations.read(nation, capacities).trade_offer == 0 {
        for commodity in all_trade_commodities() {
            let resource = commodity.resource();
            if nations.read(nation, ledgers).item_potentials[resource] > 0 {
                nations.write(nation, ledgers).item_potentials[resource] = 0;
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
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    aid: &mut Query<&mut AidAllocation>,
) {
    if !nations.contains(nation) {
        return;
    }
    nations.write(nation, treasuries).0 += amount;
    let mut aid = nations.write(nation, aid);
    aid.aid_allocation_by_minor_nation[minor_nation][resource] += amount;
    aid.aid_allocation_total += amount;
}

/// Sets one current diplomatic grant, refunding the replaced amount before
/// charging the replacement.
pub fn set_diplomacy_grant(
    nation: MajorNationId,
    target: NationId,
    grant: Option<DiplomacyGrant>,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
    credits: &Query<&Credit>,
) -> bool {
    let current = nations
        .read(nation, foreign_policies)
        .diplomacy_grants_by_nation[target];
    if current == grant {
        return true;
    }
    let current_amount = current.map_or(0, |grant| grant.amount);
    let proposed_amount = grant.map_or(0, |grant| grant.amount);
    if grant.is_some()
        && current_amount - proposed_amount
            + nations
                .read(nation, credits)
                .available_diplomacy_budget(nations.read(nation, treasuries).0)
            < 0
    {
        return false;
    }

    nations.write(nation, treasuries).0 += nations
        .write(nation, foreign_policies)
        .cancel_pending_grant(target)
        - proposed_amount;
    nations.write(nation, foreign_policies).grant_total_cost += proposed_amount;
    nations
        .write(nation, foreign_policies)
        .diplomacy_grants_by_nation[target] = grant;
    true
}

/// Clears current diplomacy policies and one-time grants, then posts each
/// recurring grant through the ordinary treasury path.
pub fn reset_diplomacy_commitments(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
    credits: &Query<&Credit>,
) {
    for target in NationId::all() {
        let recurring_grant = {
            nations
                .write(nation, foreign_policies)
                .diplomacy_policy_by_nation[target] = None;
            // Payment already settled the reservation in give_grant_to.
            nations
                .write(nation, foreign_policies)
                .diplomacy_grants_by_nation[target]
                .take()
                .filter(|grant| grant.recurring)
        };

        if let Some(grant) = recurring_grant {
            let _ = set_diplomacy_grant(
                nation,
                target,
                Some(grant),
                nations,
                treasuries,
                foreign_policies,
                credits,
            );
        }
    }
}

/// Applies one recovered decrement to a bilateral trade-policy score.
pub fn decrement_trade_policy_score(
    nation: MajorNationId,
    target: NationId,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    trade_policies: &mut Query<&mut TradePolicies>,
) {
    let next = nations.read(nation, trade_policies).0[target]
        .decrement_step(nations.read(nation, treasuries).0);
    nations.write(nation, trade_policies).0[target] = next;
}

/// Sets one bilateral trade policy and clears its grant for a boycott.
pub fn set_trade_policy(
    nation: MajorNationId,
    target: NationId,
    policy: TradePolicyScore,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    trade_policies: &mut Query<&mut TradePolicies>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
    credits: &Query<&Credit>,
) {
    if target != nation.nation() {
        nations.write(nation, trade_policies).0[target] = policy;
    }

    if policy == TradePolicyScore::BOYCOTT {
        set_diplomacy_grant(
            nation,
            target,
            None,
            nations,
            treasuries,
            foreign_policies,
            credits,
        );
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
    use bevy_ecs::prelude::{Res, World};

    fn can_add_trade_bid(nation: MajorNationId, world: &mut World) -> bool {
        world.access(
            |nations: Res<NationEntities>,
             capacities: Query<&NationCapacities>,
             ledgers: Query<&TradeLedger>| {
                super::can_add_trade_bid(nation, &nations, &capacities, &ledgers)
            },
        )
    }

    fn edit_trade_order(
        nation: MajorNationId,
        commodity: TradeCommodity,
        edit: TradeOrderEdit,
        world: &mut World,
    ) -> Result<(), OrderRefused> {
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             capacities: Query<&NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             stockpiles: Query<&Stockpile>| {
                super::edit_trade_order(
                    nation,
                    commodity,
                    edit,
                    &technology,
                    &nations,
                    &eligible,
                    &capacities,
                    &mut ledgers,
                    &stockpiles,
                )
            },
        )
    }

    fn player_trade_order(
        nation: MajorNationId,
        commodity: TradeCommodity,
        world: &mut World,
    ) -> PlayerTradeOrder {
        world.access(
            |nations: Res<NationEntities>, ledgers: Query<&TradeLedger>| {
                super::player_trade_order(nation, commodity, &nations, &ledgers)
            },
        )
    }

    fn recall_player_trade_orders(nation: MajorNationId, world: &mut World) {
        world.access(
            |nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             capacities: Query<&NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             mut aid: Query<&mut AidAllocation>,
             stockpiles: Query<&Stockpile>| {
                super::recall_player_trade_orders(
                    nation,
                    &nations,
                    &eligible,
                    &capacities,
                    &mut ledgers,
                    &mut aid,
                    &stockpiles,
                )
            },
        )
    }

    fn set_diplomacy_grant(
        nation: MajorNationId,
        target: NationId,
        grant: Option<DiplomacyGrant>,
        world: &mut World,
    ) -> bool {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut foreign_policies: Query<&mut ForeignPolicies>,
             credits: Query<&Credit>| {
                super::set_diplomacy_grant(
                    nation,
                    target,
                    grant,
                    &nations,
                    &mut treasuries,
                    &mut foreign_policies,
                    &credits,
                )
            },
        )
    }

    fn set_player_trade_order(
        nation: MajorNationId,
        commodity: TradeCommodity,
        order: PlayerTradeOrder,
        world: &mut World,
    ) -> Result<(), OrderRefused> {
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             capacities: Query<&NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             stockpiles: Query<&Stockpile>| {
                super::set_player_trade_order(
                    nation,
                    commodity,
                    order,
                    &technology,
                    &nations,
                    &eligible,
                    &capacities,
                    &mut ledgers,
                    &stockpiles,
                )
            },
        )
    }

    fn step_player_trade_offer(
        nation: MajorNationId,
        commodity: TradeCommodity,
        delta: i16,
        world: &mut World,
    ) -> Result<(), OrderRefused> {
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             capacities: Query<&NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             stockpiles: Query<&Stockpile>| {
                super::step_player_trade_offer(
                    nation,
                    commodity,
                    delta,
                    &technology,
                    &nations,
                    &eligible,
                    &capacities,
                    &mut ledgers,
                    &stockpiles,
                )
            },
        )
    }

    #[test]
    fn board_edits_resolve_against_current_orders_and_capacity() {
        use TradeOrderEdit::*;
        let mut game = game_state();
        let nation = MajorNationId::new(6);
        let row = TradeCommodity::Timber;
        let major = game.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Timber] = 8;
        major.economy.capacities.trade_offer = 4;
        let world = &mut game.start();
        assert!(edit_trade_order(nation, row, ToggleOffer, world).is_ok());
        assert_eq!(
            player_trade_order(nation, row, world),
            PlayerTradeOrder::Sell(4)
        );
        assert!(edit_trade_order(nation, row, StepOffer(-1), world).is_ok());
        assert!(edit_trade_order(nation, row, SetOfferQuantity(0), world).is_ok());
        assert!(edit_trade_order(nation, row, ToggleBid, world).is_ok());
        let before = GameSnapshot::capture(world);
        for edit in [SetOfferQuantity(2), SetOfferQuantity(0), StepOffer(-1)] {
            assert!(edit_trade_order(nation, row, edit, world).is_err());
        }
        assert_eq!(GameSnapshot::capture(world), before);
        world.nation_mut::<NationCapacities>(nation).trade_offer = 0;
        assert!(edit_trade_order(nation, row, ToggleBid, world).is_ok());
        assert!(edit_trade_order(nation, row, ToggleBid, world).is_err());
        assert!(edit_trade_order(nation, row, ToggleOffer, world).is_err());
        assert_eq!(
            player_trade_order(nation, row, world),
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
        let world = &mut game.start();
        assert!(set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(9), world).is_ok());
        assert_eq!(
            player_trade_order(nation, fabric, world),
            PlayerTradeOrder::Sell(3)
        );
        assert!(set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(4), world).is_err());
        assert!(set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(0), world).is_ok());
        assert_eq!(
            player_trade_order(nation, fabric, world),
            PlayerTradeOrder::Sell(1)
        );
        assert!(step_player_trade_offer(nation, fabric, -1, world).is_err());

        world.nation_mut::<Stockpile>(nation)[ResourceKind::Fabric] = 10;
        world
            .nation_mut::<TradeLedger>(nation)
            .remembered_trade_offers_by_resource[ResourceKind::Fabric] = 10;
        recall_player_trade_orders(nation, world);
        assert!(step_player_trade_offer(nation, fabric, -1, world).is_ok());
        assert!(step_player_trade_offer(nation, fabric, 1, world).is_err());
        assert_eq!(
            player_trade_order(nation, fabric, world),
            PlayerTradeOrder::Sell(9)
        );

        world.nation_mut::<NationCapacities>(nation).trade_offer = 0;
        recall_player_trade_orders(nation, world);
        assert_eq!(
            player_trade_order(nation, fabric, world),
            PlayerTradeOrder::None
        );
        assert!(set_player_trade_order(nation, fabric, PlayerTradeOrder::Sell(1), world).is_err());
    }

    #[test]
    fn only_current_bids_count_toward_the_four_bid_limit() {
        let nation = MajorNationId::new(6);
        let game = game_state();
        // Capacity gates idle controls, but a bid can exist without merchant ships.
        let world = &mut game.start();
        assert!(
            set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::Buy, world)
                .is_ok()
        );
        world.access(
            |nations: Res<NationEntities>, mut ledgers: Query<&mut TradeLedger>| {
                remember_trade_bids(nation, &nations, &mut ledgers)
            },
        );

        world.nation_mut::<NationCapacities>(nation).trade_offer = 4;
        world
            .nation_mut::<TradeLedger>(nation)
            .unfilled_trade_offer_count = i16::MAX;
        recall_player_trade_orders(nation, world);
        assert_eq!(
            world
                .nation::<TradeLedger>(nation)
                .unfilled_trade_offer_count,
            i16::MIN
        );
        for commodity in [
            TradeCommodity::Wool,
            TradeCommodity::Timber,
            TradeCommodity::Coal,
        ] {
            assert!(world.access(
                |nations: Res<NationEntities>, ledgers: Query<&TradeLedger>| has_free_trade_bid(
                    nation, &nations, &ledgers
                )
            ));
            assert!(
                set_player_trade_order(nation, commodity, PlayerTradeOrder::Buy, world).is_ok()
            );
        }
        assert!(!can_add_trade_bid(nation, world));
        let before = GameSnapshot::capture(world);
        assert!(
            edit_trade_order(
                nation,
                TradeCommodity::Iron,
                TradeOrderEdit::ToggleBid,
                world
            )
            .is_err()
        );
        assert!(
            set_player_trade_order(nation, TradeCommodity::Iron, PlayerTradeOrder::Buy, world)
                .is_err()
        );
        assert!(
            set_player_trade_order(nation, TradeCommodity::Cotton, PlayerTradeOrder::Buy, world)
                .is_err()
        );
        assert_eq!(before, GameSnapshot::capture(world));
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Cotton,
                PlayerTradeOrder::None,
                world
            )
            .is_ok()
        );
        assert!(can_add_trade_bid(nation, world));
        assert!(
            edit_trade_order(
                nation,
                TradeCommodity::Iron,
                TradeOrderEdit::ToggleBid,
                world
            )
            .is_ok()
        );
        assert_eq!(
            player_trade_order(nation, TradeCommodity::Iron, world),
            PlayerTradeOrder::Buy
        );
    }

    #[test]
    fn player_trade_orders_reject_locked_advanced_production_rows() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        game.nations.major_mut(nation).city.stockpile[ResourceKind::Fuel] = 4;
        game.nations.majors[&nation].economy.capacities.trade_offer = 4;
        let before = game.clone();
        let world = &mut game.start();
        assert!(
            set_player_trade_order(nation, TradeCommodity::Oil, PlayerTradeOrder::Buy, world)
                .is_err()
        );
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Fuel,
                PlayerTradeOrder::Sell(4),
                world
            )
            .is_err()
        );
        assert_eq!(GameSnapshot::capture(world), before);

        world
            .resource_mut::<TechnologyState>()
            .global_unlocks_by_technology[Technology::OilDrilling] = true;
        assert!(
            set_player_trade_order(nation, TradeCommodity::Oil, PlayerTradeOrder::Buy, world)
                .is_ok()
        );
        assert!(
            set_player_trade_order(
                nation,
                TradeCommodity::Fuel,
                PlayerTradeOrder::Sell(4),
                world
            )
            .is_ok()
        );
        assert_eq!(
            player_trade_order(nation, TradeCommodity::Fuel, world),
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
        let world = &mut game.start();
        assert!(set_diplomacy_grant(
            nation,
            target,
            Some(recurring_ten_thousand),
            world
        ));

        assert_eq!(world.nation::<Treasury>(nation).0, 0);
        assert_eq!(
            world.nation::<ForeignPolicies>(nation).grant_total_cost,
            10_000
        );
        assert_eq!(
            world
                .nation::<ForeignPolicies>(nation)
                .diplomacy_grants_by_nation[target],
            Some(recurring_ten_thousand)
        );

        let before_rejected = GameSnapshot::capture(world);
        assert!(!set_diplomacy_grant(
            nation,
            NationId::new(9),
            Some(DiplomacyGrant {
                amount: 1_000,
                recurring: false,
            }),
            world
        ));
        assert_eq!(GameSnapshot::capture(world), before_rejected);

        assert!(set_diplomacy_grant(
            nation,
            target,
            Some(DiplomacyGrant {
                amount: 3_000,
                recurring: true,
            }),
            world
        ));
        assert!(set_diplomacy_grant(nation, target, None, world));

        assert_eq!(world.nation::<Treasury>(nation).0, 10_000);
        assert_eq!(world.nation::<ForeignPolicies>(nation).grant_total_cost, 0);
        assert_eq!(
            world
                .nation::<ForeignPolicies>(nation)
                .diplomacy_grants_by_nation[target],
            None
        );
    }

    #[test]
    fn decrements_trade_policy_score_through_the_retail_steps() {
        let nation = MajorNationId::new(6);
        let target = NationId::new(0);
        let game = game_state();

        let world = &mut game.start();
        for (score, treasury, expected) in [
            (100, 0, 95),
            (95, 0, 90),
            (90, 0, 75),
            (75, 10_000, 75),
            (75, 10_001, 50),
            (300, 50_000, 300),
        ] {
            world.nation_mut::<TradePolicies>(nation).0[target] = TradePolicyScore::new(score);
            world.nation_mut::<Treasury>(nation).0 = treasury;

            world.access(
                |nations: Res<NationEntities>,
                 treasuries: Query<&Treasury>,
                 mut trade_policies: Query<&mut TradePolicies>| {
                    decrement_trade_policy_score(
                        nation,
                        target,
                        &nations,
                        &treasuries,
                        &mut trade_policies,
                    )
                },
            );

            assert_eq!(
                world.nation::<TradePolicies>(nation).0[target],
                TradePolicyScore::new(expected)
            );
        }
    }
}
