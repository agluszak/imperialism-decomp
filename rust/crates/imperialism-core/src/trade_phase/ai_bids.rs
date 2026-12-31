use super::*;
use crate::market::all_trade_commodities;
use crate::*;

pub(crate) fn set_ai_trade_bids(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    prepare_personality_trade_bids(nation, turn, rng, market, technology, nations);
    let personality = nations.majors[&nation].economy.foreign_minister_personality;
    if personality != ForeignMinisterPersonality::Base {
        let preferred = foreign_trade(nation, nations).preferred_resources;
        for resource in preferred.into_iter().flatten() {
            set_trade_potential(nation, resource.resource(), -1, nations);
        }
    }
    match personality {
        ForeignMinisterPersonality::Ted => ted_set_trade_bids(nation, market, diplomacy, nations),
        ForeignMinisterPersonality::Bill => bill_set_trade_bids(nation, market, diplomacy, nations),
        ForeignMinisterPersonality::Diplomat => {
            diplomat_set_trade_bids(nation, market, diplomacy, nations)
        }
        ForeignMinisterPersonality::Textile => {
            textile_set_trade_bids(nation, market, diplomacy, nations)
        }
        ForeignMinisterPersonality::Trader => {
            trader_set_trade_bids(nation, market, diplomacy, nations)
        }
        ForeignMinisterPersonality::Arms => arms_set_trade_bids(nation, market, diplomacy, nations),
        ForeignMinisterPersonality::Base => {}
    }
}

pub(super) fn prepare_personality_trade_bids(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    let treasury = nations.majors[&nation].common.treasury;
    {
        let trade = foreign_trade_mut(nation, nations);
        trade.trade_partner_enabled = TradePartnerCommodityTable::from_array([true; 7]);
        trade.capability_flag_16 = 0;
        if treasury < 0 {
            trade.capability_flag_14 = 1;
        }
    }
    let needs_refresh = {
        let trade = foreign_trade(nation, nations);
        trade.phase_counter >= trade.refresh_interval || we_need_money(nation, nations)
    };
    if needs_refresh {
        if nations.majors[&nation].economy.pending_ship.is_none() {
            nations.majors[&nation].economy.pending_ship =
                Some(foreign_trade(nation, nations).requested_ship);
        }
        foreign_trade_mut(nation, nations).phase_counter = 0;
    }
    set_buy_priorities(nation, turn, rng, market, technology, nations);
    if let Some(bid) = foreign_trade(nation, nations).interior_bid {
        set_trade_potential(nation, bid.commodity.resource(), -1, nations);
        foreign_trade_mut(nation, nations).purchase_priority[bid.commodity] = bid.amount;
    }
}

pub(super) fn we_need_money(nation: MajorNationId, nations: &Nations) -> bool {
    let cap = trade_offer_cap(nation, nations);
    [
        ResourceKind::Clothing,
        ResourceKind::Furniture,
        ResourceKind::Hardware,
    ]
    .into_iter()
    .any(|resource| city_stock(nation, resource, nations) >= cap)
}

pub(super) fn set_buy_priorities(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    match nations.majors[&nation].economy.foreign_minister_personality {
        ForeignMinisterPersonality::Ted => ted_set_buy_priorities(nation, rng, technology, nations),
        ForeignMinisterPersonality::Bill => bill_set_buy_priorities(nation, technology, nations),
        ForeignMinisterPersonality::Diplomat => {
            diplomat_set_buy_priorities(nation, turn, rng, market, technology, nations)
        }
        ForeignMinisterPersonality::Textile => {
            textile_set_buy_priorities(nation, technology, nations)
        }
        ForeignMinisterPersonality::Trader => {
            trader_set_buy_priorities(nation, market, technology, nations)
        }
        ForeignMinisterPersonality::Arms => {
            arms_set_buy_priorities(nation, rng, technology, nations)
        }
        ForeignMinisterPersonality::Base => {}
    }
    base_set_buy_priorities(nation, nations);
}

pub(super) fn base_set_buy_priorities(nation: MajorNationId, nations: &mut Nations) {
    let mut priorities = Vec::new();
    for commodity in all_trade_commodities() {
        let priority = foreign_trade(nation, nations).purchase_priority[commodity];
        if priority != 0 {
            insert_sorted(
                &mut priorities,
                (commodity, priority + 1),
                compare_commodity_rank,
            );
        }
    }
    let preferred = foreign_trade(nation, nations).preferred_resources;
    for resource in preferred {
        if let Some(commodity) = resource
            && !priorities
                .iter()
                .any(|&(existing, _)| existing == commodity)
        {
            insert_sorted(&mut priorities, (commodity, 1), compare_commodity_rank);
        }
    }
    for index in 0..4 {
        let commodity = priorities.get(index).map(|(commodity, _)| *commodity);
        foreign_trade_mut(nation, nations).preferred_resources[index] = commodity;
    }
}

pub(crate) fn do_usual_subsidy_rule(
    nation: MajorNationId,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    // Oil Drilling adds a draw immediately before the final horse roll.
    for commodity in [
        TradeCommodity::Cotton,
        TradeCommodity::Wool,
        TradeCommodity::Timber,
        TradeCommodity::Coal,
        TradeCommodity::Iron,
        TradeCommodity::Oil,
        TradeCommodity::Horses,
    ] {
        if commodity == TradeCommodity::Oil && !has_oil(nation, technology) {
            continue;
        }
        let roll = rng.next_crt_rand();
        let price = market.rows[commodity].price;
        if roll % 100 + 200 < price {
            let resource = commodity.resource();
            set_trade_potential(
                nation,
                resource,
                subsidy_from_stock(city_stock(nation, resource, nations)),
                nations,
            );
        }
    }
}

pub(super) fn ted_set_buy_priorities(
    nation: MajorNationId,
    rng: &mut RngState,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    let stock = |resource| city_stock(nation, resource, nations);
    if !has_oil(nation, technology) {
        let iron_first = stock(ResourceKind::Iron) < stock(ResourceKind::Coal);
        let fourth = cotton_or_wool_roll(rng);
        if iron_first {
            set_preferred(
                nation,
                [
                    Some(TradeCommodity::Iron),
                    Some(TradeCommodity::Timber),
                    Some(TradeCommodity::Coal),
                    Some(fourth),
                ],
                nations,
            );
        } else {
            set_preferred(
                nation,
                [
                    Some(TradeCommodity::Coal),
                    Some(TradeCommodity::Timber),
                    Some(TradeCommodity::Iron),
                    Some(fourth),
                ],
                nations,
            );
        }
        return;
    }
    let mut preferred = [None; 4];
    if stock(ResourceKind::Iron) < stock(ResourceKind::Coal) {
        preferred[0] = Some(TradeCommodity::Iron);
        if stock(ResourceKind::Oil) < stock(ResourceKind::Coal) {
            preferred[1] = Some(TradeCommodity::Oil);
            preferred[2] = Some(if stock(ResourceKind::Timber) < stock(ResourceKind::Coal) {
                TradeCommodity::Timber
            } else {
                TradeCommodity::Coal
            });
        } else {
            preferred[1] = Some(TradeCommodity::Coal);
            preferred[2] = Some(if stock(ResourceKind::Oil) > stock(ResourceKind::Timber) {
                TradeCommodity::Timber
            } else {
                TradeCommodity::Oil
            });
        }
    } else {
        preferred[0] = Some(TradeCommodity::Coal);
        if stock(ResourceKind::Oil) < stock(ResourceKind::Iron) {
            preferred[1] = Some(TradeCommodity::Oil);
            preferred[2] = Some(if stock(ResourceKind::Iron) > stock(ResourceKind::Timber) {
                TradeCommodity::Timber
            } else {
                TradeCommodity::Iron
            });
        } else {
            preferred[1] = Some(TradeCommodity::Iron);
            preferred[2] = Some(if stock(ResourceKind::Oil) > stock(ResourceKind::Timber) {
                TradeCommodity::Timber
            } else {
                TradeCommodity::Oil
            });
        }
    }
    preferred[3] = Some(cotton_or_wool_roll(rng));
    set_preferred(nation, preferred, nations);
}

pub(super) fn ted_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    let cap = trade_offer_cap(nation, nations);
    let hardware = city_stock(nation, ResourceKind::Hardware, nations);
    if nations.majors[&nation].common.treasury >= 0 && cap > hardware && hardware < 10 {
        offer_all_stock(nation, ResourceKind::Clothing, nations);
        offer_all_stock(nation, ResourceKind::Furniture, nations);
    } else {
        let amount = cap.min(hardware);
        set_trade_potential(nation, ResourceKind::Hardware, amount, nations);
        if cap > amount * 2 {
            offer_all_stock(nation, ResourceKind::Clothing, nations);
            offer_all_stock(nation, ResourceKind::Furniture, nations);
        }
    }
    ted_style_arms_bid(nation, 1500, market, diplomacy, nations);
}

pub(super) fn bill_set_buy_priorities(
    nation: MajorNationId,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    let stock = |resource| city_stock(nation, resource, nations);
    if has_oil(nation, technology) {
        if stock(ResourceKind::Iron) < stock(ResourceKind::Coal) {
            set_preferred(
                nation,
                [
                    Some(TradeCommodity::Iron),
                    Some(TradeCommodity::Timber),
                    Some(TradeCommodity::Oil),
                    Some(TradeCommodity::Coal),
                ],
                nations,
            );
        } else {
            set_preferred(
                nation,
                [
                    Some(TradeCommodity::Coal),
                    Some(TradeCommodity::Timber),
                    Some(TradeCommodity::Oil),
                    Some(TradeCommodity::Iron),
                ],
                nations,
            );
        }
    } else if stock(ResourceKind::Iron) < stock(ResourceKind::Coal) {
        set_preferred(
            nation,
            [
                Some(TradeCommodity::Iron),
                Some(TradeCommodity::Timber),
                Some(TradeCommodity::Coal),
                None,
            ],
            nations,
        );
    } else {
        set_preferred(
            nation,
            [
                Some(TradeCommodity::Coal),
                Some(TradeCommodity::Timber),
                Some(TradeCommodity::Iron),
                None,
            ],
            nations,
        );
    }
}

pub(super) fn bill_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    sell_processed_round_robin(nation, true, market, nations);
    ted_style_arms_bid(nation, 1500, market, diplomacy, nations);
}

pub(super) fn diplomat_set_buy_priorities(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    let iron = city_stock(nation, ResourceKind::Iron, nations);
    let coal = city_stock(nation, ResourceKind::Coal, nations);
    let oil = city_stock(nation, ResourceKind::Oil, nations);
    let cotton = city_stock(nation, ResourceKind::Cotton, nations);
    let wool = city_stock(nation, ResourceKind::Wool, nations);
    if has_oil(nation, technology) {
        let fourth = if rng.next_crt_rand() % 2 == 0 {
            TradeCommodity::Wool
        } else {
            TradeCommodity::Cotton
        };
        if iron < coal {
            set_preferred(
                nation,
                [
                    Some(TradeCommodity::Timber),
                    Some(TradeCommodity::Iron),
                    Some(if oil < coal {
                        TradeCommodity::Oil
                    } else {
                        TradeCommodity::Coal
                    }),
                    Some(fourth),
                ],
                nations,
            );
        } else {
            set_preferred(
                nation,
                [
                    Some(TradeCommodity::Timber),
                    Some(TradeCommodity::Coal),
                    Some(if oil < iron {
                        TradeCommodity::Oil
                    } else {
                        TradeCommodity::Iron
                    }),
                    Some(fourth),
                ],
                nations,
            );
        }
        return;
    }

    let has_trade_candidate = MinorNationId::all().any(|minor| {
        let nation_id = minor.nation();
        nation_present(nation_id, nations)
            && (market.rows[TradeCommodity::Coal].maximum_offer_by_nation[nation_id] != 0
                || market.rows[TradeCommodity::Iron].maximum_offer_by_nation[nation_id] != 0)
    });
    if !has_trade_candidate {
        let fourth = if rng.next_crt_rand() < 0x3ffe {
            TradeCommodity::Coal
        } else {
            TradeCommodity::Iron
        };
        set_preferred(
            nation,
            [
                Some(TradeCommodity::Timber),
                Some(TradeCommodity::Cotton),
                Some(TradeCommodity::Wool),
                Some(fourth),
            ],
            nations,
        );
    } else if (turn.economic_turn / 4) & 1 != 0 {
        let (second, third) = if iron < coal {
            (TradeCommodity::Iron, TradeCommodity::Coal)
        } else {
            (TradeCommodity::Coal, TradeCommodity::Iron)
        };
        let fourth = if market.rows[TradeCommodity::Cotton].price
            > market.rows[TradeCommodity::Wool].price
        {
            TradeCommodity::Cotton
        } else {
            TradeCommodity::Wool
        };
        set_preferred(
            nation,
            [
                Some(TradeCommodity::Timber),
                Some(second),
                Some(third),
                Some(fourth),
            ],
            nations,
        );
    } else {
        let (second, third) = if cotton < wool {
            (TradeCommodity::Cotton, TradeCommodity::Wool)
        } else {
            (TradeCommodity::Wool, TradeCommodity::Cotton)
        };
        let fourth = if iron < coal {
            TradeCommodity::Iron
        } else {
            TradeCommodity::Coal
        };
        set_preferred(
            nation,
            [
                Some(TradeCommodity::Timber),
                Some(second),
                Some(third),
                Some(fourth),
            ],
            nations,
        );
    }
}

pub(super) fn diplomat_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    sell_processed_round_robin(nation, true, market, nations);
    offer_surplus_arms(nation, market, diplomacy, nations);
}

pub(super) fn textile_set_buy_priorities(
    nation: MajorNationId,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    let mut prices = Vec::new();
    for resource in [ResourceKind::Coal, ResourceKind::Iron, ResourceKind::Timber] {
        insert_sorted(
            &mut prices,
            (
                TradeCommodity::from_resource(resource).expect("textile input is tradable"),
                city_stock(nation, resource, nations),
            ),
            compare_commodity_price,
        );
    }
    if has_oil(nation, technology) {
        insert_sorted(
            &mut prices,
            (
                TradeCommodity::Oil,
                city_stock(nation, ResourceKind::Oil, nations),
            ),
            compare_commodity_price,
        );
    }
    let third = prices.first().map(|(commodity, _)| *commodity);
    let fourth = prices.get(1).map(|(commodity, _)| *commodity);
    set_preferred(
        nation,
        [
            Some(TradeCommodity::Cotton),
            Some(TradeCommodity::Wool),
            third,
            fourth,
        ],
        nations,
    );
}

pub(super) fn textile_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    let cap = trade_offer_cap(nation, nations);
    let clothing = city_stock(nation, ResourceKind::Clothing, nations);
    if nations.majors[&nation].common.treasury < 0
        || clothing >= cap
        || (clothing > 4 && market.rows[TradeCommodity::Clothing].price > 1000)
    {
        set_trade_potential(nation, ResourceKind::Clothing, clothing.min(cap), nations);
    }
    if nations.majors[&nation].common.treasury < 0
        || nations.majors[&nation].economy.item_potentials[ResourceKind::Clothing] == 0
    {
        let budget = cap / 2;
        let (first, second) = if market.rows[TradeCommodity::Hardware].price
            > market.rows[TradeCommodity::Furniture].price
        {
            (ResourceKind::Hardware, ResourceKind::Furniture)
        } else {
            (ResourceKind::Furniture, ResourceKind::Hardware)
        };
        let first_stock = city_stock(nation, first, nations);
        let first_amount = first_stock.min(budget);
        set_trade_potential(nation, first, first_amount, nations);
        let remaining = budget - first_amount;
        let second_stock = city_stock(nation, second, nations);
        set_trade_potential(nation, second, second_stock.min(remaining), nations);
    }
    ted_style_arms_bid(nation, 1500, market, diplomacy, nations);
}

pub(super) fn trader_set_buy_priorities(
    nation: MajorNationId,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    let mut prices = Vec::new();
    for commodity in [
        TradeCommodity::Cotton,
        TradeCommodity::Wool,
        TradeCommodity::Timber,
        TradeCommodity::Coal,
        TradeCommodity::Iron,
    ] {
        let mut priority = market.rows[commodity].price as i16;
        if matches!(commodity, TradeCommodity::Coal | TradeCommodity::Iron) {
            priority -= 15;
        }
        insert_sorted(&mut prices, (commodity, priority), compare_commodity_price);
    }
    if has_oil(nation, technology) {
        insert_sorted(
            &mut prices,
            (
                TradeCommodity::Oil,
                market.rows[TradeCommodity::Oil].price as i16 - 15,
            ),
            compare_commodity_price,
        );
    }
    let mut preferred = [None; 4];
    for (index, &(commodity, _)) in prices.iter().take(4).enumerate() {
        preferred[index] = Some(commodity);
    }
    set_preferred(nation, preferred, nations);
}

pub(super) fn trader_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    let prices = sorted_processed_prices(market);
    let divisor = if nations.majors[&nation].common.treasury < 0 {
        1
    } else {
        4
    };
    let budget = trade_offer_cap(nation, nations) / divisor;
    let mut allocated = 0_i16;
    for resource in prices.into_iter().rev() {
        if budget <= allocated {
            break;
        }
        let stock = city_stock(nation, resource, nations);
        set_trade_potential(nation, resource, stock, nations);
        allocated += stock;
    }
    offer_surplus_arms(nation, market, diplomacy, nations);
}

pub(super) fn arms_set_buy_priorities(
    nation: MajorNationId,
    rng: &mut RngState,
    technology: &TechnologyState,
    nations: &mut Nations,
) {
    if has_oil(nation, technology) {
        set_preferred(
            nation,
            [
                Some(TradeCommodity::Oil),
                Some(TradeCommodity::Timber),
                Some(TradeCommodity::Coal),
                Some(TradeCommodity::Iron),
            ],
            nations,
        );
    } else {
        let fourth = if rng.next_crt_rand() % 2 != 0 {
            TradeCommodity::Cotton
        } else {
            TradeCommodity::Wool
        };
        set_preferred(
            nation,
            [
                Some(TradeCommodity::Timber),
                Some(TradeCommodity::Coal),
                Some(TradeCommodity::Iron),
                Some(fourth),
            ],
            nations,
        );
    }
}

pub(super) fn arms_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    let prices = sorted_processed_prices(market);
    let budget = trade_offer_cap(nation, nations) / 2;
    let mut allocated = 0_i16;
    for resource in prices.into_iter().rev() {
        if allocated >= budget {
            break;
        }
        let stock = city_stock(nation, resource, nations);
        let amount = stock.min(budget - allocated);
        set_trade_potential(nation, resource, amount, nations);
        allocated += amount;
    }
    if nations.majors[&nation].common.treasury < 0
        && !has_any_war(nation.nation(), diplomacy, nations)
    {
        let available = city_stock(nation, ResourceKind::Arms, nations);
        let mut amount = available / 10;
        if amount > 10 {
            amount = 10;
        }
        if amount > 2 {
            set_trade_potential(nation, ResourceKind::Arms, amount, nations);
        } else if available > 6 {
            set_trade_potential(nation, ResourceKind::Arms, 2, nations);
        }
    }
}

pub(super) fn offer_surplus_arms(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    if market.rows[TradeCommodity::Arms].price > 1200
        && city_stock(nation, ResourceKind::Arms, nations) > 6
        && !has_any_war(nation.nation(), diplomacy, nations)
    {
        set_trade_potential(nation, ResourceKind::Arms, 2, nations);
    }
}

pub(super) fn sell_processed_round_robin(
    nation: MajorNationId,
    half_capacity: bool,
    market: &TradeMarketState,
    nations: &mut Nations,
) {
    let cap = trade_offer_cap(nation, nations);
    let target = if nations.majors[&nation].common.treasury < 0 || !half_capacity {
        cap
    } else {
        cap / 2
    };
    let prices = sorted_processed_prices(market);
    let mut amounts = ResourceTable::<i16>::default();
    let mut selected_prices = prices.into_iter().rev().cycle();
    let mut iteration = 0_i32;
    while target > 0 && iteration < i32::from(target) * 3 {
        let resource = selected_prices
            .next()
            .expect("cycled processed prices are never empty");
        if amounts[resource] < city_stock(nation, resource, nations) {
            amounts[resource] += 1;
            set_trade_potential(nation, resource, amounts[resource], nations);
        }
        if amounts[ResourceKind::Clothing]
            + amounts[ResourceKind::Furniture]
            + amounts[ResourceKind::Hardware]
            >= target
        {
            break;
        }
        iteration += 1;
    }
}

pub(super) fn sorted_processed_prices(market: &TradeMarketState) -> [ResourceKind; 3] {
    let mut prices = Vec::new();
    for resource in [
        ResourceKind::Clothing,
        ResourceKind::Furniture,
        ResourceKind::Hardware,
    ] {
        insert_sorted(
            &mut prices,
            (
                resource,
                market.rows[trade_commodity(resource)].price as i16,
            ),
            compare_resource_price,
        );
    }
    [prices[0].0, prices[1].0, prices[2].0]
}

pub(super) fn ted_style_arms_bid(
    nation: MajorNationId,
    threshold: i32,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    if market.rows[TradeCommodity::Arms].price > threshold
        && !has_any_war(nation.nation(), diplomacy, nations)
    {
        let available = city_stock(nation, ResourceKind::Arms, nations);
        let amount = available / 10;
        if amount > 2 {
            set_trade_potential(nation, ResourceKind::Arms, amount, nations);
        } else if available > 6 {
            set_trade_potential(nation, ResourceKind::Arms, 2, nations);
        }
    }
}

pub(super) fn offer_all_stock(
    nation: MajorNationId,
    resource: ResourceKind,
    nations: &mut Nations,
) {
    let stock = city_stock(nation, resource, nations);
    set_trade_potential(nation, resource, stock, nations);
}

pub(super) fn cotton_or_wool_roll(rng: &mut RngState) -> TradeCommodity {
    if rng.next_crt_rand() < 0x3ffe {
        TradeCommodity::Cotton
    } else {
        TradeCommodity::Wool
    }
}

pub(super) fn set_preferred(
    nation: MajorNationId,
    resources: [Option<TradeCommodity>; 4],
    nations: &mut Nations,
) {
    foreign_trade_mut(nation, nations).preferred_resources = resources;
}

fn compare_commodity_rank(a: &(TradeCommodity, i16), b: &(TradeCommodity, i16)) -> i16 {
    if a.1 <= b.1 { 1 } else { -1 }
}

fn compare_commodity_price(a: &(TradeCommodity, i16), b: &(TradeCommodity, i16)) -> i16 {
    if a.1 <= b.1 { -1 } else { 1 }
}

fn compare_resource_price(a: &(ResourceKind, i16), b: &(ResourceKind, i16)) -> i16 {
    if a.1 <= b.1 { -1 } else { 1 }
}
