use super::*;
use crate::market::all_trade_commodities;
use crate::*;
use bevy_ecs::prelude::Query;

pub(crate) fn set_ai_trade_bids(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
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
    prepare_personality_trade_bids(
        nation,
        turn,
        rng,
        market,
        technology,
        nations,
        treasuries,
        ministers,
        foreign_trade,
        capacities,
        ledgers,
        pending_ships,
        stockpiles,
    );
    let personality = nations.read(nation, ministers).foreign_minister_personality;
    if personality != ForeignMinisterPersonality::Base {
        let preferred = nations.read(nation, foreign_trade).preferred_resources;
        for resource in preferred.into_iter().flatten() {
            set_trade_potential(
                nation,
                resource.resource(),
                -1,
                nations,
                capacities,
                ledgers,
            );
        }
    }
    match personality {
        ForeignMinisterPersonality::Ted => ted_set_trade_bids(
            nation, market, diplomacy, nations, treasuries, capacities, ledgers, stockpiles,
        ),
        ForeignMinisterPersonality::Bill => bill_set_trade_bids(
            nation, market, diplomacy, nations, treasuries, capacities, ledgers, stockpiles,
        ),
        ForeignMinisterPersonality::Diplomat => diplomat_set_trade_bids(
            nation, market, diplomacy, nations, treasuries, capacities, ledgers, stockpiles,
        ),
        ForeignMinisterPersonality::Textile => textile_set_trade_bids(
            nation, market, diplomacy, nations, treasuries, capacities, ledgers, stockpiles,
        ),
        ForeignMinisterPersonality::Trader => trader_set_trade_bids(
            nation, market, diplomacy, nations, treasuries, capacities, ledgers, stockpiles,
        ),
        ForeignMinisterPersonality::Arms => arms_set_trade_bids(
            nation, market, diplomacy, nations, treasuries, capacities, ledgers, stockpiles,
        ),
        ForeignMinisterPersonality::Base => {}
    }
}

pub(super) fn prepare_personality_trade_bids(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    ministers: &Query<&Ministers>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    pending_ships: &mut Query<&mut PendingShip>,
    stockpiles: &Query<&Stockpile>,
) {
    let treasury = nations.read(nation, treasuries).0;
    {
        let mut trade = nations.write(nation, foreign_trade);
        trade.trade_partner_enabled = TradePartnerCommodityTable::from_array([true; 7]);
        trade.capability_flag_16 = 0;
        if treasury < 0 {
            trade.capability_flag_14 = 1;
        }
    }
    let needs_refresh = {
        let trade = nations.read(nation, foreign_trade);
        trade.phase_counter >= trade.refresh_interval
            || we_need_money(nation, nations, capacities, stockpiles)
    };
    if needs_refresh {
        if nations.read(nation, pending_ships).0.is_none() {
            nations.write(nation, pending_ships).0 =
                Some(nations.read(nation, foreign_trade).requested_ship);
        }
        nations.write(nation, foreign_trade).phase_counter = 0;
    }
    set_buy_priorities(
        nation,
        turn,
        rng,
        market,
        technology,
        nations,
        ministers,
        foreign_trade,
        stockpiles,
    );
    if let Some(bid) = nations.read(nation, foreign_trade).interior_bid {
        set_trade_potential(
            nation,
            bid.commodity.resource(),
            -1,
            nations,
            capacities,
            ledgers,
        );
        nations.write(nation, foreign_trade).purchase_priority[bid.commodity] = bid.amount;
    }
}

pub(super) fn we_need_money(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    stockpiles: &Query<&Stockpile>,
) -> bool {
    let cap = trade_offer_cap(nation, nations, capacities);
    [
        ResourceKind::Clothing,
        ResourceKind::Furniture,
        ResourceKind::Hardware,
    ]
    .into_iter()
    .any(|resource| city_stock(nation, resource, nations, stockpiles) >= cap)
}

pub(super) fn set_buy_priorities(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &NationEntities,
    ministers: &Query<&Ministers>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    stockpiles: &Query<&Stockpile>,
) {
    match nations.read(nation, ministers).foreign_minister_personality {
        ForeignMinisterPersonality::Ted => {
            ted_set_buy_priorities(nation, rng, technology, nations, foreign_trade, stockpiles)
        }
        ForeignMinisterPersonality::Bill => {
            bill_set_buy_priorities(nation, technology, nations, foreign_trade, stockpiles)
        }
        ForeignMinisterPersonality::Diplomat => diplomat_set_buy_priorities(
            nation,
            turn,
            rng,
            market,
            technology,
            nations,
            foreign_trade,
            stockpiles,
        ),
        ForeignMinisterPersonality::Textile => {
            textile_set_buy_priorities(nation, technology, nations, foreign_trade, stockpiles)
        }
        ForeignMinisterPersonality::Trader => {
            trader_set_buy_priorities(nation, market, technology, nations, foreign_trade)
        }
        ForeignMinisterPersonality::Arms => {
            arms_set_buy_priorities(nation, rng, technology, nations, foreign_trade)
        }
        ForeignMinisterPersonality::Base => {}
    }
    base_set_buy_priorities(nation, nations, foreign_trade);
}

pub(super) fn base_set_buy_priorities(
    nation: MajorNationId,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
) {
    let mut priorities = Vec::new();
    for commodity in all_trade_commodities() {
        let priority = nations.read(nation, foreign_trade).purchase_priority[commodity];
        if priority != 0 {
            insert_sorted(
                &mut priorities,
                (commodity, priority + 1),
                compare_commodity_rank,
            );
        }
    }
    let preferred = nations.read(nation, foreign_trade).preferred_resources;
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
        nations.write(nation, foreign_trade).preferred_resources[index] = commodity;
    }
}

pub(crate) fn do_usual_subsidy_rule(
    nation: MajorNationId,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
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
                subsidy_from_stock(city_stock(nation, resource, nations, stockpiles)),
                nations,
                capacities,
                ledgers,
            );
        }
    }
}

pub(super) fn ted_set_buy_priorities(
    nation: MajorNationId,
    rng: &mut RngState,
    technology: &TechnologyState,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    stockpiles: &Query<&Stockpile>,
) {
    let stock = |resource| city_stock(nation, resource, nations, stockpiles);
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
                foreign_trade,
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
                foreign_trade,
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
    set_preferred(nation, preferred, nations, foreign_trade);
}

pub(super) fn ted_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    let cap = trade_offer_cap(nation, nations, capacities);
    let hardware = city_stock(nation, ResourceKind::Hardware, nations, stockpiles);
    if nations.read(nation, treasuries).0 >= 0 && cap > hardware && hardware < 10 {
        offer_all_stock(
            nation,
            ResourceKind::Clothing,
            nations,
            capacities,
            ledgers,
            stockpiles,
        );
        offer_all_stock(
            nation,
            ResourceKind::Furniture,
            nations,
            capacities,
            ledgers,
            stockpiles,
        );
    } else {
        let amount = cap.min(hardware);
        set_trade_potential(
            nation,
            ResourceKind::Hardware,
            amount,
            nations,
            capacities,
            ledgers,
        );
        if cap > amount * 2 {
            offer_all_stock(
                nation,
                ResourceKind::Clothing,
                nations,
                capacities,
                ledgers,
                stockpiles,
            );
            offer_all_stock(
                nation,
                ResourceKind::Furniture,
                nations,
                capacities,
                ledgers,
                stockpiles,
            );
        }
    }
    ted_style_arms_bid(
        nation, 1500, market, diplomacy, nations, capacities, ledgers, stockpiles,
    );
}

pub(super) fn bill_set_buy_priorities(
    nation: MajorNationId,
    technology: &TechnologyState,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    stockpiles: &Query<&Stockpile>,
) {
    let stock = |resource| city_stock(nation, resource, nations, stockpiles);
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
                foreign_trade,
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
                foreign_trade,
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
            foreign_trade,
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
            foreign_trade,
        );
    }
}

pub(super) fn bill_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    sell_processed_round_robin(
        nation, true, market, nations, treasuries, capacities, ledgers, stockpiles,
    );
    ted_style_arms_bid(
        nation, 1500, market, diplomacy, nations, capacities, ledgers, stockpiles,
    );
}

pub(super) fn diplomat_set_buy_priorities(
    nation: MajorNationId,
    turn: &TurnState,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    stockpiles: &Query<&Stockpile>,
) {
    let iron = city_stock(nation, ResourceKind::Iron, nations, stockpiles);
    let coal = city_stock(nation, ResourceKind::Coal, nations, stockpiles);
    let oil = city_stock(nation, ResourceKind::Oil, nations, stockpiles);
    let cotton = city_stock(nation, ResourceKind::Cotton, nations, stockpiles);
    let wool = city_stock(nation, ResourceKind::Wool, nations, stockpiles);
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
                foreign_trade,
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
                foreign_trade,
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
            foreign_trade,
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
            foreign_trade,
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
            foreign_trade,
        );
    }
}

pub(super) fn diplomat_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    sell_processed_round_robin(
        nation, true, market, nations, treasuries, capacities, ledgers, stockpiles,
    );
    offer_surplus_arms(
        nation, market, diplomacy, nations, capacities, ledgers, stockpiles,
    );
}

pub(super) fn textile_set_buy_priorities(
    nation: MajorNationId,
    technology: &TechnologyState,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    stockpiles: &Query<&Stockpile>,
) {
    let mut prices = Vec::new();
    for resource in [ResourceKind::Coal, ResourceKind::Iron, ResourceKind::Timber] {
        insert_sorted(
            &mut prices,
            (
                TradeCommodity::from_resource(resource).expect("textile input is tradable"),
                city_stock(nation, resource, nations, stockpiles),
            ),
            compare_commodity_price,
        );
    }
    if has_oil(nation, technology) {
        insert_sorted(
            &mut prices,
            (
                TradeCommodity::Oil,
                city_stock(nation, ResourceKind::Oil, nations, stockpiles),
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
        foreign_trade,
    );
}

pub(super) fn textile_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    let cap = trade_offer_cap(nation, nations, capacities);
    let clothing = city_stock(nation, ResourceKind::Clothing, nations, stockpiles);
    if nations.read(nation, treasuries).0 < 0
        || clothing >= cap
        || (clothing > 4 && market.rows[TradeCommodity::Clothing].price > 1000)
    {
        set_trade_potential(
            nation,
            ResourceKind::Clothing,
            clothing.min(cap),
            nations,
            capacities,
            ledgers,
        );
    }
    if nations.read(nation, treasuries).0 < 0
        || nations.read(nation, ledgers).item_potentials[ResourceKind::Clothing] == 0
    {
        let budget = cap / 2;
        let (first, second) = if market.rows[TradeCommodity::Hardware].price
            > market.rows[TradeCommodity::Furniture].price
        {
            (ResourceKind::Hardware, ResourceKind::Furniture)
        } else {
            (ResourceKind::Furniture, ResourceKind::Hardware)
        };
        let first_stock = city_stock(nation, first, nations, stockpiles);
        let first_amount = first_stock.min(budget);
        set_trade_potential(nation, first, first_amount, nations, capacities, ledgers);
        let remaining = budget - first_amount;
        let second_stock = city_stock(nation, second, nations, stockpiles);
        set_trade_potential(
            nation,
            second,
            second_stock.min(remaining),
            nations,
            capacities,
            ledgers,
        );
    }
    ted_style_arms_bid(
        nation, 1500, market, diplomacy, nations, capacities, ledgers, stockpiles,
    );
}

pub(super) fn trader_set_buy_priorities(
    nation: MajorNationId,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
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
    set_preferred(nation, preferred, nations, foreign_trade);
}

pub(super) fn trader_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    let prices = sorted_processed_prices(market);
    let divisor = if nations.read(nation, treasuries).0 < 0 {
        1
    } else {
        4
    };
    let budget = trade_offer_cap(nation, nations, capacities) / divisor;
    let mut allocated = 0_i16;
    for resource in prices.into_iter().rev() {
        if budget <= allocated {
            break;
        }
        let stock = city_stock(nation, resource, nations, stockpiles);
        set_trade_potential(nation, resource, stock, nations, capacities, ledgers);
        allocated += stock;
    }
    offer_surplus_arms(
        nation, market, diplomacy, nations, capacities, ledgers, stockpiles,
    );
}

pub(super) fn arms_set_buy_priorities(
    nation: MajorNationId,
    rng: &mut RngState,
    technology: &TechnologyState,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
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
            foreign_trade,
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
            foreign_trade,
        );
    }
}

pub(super) fn arms_set_trade_bids(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    let prices = sorted_processed_prices(market);
    let budget = trade_offer_cap(nation, nations, capacities) / 2;
    let mut allocated = 0_i16;
    for resource in prices.into_iter().rev() {
        if allocated >= budget {
            break;
        }
        let stock = city_stock(nation, resource, nations, stockpiles);
        let amount = stock.min(budget - allocated);
        set_trade_potential(nation, resource, amount, nations, capacities, ledgers);
        allocated += amount;
    }
    if nations.read(nation, treasuries).0 < 0 && !has_any_war(nation.nation(), diplomacy, nations) {
        let available = city_stock(nation, ResourceKind::Arms, nations, stockpiles);
        let mut amount = available / 10;
        if amount > 10 {
            amount = 10;
        }
        if amount > 2 {
            set_trade_potential(
                nation,
                ResourceKind::Arms,
                amount,
                nations,
                capacities,
                ledgers,
            );
        } else if available > 6 {
            set_trade_potential(nation, ResourceKind::Arms, 2, nations, capacities, ledgers);
        }
    }
}

pub(super) fn offer_surplus_arms(
    nation: MajorNationId,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    if market.rows[TradeCommodity::Arms].price > 1200
        && city_stock(nation, ResourceKind::Arms, nations, stockpiles) > 6
        && !has_any_war(nation.nation(), diplomacy, nations)
    {
        set_trade_potential(nation, ResourceKind::Arms, 2, nations, capacities, ledgers);
    }
}

pub(super) fn sell_processed_round_robin(
    nation: MajorNationId,
    half_capacity: bool,
    market: &TradeMarketState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    let cap = trade_offer_cap(nation, nations, capacities);
    let target = if nations.read(nation, treasuries).0 < 0 || !half_capacity {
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
        if amounts[resource] < city_stock(nation, resource, nations, stockpiles) {
            amounts[resource] += 1;
            set_trade_potential(
                nation,
                resource,
                amounts[resource],
                nations,
                capacities,
                ledgers,
            );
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
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    if market.rows[TradeCommodity::Arms].price > threshold
        && !has_any_war(nation.nation(), diplomacy, nations)
    {
        let available = city_stock(nation, ResourceKind::Arms, nations, stockpiles);
        let amount = available / 10;
        if amount > 2 {
            set_trade_potential(
                nation,
                ResourceKind::Arms,
                amount,
                nations,
                capacities,
                ledgers,
            );
        } else if available > 6 {
            set_trade_potential(nation, ResourceKind::Arms, 2, nations, capacities, ledgers);
        }
    }
}

pub(super) fn offer_all_stock(
    nation: MajorNationId,
    resource: ResourceKind,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &Query<&Stockpile>,
) {
    let stock = city_stock(nation, resource, nations, stockpiles);
    set_trade_potential(nation, resource, stock, nations, capacities, ledgers);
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
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
) {
    nations.write(nation, foreign_trade).preferred_resources = resources;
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
