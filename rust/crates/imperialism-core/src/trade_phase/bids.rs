use super::*;
use crate::market::all_trade_commodities;
use crate::*;
use bevy_ecs::prelude::Query;

impl MinorTradeState {
    fn offer_resources(
        &mut self,
        market: &TradeMarketState,
        random_offer: TradeCommodity,
        companies: &ResourceTable<MajorNationTable<i16>>,
    ) {
        for commodity in RAW_COMMODITIES.into_iter().chain([TradeCommodity::Food]) {
            let resource = commodity.resource();
            let price = market.rows[commodity].price;
            if price > i32::from(self.thresholds.general_offer_price)
                || (commodity == random_offer
                    && price > i32::from(self.thresholds.random_offer_price))
            {
                self.offers[resource] = self.current_supply[resource];
            }
        }

        // A below-threshold mineral is offered only from foreign holdings,
        // even if the general price rule already offered the entire supply.
        for (commodity, threshold) in [
            (TradeCommodity::Coal, self.thresholds.coal_offer_price),
            (TradeCommodity::Iron, self.thresholds.iron_offer_price),
            (TradeCommodity::Oil, self.thresholds.oil_offer_price),
        ] {
            let resource = commodity.resource();
            if market.rows[commodity].price > i32::from(threshold) {
                self.offers[resource] = self.current_supply[resource];
            } else {
                let foreign = companies[resource].iter().sum();
                if foreign != 0 {
                    self.offers[resource] = foreign;
                }
            }
        }
        for resource in [
            ResourceKind::Cotton,
            ResourceKind::Wool,
            ResourceKind::Timber,
        ] {
            if self.offers[resource] == 0 {
                self.offers[resource] = companies[resource].iter().sum();
            }
        }
    }
}

pub(super) fn set_minors_trade_bids(
    phase: &TradePhase,
    turn: &TurnState,
    rng: &mut RngState,
    market: &mut TradeMarketState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    minor_trade: &mut Query<&mut MinorTradeState>,
) {
    // Bids consume RNG in nation order even if the save stored minors in another order.
    for minor in MinorNationId::all() {
        if !nations.contains(minor) {
            continue;
        }
        if !matches!(*nations.read(minor, statuses), CountryStatus::ColonyOf(_)) {
            let random_offer = match rng.next_crt_rand() % 100 {
                0..=24 => TradeCommodity::Cotton,
                25..=49 => TradeCommodity::Wool,
                50..=74 => TradeCommodity::Timber,
                _ => TradeCommodity::Food,
            };
            nations.write(minor, minor_trade).offer_resources(
                market,
                random_offer,
                &phase.company_yield[minor],
            );
        }

        // The previous primary request survives the reset only to prevent
        // drawing that same commodity twice in a row.
        let trade = nations.write(minor, minor_trade).into_inner();
        let primary = loop {
            let rolled = match rng.next_crt_rand() % 100 {
                0..=29 => TradeCommodity::Clothing,
                30..=59 => TradeCommodity::Furniture,
                60..=89 => TradeCommodity::Hardware,
                _ => TradeCommodity::Arms,
            };
            if Some(rolled) != trade.primary_manufactured_request {
                break rolled;
            }
        };
        trade.primary_manufactured_request = (market.rows[primary].price
            <= i32::from(trade.thresholds.primary_manufactured_price))
        .then_some(primary);
        trade.secondary_manufactured_request =
            MANUFACTURED_COMMODITIES.into_iter().find(|&commodity| {
                market.rows[commodity].price
                    < i32::from(trade.thresholds.secondary_manufactured_price)
                    && Some(commodity) != trade.primary_manufactured_request
            });
        for commodity in [
            trade.primary_manufactured_request,
            trade.secondary_manufactured_request,
        ]
        .into_iter()
        .flatten()
        {
            trade.offers[commodity.resource()] = -1;
        }
    }
    tally_minors_trade_bids(turn, market, nations, &minor_trade.as_readonly());
}

pub(super) fn tally_minors_trade_bids(
    turn: &TurnState,
    market: &mut TradeMarketState,
    nations: &NationEntities,
    minor_trade: &Query<&MinorTradeState>,
) {
    let base = minor_offer_base(turn.economic_turn);
    for commodity in RAW_COMMODITIES {
        for minor in MinorNationId::all() {
            if !nations.contains(minor) {
                continue;
            }
            let metric = nations.read(minor, minor_trade).offers[commodity.resource()];
            market.rows[commodity].current_offer_by_nation[minor.nation()] = metric;
            if metric <= 0 {
                continue;
            }
            let stock = nations.read(minor, minor_trade).current_supply[commodity.resource()];
            let value = if stock < metric { stock } else { metric };
            let row = &mut market.rows[commodity];
            row.offer_count += 1;
            row.amount_offered += i32::from(value);
            let factor = if row.price
                < i32::from(
                    nations
                        .read(minor, minor_trade)
                        .thresholds
                        .random_offer_price,
                ) {
                0.0
            } else {
                offer_factor(base, value)
            };
            row.adjusted_offer_count += factor;
        }
    }

    for minor in MinorNationId::all() {
        if !nations.contains(minor) {
            continue;
        }
        let metric = nations.read(minor, minor_trade).offers[ResourceKind::Food];
        market.rows[TradeCommodity::Food].current_offer_by_nation[minor.nation()] = metric;
        if metric <= 0 {
            continue;
        }
        let row = &mut market.rows[TradeCommodity::Food];
        row.offer_count += 1;
        row.amount_offered += i32::from(metric);
        row.adjusted_offer_count += offer_factor(base, metric);
    }

    for commodity in MANUFACTURED_COMMODITIES {
        for minor in MinorNationId::all() {
            if !nations.contains(minor) {
                continue;
            }
            let metric = nations.read(minor, minor_trade).offers[commodity.resource()];
            market.rows[commodity].current_offer_by_nation[minor.nation()] = metric;
            if metric < 0 {
                market.rows[commodity].request_count += 1;
            }
        }
    }
}

pub(super) fn tally_major_trade_bids(
    turn: &TurnState,
    rng: &mut RngState,
    market: &mut TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_trade: &Query<&ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    stockpiles: &mut Query<&mut Stockpile>,
    pending: &mut PendingWorkState,
) {
    let base = major_offer_base(turn.economic_turn);
    for nation in MajorNationId::all() {
        if nation_is_eligible_for_optional_phase(nation.nation(), nations, statuses) {
            assign_fallback_trade_offers(
                nation,
                rng,
                diplomacy,
                nations,
                statuses,
                eligible,
                foreign_trade,
                capacities,
                ledgers,
                autos,
                stockpiles,
                pending,
            );
        }
    }

    for commodity in all_trade_commodities() {
        for nation in MajorNationId::all() {
            if !nation_is_eligible_for_optional_phase(nation.nation(), nations, statuses) {
                continue;
            }
            let metric = nations.read(nation, ledgers).item_potentials[commodity.resource()];
            market.rows[commodity].current_offer_by_nation[nation.nation()] = metric;
            let row = &mut market.rows[commodity];
            if metric < 0 {
                row.request_count += 1;
            } else if metric > 0 {
                row.offer_count += 1;
                row.amount_offered += i32::from(metric);
                row.adjusted_offer_count += offer_factor(base, metric).min(2.0);
            }
        }
    }
}

pub(super) fn assign_fallback_trade_offers(
    nation: MajorNationId,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_trade: &Query<&ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    stockpiles: &mut Query<&mut Stockpile>,
    pending: &mut PendingWorkState,
) {
    if !is_human(nation, nations, eligible) {
        arrange_materials_offers(
            nation,
            rng,
            diplomacy,
            nations,
            statuses,
            eligible,
            foreign_trade,
            capacities,
            ledgers,
            autos,
            stockpiles,
            pending,
        );
        return;
    }

    let buying_processed = PROCESSED_NEED
        .into_iter()
        .any(|resource| nations.read(nation, ledgers).item_potentials[resource] < 0);

    if buying_processed {
        let ranked =
            build_independent_major_relationship_list(nation, rng, diplomacy, nations, statuses);
        let mut selected = None;
        for resource in PROCESSED_NEED {
            if nations.read(nation, ledgers).item_potentials[resource] >= 0 {
                continue;
            }
            if selected.is_none() {
                for &candidate in ranked.iter().rev() {
                    if !is_human(candidate, nations, eligible) {
                        selected = Some(candidate);
                        break;
                    }
                }
            }
            if let Some(selected) = selected {
                set_trade_offers_for(
                    selected, resource, nation, rng, diplomacy, nations, eligible, capacities,
                    ledgers, autos, stockpiles, pending,
                );
            }
        }
    }

    if nations.read(nation, ledgers).item_potentials[ResourceKind::Horses] == -1
        && let Some(supplier) = horse_supplier(nation, rng, diplomacy, nations, statuses, eligible)
    {
        set_trade_offers_for(
            supplier,
            ResourceKind::Horses,
            nation,
            rng,
            diplomacy,
            nations,
            eligible,
            capacities,
            ledgers,
            autos,
            stockpiles,
            pending,
        );
    }
}

pub(super) fn arrange_materials_offers(
    nation: MajorNationId,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_trade: &Query<&ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    stockpiles: &mut Query<&mut Stockpile>,
    pending: &mut PendingWorkState,
) {
    if let Some(bid) = nations.read(nation, foreign_trade).interior_bid
        && let Some(&selected) =
            build_independent_major_relationship_list(nation, rng, diplomacy, nations, statuses)
                .last()
    {
        set_trade_offers_for(
            selected,
            bid.commodity.resource(),
            nation,
            rng,
            diplomacy,
            nations,
            eligible,
            capacities,
            ledgers,
            autos,
            stockpiles,
            pending,
        );
    }

    if nations.read(nation, foreign_trade).purchase_priority[TradeCommodity::Horses] > 0
        && let Some(supplier) = horse_supplier(nation, rng, diplomacy, nations, statuses, eligible)
    {
        set_trade_offers_for(
            supplier,
            ResourceKind::Horses,
            nation,
            rng,
            diplomacy,
            nations,
            eligible,
            capacities,
            ledgers,
            autos,
            stockpiles,
            pending,
        );
    }
}

pub(super) fn set_trade_offers_for(
    seller: MajorNationId,
    resource: ResourceKind,
    requester: MajorNationId,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    stockpiles: &mut Query<&mut Stockpile>,
    pending: &mut PendingWorkState,
) {
    if is_human(seller, nations, eligible) {
        add_shortage_event(seller, requester, resource, pending);
        return;
    }

    if is_human(requester, nations, eligible) {
        if resource != ResourceKind::Horses {
            let standing = diplomacy.standings[seller.nation()][requester.nation()];
            let scaled = f64::from(standing) * RELATION_SCALE;
            let roll = f64::from(rng.next_crt_rand());
            if roll > scaled * RELATION_RAND_SCALE {
                raise_need_planning_metrics(
                    seller, resource, nations, capacities, ledgers, autos, stockpiles,
                );
            }
            return;
        }
    } else if resource != ResourceKind::Horses {
        let stock = city_stock(seller, resource, nations, &stockpiles.as_readonly());
        let mut cap = 10_i16.min(stock);
        cap = cap.min(trade_offer_cap(seller, nations, capacities));
        if nations.read(seller, ledgers).item_potentials[resource] == -1 {
            return;
        }
        set_trade_potential(seller, resource, cap, nations, capacities, ledgers);
        return;
    }

    let horses = city_stock(
        seller,
        ResourceKind::Horses,
        nations,
        &stockpiles.as_readonly(),
    );
    if horses != 0 && nations.read(seller, ledgers).item_potentials[ResourceKind::Horses] != -1 {
        let mut amount = i16::from(horses != 1) + 1;
        amount = amount.min(trade_offer_cap(seller, nations, capacities));
        set_trade_potential(
            seller,
            ResourceKind::Horses,
            amount,
            nations,
            capacities,
            ledgers,
        );
    }
}

pub(super) fn raise_need_planning_metrics(
    nation: MajorNationId,
    resource: ResourceKind,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    stockpiles: &mut Query<&mut Stockpile>,
) {
    if let Some(processed) = ProcessedTradeCommodity::from_resource(resource)
        && let Some(mut auto) = nations.get_mut(nation, autos)
    {
        auto.trade.temporary_processed_stock[processed] += 4;
    }
    nations
        .city_mut(nation, stockpiles)
        .wrapping_add(resource, 4);
    let potential = nations.read(nation, ledgers).item_potentials[resource];
    set_trade_potential(
        nation,
        resource,
        potential + 4,
        nations,
        capacities,
        ledgers,
    );
}

pub(super) fn add_shortage_event(
    subject: MajorNationId,
    affected: MajorNationId,
    resource: ResourceKind,
    pending: &mut PendingWorkState,
) {
    for event in &mut pending.newspaper_events {
        if let PendingNewspaperEvent::Shortage {
            subject: existing_subject,
            affected_nations,
            resource: existing_resource,
        } = event
            && *existing_subject == subject
            && *existing_resource == resource
        {
            affected_nations[affected.nation()] = true;
            return;
        }
    }
    let mut affected_nations = NationTable::default();
    affected_nations[affected.nation()] = true;
    pending
        .newspaper_events
        .push(PendingNewspaperEvent::Shortage {
            subject,
            affected_nations,
            resource,
        });
}

pub(super) fn build_independent_major_relationship_list(
    source: MajorNationId,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> Vec<MajorNationId> {
    let mut list = Vec::new();
    for candidate in MajorNationId::all() {
        if !nation_present(candidate.nation(), nations) || candidate == source {
            continue;
        }
        if *nations.read(candidate, statuses) != CountryStatus::Independent {
            continue;
        }
        let standing = diplomacy.standings[source.nation()][candidate.nation()];

        insert_sorted(&mut list, (candidate, standing), |a, b| {
            compare_relationship(a.1, b.1, rng)
        });
    }
    list.into_iter().map(|(nation, _)| nation).collect()
}
