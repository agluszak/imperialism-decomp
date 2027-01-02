use super::*;
use std::cmp::Reverse;

const PLANNING_QUARTER: MajorNationTable<u32> = MajorNationTable::from_array([0, 3, 1, 2, 1, 2, 0]);

const MANUFACTURED: [ResourceKind; 4] = [
    ResourceKind::Clothing,
    ResourceKind::Furniture,
    ResourceKind::Hardware,
    ResourceKind::Arms,
];

const RAW_TRADE: [TradeCommodity; 7] = [
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Oil,
];

#[derive(QueryData)]
#[query_data(mutable)]
pub(super) struct ForeignMinister {
    id: &'static NationId,
    ministers: &'static Ministers,
    ledger: &'static TradeLedger,
    capacity: &'static NationCapacities,
    grants: &'static mut DevelopmentGrants,
    account: DiplomacyAccount,
}

/// Each minister can change the next one's favorite trade partner. Building
/// a relationship list draws on ties, so keep each power's choices together.
pub(super) fn plan_diplomacy(
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    market: Res<TradeMarket>,
    forces: Res<MilitaryBalance>,
    mut rng: ResMut<SimulationRng>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut countries: Query<TreatyParty>,
    mut ministers: Query<ForeignMinister, With<AutoGreatPowerState>>,
) {
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    for mut minister in ministers
        .iter_mut()
        .sort_unstable_by_key::<&NationId, _>(|&&id| Reverse(id))
    {
        let source = *minister.id;
        let nation = MajorNationId::new(source.get());
        minister.find_markets(&turn, &market, &mut treaties, &mut rng);

        for minor in MinorNationId::all().map(MinorNationId::nation) {
            if treaties.state.mission_levels[source][minor] != DiplomaticMissionLevel::Embassy {
                continue;
            }
            let policy = if treaties.would_join(minor, source) {
                if has_alliance_guard(minor, source, treaties.state) {
                    continue;
                }
                DiplomacyPolicy::JoinEmpire
            } else if treaties.state.relationships[source][minor] == DiplomaticRelationship::Peace {
                DiplomacyPolicy::NonAggressionPact
            } else {
                continue;
            };
            let _ = minister
                .account
                .post_policy(nation, minor, policy, treaties.state);
        }

        if !treaties.has_rivals(nation)
            && let Some(rival) = MajorNationId::all().find(|&peer| {
                peer != nation
                    && treaties.eligible(peer.nation())
                    && forces.deserves_to_be_enemy(nation, peer, &turn, treaties.state)
            })
        {
            treaties.set_enemy(nation, rival.nation(), &map, &ocean);
        }

        if turn.planning_quarter() == PLANNING_QUARTER[nation] {
            if forces.seeks_alliance(nation, treaties.state)
                && let Some(ally) = treaties
                    .ranked(source, true, &mut rng)
                    .into_iter()
                    .rev()
                    .find(|&candidate| {
                        treaties.state.relationships[source][candidate]
                            != DiplomaticRelationship::Alliance
                            && !has_alliance_guard(candidate, source, treaties.state)
                    })
            {
                let _ = minister.account.post_policy(
                    nation,
                    ally,
                    DiplomacyPolicy::Alliance,
                    treaties.state,
                );
            }

            // Both retail region lists are one-based and stop before the last entry.
            let captured = |owner: NationId, former| {
                let regions = &treaties[owner].holdings.0;
                regions
                    .iter()
                    .take(regions.len().saturating_sub(1))
                    .filter(|&&id| map.provinces[id].former_owner == Some(former))
                    .count() as i32
            };
            for peer in MajorNationId::all() {
                let target = peer.nation();
                if peer == nation
                    || !treaties.eligible(target)
                    || !war_stamp_stale(source, target, &turn, treaties.state)
                {
                    continue;
                }
                if forces.seeks_peace(nation, peer, treaties.state)
                    || (turn.year_quarters() < 70
                        && !forces.deserves_to_be_enemy(nation, peer, &turn, treaties.state)
                        && captured(target, source) == 0
                        && captured(source, target) >= (turn.year_quarters() + 10) / 10)
                {
                    let _ = minister.account.post_policy(
                        nation,
                        target,
                        DiplomacyPolicy::PeaceTreaty,
                        treaties.state,
                    );
                }
            }
        }

        minister.fund_development(&mut treaties, &mut rng);
    }
}

impl ForeignMinisterItem<'_, '_> {
    fn find_markets(
        &mut self,
        turn: &TurnState,
        market: &TradeMarket,
        treaties: &mut Treaties,
        rng: &mut SimulationRng,
    ) {
        let source = *self.id;
        let nation = MajorNationId::new(source.get());
        if turn.economic_turn == 2
            && self.ministers.foreign_minister_personality == ForeignMinisterPersonality::Bill
        {
            let mut selected = 0;
            for target in MinorNationId::all().map(MinorNationId::nation) {
                if treaties.state.mission_levels[source][target] != DiplomaticMissionLevel::None {
                    treaties[source].trade.0[target] = TradePolicyScore::new(90);
                    selected += 1;
                    if selected == 2 {
                        break;
                    }
                }
            }
        }

        if turn.planning_quarter() == 0
            && MANUFACTURED.into_iter().any(|resource| {
                let potential = self.ledger.item_potentials[resource];
                potential > 0 && self.ledger.purchased_items_by_resource[resource] + potential > 0
            })
        {
            for target in treaties.ranked(source, false, rng).into_iter().rev() {
                if treaties.state.standings[source][target] > 49
                    && treaties[source].trade.0[target] != TradePolicyScore::BOYCOTT
                    && treaties.favorite_trade_partner(MinorNationId::new(target.get()), turn)
                        != Some(nation)
                {
                    let rate = &mut treaties[source].trade.0[target];
                    *rate = rate.decrement_step(self.account.treasury.0);
                    break;
                }
            }
        }

        // A shortage gets its own ranking even after an unsold-goods search.
        if self.capacity.available_merchant > 0
            && let Some(commodity) = RAW_TRADE
                .into_iter()
                .find(|&item| self.ledger.unfilled_trade_turns_by_resource[item.resource()] > 2)
            && let Some(target) =
                treaties
                    .ranked(source, false, rng)
                    .into_iter()
                    .rev()
                    .find(|&minor| {
                        market.rows[commodity].current_offer_by_nation[minor] != 0
                            && treaties[source].trade.0[minor] != TradePolicyScore::BOYCOTT
                    })
        {
            if treaties.state.mission_levels[source][target] == DiplomaticMissionLevel::None {
                let _ = self.account.post_policy(
                    nation,
                    target,
                    DiplomacyPolicy::BuildConsulate,
                    treaties.state,
                );
            } else {
                let rate = &mut treaties[source].trade.0[target];
                *rate = rate.decrement_step(self.account.treasury.0);
            }
        }

        for minor in MinorNationId::all().map(MinorNationId::nation) {
            let rate = treaties[source].trade.0[minor].get();
            if (96..300).contains(&rate)
                && treaties.state.mission_levels[source][minor] != DiplomaticMissionLevel::None
                && treaties.independent(minor)
            {
                treaties[source].trade.0[minor] = TradePolicyScore::new(95);
            } else if self.account.treasury.0 < 0 && rate < 75 {
                treaties[source].trade.0[minor] = TradePolicyScore::new(75);
            }
        }
    }

    fn fund_development(&mut self, treaties: &mut Treaties, rng: &mut SimulationRng) {
        use DiplomaticMissionLevel::{Embassy, TradeConsulate};
        let source = *self.id;
        let mut budget = ((self.account.treasury.0 - 10_000) as f32 * 0.5) as i32;
        if budget <= 1_000 {
            return;
        }

        // One ranking serves all three priorities. An upgrade is effective
        // immediately, but the embassy pass has already finished.
        let ranked = treaties.ranked(source, false, rng);
        for level in [Embassy, TradeConsulate, DiplomaticMissionLevel::None] {
            for &minor in ranked.iter().rev() {
                if budget <= 1_000 {
                    return;
                }
                if treaties.state.mission_levels[source][minor] != level
                    || (level != TradeConsulate && treaties.state.standings[source][minor] >= 255)
                {
                    continue;
                }
                if level == DiplomaticMissionLevel::None {
                    let _ = self.account.post_policy(
                        MajorNationId::new(source.get()),
                        minor,
                        DiplomacyPolicy::BuildConsulate,
                        treaties.state,
                    );
                    return;
                }
                let amount = select_grant_amount(budget);
                budget -= amount;
                self.account.set_grant(
                    minor,
                    Some(DiplomacyGrant {
                        amount,
                        recurring: false,
                    }),
                );
                // The minister tracks cumulative investment as a signed short.
                let total = &mut self.grants.0[minor];
                *total = total.wrapping_add(amount as i16);
                if level == TradeConsulate && *total >= 5_000 {
                    set_mission_level(source, minor, Embassy, treaties.state);
                    add_treaty_event(
                        InterNationNewsKind::EmbassyEstablished,
                        source,
                        minor,
                        treaties.pending,
                    );
                }
            }
        }
    }
}

fn select_grant_amount(budget: i32) -> i32 {
    if budget < 3_000 {
        1_000
    } else if budget < 5_000 {
        3_000
    } else if budget < 10_000 {
        5_000
    } else {
        10_000
    }
}

/// Boycotts affect only colonies. Ministers rank independent trading partners,
/// so no other minister observes these orders during planning.
pub(super) fn order_colony_boycotts(
    diplomacy: Res<DiplomacyState>,
    targets: Query<(&NationId, &CountryStatus), With<ColonyBoycotts>>,
    mut powers: Query<(&NationId, &mut ColonyBoycotts), With<AutoGreatPowerState>>,
    mut minors: Query<(&CountryStatus, &mut TradePolicies), With<MinorTradeState>>,
) {
    let mut colonies = MajorNationTable::<Vec<_>>::default();
    for (&status, trade) in &mut minors {
        if let CountryStatus::ColonyOf(owner) = status
            && let Some(major) = MajorNationId::from_nation(owner)
        {
            colonies[major].push(trade);
        }
    }

    for (&source, mut flags) in &mut powers {
        let subjects = &mut colonies[MajorNationId::new(source.get())];
        for (&target, status) in &targets {
            if source == target || !crate::military_phase::eligible_great_power(status) {
                continue;
            }
            let boycott = !subjects.is_empty() && diplomacy.standings[source][target] < 150;
            flags.0[target] = u8::from(boycott);
            for trade in &mut *subjects {
                trade.0[target] = if boycott {
                    TradePolicyScore::BOYCOTT
                } else {
                    TradePolicyScore::NEUTRAL
                };
            }
        }
    }
}
