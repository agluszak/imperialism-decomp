use super::*;
use crate::diplomacy::{apply_diplomacy_policy, favorite_trade_partner};
use crate::diplomacy_phase::relationships::apply_peace_relationship;
use crate::diplomacy_phase::scores::{
    allied_forces, deserves_to_be_enemy, peace_threat, seek_alliance_number, seek_peace_number,
};
use crate::diplomacy_phase::war::set_enemy;
use crate::military::{military_power, naval_force};
use crate::territory::are_nations_border_linked;
use crate::trade::{decrement_trade_policy_score, set_diplomacy_grant, set_trade_policy};

pub(super) fn set_ai_diplomacy_policies(
    nation: MajorNationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    navy: &Navy,
    pending: &mut PendingWorkState,
) {
    if turn.economic_turn == 2 {
        do_second_turn_diplomacy(nation, diplomacy, nations);
    }
    set_empire_policies(
        nation,
        turn,
        map,
        provinces,
        ocean,
        rng,
        market,
        diplomacy,
        nations,
        military_units,
        civilian_units,
        pending,
    );
    do_propose_treaties(
        nation,
        turn,
        map,
        provinces,
        ocean,
        rng,
        technology,
        diplomacy,
        nations,
        military_units,
        civilian_units,
        navy,
        pending,
    );
    goods_match_shipping(nation, diplomacy, nations);
    do_development_grants(
        nation,
        turn,
        map,
        provinces,
        ocean,
        rng,
        diplomacy,
        nations,
        military_units,
        civilian_units,
        pending,
    );
}

fn do_second_turn_diplomacy(
    nation: MajorNationId,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    if nations.majors[&nation].economy.foreign_minister_personality
        != ForeignMinisterPersonality::Bill
    {
        return;
    }

    let mut selected = 0;
    for minor in MinorNationId::all() {
        if selected == 2 {
            break;
        }
        let target = minor.nation();
        if diplomacy.mission_levels[nation.nation()][target] != DiplomaticMissionLevel::None {
            set_trade_policy(nation, target, TradePolicyScore::new(0x5a), nations);
            selected += 1;
        }
    }
}

pub(super) fn set_empire_policies(
    nation: MajorNationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    market: &TradeMarketState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    if turn.planning_quarter() == 0 && !manufactured_offers_exhausted(nation, nations) {
        let ranked = ranked_independents(nation.nation(), false, rng, diplomacy, nations);
        for &minor in ranked.iter().rev() {
            let favorite =
                favorite_trade_partner(MinorNationId::new(minor.get()), turn, diplomacy, nations);
            let standing = diplomacy.standings[nation.nation()][minor];
            let trade = nations.majors[&nation].common.trade_policy_by_nation[minor];
            if favorite != Some(nation) && standing > 0x31 && trade != TradePolicyScore::BOYCOTT {
                decrement_trade_policy_score(nation, minor, nations);
                break;
            }
        }
    }

    if nations.majors[&nation]
        .economy
        .capacities
        .available_merchant
        > 0
    {
        let shortage = RAW_TRADE.into_iter().find(|&commodity| {
            nations.majors[&nation]
                .economy
                .unfilled_trade_turns_by_resource[commodity.resource()]
                > 2
        });
        if let Some(commodity) = shortage {
            let ranked = ranked_independents(nation.nation(), false, rng, diplomacy, nations);
            let selected = ranked.iter().copied().rev().find(|&minor| {
                market.rows[commodity].current_offer_by_nation[minor] != 0
                    && nations.majors[&nation].common.trade_policy_by_nation[minor]
                        != TradePolicyScore::BOYCOTT
            });
            if let Some(minor) = selected {
                if diplomacy.mission_levels[nation.nation()][minor] == DiplomaticMissionLevel::None
                {
                    post_policy(
                        nation,
                        minor,
                        DiplomacyPolicy::BuildConsulate,
                        turn,
                        map,
                        provinces,
                        ocean,
                        rng,
                        diplomacy,
                        nations,
                        military_units,
                        civilian_units,
                        pending,
                    );
                } else {
                    decrement_trade_policy_score(nation, minor, nations);
                }
            }
        }
    }

    for minor in MinorNationId::all().map(MinorNationId::nation) {
        let trade = nations.majors[&nation].common.trade_policy_by_nation[minor];
        if diplomacy.mission_levels[nation.nation()][minor] != DiplomaticMissionLevel::None
            && trade.get() > 0x5f
            && trade.get() < 300
            && is_independent(minor, nations)
        {
            set_one_trade(nation.nation(), minor, TradePolicyScore::new(0x5f), nations);
        }
    }

    if nations.majors[&nation].common.treasury < 0 {
        for minor in MinorNationId::all().map(MinorNationId::nation) {
            if nations.majors[&nation].common.trade_policy_by_nation[minor].get() < 0x4b {
                set_one_trade(nation.nation(), minor, TradePolicyScore::new(0x4b), nations);
            }
        }
    }
}

pub(super) fn do_propose_treaties(
    nation: MajorNationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    navy_state: &Navy,
    pending: &mut PendingWorkState,
) {
    for minor in MinorNationId::all().map(MinorNationId::nation) {
        if diplomacy.mission_levels[nation.nation()][minor] != DiplomaticMissionLevel::Embassy {
            continue;
        }
        if minor_would_accept_join_empire(minor, nation.nation(), diplomacy, nations) {
            if !has_alliance_guard(minor, nation.nation(), diplomacy) {
                post_policy(
                    nation,
                    minor,
                    DiplomacyPolicy::JoinEmpire,
                    turn,
                    map,
                    provinces,
                    ocean,
                    rng,
                    diplomacy,
                    nations,
                    military_units,
                    civilian_units,
                    pending,
                );
            }
        } else if diplomacy.relationships[nation.nation()][minor] == DiplomaticRelationship::Peace {
            post_policy(
                nation,
                minor,
                DiplomacyPolicy::NonAggressionPact,
                turn,
                map,
                provinces,
                ocean,
                rng,
                diplomacy,
                nations,
                military_units,
                civilian_units,
                pending,
            );
        }
    }

    if !has_active_candidates(nation, turn, diplomacy, nations, pending) {
        do_select_enemy(
            nation,
            turn,
            map,
            provinces,
            ocean,
            technology,
            diplomacy,
            nations,
            &military_units.as_readonly(),
            navy_state,
            pending,
        );
    }

    if turn.planning_quarter() != PLANNING_QUARTER[nation] {
        return;
    }

    let army = at_least_one(military_power(
        nation,
        nations,
        &military_units.as_readonly(),
    ));
    let navy = at_least_one(naval_force(
        nation,
        technology,
        nations,
        &military_units.as_readonly(),
        navy_state,
    ));
    let (allied_army, allied_navy) = allied_forces(
        nation,
        technology,
        diplomacy,
        nations,
        &military_units.as_readonly(),
        navy_state,
    );
    let mut stronger = false;
    for target in majors() {
        if target == nation || !event_eligible(target.nation(), nations) {
            continue;
        }
        let ratio =
            if are_nations_border_linked(nation.nation(), target.nation(), provinces, nations) {
                military_power(target, nations, &military_units.as_readonly())
                    / (army + allied_army * 0.25)
            } else {
                naval_force(
                    target,
                    technology,
                    nations,
                    &military_units.as_readonly(),
                    navy_state,
                ) / (navy + allied_navy * 0.25)
            };
        if seek_alliance_number(nation, nations) < ratio {
            stronger = true;
        }
    }
    if stronger {
        let ranked = ranked_independents(nation.nation(), true, rng, diplomacy, nations);
        if let Some(selected) = ranked.iter().copied().rev().find(|&candidate| {
            diplomacy.relationships[nation.nation()][candidate] != DiplomaticRelationship::Alliance
                && !has_alliance_guard(candidate, nation.nation(), diplomacy)
        }) {
            post_policy(
                nation,
                selected,
                DiplomacyPolicy::Alliance,
                turn,
                map,
                provinces,
                ocean,
                rng,
                diplomacy,
                nations,
                military_units,
                civilian_units,
                pending,
            );
        }
    }

    for target in majors() {
        if target == nation
            || !event_eligible(target.nation(), nations)
            || !war_stamp_stale(nation.nation(), target.nation(), turn, diplomacy)
        {
            continue;
        }
        if seek_peace_number(nation, nations)
            < peace_threat(
                nation,
                target,
                provinces,
                technology,
                diplomacy,
                nations,
                &military_units.as_readonly(),
                navy_state,
            )
        {
            post_policy(
                nation,
                target.nation(),
                DiplomacyPolicy::PeaceTreaty,
                turn,
                map,
                provinces,
                ocean,
                rng,
                diplomacy,
                nations,
                military_units,
                civilian_units,
                pending,
            );
            continue;
        }
        if turn.year_quarters() >= 0x46
            || deserves_to_be_enemy(
                nation,
                target,
                turn,
                provinces,
                technology,
                diplomacy,
                nations,
                &military_units.as_readonly(),
                navy_state,
            )
        {
            continue;
        }
        if owns_former_province_of(target, nation.nation(), provinces, nations) {
            continue;
        }
        let recovered = recovered_province_count(nation, target.nation(), provinces, nations);
        let required = (turn.year_quarters() + 10) / 10;
        if recovered >= required {
            post_policy(
                nation,
                target.nation(),
                DiplomacyPolicy::PeaceTreaty,
                turn,
                map,
                provinces,
                ocean,
                rng,
                diplomacy,
                nations,
                military_units,
                civilian_units,
                pending,
            );
        }
    }
}

pub(super) fn goods_match_shipping(
    nation: MajorNationId,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    let has_colony = MinorNationId::all().any(|minor| {
        nations
            .common(minor.nation())
            .is_some_and(|common| common.status() == CountryStatus::ColonyOf(nation.nation()))
    });
    for target in majors() {
        if target == nation || !event_eligible(target.nation(), nations) {
            continue;
        }
        let boycott = has_colony && diplomacy.standings[nation.nation()][target.nation()] < 0x96;
        set_colony_boycott(nation, target.nation(), boycott, nations);
    }
}

pub(super) fn do_development_grants(
    nation: MajorNationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    let mut budget = ((nations.majors[&nation].common.treasury - 10_000) as f32 * 0.5) as i32;
    if budget <= 1000 {
        return;
    }
    let ranked = ranked_independents(nation.nation(), false, rng, diplomacy, nations);
    for &minor in ranked.iter().rev() {
        if budget <= 1000 {
            break;
        }
        let standing = diplomacy.standings[nation.nation()][minor];
        if standing < 0xff
            && diplomacy.mission_levels[nation.nation()][minor] == DiplomaticMissionLevel::Embassy
        {
            let amount = select_grant_amount(budget);
            budget -= amount;
            let _ = set_diplomacy_grant(
                nation,
                minor,
                Some(DiplomacyGrant {
                    amount,
                    recurring: false,
                }),
                nations,
            );
            // DoDevelopmentGrants narrows the running total to a signed short.
            let total = &mut nations.majors[&nation].economy.development_grant_by_nation[minor];
            *total = total.wrapping_add(amount as i16);
        }
    }
    if budget > 1000 {
        for &minor in ranked.iter().rev() {
            if budget <= 1000 {
                break;
            }
            if diplomacy.mission_levels[nation.nation()][minor]
                == DiplomaticMissionLevel::TradeConsulate
            {
                let amount = select_grant_amount(budget);
                budget -= amount;
                let _ = set_diplomacy_grant(
                    nation,
                    minor,
                    Some(DiplomacyGrant {
                        amount,
                        recurring: false,
                    }),
                    nations,
                );
                let total = &mut nations.majors[&nation].economy.development_grant_by_nation[minor];
                *total = total.wrapping_add(amount as i16);
                if *total >= 5000 {
                    set_mission_level(
                        nation.nation(),
                        minor,
                        DiplomaticMissionLevel::Embassy,
                        diplomacy,
                    );
                    add_treaty_event(
                        InterNationNewsKind::EmbassyEstablished,
                        nation.nation(),
                        minor,
                        pending,
                    );
                }
            }
        }
    }
    if budget > 1000 {
        for &minor in ranked.iter().rev() {
            if diplomacy.standings[nation.nation()][minor] < 0xff
                && diplomacy.mission_levels[nation.nation()][minor] == DiplomaticMissionLevel::None
            {
                post_policy(
                    nation,
                    minor,
                    DiplomacyPolicy::BuildConsulate,
                    turn,
                    map,
                    provinces,
                    ocean,
                    rng,
                    diplomacy,
                    nations,
                    military_units,
                    civilian_units,
                    pending,
                );
                break;
            }
        }
    }
}

pub(super) fn do_select_enemy(
    nation: MajorNationId,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    pending: &mut PendingWorkState,
) {
    for target in majors() {
        if has_active_candidates(nation, turn, diplomacy, nations, pending) {
            return;
        }
        if target != nation
            && event_eligible(target.nation(), nations)
            && deserves_to_be_enemy(
                nation,
                target,
                turn,
                provinces,
                technology,
                diplomacy,
                nations,
                military_units,
                navy,
            )
        {
            set_enemy(
                nation,
                target.nation(),
                turn,
                map,
                ocean,
                diplomacy,
                nations,
                pending,
            );
        }
    }
}

pub(crate) fn post_policy(
    nation: MajorNationId,
    target: NationId,
    policy: DiplomacyPolicy,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    if policy == DiplomacyPolicy::DeclareWar {
        queue_war(
            nation.nation(),
            target,
            None,
            turn,
            map,
            provinces,
            ocean,
            rng,
            diplomacy,
            nations,
            military_units,
            civilian_units,
            pending,
        );
        if diplomacy.relationships[target][nation.nation()] == DiplomaticRelationship::Alliance {
            apply_peace_relationship(
                nation.nation(),
                target,
                true,
                turn,
                map,
                provinces,
                ocean,
                rng,
                diplomacy,
                nations,
                military_units,
                civilian_units,
                pending,
            );
        }
        if let CountryStatus::ColonyOf(master) = status_of(target, nations)
            && !at_war(nation.nation(), master, diplomacy)
        {
            post_policy(
                nation,
                master,
                DiplomacyPolicy::DeclareWar,
                turn,
                map,
                provinces,
                ocean,
                rng,
                diplomacy,
                nations,
                military_units,
                civilian_units,
                pending,
            );
        }
        if nations.majors[&nation].auto.is_none() {
            let _ = set_diplomacy_grant(nation, target, None, nations);
        }
    }
    let _ = apply_diplomacy_policy(nation, target, policy, diplomacy, nations);
}
