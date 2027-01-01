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
use imperialism_model::{
    AutoGreatPowerState, ColonyBoycotts, Consortium, CountryStatus, Credit, DevelopmentGrants,
    DiplomacyGrant, DiplomacyPolicy, DiplomacyState, DiplomaticMissionLevel,
    DiplomaticRelationship, ForeignMinisterPersonality, ForeignPolicies, Holdings,
    InterNationNewsKind, MajorNationId, MapMgr, Ministers, MinorNationId, NationCapacities,
    NationEntities, NationId, Ocean, PendingWorkState, Production, ProvinceEntities, Rivals,
    SimulationRng, Stockpile, TechnologyState, TradeLedger, TradeMarket, TradePolicies,
    TradePolicyScore, Treasury, TurnState, Workforce, at_war,
};

pub(super) fn set_ai_diplomacy_policies(nation: MajorNationId, world: &mut World) {
    world.access(
        |turn: Res<TurnState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut trade_policies: Query<&mut TradePolicies>,
         ministers: Query<&Ministers>,
         mut foreign_policies: Query<&mut ForeignPolicies>,
         credits: Query<&Credit>| {
            if turn.economic_turn == 2 {
                do_second_turn_diplomacy(
                    nation,
                    &diplomacy,
                    &nations,
                    &mut treasuries,
                    &mut trade_policies,
                    &ministers,
                    &mut foreign_policies,
                    &credits,
                );
            }
        },
    );
    set_empire_policies(nation, world);
    do_propose_treaties(nation, world);
    world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut trade_policies: Query<&mut TradePolicies>,
         mut boycotts: Query<&mut ColonyBoycotts>| {
            goods_match_shipping(
                nation,
                &diplomacy,
                &nations,
                &statuses,
                &mut trade_policies,
                &mut boycotts,
            );
        },
    );
    do_development_grants(nation, world);
}

fn do_second_turn_diplomacy(
    nation: MajorNationId,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    trade_policies: &mut Query<&mut TradePolicies>,
    ministers: &Query<&Ministers>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
    credits: &Query<&Credit>,
) {
    if nations.read(nation, ministers).foreign_minister_personality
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
            set_trade_policy(
                nation,
                target,
                TradePolicyScore::new(0x5a),
                nations,
                treasuries,
                trade_policies,
                foreign_policies,
                credits,
            );
            selected += 1;
        }
    }
}

pub(super) fn set_empire_policies(nation: MajorNationId, world: &mut World) {
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         treasuries: Query<&Treasury>,
         mut trade_policies: Query<&mut TradePolicies>,
         ledgers: Query<&TradeLedger>| {
            if turn.planning_quarter() == 0
                && !manufactured_offers_exhausted(nation, &nations, &ledgers)
            {
                let ranked = ranked_independents(
                    nation.nation(),
                    false,
                    &mut rng,
                    &diplomacy,
                    &nations,
                    &statuses,
                );
                for &minor in ranked.iter().rev() {
                    let favorite = favorite_trade_partner(
                        MinorNationId::new(minor.get()),
                        &turn,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &trade_policies.as_readonly(),
                    );
                    let standing = diplomacy.standings[nation.nation()][minor];
                    let trade = nations.read(nation, &trade_policies).0[minor];
                    if favorite != Some(nation)
                        && standing > 0x31
                        && trade != TradePolicyScore::BOYCOTT
                    {
                        decrement_trade_policy_score(
                            nation,
                            minor,
                            &nations,
                            &treasuries,
                            &mut trade_policies,
                        );
                        break;
                    }
                }
            }
        },
    );

    if world.access(
        |nations: Res<NationEntities>, capacities: Query<&NationCapacities>| {
            nations.read(nation, &capacities).available_merchant > 0
        },
    ) {
        let shortage = world.access(
            |nations: Res<NationEntities>, ledgers: Query<&TradeLedger>| {
                RAW_TRADE.into_iter().find(|&commodity| {
                    nations
                        .read(nation, &ledgers)
                        .unfilled_trade_turns_by_resource[commodity.resource()]
                        > 2
                })
            },
        );
        if let Some(commodity) = shortage {
            let ranked = world.access(
                |mut rng: ResMut<SimulationRng>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>| {
                    ranked_independents(
                        nation.nation(),
                        false,
                        &mut rng,
                        &diplomacy,
                        &nations,
                        &statuses,
                    )
                },
            );
            let selected = world.access(
                |market: Res<TradeMarket>,
                 nations: Res<NationEntities>,
                 trade_policies: Query<&TradePolicies>| {
                    ranked.iter().copied().rev().find(|&minor| {
                        market.rows[commodity].current_offer_by_nation[minor] != 0
                            && nations.read(nation, &trade_policies).0[minor]
                                != TradePolicyScore::BOYCOTT
                    })
                },
            );
            if let Some(minor) = selected {
                if world.resource::<DiplomacyState>().mission_levels[nation.nation()][minor]
                    == DiplomaticMissionLevel::None
                {
                    post_policy(nation, minor, DiplomacyPolicy::BuildConsulate, world);
                } else {
                    world.access(
                        |nations: Res<NationEntities>,
                         treasuries: Query<&Treasury>,
                         mut trade_policies: Query<&mut TradePolicies>| {
                            decrement_trade_policy_score(
                                nation,
                                minor,
                                &nations,
                                &treasuries,
                                &mut trade_policies,
                            );
                        },
                    );
                }
            }
        }
    }

    world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut trade_policies: Query<&mut TradePolicies>| {
            for minor in MinorNationId::all().map(MinorNationId::nation) {
                let trade = nations.read(nation, &trade_policies).0[minor];
                if diplomacy.mission_levels[nation.nation()][minor] != DiplomaticMissionLevel::None
                    && trade.get() > 0x5f
                    && trade.get() < 300
                    && is_independent(minor, &nations, &statuses)
                {
                    set_one_trade(
                        nation.nation(),
                        minor,
                        TradePolicyScore::new(0x5f),
                        &nations,
                        &mut trade_policies,
                    );
                }
            }
        },
    );

    world.access(
        |nations: Res<NationEntities>,
         treasuries: Query<&Treasury>,
         mut trade_policies: Query<&mut TradePolicies>| {
            if nations.read(nation, &treasuries).0 < 0 {
                for minor in MinorNationId::all().map(MinorNationId::nation) {
                    if nations.read(nation, &trade_policies).0[minor].get() < 0x4b {
                        set_one_trade(
                            nation.nation(),
                            minor,
                            TradePolicyScore::new(0x4b),
                            &nations,
                            &mut trade_policies,
                        );
                    }
                }
            }
        },
    );
}

pub(super) fn do_propose_treaties(nation: MajorNationId, world: &mut World) {
    for minor in MinorNationId::all().map(MinorNationId::nation) {
        if world.resource::<DiplomacyState>().mission_levels[nation.nation()][minor]
            != DiplomaticMissionLevel::Embassy
        {
            continue;
        }
        if world.access(
            |diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                minor_would_accept_join_empire(
                    minor,
                    nation.nation(),
                    &diplomacy,
                    &nations,
                    &statuses,
                )
            },
        ) {
            if !has_alliance_guard(minor, nation.nation(), world.resource()) {
                post_policy(nation, minor, DiplomacyPolicy::JoinEmpire, world);
            }
        } else if world.resource::<DiplomacyState>().relationships[nation.nation()][minor]
            == DiplomaticRelationship::Peace
        {
            post_policy(nation, minor, DiplomacyPolicy::NonAggressionPact, world);
        }
    }

    if world.access(
        |turn: Res<TurnState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut pending: ResMut<PendingWorkState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         mut trade_policies: Query<&mut TradePolicies>,
         mut rivals: Query<&mut Rivals>,
         consortiums: Query<&Consortium>| {
            !has_active_candidates(
                nation,
                &turn,
                &mut diplomacy,
                &nations,
                &statuses,
                &holdings,
                &mut trade_policies,
                &mut rivals,
                &consortiums,
                &mut pending,
            )
        },
    ) {
        do_select_enemy(nation, world);
    }

    if world.resource::<TurnState>().planning_quarter() != PLANNING_QUARTER[nation] {
        return;
    }

    let army = world.access(
        |units: Armies,
         nations: Res<NationEntities>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            at_least_one(military_power(
                nation,
                &nations,
                &production,
                &stockpiles,
                &workforces,
                &units.as_readonly(),
            ))
        },
    );
    let navy = world.access(
        |technology: Res<TechnologyState>,
         units: Armies,
         navy_state: FightingShips,
         nations: Res<NationEntities>,
         production: Query<&Production>| {
            at_least_one(naval_force(
                nation,
                &technology,
                &nations,
                &production,
                &units.as_readonly(),
                &navy_state,
            ))
        },
    );
    let (allied_army, allied_navy) = world.access(
        |technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         units: Armies,
         navy_state: FightingShips,
         nations: Res<NationEntities>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            allied_forces(
                nation,
                &technology,
                &diplomacy,
                &nations,
                &production,
                &stockpiles,
                &workforces,
                &units.as_readonly(),
                &navy_state,
            )
        },
    );
    let mut stronger = false;
    world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         technology: Res<TechnologyState>,
         units: Armies,
         navy_state: FightingShips,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         ministers: Query<&Ministers>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            for target in majors() {
                if target == nation || !event_eligible(target.nation(), &nations, &statuses) {
                    continue;
                }
                let ratio = if are_nations_border_linked(
                    nation.nation(),
                    target.nation(),
                    &map,
                    &provinces,
                    &owners,
                    &nations,
                    &holdings,
                ) {
                    military_power(
                        target,
                        &nations,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units.as_readonly(),
                    ) / (army + allied_army * 0.25)
                } else {
                    naval_force(
                        target,
                        &technology,
                        &nations,
                        &production,
                        &units.as_readonly(),
                        &navy_state,
                    ) / (navy + allied_navy * 0.25)
                };
                if seek_alliance_number(nation, &nations, &ministers) < ratio {
                    stronger = true;
                }
            }
        },
    );
    if stronger {
        let ranked = world.access(
            |mut rng: ResMut<SimulationRng>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                ranked_independents(
                    nation.nation(),
                    true,
                    &mut rng,
                    &diplomacy,
                    &nations,
                    &statuses,
                )
            },
        );
        if let Some(selected) = ranked.iter().copied().rev().find(|&candidate| {
            world.resource::<DiplomacyState>().relationships[nation.nation()][candidate]
                != DiplomaticRelationship::Alliance
                && !has_alliance_guard(candidate, nation.nation(), world.resource())
        }) {
            post_policy(nation, selected, DiplomacyPolicy::Alliance, world);
        }
    }

    for target in majors() {
        if world.access(
            |turn: Res<TurnState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                target == nation
                    || !event_eligible(target.nation(), &nations, &statuses)
                    || !war_stamp_stale(nation.nation(), target.nation(), &turn, &diplomacy)
            },
        ) {
            continue;
        }
        if world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             units: Armies,
             navy_state: FightingShips,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>,
             ministers: Query<&Ministers>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>| {
                seek_peace_number(nation, &nations, &ministers)
                    < peace_threat(
                        nation,
                        target,
                        &map,
                        &provinces,
                        &owners,
                        &technology,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &holdings,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units.as_readonly(),
                        &navy_state,
                    )
            },
        ) {
            post_policy(nation, target.nation(), DiplomacyPolicy::PeaceTreaty, world);
            continue;
        }
        if world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             units: Armies,
             navy_state: FightingShips,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             ministers: Query<&Ministers>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>| {
                turn.year_quarters() >= 0x46
                    || deserves_to_be_enemy(
                        nation,
                        target,
                        &turn,
                        &map,
                        &provinces,
                        &owners,
                        &technology,
                        &diplomacy,
                        &nations,
                        &holdings,
                        &ministers,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units.as_readonly(),
                        &navy_state,
                    )
            },
        ) {
            continue;
        }
        if world.access(
            |map: Res<MapMgr>, nations: Res<NationEntities>, holdings: Query<&Holdings>| {
                owns_former_province_of(target, nation.nation(), &map, &nations, &holdings)
            },
        ) {
            continue;
        }
        let recovered = world.access(
            |map: Res<MapMgr>, nations: Res<NationEntities>, holdings: Query<&Holdings>| {
                recovered_province_count(nation, target.nation(), &map, &nations, &holdings)
            },
        );
        let required = (world.resource::<TurnState>().year_quarters() + 10) / 10;
        if recovered >= required {
            post_policy(nation, target.nation(), DiplomacyPolicy::PeaceTreaty, world);
        }
    }
}

pub(super) fn goods_match_shipping(
    nation: MajorNationId,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &mut Query<&mut TradePolicies>,
    boycotts: &mut Query<&mut ColonyBoycotts>,
) {
    let has_colony = MinorNationId::all().any(|minor| {
        nations
            .get(minor.nation(), statuses)
            .is_some_and(|common| *common == CountryStatus::ColonyOf(nation.nation()))
    });
    for target in majors() {
        if target == nation || !event_eligible(target.nation(), nations, statuses) {
            continue;
        }
        let boycott = has_colony && diplomacy.standings[nation.nation()][target.nation()] < 0x96;
        set_colony_boycott(
            nation,
            target.nation(),
            boycott,
            nations,
            statuses,
            trade_policies,
            boycotts,
        );
    }
}

pub(super) fn do_development_grants(nation: MajorNationId, world: &mut World) {
    let mut budget = world.access(
        |nations: Res<NationEntities>, treasuries: Query<&Treasury>| {
            ((nations.read(nation, &treasuries).0 - 10_000) as f32 * 0.5) as i32
        },
    );
    if budget <= 1000 {
        return;
    }
    let ranked = world.access(
        |mut rng: ResMut<SimulationRng>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            ranked_independents(
                nation.nation(),
                false,
                &mut rng,
                &diplomacy,
                &nations,
                &statuses,
            )
        },
    );
    world.access(
        |mut diplomacy: ResMut<DiplomacyState>,
         mut pending: ResMut<PendingWorkState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut development_grants: Query<&mut DevelopmentGrants>,
         mut foreign_policies: Query<&mut ForeignPolicies>,
         credits: Query<&Credit>| {
            for &minor in ranked.iter().rev() {
                if budget <= 1000 {
                    break;
                }
                let standing = diplomacy.standings[nation.nation()][minor];
                if standing < 0xff
                    && diplomacy.mission_levels[nation.nation()][minor]
                        == DiplomaticMissionLevel::Embassy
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
                        &nations,
                        &mut treasuries,
                        &mut foreign_policies,
                        &credits,
                    );
                    // DoDevelopmentGrants narrows the running total to a signed short.
                    let total = &mut nations
                        .write(nation, &mut development_grants)
                        .into_inner()
                        .0[minor];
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
                            &nations,
                            &mut treasuries,
                            &mut foreign_policies,
                            &credits,
                        );
                        let total = &mut nations
                            .write(nation, &mut development_grants)
                            .into_inner()
                            .0[minor];
                        *total = total.wrapping_add(amount as i16);
                        if *total >= 5000 {
                            set_mission_level(
                                nation.nation(),
                                minor,
                                DiplomaticMissionLevel::Embassy,
                                &mut diplomacy,
                            );
                            add_treaty_event(
                                InterNationNewsKind::EmbassyEstablished,
                                nation.nation(),
                                minor,
                                &mut pending,
                            );
                        }
                    }
                }
            }
        },
    );
    if budget > 1000 {
        for &minor in ranked.iter().rev() {
            if world.resource::<DiplomacyState>().standings[nation.nation()][minor] < 0xff
                && world.resource::<DiplomacyState>().mission_levels[nation.nation()][minor]
                    == DiplomaticMissionLevel::None
            {
                post_policy(nation, minor, DiplomacyPolicy::BuildConsulate, world);
                break;
            }
        }
    }
}

pub(super) fn do_select_enemy(nation: MajorNationId, world: &mut World) {
    for target in majors() {
        if world.access(
            |turn: Res<TurnState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut pending: ResMut<PendingWorkState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>,
             mut trade_policies: Query<&mut TradePolicies>,
             mut rivals: Query<&mut Rivals>,
             consortiums: Query<&Consortium>| {
                has_active_candidates(
                    nation,
                    &turn,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &holdings,
                    &mut trade_policies,
                    &mut rivals,
                    &consortiums,
                    &mut pending,
                )
            },
        ) {
            return;
        }
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             units: FightingUnits,
             navy: FightingShips,
             mut pending: ResMut<PendingWorkState>,
             nations: Res<NationEntities>,
             (statuses, holdings, mut trade_policies): (
                Query<&CountryStatus>,
                Query<&Holdings>,
                Query<&mut TradePolicies>,
            ),
             (ministers, mut rivals): (Query<&Ministers>, Query<&mut Rivals>),
             (mut autos, consortiums, production): (
                Query<&mut AutoGreatPowerState>,
                Query<&Consortium>,
                Query<&Production>,
            ),
             (stockpiles, workforces): (Query<&Stockpile>, Query<&Workforce>)| {
                if target != nation
                    && event_eligible(target.nation(), &nations, &statuses)
                    && deserves_to_be_enemy(
                        nation,
                        target,
                        &turn,
                        &map,
                        &provinces,
                        &owners,
                        &technology,
                        &diplomacy,
                        &nations,
                        &holdings,
                        &ministers,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units,
                        &navy,
                    )
                {
                    set_enemy(
                        nation,
                        target.nation(),
                        &turn,
                        &map,
                        &ocean,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &holdings,
                        &mut trade_policies,
                        &mut rivals,
                        &mut autos,
                        &consortiums,
                        &mut pending,
                    );
                }
            },
        );
    }
}

pub(crate) fn post_policy(
    nation: MajorNationId,
    target: NationId,
    policy: DiplomacyPolicy,
    world: &mut World,
) {
    if policy == DiplomacyPolicy::DeclareWar {
        queue_war(nation.nation(), target, None, world);
        if world.resource::<DiplomacyState>().relationships[target][nation.nation()]
            == DiplomaticRelationship::Alliance
        {
            apply_peace_relationship(nation.nation(), target, true, world);
        }
        if let CountryStatus::ColonyOf(master) = world.access(
            |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                status_of(target, &nations, &statuses)
            },
        ) && !at_war(nation.nation(), master, world.resource())
        {
            post_policy(nation, master, DiplomacyPolicy::DeclareWar, world);
        }
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut foreign_policies: Query<&mut ForeignPolicies>,
             credits: Query<&Credit>,
             autos: Query<&AutoGreatPowerState>| {
                if nations.get(nation, &autos).is_none() {
                    let _ = set_diplomacy_grant(
                        nation,
                        target,
                        None,
                        &nations,
                        &mut treasuries,
                        &mut foreign_policies,
                        &credits,
                    );
                }
            },
        );
    }
    let _ = world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut foreign_policies: Query<&mut ForeignPolicies>,
         credits: Query<&Credit>| {
            apply_diplomacy_policy(
                nation,
                target,
                policy,
                &diplomacy,
                &nations,
                &mut treasuries,
                &mut foreign_policies,
                &credits,
            )
        },
    );
}
