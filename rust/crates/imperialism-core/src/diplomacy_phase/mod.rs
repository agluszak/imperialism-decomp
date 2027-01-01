//! Diplomacy resolution (`TDiplomacyMgr::ApplyDiplomacyInterNationStatesForTurn`
//! plus per-nation `ReplyToDiplomacyOffers` and one queued war transition).

pub(crate) mod change_master;
pub(crate) mod council;
use crate::diplomacy_phase::offers::{
    add_diplomacy_notice, add_diplomacy_offer, apply_offer_decision, give_grant_to,
    reply_to_diplomacy_offers_from,
};
use crate::diplomacy_phase::planner::set_ai_diplomacy_policies;
use crate::diplomacy_phase::relationships::{
    set_mission_level, set_nation_pair_relationship, set_one_trade,
};
use crate::diplomacy_phase::war::{apply_war_join_decision, continue_war_reactions, queue_war};
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::news::add_treaty_event;
use crate::turn_flow::request_diplomacy_music;
use bevy_ecs::prelude::*;
pub use council::StatusMetric;
pub(crate) mod offers;
pub(crate) mod planner;
pub(crate) mod relationships;
pub(crate) mod scores;
#[cfg(test)]
mod tests;
pub(crate) mod war;

use crate::*;

pub(super) const PLANNING_QUARTER: MajorNationTable<u32> =
    MajorNationTable::from_array([0, 3, 1, 2, 1, 2, 0]);
pub(super) const WAR_FOREIGN: [f32; 8] = [0.7, 1.1, 1.2, 1.5, 1.0, 0.9, 0.7, 0.0];
pub(super) const WAR_DEFENSE: [f32; 6] = [1.0, 1.0, 1.3, 1.3, 1.3, 0.0];
pub(super) const SEEK_ALLIANCE_FOREIGN: [f32; 8] = [0.6, 0.7, 0.7, 0.7, 0.8, 0.6, 0.6, 0.0];
pub(super) const SEEK_ALLIANCE_DEFENSE: [f32; 6] = [0.7, 1.1, 1.3, 0.9, 1.0, 0.0];
pub(super) const ACCEPT_ALLIANCE_FOREIGN: [f32; 8] = [0.5, 0.6, 0.6, 0.6, 0.7, 0.5, 0.5, 0.0];
pub(super) const ACCEPT_ALLIANCE_DEFENSE: [f32; 6] = [1.0, 1.0, 1.2, 0.8, 0.9, 0.0];
pub(super) const SEEK_PEACE_FOREIGN: [f32; 8] = [0.4, 0.5, 0.5, 0.5, 0.6, 0.4, 0.4, 0.0];
pub(super) const SEEK_PEACE_DEFENSE: [f32; 6] = [1.1, 1.0, 1.3, 0.7, 1.1, 0.0];
pub(super) const ACCEPT_PEACE_FOREIGN: [f32; 8] = [0.4, 0.5, 0.5, 0.5, 0.6, 0.4, 0.4, 0.0];
pub(super) const ACCEPT_PEACE_DEFENSE: [f32; 6] = [0.9, 0.8, 1.1, 0.5, 0.9, 0.0];
pub(super) const ALLY_WEIGHT: f32 = -0.25;
pub(super) const PEER_WEIGHT: f32 = -0.5;
pub(super) const YEAR_BIAS: f32 = -90.0;
pub(super) const STRENGTH_OFFSET: f32 = -100.0;
pub(super) const MANUFACTURED: [ResourceKind; 4] = [
    ResourceKind::Clothing,
    ResourceKind::Furniture,
    ResourceKind::Hardware,
    ResourceKind::Arms,
];
pub(super) const RAW_TRADE: [TradeCommodity; 7] = [
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Oil,
];

/// Applies posted diplomacy and replies to resulting offers.
///
/// Store the resume position once. Only readers of the current letter
/// need the source and policy from the pending proposal.
pub fn do_diplomacy(world: &mut World) {
    apply_diplomacy_inter_nation_states(world);
    // The standalone diplomacy map opens once, before the first reply.
    world.access(
        |mut turn: ResMut<TurnState>,
         mut rng: ResMut<RngState>,
         pending: Res<PendingWorkState>,
         nations: Res<NationEntities>,
         eligible: Query<&DiplomacyEligible>| {
            if MajorNationId::all().any(|nation| {
                nations.contains(nation)
                    && nations.read(nation, &eligible).0
                    && !pending.nations[nation].proposals.is_empty()
            }) {
                request_diplomacy_music(&mut turn, &mut rng);
            }
        },
    );
    *world.resource_mut::<TurnContinuation>() = reply_to_diplomacy_offers_from(0, 0, world);
}

/// The same continuation drives both the visible letter and its reply.
pub fn diplomacy_phase_result(
    pending: &PendingWorkState,
    continuation: &TurnContinuation,
) -> DiplomacyPhaseResult {
    match *continuation {
        TurnContinuation::DiplomacyOffer { nation, index } => {
            let Some(proposal) = pending.nations[nation].proposals.get(index) else {
                return DiplomacyPhaseResult::Resolved;
            };
            DiplomacyPhaseResult::Offer(DiplomacyOfferPrompt {
                nation,
                source: proposal.source,
                policy: proposal.policy,
            })
        }
        TurnContinuation::DiplomacyWarJoin(prompt) => DiplomacyPhaseResult::WarJoin(prompt),
        _ => DiplomacyPhaseResult::Resolved,
    }
}

pub(crate) fn resolve_diplomacy_prompt(accept: bool, world: &mut World) {
    *world.resource_mut::<TurnContinuation>() = match *world.resource::<TurnContinuation>() {
        TurnContinuation::DiplomacyOffer { nation, index } => {
            let proposal = world.resource::<PendingWorkState>().nations[nation].proposals[index];
            apply_offer_decision(nation, proposal, accept, world);
            reply_to_diplomacy_offers_from(nation.get(), index + 1, world)
        }
        TurnContinuation::DiplomacyWarJoin(prompt) => {
            apply_war_join_decision(prompt, accept, world);
            continue_war_reactions(prompt.source, prompt.target, prompt.cursor, world)
        }
        ref other => panic!("diplomacy reply requires a pending letter, got {other:?}"),
    };
}

fn apply_diplomacy_inter_nation_states(world: &mut World) {
    for nation in MajorNationId::all().rev() {
        if world
            .access(|nations: Res<NationEntities>| !nation_is_present(nation.nation(), &nations))
        {
            continue;
        }
        if world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                is_auto(nation, &nations, &autos)
            },
        ) {
            set_ai_diplomacy_policies(nation, world);
        }
    }

    for source in majors() {
        if world
            .access(|nations: Res<NationEntities>| !nation_is_present(source.nation(), &nations))
        {
            continue;
        }
        for target in NationId::all() {
            if world.access(|nations: Res<NationEntities>| !nation_is_present(target, &nations)) {
                continue;
            }
            let grant = world.access(
                |nations: Res<NationEntities>, foreign_policies: Query<&ForeignPolicies>| {
                    nations
                        .read(source, &foreign_policies)
                        .diplomacy_grants_by_nation[target]
                },
            );
            if let Some(grant) = grant {
                if let Some(major) = MajorNationId::from_nation(target) {
                    add_diplomacy_notice(major, source.nation(), grant_notice_code(grant), world);
                }
                world.access(
                    |mut diplomacy: ResMut<DiplomacyState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     mut treasuries: Query<&mut Treasury>,
                     mut foreign_policies: Query<&mut ForeignPolicies>| {
                        give_grant_to(
                            source,
                            target,
                            &mut diplomacy,
                            &nations,
                            &statuses,
                            &mut treasuries,
                            &mut foreign_policies,
                        );
                    },
                );
            }
            let Some(policy) = world.access(
                |nations: Res<NationEntities>, foreign_policies: Query<&ForeignPolicies>| {
                    nations
                        .read(source, &foreign_policies)
                        .diplomacy_policy_by_nation[target]
                },
            ) else {
                continue;
            };
            match policy {
                DiplomacyPolicy::BuildConsulate => {
                    world.access(
                        |mut diplomacy: ResMut<DiplomacyState>,
                         mut pending: ResMut<PendingWorkState>| {
                            set_mission_level(
                                source.nation(),
                                target,
                                DiplomaticMissionLevel::TradeConsulate,
                                &mut diplomacy,
                            );
                            add_treaty_event(
                                InterNationNewsKind::TradeConsulateEstablished,
                                source.nation(),
                                target,
                                &mut pending,
                            );
                        },
                    );
                }
                DiplomacyPolicy::BuildEmbassy => {
                    world.access(
                        |mut diplomacy: ResMut<DiplomacyState>,
                         mut pending: ResMut<PendingWorkState>| {
                            set_mission_level(
                                source.nation(),
                                target,
                                DiplomaticMissionLevel::Embassy,
                                &mut diplomacy,
                            );
                            add_treaty_event(
                                InterNationNewsKind::EmbassyEstablished,
                                source.nation(),
                                target,
                                &mut pending,
                            );
                        },
                    );
                }
                DiplomacyPolicy::DeclareWar => {
                    if !at_war(source.nation(), target, world.resource()) {
                        queue_war(source.nation(), target, None, world);
                    }
                }
                _ => add_diplomacy_offer(target, source.nation(), policy, world),
            }
        }
    }
}

pub(crate) fn has_alliance_guard(
    nation: NationId,
    guarded: NationId,
    diplomacy: &DiplomacyState,
) -> bool {
    if !majors().any(|index| at_war(nation, index.nation(), diplomacy)) {
        return false;
    }
    majors().any(|index| {
        let other = index.nation();
        at_war(other, nation, diplomacy) && !at_war(guarded, other, diplomacy)
    })
}

pub(super) fn minor_would_accept_join_empire(
    minor: NationId,
    source: NationId,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    if !is_independent(minor, nations, statuses) {
        return false;
    }
    let standing = diplomacy.standings[minor][source];
    if standing <= 0xf9 {
        return false;
    }
    majors().all(|index| {
        let peer = index.nation();
        !nation_is_present(peer, nations)
            || peer == source
            || (diplomacy.standings[minor][peer] - standing).abs() >= 10
    })
}

pub(super) fn manufactured_offers_exhausted(
    nation: MajorNationId,
    nations: &NationEntities,
    ledgers: &Query<&TradeLedger>,
) -> bool {
    !MANUFACTURED.into_iter().any(|resource| {
        let potential = nations.read(nation, ledgers).item_potentials[resource];
        potential > 0
            && nations.read(nation, ledgers).purchased_items_by_resource[resource] + potential > 0
    })
}

pub(crate) fn war_stamp_stale(
    source: NationId,
    target: NationId,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
) -> bool {
    at_war(source, target, diplomacy)
        && diplomacy.relationship_turns[source][target] != Some(turn.economic_turn as i16)
}

pub(super) fn owns_former_province_of(
    owner: MajorNationId,
    former: NationId,
    map: &MapMgr,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
) -> bool {
    let regions = &nations.read(owner, holdings).0;
    regions
        .iter()
        .take(regions.len().saturating_sub(1))
        .any(|&province| map.provinces[province].former_owner == Some(former))
}

pub(super) fn recovered_province_count(
    owner: MajorNationId,
    former: NationId,
    map: &MapMgr,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
) -> i32 {
    let regions = &nations.read(owner, holdings).0;
    regions
        .iter()
        .take(regions.len().saturating_sub(1))
        .filter(|&&province| map.provinces[province].former_owner == Some(former))
        .count() as i32
}

pub(super) fn ranked_independents(
    source: NationId,
    majors_only: bool,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> Vec<NationId> {
    let mut ranked = Vec::new();
    let mut consider = |nation: NationId| {
        if nation == source
            || !nation_is_present(nation, nations)
            || !is_independent(nation, nations, statuses)
        {
            return;
        }
        let standing = diplomacy.standings[source][nation];
        insert_sorted_by_key(rng, &mut ranked, (standing, nation), |entry| entry.0);
    };
    if majors_only {
        MajorNationId::all()
            .map(MajorNationId::nation)
            .for_each(&mut consider);
    } else {
        MinorNationId::all()
            .map(MinorNationId::nation)
            .for_each(&mut consider);
    }
    ranked.into_iter().map(|(_, nation)| nation).collect()
}

pub(super) fn favorite_with_embassy(
    minor: NationId,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> Option<MajorNationId> {
    ranked_independents(minor, true, rng, diplomacy, nations, statuses)
        .into_iter()
        .rev()
        .find(|&nation| diplomacy.mission_levels[minor][nation] == DiplomaticMissionLevel::Embassy)
        .and_then(MajorNationId::from_nation)
}

pub(super) fn has_active_candidates(
    nation: MajorNationId,
    turn: &TurnState,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    trade_policies: &mut Query<&mut TradePolicies>,
    rivals: &mut Query<&mut Rivals>,
    consortiums: &Query<&Consortium>,
    pending: &mut PendingWorkState,
) -> bool {
    let mut any = false;
    for candidate in majors() {
        let present = nations.contains(candidate);
        let flag = &mut nations.write(nation, rivals).into_inner().0[candidate.nation()];
        if !present {
            *flag = 0;
        } else if *flag != 0 {
            any = true;
        }
    }
    for minor in MinorNationId::all().map(MinorNationId::nation) {
        if nations.read(nation, rivals).0[minor] == 0 {
            continue;
        }
        let empty = nations
            .get(minor, holdings)
            .is_none_or(|common| common.0.is_empty());
        if empty {
            nations.write(nation, rivals).0[minor] = 0;
            if at_war(nation.nation(), minor, diplomacy) {
                set_nation_pair_relationship(
                    nation.nation(),
                    minor,
                    DiplomaticRelationship::Peace,
                    true,
                    turn,
                    diplomacy,
                    nations,
                    statuses,
                    trade_policies,
                    rivals,
                    consortiums,
                    pending,
                );
            }
        } else {
            any = true;
        }
    }
    any
}

pub(crate) fn set_colony_boycott(
    nation: MajorNationId,
    target: NationId,
    enabled: bool,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &mut Query<&mut TradePolicies>,
    boycotts: &mut Query<&mut ColonyBoycotts>,
) {
    nations.write(nation, boycotts).0[target] = u8::from(enabled);
    let policy = if enabled {
        TradePolicyScore::new(0x64 + 0xc8)
    } else {
        TradePolicyScore::NEUTRAL
    };
    for minor in MinorNationId::all().map(MinorNationId::nation) {
        if nations
            .get(minor, statuses)
            .is_some_and(|common| *common == CountryStatus::ColonyOf(nation.nation()))
        {
            set_one_trade(minor, target, policy, nations, trade_policies);
        }
    }
}

pub(crate) fn at_war(source: NationId, target: NationId, diplomacy: &DiplomacyState) -> bool {
    diplomacy.relationships[source][target] == DiplomaticRelationship::War
}

pub(crate) fn is_auto(
    nation: MajorNationId,
    nations: &NationEntities,
    autos: &Query<&AutoGreatPowerState>,
) -> bool {
    nations.contains(nation) && nations.get(nation, autos).is_some()
}

pub(super) fn is_independent(
    nation: NationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    nations
        .get(nation, statuses)
        .is_some_and(|common| *common == CountryStatus::Independent)
}

pub(crate) fn status_of(
    nation: NationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> CountryStatus {
    nations
        .get(nation, statuses)
        .copied()
        .unwrap_or(CountryStatus::Independent)
}

pub(crate) fn owner_slot(
    nation: NationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> NationId {
    match status_of(nation, nations, statuses) {
        CountryStatus::ColonyOf(master) | CountryStatus::ProtectorateOf(master) => master,
        CountryStatus::Independent => nation,
    }
}

pub(crate) fn event_eligible(
    nation: NationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    nation_is_eligible_for_optional_phase(nation, nations, statuses)
}

pub(crate) fn select_priority_nations_for_minor_relations(world: &mut World) {
    world.access(
        |mut pending: ResMut<PendingWorkState>, nations: Res<NationEntities>| {
            for nation in MajorNationId::all() {
                if nations.contains(nation) {
                    pending.nations[nation].proposals.clear();
                }
            }
        },
    );

    let mut offer_tied = true;
    let mut relation_tied = true;
    for minor in MinorNationId::all() {
        let minor_nation = minor.nation();
        let mut best_offer_score = 0x8b_i16;
        let mut best_offer_nation = None;
        let mut best_relation_score = 9000_i32;
        let mut best_relation_nation = None;
        let mut offer_seed = 0_u32;
        let mut relation_seed = 0_u32;

        world.access(
            |turn: Res<TurnState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                for major in MajorNationId::all() {
                    let major_nation = major.nation();
                    if !event_eligible(major_nation, &nations, &statuses) {
                        continue;
                    }
                    let mission = diplomacy.mission_levels[major_nation][minor_nation];
                    let standing = diplomacy.standings[minor_nation][major_nation];
                    let colony_of_major = status_of(minor_nation, &nations, &statuses)
                        == CountryStatus::ColonyOf(major_nation);

                    if mission != DiplomaticMissionLevel::None {
                        if best_offer_score < standing {
                            offer_tied = false;
                            best_offer_nation = Some(major);
                            best_offer_score = standing;
                        } else if standing == best_offer_score {
                            offer_tied = true;
                            if colony_of_major {
                                best_offer_nation = Some(major);
                                best_offer_score = standing;
                            } else {
                                let seed = (i32::from(standing)
                                    + 0x31
                                    + turn.economic_turn
                                    + i32::from(major.get()))
                                    as u32;
                                let seed = if seed == 0 { offer_seed } else { seed };
                                offer_seed = seed.wrapping_mul(0x015a_4e35).wrapping_add(1);
                                if offer_seed >> 12 & 1 != 0 {
                                    best_offer_nation = Some(major);
                                    best_offer_score = standing;
                                }
                            }
                        }
                    }

                    let score = if mission == DiplomaticMissionLevel::None {
                        0
                    } else {
                        (200 - i32::from(mission.retail())) * i32::from(standing)
                    };
                    if best_relation_score < score {
                        relation_tied = false;
                        best_relation_nation = Some(major);
                        best_relation_score = score;
                    } else if score == best_relation_score {
                        relation_tied = true;
                        if colony_of_major {
                            best_relation_nation = Some(major);
                            best_relation_score = score;
                        } else {
                            let seed = (i32::from(standing)
                                + 0x31
                                + turn.economic_turn
                                + i32::from(major.get()))
                                as u32;
                            let seed = if seed == 0 { relation_seed } else { seed };
                            relation_seed = seed.wrapping_mul(0x015a_4e35).wrapping_add(1);
                            if relation_seed >> 12 & 1 != 0 {
                                // Retail writes the offer winner in this tie branch.
                                best_offer_nation = Some(major);
                                best_relation_score = score;
                            }
                        }
                    }
                }
            },
        );

        if let Some(best) = best_offer_nation {
            let prior = world.resource::<DiplomacyState>().special_relation_sources[minor];
            if world.access(
                |diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>| {
                    !offer_tied
                        && prior != Some(best)
                        && prior.is_some_and(|prior| {
                            diplomacy.mission_levels[prior.nation()][minor_nation]
                                != DiplomaticMissionLevel::None
                                && event_eligible(prior.nation(), &nations, &statuses)
                        })
                },
            ) {
                add_diplomacy_notice(prior.unwrap(), minor_nation, 0x13a, world);
            }
            world.access(|mut diplomacy: ResMut<DiplomacyState>| {
                diplomacy.special_relation_sources[minor] = Some(best);
            });
        }
        if let Some(best) = best_relation_nation {
            let prior = world.resource::<DiplomacyState>().special_relation_targets[minor];
            if world.access(
                |diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>| {
                    !relation_tied
                        && prior != Some(best)
                        && prior.is_some_and(|prior| {
                            diplomacy.mission_levels[prior.nation()][minor_nation]
                                != DiplomaticMissionLevel::None
                                && event_eligible(prior.nation(), &nations, &statuses)
                        })
                },
            ) {
                add_diplomacy_notice(prior.unwrap(), minor_nation, 0x13b, world);
            }
            world.access(|mut diplomacy: ResMut<DiplomacyState>| {
                diplomacy.special_relation_targets[minor] = Some(best);
            });
        }
    }
}

pub(super) fn in_consortium_with(
    minor: NationId,
    source: NationId,
    nations: &NationEntities,
    consortiums: &Query<&Consortium>,
) -> bool {
    nations
        .get(MinorNationId::new(minor.get()), consortiums)
        .is_some_and(|nation| nation.0.iter().any(|member| member.nation() == source))
}

pub(super) fn nation_is_present(nation: NationId, nations: &NationEntities) -> bool {
    nations.contains(nation)
}

pub(super) fn insert_sorted_proposal(
    nation: MajorNationId,
    proposal: DiplomacyProposal,
    rng: &mut RngState,
    pending: &mut PendingWorkState,
) {
    insert_sorted_by_key(
        rng,
        &mut pending.nations[nation].proposals,
        proposal,
        |entry| i16::from(entry.source.get()),
    );
}

pub(super) fn insert_sorted_notice(
    nation: MajorNationId,
    notice: DiplomacyNotice,
    rng: &mut RngState,
    pending: &mut PendingWorkState,
) {
    insert_sorted_by_key(
        rng,
        &mut pending.nations[nation].turn_events,
        notice,
        |entry| i16::from(entry.source.get()),
    );
}

pub(super) fn majors() -> impl Iterator<Item = MajorNationId> {
    MajorNationId::all()
}

pub(super) fn at_least_one(score: f32) -> f32 {
    score.trunc().max(1.0)
}

pub(super) fn truncated_average(a: f32, b: f32) -> f32 {
    ((a as i32 + b as i32) / 2) as f32
}

pub(super) fn enemy_army_threshold(difficulty: Difficulty) -> i32 {
    match difficulty {
        Difficulty::Introductory => 0x15,
        Difficulty::Easy => 0x12,
        Difficulty::Normal => 0xf,
        Difficulty::Hard => 0xd,
        Difficulty::NighOnImpossible => 0xb,
    }
}

pub(super) fn enemy_navy_threshold(difficulty: Difficulty) -> i32 {
    match difficulty {
        Difficulty::Introductory => 0x1b,
        Difficulty::Easy => 0x17,
        Difficulty::Normal => 0x13,
        Difficulty::Hard => 0x10,
        Difficulty::NighOnImpossible => 0xe,
    }
}

pub(super) fn year_divisor(difficulty: Difficulty, year: i32) -> i32 {
    match difficulty {
        Difficulty::Introductory => year,
        Difficulty::Easy => year / 2,
        Difficulty::Normal => year / 3,
        Difficulty::Hard => year / 5,
        Difficulty::NighOnImpossible => 0,
    }
}

pub(super) fn coeff(table: &[f32], index: i16) -> f32 {
    table.get(index as usize).copied().unwrap_or(0.0)
}

pub(super) fn select_grant_amount(budget: i32) -> i32 {
    if budget < 3000 {
        1000
    } else if budget < 5000 {
        3000
    } else if budget < 10_000 {
        5000
    } else {
        10_000
    }
}

pub(super) fn grant_notice_code(grant: DiplomacyGrant) -> i16 {
    let amount = grant.amount as i16;
    if grant.recurring {
        amount | 0x4000
    } else {
        amount
    }
}

fn insert_sorted_by_key<T>(
    rng: &mut RngState,
    items: &mut Vec<T>,
    new_item: T,
    key: impl Fn(&T) -> i16,
) {
    let new_key = key(&new_item);
    let mut ordinal = 0;
    while ordinal < items.len() {
        let existing_key = key(&items[ordinal]);
        let cmp = if existing_key < new_key {
            1
        } else if new_key < existing_key {
            -1
        } else if rng.next_crt_rand() % 2 != 0 {
            1
        } else {
            -1
        };
        if cmp != 1 {
            items.insert(ordinal, new_item);
            return;
        }
        ordinal += 1;
    }
    items.push(new_item);
}
