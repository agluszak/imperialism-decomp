use super::*;
use crate::diplomacy_phase::change_master::change_master;
use crate::diplomacy_phase::relationships::set_relationship;
use crate::diplomacy_phase::scores::passes_alliance_strength;
use crate::diplomacy_phase::war::{
    evaluate_join_war, peace_allies_fighting, process_one_queued_war, queue_wars_against_enemies_of,
};
use crate::trade::reset_diplomacy_commitments;
use imperialism_model::{
    AutoGreatPowerState, Consortium, CountryStatus, Credit, DiplomacyEligible, DiplomacyNotice,
    DiplomacyPolicy, DiplomacyProposal, DiplomacyState, DiplomaticMissionLevel,
    DiplomaticRelationship, ForeignPolicies, InterNationNewsKind, MajorNationId, Ministers,
    NationEntities, NationId, PendingWorkState, Production, Rivals, SimulationRng, Stockpile,
    TechnologyState, TradePolicies, Treasury, TurnContinuation, TurnState, Workforce,
};

pub(super) fn give_grant_to(
    source: MajorNationId,
    target: NationId,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
) {
    let Some(grant) = nations
        .read(source, foreign_policies)
        .diplomacy_grants_by_nation[target]
    else {
        return;
    };
    if grant.amount <= 0 {
        return;
    }

    if nations.contains(target) {
        nations.write(target, treasuries).0 += grant.amount;
    }
    nations.write(source, foreign_policies).grant_total_cost -= grant.amount;

    if diplomacy.mission_levels[target][source.nation()] != DiplomaticMissionLevel::Embassy {
        return;
    }
    let standing = diplomacy.standings[source.nation()][target];
    let delta = match grant.amount {
        1_000 => 2,
        3_000 => 4,
        5_000 => 6,
        10_000 => 10,
        _ => 0,
    };
    set_relationship(
        source.nation(),
        target,
        standing + delta,
        diplomacy,
        nations,
        statuses,
    );
}

pub(super) fn add_diplomacy_offer(
    target: NationId,
    source: NationId,
    policy: DiplomacyPolicy,
    world: &mut World,
) {
    if let Some(major) = MajorNationId::from_nation(target) {
        if world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                is_auto(major, &nations, &autos)
            },
        ) {
            match policy {
                DiplomacyPolicy::JoinEmpire | DiplomacyPolicy::NonAggressionPact => return,
                DiplomacyPolicy::Alliance | DiplomacyPolicy::JoinEmpireWithWarEntanglements
                    if has_alliance_guard(source, target, world.resource()) =>
                {
                    return;
                }
                _ => {}
            }
        }
        world.access(
            |mut rng: ResMut<SimulationRng>, mut pending: ResMut<PendingWorkState>| {
                insert_sorted_proposal(
                    major,
                    DiplomacyProposal { source, policy },
                    &mut rng,
                    &mut pending,
                );
            },
        );
        return;
    }

    add_minor_diplomacy_offer(target, source, policy, world);
}

pub(super) fn add_minor_diplomacy_offer(
    target: NationId,
    source: NationId,
    policy: DiplomacyPolicy,
    world: &mut World,
) {
    match policy {
        DiplomacyPolicy::JoinEmpire => {
            let accepted = world.access(
                |diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>| {
                    is_independent(target, &nations, &statuses)
                        && minor_would_accept_join_empire(
                            target, source, &diplomacy, &nations, &statuses,
                        )
                },
            );
            if accepted {
                if has_alliance_guard(target, source, world.resource()) {
                    world.access(
                        |mut rng: ResMut<SimulationRng>, mut pending: ResMut<PendingWorkState>| {
                            if let Some(major) = MajorNationId::from_nation(source) {
                                insert_sorted_proposal(
                                    major,
                                    DiplomacyProposal {
                                        source: target,
                                        policy: DiplomacyPolicy::JoinEmpireWithWarEntanglements,
                                    },
                                    &mut rng,
                                    &mut pending,
                                );
                            }
                        },
                    );
                } else {
                    change_master(target, source, world);
                }
                add_treaty_event(
                    InterNationNewsKind::JoinEmpireAccepted,
                    target,
                    source,
                    &mut world.resource_mut::<PendingWorkState>(),
                );
                return;
            }
            if let Some(major) = MajorNationId::from_nation(source) {
                add_diplomacy_notice(major, target, -policy.retail(), world);
            }
            add_treaty_event(
                InterNationNewsKind::JoinEmpireRejected,
                source,
                target,
                &mut world.resource_mut::<PendingWorkState>(),
            );
        }
        DiplomacyPolicy::NonAggressionPact
            if world.access(
                |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                    is_independent(target, &nations, &statuses)
                },
            ) =>
        {
            world.access(
                |turn: Res<TurnState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut pending: ResMut<PendingWorkState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 mut rivals: Query<&mut Rivals>,
                 consortiums: Query<&Consortium>| {
                    set_nation_pair_relationship(
                        target,
                        source,
                        DiplomaticRelationship::NonAggressionPact,
                        true,
                        &turn,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &mut rivals,
                        &consortiums,
                        &mut pending,
                    );
                },
            );
            if let Some(major) = MajorNationId::from_nation(source) {
                add_diplomacy_notice(major, target, policy.retail(), world);
            }
            add_treaty_event(
                InterNationNewsKind::NonAggressionPactAccepted,
                target,
                source,
                &mut world.resource_mut::<PendingWorkState>(),
            );
        }
        DiplomacyPolicy::PeaceTreaty
            if world.access(
                |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                    is_independent(target, &nations, &statuses)
                },
            ) =>
        {
            world.access(
                |turn: Res<TurnState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut pending: ResMut<PendingWorkState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 mut rivals: Query<&mut Rivals>,
                 consortiums: Query<&Consortium>| {
                    set_nation_pair_relationship(
                        target,
                        source,
                        DiplomaticRelationship::Peace,
                        true,
                        &turn,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &mut rivals,
                        &consortiums,
                        &mut pending,
                    );
                },
            );
            if let Some(major) = MajorNationId::from_nation(source) {
                add_diplomacy_notice(major, target, policy.retail(), world);
            }
            add_treaty_event(
                InterNationNewsKind::PeaceTreatyAccepted,
                target,
                source,
                &mut world.resource_mut::<PendingWorkState>(),
            );
        }
        _ => {}
    }
}

pub(super) fn add_diplomacy_notice(
    nation: MajorNationId,
    source: NationId,
    code: i16,
    world: &mut World,
) {
    world.access(
        |mut rng: ResMut<SimulationRng>,
         mut pending: ResMut<PendingWorkState>,
         nations: Res<NationEntities>,
         eligible: Query<&DiplomacyEligible>| {
            if nations.read(nation, &eligible).0 {
                insert_sorted_notice(
                    nation,
                    DiplomacyNotice { source, code },
                    &mut rng,
                    &mut pending,
                );
            }
        },
    );

    if code == DiplomacyPolicy::PeaceTreaty.retail() && MajorNationId::from_nation(source).is_some()
    {
        peace_allies_fighting(nation.nation(), source, world);
    }

    if code != DiplomacyPolicy::Alliance.retail() {
        return;
    }
    queue_wars_against_enemies_of(nation.nation(), source, None, world);
}

pub(super) fn reply_to_diplomacy_offers_from(
    start_nation: u8,
    start_index: usize,
    world: &mut World,
) -> TurnContinuation {
    for nation in MajorNationId::all().skip(usize::from(start_nation)) {
        if world.access(|nations: Res<NationEntities>| !nations.contains(nation)) {
            continue;
        }
        let first = if nation.get() == start_nation {
            start_index
        } else {
            0
        };
        let count = world.resource::<PendingWorkState>().nations[nation]
            .proposals
            .len();
        for index in first..count {
            let proposal = world.resource::<PendingWorkState>().nations[nation].proposals[index];
            let Some(accept) = automatic_reply(nation, proposal, world) else {
                return TurnContinuation::DiplomacyOffer { nation, index };
            };
            apply_offer_decision(nation, proposal, accept, world);
        }
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut foreign_policies: Query<&mut ForeignPolicies>,
             credits: Query<&Credit>| {
                reset_diplomacy_commitments(
                    nation,
                    &nations,
                    &mut treasuries,
                    &mut foreign_policies,
                    &credits,
                );
            },
        );
    }
    process_one_queued_war(world)
}

/// Matching proposals and ineligible alliances resolve even for a
/// human nation. Stop only when the player must choose.
fn automatic_reply(
    nation: MajorNationId,
    proposal: DiplomacyProposal,
    world: &mut World,
) -> Option<bool> {
    let DiplomacyProposal { source, policy } = proposal;

    // TGreatPower checks the cooldown before comparing policies. The
    // foreign minister replies independently of the player's cooldown.
    if world.access(
        |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
            !nations.get(nation, &autos).is_some()
        },
    ) {
        if world.resource::<TurnState>().turn_cooldown_defer_counter > 0 {
            return Some(false);
        }
        world.access(|mut turn: ResMut<TurnState>| {
            turn.turn_cooldown_defer_counter = 0;
        });
    }
    if world.access(
        |nations: Res<NationEntities>, foreign_policies: Query<&ForeignPolicies>| {
            nations
                .read(nation, &foreign_policies)
                .diplomacy_policy_by_nation[source]
                == Some(policy)
        },
    ) {
        return Some(true);
    }
    if policy == DiplomacyPolicy::Alliance
        && world.resource::<DiplomacyState>().relationships[nation.nation()][source]
            != DiplomaticRelationship::Peace
    {
        return Some(false);
    }
    if world.access(
        |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
            !nations.get(nation, &autos).is_some()
        },
    ) {
        return None;
    }

    Some(match policy {
        DiplomacyPolicy::JoinEmpire => false,
        DiplomacyPolicy::Alliance => world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             units: Armies,
             navy: FightingShips,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             ministers: Query<&Ministers>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>| {
                passes_alliance_strength(
                    nation,
                    source,
                    &turn,
                    &technology,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &ministers,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units.as_readonly(),
                    &navy,
                )
            },
        ),
        DiplomacyPolicy::NonAggressionPact => true,
        DiplomacyPolicy::PeaceTreaty => {
            let join = evaluate_join_war(nation, source, world);
            world.access(|mut pending: ResMut<PendingWorkState>| {
                if join {
                    add_treaty_event(
                        InterNationNewsKind::NationJoinedWar,
                        nation.nation(),
                        source,
                        &mut pending,
                    );
                }
            });
            join
        }
        DiplomacyPolicy::JoinEmpireWithWarEntanglements => {
            !has_alliance_guard(source, nation.nation(), world.resource())
        }
        _ => false,
    })
}

pub(super) fn apply_offer_decision(
    nation: MajorNationId,
    proposal: DiplomacyProposal,
    accept: bool,
    world: &mut World,
) {
    let DiplomacyProposal { source, policy } = proposal;
    if !accept {
        reject_diplomacy_offer(nation, proposal, world);
        return;
    }
    match policy {
        DiplomacyPolicy::JoinEmpire => {
            change_master(nation.nation(), source, world);
            add_treaty_event(
                InterNationNewsKind::JoinEmpireAccepted,
                nation.nation(),
                source,
                &mut world.resource_mut::<PendingWorkState>(),
            );
        }
        DiplomacyPolicy::Alliance => {
            world.access(
                |turn: Res<TurnState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut pending: ResMut<PendingWorkState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 mut rivals: Query<&mut Rivals>,
                 consortiums: Query<&Consortium>| {
                    set_nation_pair_relationship(
                        nation.nation(),
                        source,
                        DiplomaticRelationship::Alliance,
                        true,
                        &turn,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &mut rivals,
                        &consortiums,
                        &mut pending,
                    );
                    add_treaty_event(
                        InterNationNewsKind::AllianceAccepted,
                        nation.nation(),
                        source,
                        &mut pending,
                    );
                },
            );
            queue_wars_against_enemies_of(nation.nation(), source, None, world);
        }
        DiplomacyPolicy::NonAggressionPact => {
            world.access(
                |turn: Res<TurnState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut pending: ResMut<PendingWorkState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 mut rivals: Query<&mut Rivals>,
                 consortiums: Query<&Consortium>| {
                    set_nation_pair_relationship(
                        nation.nation(),
                        source,
                        DiplomaticRelationship::NonAggressionPact,
                        true,
                        &turn,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &mut rivals,
                        &consortiums,
                        &mut pending,
                    );
                    add_treaty_event(
                        InterNationNewsKind::NonAggressionPactAccepted,
                        nation.nation(),
                        source,
                        &mut pending,
                    );
                },
            );
        }
        DiplomacyPolicy::PeaceTreaty => {
            world.access(
                |turn: Res<TurnState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut pending: ResMut<PendingWorkState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 mut rivals: Query<&mut Rivals>,
                 consortiums: Query<&Consortium>| {
                    set_nation_pair_relationship(
                        nation.nation(),
                        source,
                        DiplomaticRelationship::Peace,
                        true,
                        &turn,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &mut rivals,
                        &consortiums,
                        &mut pending,
                    );
                    add_treaty_event(
                        InterNationNewsKind::PeaceTreatyAccepted,
                        nation.nation(),
                        source,
                        &mut pending,
                    );
                },
            );
            if MajorNationId::from_nation(source).is_some() {
                peace_allies_fighting(nation.nation(), source, world);
            }
        }
        DiplomacyPolicy::JoinEmpireWithWarEntanglements
            if world.access(
                |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                    !is_auto(nation, &nations, &autos)
                },
            ) =>
        {
            queue_wars_against_enemies_of(nation.nation(), source, Some(source), world);
            return;
        }
        DiplomacyPolicy::JoinEmpireWithWarEntanglements => {
            change_master(source, nation.nation(), world);
            add_treaty_event(
                InterNationNewsKind::JoinEmpireAccepted,
                source,
                nation.nation(),
                &mut world.resource_mut::<PendingWorkState>(),
            );
        }
        _ => {}
    }

    if let Some(source_major) = MajorNationId::from_nation(source)
        && world.access(
            |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                event_eligible(source, &nations, &statuses)
            },
        )
    {
        add_diplomacy_notice(source_major, nation.nation(), policy.retail(), world);
    }
}

fn reject_diplomacy_offer(nation: MajorNationId, proposal: DiplomacyProposal, world: &mut World) {
    let DiplomacyProposal { source, policy } = proposal;
    if let Some(source_major) = MajorNationId::from_nation(source) {
        add_diplomacy_notice(source_major, nation.nation(), -policy.retail(), world);
    }
    let news = match policy {
        DiplomacyPolicy::JoinEmpire => Some(InterNationNewsKind::JoinEmpireRejected),
        DiplomacyPolicy::Alliance => Some(InterNationNewsKind::AllianceRejected),
        DiplomacyPolicy::NonAggressionPact => Some(InterNationNewsKind::NonAggressionPactRejected),
        DiplomacyPolicy::PeaceTreaty => Some(InterNationNewsKind::PeaceTreatyRejected),
        _ => None,
    };
    world.access(|mut pending: ResMut<PendingWorkState>| {
        if let Some(news) = news {
            add_treaty_event(news, source, nation.nation(), &mut pending);
        }
    });
}
