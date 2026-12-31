use super::*;
use crate::diplomacy_phase::change_master::change_master;
use crate::diplomacy_phase::relationships::set_relationship;
use crate::diplomacy_phase::scores::passes_alliance_strength;
use crate::diplomacy_phase::war::{
    evaluate_join_war, peace_allies_fighting, process_one_queued_war, queue_wars_against_enemies_of,
};
use crate::trade::reset_diplomacy_commitments;

pub(super) fn give_grant_to(
    source: MajorNationId,
    target: NationId,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    let Some(grant) = nations.majors[&source].economy.diplomacy_grants_by_nation[target] else {
        return;
    };
    if grant.amount <= 0 {
        return;
    }

    if let Some(common) = nations.common_mut(target) {
        common.treasury += grant.amount;
    }
    nations.majors[&source].economy.grant_total_cost -= grant.amount;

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
    );
}

pub(super) fn add_diplomacy_offer(
    target: NationId,
    source: NationId,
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
    if let Some(major) = MajorNationId::from_nation(target) {
        if is_auto(major, nations) {
            match policy {
                DiplomacyPolicy::JoinEmpire | DiplomacyPolicy::NonAggressionPact => return,
                DiplomacyPolicy::Alliance | DiplomacyPolicy::JoinEmpireWithWarEntanglements
                    if has_alliance_guard(source, target, diplomacy) =>
                {
                    return;
                }
                _ => {}
            }
        }
        insert_sorted_proposal(major, DiplomacyProposal { source, policy }, rng, pending);
        return;
    }

    add_minor_diplomacy_offer(
        target,
        source,
        policy,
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

pub(super) fn add_minor_diplomacy_offer(
    target: NationId,
    source: NationId,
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
    match policy {
        DiplomacyPolicy::JoinEmpire => {
            let accepted = is_independent(target, nations)
                && minor_would_accept_join_empire(target, source, diplomacy, nations);
            if accepted {
                if has_alliance_guard(target, source, diplomacy) {
                    if let Some(major) = MajorNationId::from_nation(source) {
                        insert_sorted_proposal(
                            major,
                            DiplomacyProposal {
                                source: target,
                                policy: DiplomacyPolicy::JoinEmpireWithWarEntanglements,
                            },
                            rng,
                            pending,
                        );
                    }
                } else {
                    change_master(
                        target,
                        source,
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
                add_treaty_event(
                    InterNationNewsKind::JoinEmpireAccepted,
                    target,
                    source,
                    pending,
                );
                return;
            }
            if let Some(major) = MajorNationId::from_nation(source) {
                add_diplomacy_notice(
                    major,
                    target,
                    -policy.retail(),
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
            add_treaty_event(
                InterNationNewsKind::JoinEmpireRejected,
                source,
                target,
                pending,
            );
        }
        DiplomacyPolicy::NonAggressionPact if is_independent(target, nations) => {
            set_nation_pair_relationship(
                target,
                source,
                DiplomaticRelationship::NonAggressionPact,
                true,
                turn,
                diplomacy,
                nations,
                pending,
            );
            if let Some(major) = MajorNationId::from_nation(source) {
                add_diplomacy_notice(
                    major,
                    target,
                    policy.retail(),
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
            add_treaty_event(
                InterNationNewsKind::NonAggressionPactAccepted,
                target,
                source,
                pending,
            );
        }
        DiplomacyPolicy::PeaceTreaty if is_independent(target, nations) => {
            set_nation_pair_relationship(
                target,
                source,
                DiplomaticRelationship::Peace,
                true,
                turn,
                diplomacy,
                nations,
                pending,
            );
            if let Some(major) = MajorNationId::from_nation(source) {
                add_diplomacy_notice(
                    major,
                    target,
                    policy.retail(),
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
            add_treaty_event(
                InterNationNewsKind::PeaceTreatyAccepted,
                target,
                source,
                pending,
            );
        }
        _ => {}
    }
}

pub(super) fn add_diplomacy_notice(
    nation: MajorNationId,
    source: NationId,
    code: i16,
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
    if nations.majors[&nation].economy.diplomacy_eligible {
        insert_sorted_notice(nation, DiplomacyNotice { source, code }, rng, pending);
    }

    if code == DiplomacyPolicy::PeaceTreaty.retail() && MajorNationId::from_nation(source).is_some()
    {
        peace_allies_fighting(
            nation.nation(),
            source,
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

    if code != DiplomacyPolicy::Alliance.retail() {
        return;
    }
    queue_wars_against_enemies_of(
        nation.nation(),
        source,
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
}

pub(super) fn reply_to_diplomacy_offers_from(
    start_nation: u8,
    start_index: usize,
    turn: &mut TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    navy: &Navy,
    pending: &mut PendingWorkState,
) -> TurnContinuation {
    for nation in MajorNationId::all().skip(usize::from(start_nation)) {
        if !nations.major_is_present(nation) {
            continue;
        }
        let first = if nation.get() == start_nation {
            start_index
        } else {
            0
        };
        let count = pending.nations[nation].proposals.len();
        for index in first..count {
            let proposal = pending.nations[nation].proposals[index];
            let Some(accept) = automatic_reply(
                nation,
                proposal,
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
            ) else {
                return TurnContinuation::DiplomacyOffer { nation, index };
            };
            apply_offer_decision(
                nation,
                proposal,
                accept,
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
        reset_diplomacy_commitments(nation, nations);
    }
    process_one_queued_war(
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
    )
}

/// Matching proposals and ineligible alliances resolve even for a
/// human nation. Stop only when the player must choose.
fn automatic_reply(
    nation: MajorNationId,
    proposal: DiplomacyProposal,
    turn: &mut TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    navy: &Navy,
    pending: &mut PendingWorkState,
) -> Option<bool> {
    let DiplomacyProposal { source, policy } = proposal;
    let recipient = &nations.majors[&nation];
    // TGreatPower checks the cooldown before comparing policies. The
    // foreign minister replies independently of the player's cooldown.
    if !recipient.is_auto() {
        if turn.turn_cooldown_defer_counter > 0 {
            return Some(false);
        }
        turn.turn_cooldown_defer_counter = 0;
    }
    if recipient.economy.diplomacy_policy_by_nation[source] == Some(policy) {
        return Some(true);
    }
    if policy == DiplomacyPolicy::Alliance
        && diplomacy.relationships[nation.nation()][source] != DiplomaticRelationship::Peace
    {
        return Some(false);
    }
    if !recipient.is_auto() {
        return None;
    }

    Some(match policy {
        DiplomacyPolicy::JoinEmpire => false,
        DiplomacyPolicy::Alliance => passes_alliance_strength(
            nation,
            source,
            turn,
            technology,
            diplomacy,
            nations,
            &military_units.as_readonly(),
            navy,
        ),
        DiplomacyPolicy::NonAggressionPact => true,
        DiplomacyPolicy::PeaceTreaty => {
            let join = evaluate_join_war(
                nation,
                source,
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
            if join {
                add_treaty_event(
                    InterNationNewsKind::NationJoinedWar,
                    nation.nation(),
                    source,
                    pending,
                );
            }
            join
        }
        DiplomacyPolicy::JoinEmpireWithWarEntanglements => {
            !has_alliance_guard(source, nation.nation(), diplomacy)
        }
        _ => false,
    })
}

pub(super) fn apply_offer_decision(
    nation: MajorNationId,
    proposal: DiplomacyProposal,
    accept: bool,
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
    let DiplomacyProposal { source, policy } = proposal;
    if !accept {
        reject_diplomacy_offer(
            nation,
            proposal,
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
        return;
    }
    match policy {
        DiplomacyPolicy::JoinEmpire => {
            change_master(
                nation.nation(),
                source,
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
            add_treaty_event(
                InterNationNewsKind::JoinEmpireAccepted,
                nation.nation(),
                source,
                pending,
            );
        }
        DiplomacyPolicy::Alliance => {
            set_nation_pair_relationship(
                nation.nation(),
                source,
                DiplomaticRelationship::Alliance,
                true,
                turn,
                diplomacy,
                nations,
                pending,
            );
            add_treaty_event(
                InterNationNewsKind::AllianceAccepted,
                nation.nation(),
                source,
                pending,
            );
            queue_wars_against_enemies_of(
                nation.nation(),
                source,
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
        }
        DiplomacyPolicy::NonAggressionPact => {
            set_nation_pair_relationship(
                nation.nation(),
                source,
                DiplomaticRelationship::NonAggressionPact,
                true,
                turn,
                diplomacy,
                nations,
                pending,
            );
            add_treaty_event(
                InterNationNewsKind::NonAggressionPactAccepted,
                nation.nation(),
                source,
                pending,
            );
        }
        DiplomacyPolicy::PeaceTreaty => {
            set_nation_pair_relationship(
                nation.nation(),
                source,
                DiplomaticRelationship::Peace,
                true,
                turn,
                diplomacy,
                nations,
                pending,
            );
            add_treaty_event(
                InterNationNewsKind::PeaceTreatyAccepted,
                nation.nation(),
                source,
                pending,
            );
            if MajorNationId::from_nation(source).is_some() {
                peace_allies_fighting(
                    nation.nation(),
                    source,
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
        DiplomacyPolicy::JoinEmpireWithWarEntanglements if !is_auto(nation, nations) => {
            queue_wars_against_enemies_of(
                nation.nation(),
                source,
                Some(source),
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
            return;
        }
        DiplomacyPolicy::JoinEmpireWithWarEntanglements => {
            change_master(
                source,
                nation.nation(),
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
            add_treaty_event(
                InterNationNewsKind::JoinEmpireAccepted,
                source,
                nation.nation(),
                pending,
            );
        }
        _ => {}
    }

    if let Some(source_major) = MajorNationId::from_nation(source)
        && event_eligible(source, nations)
    {
        add_diplomacy_notice(
            source_major,
            nation.nation(),
            policy.retail(),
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

fn reject_diplomacy_offer(
    nation: MajorNationId,
    proposal: DiplomacyProposal,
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
    let DiplomacyProposal { source, policy } = proposal;
    if let Some(source_major) = MajorNationId::from_nation(source) {
        add_diplomacy_notice(
            source_major,
            nation.nation(),
            -policy.retail(),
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
    let news = match policy {
        DiplomacyPolicy::JoinEmpire => Some(InterNationNewsKind::JoinEmpireRejected),
        DiplomacyPolicy::Alliance => Some(InterNationNewsKind::AllianceRejected),
        DiplomacyPolicy::NonAggressionPact => Some(InterNationNewsKind::NonAggressionPactRejected),
        DiplomacyPolicy::PeaceTreaty => Some(InterNationNewsKind::PeaceTreatyRejected),
        _ => None,
    };
    if let Some(news) = news {
        add_treaty_event(news, source, nation.nation(), pending);
    }
}
