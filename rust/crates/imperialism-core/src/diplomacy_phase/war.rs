use super::*;
use crate::diplomacy_phase::change_master::change_master;
use crate::diplomacy_phase::relationships::apply_peace_relationship;
use crate::diplomacy_phase::scores::{
    accept_peace_number, army_pair_ratio, army_pair_standing, army_ratio_with_secondary,
    army_standing_pair, navy_pair_ratio, navy_pair_standing, navy_ratio_with_secondary,
    navy_standing_pair, peace_threat, war_number,
};
use crate::military::is_capitol_threatened;
use crate::ocean::first_port_zone_for_nation;
use crate::territory::are_nations_border_linked;
use bevy_ecs::prelude::Query;

pub(super) fn queue_war(
    source: NationId,
    target: NationId,
    annex: Option<NationId>,
    turn: &TurnState,
    map: &mut MapMgr,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    if let Some(major) = MajorNationId::from_nation(source)
        && is_auto(major, nations)
    {
        set_enemy(major, target, turn, map, ocean, diplomacy, nations, pending);
    }
    pending.war_transitions.insert(
        0,
        WarTransition {
            first: source,
            second: target,
        },
    );
    set_nation_pair_relationship(
        source,
        target,
        DiplomaticRelationship::War,
        true,
        turn,
        diplomacy,
        nations,
        pending,
    );
    if let Some(minor) = annex
        && owner_slot(minor, nations) != source
    {
        change_master(
            minor,
            source,
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    }
}

pub(super) fn process_one_queued_war(
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    navy: &FightingShips,
    pending: &mut PendingWorkState,
) -> TurnContinuation {
    let Some(pair) = pending.war_transitions.first().copied() else {
        return TurnContinuation::None;
    };
    pending.war_transitions.remove(0);
    if !at_war(pair.first, pair.second, diplomacy) {
        set_nation_pair_relationship(
            pair.first,
            pair.second,
            DiplomaticRelationship::War,
            false,
            turn,
            diplomacy,
            nations,
            pending,
        );
    }
    if let Some(target) = MajorNationId::from_nation(pair.second) {
        if is_auto(target, nations) {
            set_enemy(
                target, pair.first, turn, map, ocean, diplomacy, nations, pending,
            );
        }
        add_diplomacy_notice(
            target,
            pair.first,
            DiplomacyPolicy::DeclareWar.retail(),
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    }
    add_treaty_event(
        InterNationNewsKind::WarDeclaredAgainstSubject,
        pair.second,
        pair.first,
        pending,
    );
    add_treaty_event(
        InterNationNewsKind::WarDeclaredBySubject,
        pair.first,
        pair.second,
        pending,
    );
    if MajorNationId::from_nation(pair.second).is_some()
        && let Some(source) = MajorNationId::from_nation(pair.first)
    {
        add_diplomacy_notice(
            source,
            pair.second,
            0xc8,
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    }
    continue_war_reactions(
        pair.first,
        pair.second,
        0,
        turn,
        map,
        provinces,
        owners,
        ocean,
        rng,
        technology,
        diplomacy,
        nations,
        units,
        civilian_units,
        navy,
        pending,
    )
}

pub(super) fn continue_war_reactions(
    first: NationId,
    second: NationId,
    start: u8,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    navy: &FightingShips,
    pending: &mut PendingWorkState,
) -> TurnContinuation {
    if MajorNationId::from_nation(second).is_none() {
        if start == 0
            && is_independent(second, nations)
            && let Some(favorite) = favorite_with_embassy(second, rng, diplomacy, nations)
        {
            let kind = if at_war(favorite.nation(), first, diplomacy) {
                DiplomacyWarJoinKind::AnnexMinor
            } else {
                DiplomacyWarJoinKind::DefendMinor
            };
            if nations.majors[&favorite].auto.is_none() {
                return TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                    nation: favorite,
                    target: second,
                    source: first,
                    kind,
                    cursor: 1,
                });
            }
            ai_handle_minor_war(
                favorite,
                second,
                first,
                turn,
                map,
                provinces,
                owners,
                ocean,
                rng,
                technology,
                diplomacy,
                nations,
                units,
                civilian_units,
                navy,
                pending,
            );
        }
        return TurnContinuation::None;
    }

    let mut cursor = start;
    while cursor < MajorNationId::COUNT {
        let other = MajorNationId::new(cursor);
        cursor += 1;
        if diplomacy.relationships[second][other.nation()] != DiplomaticRelationship::Alliance
            || at_war(other.nation(), first, diplomacy)
        {
            continue;
        }
        if nations.majors[&other].auto.is_none() {
            return TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                nation: other,
                target: second,
                source: first,
                kind: DiplomacyWarJoinKind::JoinTargetAlly,
                cursor,
            });
        }
        ai_handle_role_swap(
            other,
            second,
            first,
            false,
            turn,
            map,
            provinces,
            owners,
            ocean,
            rng,
            technology,
            diplomacy,
            nations,
            units,
            civilian_units,
            navy,
            pending,
        );
    }
    while cursor < MajorNationId::COUNT * 2 {
        let other = MajorNationId::new(cursor - MajorNationId::COUNT);
        cursor += 1;
        if diplomacy.relationships[first][other.nation()] != DiplomaticRelationship::Alliance
            || at_war(other.nation(), second, diplomacy)
        {
            continue;
        }
        if nations.majors[&other].auto.is_none() {
            return TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                nation: other,
                target: second,
                source: first,
                kind: DiplomacyWarJoinKind::JoinSourceAlly,
                cursor,
            });
        }
        ai_handle_role_swap(
            other,
            second,
            first,
            true,
            turn,
            map,
            provinces,
            owners,
            ocean,
            rng,
            technology,
            diplomacy,
            nations,
            units,
            civilian_units,
            navy,
            pending,
        );
    }
    TurnContinuation::None
}

pub(super) fn apply_war_join_decision(
    prompt: DiplomacyWarJoinPrompt,
    accept: bool,
    turn: &TurnState,
    map: &mut MapMgr,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    let nation = prompt.nation.nation();
    match prompt.kind {
        DiplomacyWarJoinKind::DefendMinor if accept => {
            queue_war(
                nation,
                prompt.source,
                Some(prompt.target),
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        }
        DiplomacyWarJoinKind::AnnexMinor if accept => {
            if owner_slot(prompt.target, nations) != nation {
                change_master(
                    prompt.target,
                    nation,
                    turn,
                    map,
                    ocean,
                    rng,
                    diplomacy,
                    nations,
                    units,
                    civilian_units,
                    pending,
                );
            }
        }
        DiplomacyWarJoinKind::JoinTargetAlly if accept => {
            queue_war(
                nation,
                prompt.source,
                None,
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        }
        DiplomacyWarJoinKind::JoinTargetAlly => {
            apply_peace_relationship(
                nation,
                prompt.target,
                true,
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        }
        DiplomacyWarJoinKind::JoinSourceAlly if accept => {
            queue_war(
                nation,
                prompt.target,
                None,
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        }
        DiplomacyWarJoinKind::JoinSourceAlly => {
            apply_peace_relationship(
                nation,
                prompt.source,
                false,
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        }
        _ => {}
    }
}

pub(super) fn ai_handle_minor_war(
    nation: MajorNationId,
    minor: NationId,
    attacker: NationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    navy: &FightingShips,
    pending: &mut PendingWorkState,
) {
    let mut beatable = [false; MAJOR_NATION_COUNT];
    let mut all_beatable = true;
    for other in majors() {
        if !all_beatable {
            break;
        }
        if !event_eligible(other.nation(), nations) || other == nation {
            continue;
        }
        if at_war(nation.nation(), other.nation(), diplomacy)
            || !at_war(minor, other.nation(), diplomacy)
        {
            continue;
        }
        let score =
            if are_nations_border_linked(minor, nation.nation(), map, provinces, owners, nations) {
                army_ratio_with_secondary(
                    nation,
                    attacker,
                    minor,
                    map,
                    provinces,
                    owners,
                    technology,
                    diplomacy,
                    nations,
                    &units.as_readonly(),
                    navy,
                ) + army_standing_pair(
                    nation,
                    attacker,
                    minor,
                    map,
                    provinces,
                    owners,
                    technology,
                    diplomacy,
                    nations,
                    &units.as_readonly(),
                    navy,
                )
            } else {
                navy_ratio_with_secondary(
                    nation,
                    attacker,
                    minor,
                    map,
                    provinces,
                    owners,
                    technology,
                    diplomacy,
                    nations,
                    &units.as_readonly(),
                    navy,
                ) + navy_standing_pair(
                    nation,
                    attacker,
                    minor,
                    map,
                    provinces,
                    owners,
                    technology,
                    diplomacy,
                    nations,
                    &units.as_readonly(),
                    navy,
                )
            };
        if war_number(nation, nations) > score {
            all_beatable = false;
        } else {
            beatable[usize::from(other.get())] = true;
        }
    }
    if !all_beatable {
        return;
    }
    for other in majors() {
        if beatable[usize::from(other.get())] {
            queue_war(
                nation.nation(),
                other.nation(),
                Some(minor),
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        }
    }
    if owner_slot(minor, nations) != nation.nation() {
        change_master(
            minor,
            nation.nation(),
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    }
}

pub(super) fn ai_handle_role_swap(
    nation: MajorNationId,
    target: NationId,
    source: NationId,
    swap: bool,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    navy: &FightingShips,
    pending: &mut PendingWorkState,
) {
    let already = if swap {
        at_war(nation.nation(), target, diplomacy)
    } else {
        at_war(nation.nation(), source, diplomacy)
    };
    if already {
        return;
    }
    let Some(source_major) = MajorNationId::from_nation(source) else {
        return;
    };
    let Some(target_major) = MajorNationId::from_nation(target) else {
        return;
    };
    let combined =
        if are_nations_border_linked(source, nation.nation(), map, provinces, owners, nations) {
            army_pair_ratio(
                nation,
                source_major,
                target_major,
                swap,
                technology,
                diplomacy,
                nations,
                &units.as_readonly(),
                navy,
            ) + army_pair_standing(
                nation,
                source_major,
                target_major,
                swap,
                technology,
                diplomacy,
                nations,
                &units.as_readonly(),
                navy,
            )
        } else {
            navy_pair_ratio(
                nation,
                source_major,
                target_major,
                swap,
                technology,
                diplomacy,
                nations,
                &units.as_readonly(),
                navy,
            ) + navy_pair_standing(
                nation,
                source_major,
                target_major,
                swap,
                technology,
                diplomacy,
                nations,
                &units.as_readonly(),
                navy,
            )
        };
    if war_number(nation, nations) <= combined {
        if swap {
            queue_war(
                nation.nation(),
                target,
                None,
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        } else {
            queue_war(
                nation.nation(),
                source,
                None,
                turn,
                map,
                ocean,
                rng,
                diplomacy,
                nations,
                units,
                civilian_units,
                pending,
            );
        }
        return;
    }
    if swap {
        apply_peace_relationship(
            nation.nation(),
            source,
            false,
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    } else {
        apply_peace_relationship(
            nation.nation(),
            target,
            true,
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    }
}

pub(super) fn evaluate_join_war(
    nation: MajorNationId,
    target: NationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    ocean: &Ocean,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    navy: &FightingShips,
    landings: &Landings,
    pending: &mut PendingWorkState,
) -> bool {
    let Some(target_major) = MajorNationId::from_nation(target) else {
        return false;
    };
    if is_capitol_threatened(
        target_major,
        map,
        provinces,
        owners,
        forts,
        ocean,
        technology,
        diplomacy,
        nations,
        &units.as_readonly(),
        navy,
        landings,
    ) {
        return false;
    }
    if accept_peace_number(nation, nations)
        < peace_threat(
            nation,
            target_major,
            map,
            provinces,
            owners,
            technology,
            diplomacy,
            nations,
            &units.as_readonly(),
            navy,
        )
    {
        peace_allies_fighting(
            nation.nation(),
            target,
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
        add_treaty_event(
            InterNationNewsKind::NationJoinedWar,
            target,
            nation.nation(),
            pending,
        );
        return true;
    }
    false
}

pub(super) fn peace_allies_fighting(
    nation: NationId,
    enemy: NationId,
    turn: &TurnState,
    map: &mut MapMgr,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    let allies: Vec<_> = majors()
        .filter(|&ally| {
            event_eligible(ally.nation(), nations)
                && diplomacy.relationships[nation][ally.nation()]
                    == DiplomaticRelationship::Alliance
                && at_war(ally.nation(), enemy, diplomacy)
        })
        .collect();
    for ally in allies {
        apply_peace_relationship(
            nation,
            ally.nation(),
            true,
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    }
}

pub(super) fn queue_wars_against_enemies_of(
    nation: NationId,
    partner: NationId,
    annex: Option<NationId>,
    turn: &TurnState,
    map: &mut MapMgr,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    units: &mut Armies,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
) {
    let enemies: Vec<_> = majors()
        .filter(|&other| {
            event_eligible(other.nation(), nations)
                && at_war(other.nation(), partner, diplomacy)
                && !at_war(nation, other.nation(), diplomacy)
        })
        .collect();
    for other in enemies {
        queue_war(
            nation,
            other.nation(),
            annex,
            turn,
            map,
            ocean,
            rng,
            diplomacy,
            nations,
            units,
            civilian_units,
            pending,
        );
    }
}

pub(crate) fn set_enemy(
    nation: MajorNationId,
    target: NationId,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    pending: &mut PendingWorkState,
) {
    if has_active_candidates(nation, turn, diplomacy, nations, pending) {
        let others: Vec<_> = NationId::all()
            .filter(|&other| other != nation.nation() && !at_war(other, nation.nation(), diplomacy))
            .collect();
        for other in others {
            stop_being_enemies_with(nation, other, map, ocean, nations);
        }
    }
    nations.majors[&nation].economy.candidate_nation_flags[target] = 1;
    if nations
        .common(target)
        .is_none_or(|common| common.owned_regions().is_empty())
    {
        return;
    }
    if matches!(status_of(target, nations), CountryStatus::ProtectorateOf(_)) {
        return;
    }
    set_ai_zone_target(
        nation,
        target,
        AiTargetState::Candidate,
        map,
        ocean,
        nations,
    );
}

pub(crate) fn stop_being_enemies_with(
    nation: MajorNationId,
    target: NationId,
    map: &MapMgr,
    ocean: &Ocean,
    nations: &mut Nations,
) {
    nations.majors[&nation].economy.candidate_nation_flags[target] = 0;
    if nations
        .common(target)
        .is_none_or(|common| common.owned_regions().is_empty())
    {
        return;
    }
    set_ai_zone_target(nation, target, AiTargetState::Unmarked, map, ocean, nations);
}

pub(super) fn set_ai_zone_target(
    nation: MajorNationId,
    target: NationId,
    flag: AiTargetState,
    map: &MapMgr,
    ocean: &Ocean,
    nations: &mut Nations,
) {
    let Some(zone) = first_port_zone_for_nation(target, map, ocean) else {
        return;
    };
    let Some(targets) = nations.majors[&nation]
        .auto
        .as_mut()
        .map(|auto| &mut auto.zone_targets)
    else {
        return;
    };
    let index = usize::from(zone.get());
    if let Some(entry) = targets.get_mut(index) {
        *entry = flag;
    }
}
