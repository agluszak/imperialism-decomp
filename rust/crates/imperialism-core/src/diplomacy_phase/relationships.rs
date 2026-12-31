use super::*;

pub(super) fn set_mission_level(
    source: NationId,
    target: NationId,
    level: DiplomaticMissionLevel,
    diplomacy: &mut DiplomacyState,
) {
    diplomacy.mission_levels[source][target] = level;
    diplomacy.mission_levels[target][source] = level;
}

pub(super) fn reset_mission_row(nation: NationId, diplomacy: &mut DiplomacyState) {
    for other in NationId::all() {
        diplomacy.mission_levels[nation][other] = DiplomaticMissionLevel::None;
        diplomacy.mission_levels[other][nation] = DiplomaticMissionLevel::None;
    }
}

pub(crate) fn set_relationship(
    source: NationId,
    target: NationId,
    standing: i16,
    diplomacy: &mut DiplomacyState,
    nations: &Nations,
) {
    if standing == diplomacy.standings[source][target] {
        return;
    }
    let mut clamped = standing;
    if clamped < 0 {
        clamped = 0;
    }
    if standing > 0xff && source != target {
        clamped = 0xff;
    }
    if standing <= 0x31 {
        clamped = if at_war(source, target, diplomacy) {
            standing.max(0)
        } else {
            0x32
        };
    }
    diplomacy.standings[source][target] = clamped;
    diplomacy.standings[target][source] = clamped;

    if MajorNationId::from_nation(source).is_some() {
        copy_colony_standings_from(source, diplomacy, nations);
    }
    if MajorNationId::from_nation(target).is_some() {
        copy_colony_standings_from(target, diplomacy, nations);
    }
}

pub(super) fn copy_colony_standings_from(
    master: NationId,
    diplomacy: &mut DiplomacyState,
    nations: &Nations,
) {
    for minor in MinorNationId::all() {
        if nations
            .minors
            .get(&minor)
            .is_some_and(|nation| nation.common.status() == CountryStatus::ColonyOf(master))
        {
            set_relationships_to_match(minor.nation(), master, diplomacy);
        }
    }
}

pub(super) fn set_relationships_to_match(
    destination: NationId,
    source: NationId,
    diplomacy: &mut DiplomacyState,
) {
    for other in NationId::all() {
        diplomacy.standings[destination][other] = diplomacy.standings[source][other];
        diplomacy.standings[other][destination] = diplomacy.standings[other][source];
    }
}

pub(crate) fn set_nation_pair_relationship(
    source: NationId,
    target: NationId,
    relationship: DiplomaticRelationship,
    update_standing: bool,
    turn_state: &TurnState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    pending: &mut PendingWorkState,
) {
    if diplomacy.relationships[source][target] == relationship {
        return;
    }
    diplomacy.relationships[source][target] = relationship;
    diplomacy.relationships[target][source] = relationship;
    let turn = turn_state.economic_turn as i16;
    diplomacy.relationship_turns[source][target] = Some(turn);
    diplomacy.relationship_turns[target][source] = Some(turn);

    if MajorNationId::from_nation(source).is_some() {
        dispatch_aligned_minor_relationship(
            source,
            target,
            relationship,
            turn_state,
            diplomacy,
            nations,
            pending,
        );
    }
    if MajorNationId::from_nation(target).is_some() {
        dispatch_aligned_minor_relationship(
            target,
            source,
            relationship,
            turn_state,
            diplomacy,
            nations,
            pending,
        );
    }

    match relationship {
        DiplomaticRelationship::Alliance => {
            add_treaty_event(
                InterNationNewsKind::AllianceRelationshipEstablished,
                source,
                target,
                pending,
            );
        }
        DiplomaticRelationship::NonAggressionPact => {
            let standing = diplomacy.standings[source][target];
            set_relationship(source, target, standing + 10, diplomacy, nations);
        }
        DiplomaticRelationship::Peace => {
            if diplomacy.standings[source][target] <= 0x31 {
                set_relationship(source, target, 0x32, diplomacy, nations);
            }
            if let Some(major) = MajorNationId::from_nation(source) {
                nations.majors[&major].economy.candidate_nation_flags[target] = 0;
            }
            if let Some(major) = MajorNationId::from_nation(target) {
                nations.majors[&major].economy.candidate_nation_flags[source] = 0;
            }
            if MajorNationId::from_nation(source).is_some()
                && MajorNationId::from_nation(target).is_some()
            {
                set_mission_level(source, target, DiplomaticMissionLevel::Embassy, diplomacy);
                set_pair_trade_policy(source, target, TradePolicyScore::NEUTRAL, nations);
            }
        }
        DiplomaticRelationship::JoinedEmpire => {
            set_relationship(source, target, 0xff, diplomacy, nations);
        }
        DiplomaticRelationship::War => {
            let source_independent = is_independent(source, nations);
            let target_not_colony = nations
                .common(target)
                .is_some_and(|nation| !matches!(nation.status(), CountryStatus::ColonyOf(_)));
            if source_independent && target_not_colony {
                add_treaty_event(
                    InterNationNewsKind::WarWithIndependentMinor,
                    source,
                    target,
                    pending,
                );
            }
            set_pair_trade_policy(source, target, TradePolicyScore::BOYCOTT, nations);
            set_mission_level(source, target, DiplomaticMissionLevel::None, diplomacy);
            if update_standing {
                inflict_war_penalty(source, target, true, diplomacy, nations);
            }
        }
    }
}

pub(super) fn set_pair_trade_policy(
    source: NationId,
    target: NationId,
    policy: TradePolicyScore,
    nations: &mut Nations,
) {
    set_one_trade(source, target, policy, nations);
    set_one_trade(target, source, policy, nations);
}

pub(super) fn set_one_trade(
    source: NationId,
    target: NationId,
    policy: TradePolicyScore,
    nations: &mut Nations,
) {
    if let Some(common) = nations.common_mut(source)
        && target != source
    {
        common.trade_policy_by_nation[target] = policy;
    }
}

pub(super) fn dispatch_aligned_minor_relationship(
    master: NationId,
    counterpart: NationId,
    relationship: DiplomaticRelationship,
    turn: &TurnState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    pending: &mut PendingWorkState,
) {
    for minor in MinorNationId::all() {
        if !nations
            .minors
            .get(&minor)
            .is_some_and(|nation| nation.common.status() == CountryStatus::ColonyOf(master))
        {
            continue;
        }
        if relationship == DiplomaticRelationship::War {
            if at_war(minor.nation(), counterpart, diplomacy) {
                continue;
            }
            set_nation_pair_relationship(
                minor.nation(),
                counterpart,
                DiplomaticRelationship::War,
                false,
                turn,
                diplomacy,
                nations,
                pending,
            );
        } else {
            set_nation_pair_relationship(
                minor.nation(),
                counterpart,
                DiplomaticRelationship::Peace,
                true,
                turn,
                diplomacy,
                nations,
                pending,
            );
        }
    }
}

pub(crate) fn apply_peace_relationship(
    source: NationId,
    target: NationId,
    inflict_penalty: bool,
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
    set_nation_pair_relationship(
        source,
        target,
        DiplomaticRelationship::Peace,
        true,
        turn,
        diplomacy,
        nations,
        pending,
    );
    if inflict_penalty {
        inflict_war_penalty(source, target, false, diplomacy, nations);
    }
    if let Some(major) = MajorNationId::from_nation(target)
        && nations.majors[&major].auto.is_none()
    {
        add_diplomacy_notice(
            major,
            source,
            0x139,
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
        InterNationNewsKind::PeaceRelationshipPropagated,
        target,
        source,
        pending,
    );
}

pub(super) fn inflict_war_penalty(
    source: NationId,
    target: NationId,
    war_cut: bool,
    diplomacy: &mut DiplomacyState,
    nations: &Nations,
) {
    let pair_standing = diplomacy.standings[source][target];
    if war_cut {
        if pair_standing - 0x32 < 0x31 {
            set_relationship(source, target, pair_standing - 0x32, diplomacy, nations);
        } else {
            set_relationship(source, target, 0x31, diplomacy, nations);
        }
    } else {
        let adjustment = ((0x5a - i32::from(pair_standing)) * i32::from(pair_standing)) / 200;
        let delta = adjustment as i16;
        if delta < 0 {
            set_relationship(source, target, pair_standing + delta, diplomacy, nations);
        }
    }

    for candidate in NationId::all() {
        if !event_eligible(candidate, nations)
            || candidate == source
            || candidate == target
            || !is_independent(candidate, nations)
        {
            continue;
        }
        let divisor = if MajorNationId::from_nation(target).is_none() {
            if MajorNationId::from_nation(candidate).is_none() {
                if in_consortium_with(candidate, source, nations) {
                    2
                } else {
                    4
                }
            } else {
                8
            }
        } else if MajorNationId::from_nation(candidate).is_some() {
            4
        } else {
            8
        };
        let current = diplomacy.standings[source][candidate];
        let target_candidate = diplomacy.standings[target][candidate];
        let mut adjustment =
            ((0x5a - i32::from(target_candidate)) * i32::from(pair_standing)) / (divisor * 0x32);
        if source == NationId::new(0) {
            adjustment = i32::from(adjustment as i16) / 2;
        }
        let delta = adjustment as i16;
        let applied = if current < 0x32 {
            if delta > 0 && current + delta > 0x31 {
                0x31 - current
            } else {
                delta
            }
        } else if current + delta < 0x32 {
            0x32 - current
        } else {
            delta
        };
        set_relationship(source, candidate, current + applied, diplomacy, nations);
    }
}
