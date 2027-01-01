use super::*;
use imperialism_model::{
    AutoGreatPowerState, Consortium, CountryStatus, DiplomacyState, DiplomaticMissionLevel,
    DiplomaticRelationship, InterNationNewsKind, MajorNationId, MinorNationId, NationEntities,
    NationId, PendingWorkState, Rivals, TradePolicies, TradePolicyScore, TurnState, at_war,
};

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
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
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
        copy_colony_standings_from(source, diplomacy, nations, statuses);
    }
    if MajorNationId::from_nation(target).is_some() {
        copy_colony_standings_from(target, diplomacy, nations, statuses);
    }
}

pub(super) fn copy_colony_standings_from(
    master: NationId,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) {
    for minor in MinorNationId::all() {
        if nations.contains(minor)
            && *nations.read(minor, statuses) == CountryStatus::ColonyOf(master)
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
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &mut Query<&mut TradePolicies>,
    rivals: &mut Query<&mut Rivals>,
    consortiums: &Query<&Consortium>,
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
            statuses,
            trade_policies,
            rivals,
            consortiums,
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
            statuses,
            trade_policies,
            rivals,
            consortiums,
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
            set_relationship(source, target, standing + 10, diplomacy, nations, statuses);
        }
        DiplomaticRelationship::Peace => {
            if diplomacy.standings[source][target] <= 0x31 {
                set_relationship(source, target, 0x32, diplomacy, nations, statuses);
            }
            if let Some(major) = MajorNationId::from_nation(source) {
                nations.write(major, rivals).0[target] = 0;
            }
            if let Some(major) = MajorNationId::from_nation(target) {
                nations.write(major, rivals).0[source] = 0;
            }
            if MajorNationId::from_nation(source).is_some()
                && MajorNationId::from_nation(target).is_some()
            {
                set_mission_level(source, target, DiplomaticMissionLevel::Embassy, diplomacy);
                set_pair_trade_policy(
                    source,
                    target,
                    TradePolicyScore::NEUTRAL,
                    nations,
                    trade_policies,
                );
            }
        }
        DiplomaticRelationship::JoinedEmpire => {
            set_relationship(source, target, 0xff, diplomacy, nations, statuses);
        }
        DiplomaticRelationship::War => {
            let source_independent = is_independent(source, nations, statuses);
            let target_not_colony = nations
                .get(target, statuses)
                .is_some_and(|nation| !matches!(*nation, CountryStatus::ColonyOf(_)));
            if source_independent && target_not_colony {
                add_treaty_event(
                    InterNationNewsKind::WarWithIndependentMinor,
                    source,
                    target,
                    pending,
                );
            }
            set_pair_trade_policy(
                source,
                target,
                TradePolicyScore::BOYCOTT,
                nations,
                trade_policies,
            );
            set_mission_level(source, target, DiplomaticMissionLevel::None, diplomacy);
            if update_standing {
                inflict_war_penalty(
                    source,
                    target,
                    true,
                    diplomacy,
                    nations,
                    statuses,
                    consortiums,
                );
            }
        }
    }
}

pub(super) fn set_pair_trade_policy(
    source: NationId,
    target: NationId,
    policy: TradePolicyScore,
    nations: &NationEntities,
    trade_policies: &mut Query<&mut TradePolicies>,
) {
    set_one_trade(source, target, policy, nations, trade_policies);
    set_one_trade(target, source, policy, nations, trade_policies);
}

pub(super) fn set_one_trade(
    source: NationId,
    target: NationId,
    policy: TradePolicyScore,
    nations: &NationEntities,
    trade_policies: &mut Query<&mut TradePolicies>,
) {
    if nations.contains(source) && target != source {
        nations.write(source, trade_policies).0[target] = policy;
    }
}

pub(super) fn dispatch_aligned_minor_relationship(
    master: NationId,
    counterpart: NationId,
    relationship: DiplomaticRelationship,
    turn: &TurnState,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &mut Query<&mut TradePolicies>,
    rivals: &mut Query<&mut Rivals>,
    consortiums: &Query<&Consortium>,
    pending: &mut PendingWorkState,
) {
    for minor in MinorNationId::all() {
        if !(nations.contains(minor)
            && *nations.read(minor, statuses) == CountryStatus::ColonyOf(master))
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
                statuses,
                trade_policies,
                rivals,
                consortiums,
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
                statuses,
                trade_policies,
                rivals,
                consortiums,
                pending,
            );
        }
    }
}

pub(crate) fn apply_peace_relationship(
    source: NationId,
    target: NationId,
    inflict_penalty: bool,
    world: &mut World,
) {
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
                source,
                target,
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
            if inflict_penalty {
                inflict_war_penalty(
                    source,
                    target,
                    false,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &consortiums,
                );
            }
        },
    );
    if let Some(major) = MajorNationId::from_nation(target)
        && world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                nations.get(major, &autos).is_none()
            },
        )
    {
        add_diplomacy_notice(major, source, 0x139, world);
    }
    add_treaty_event(
        InterNationNewsKind::PeaceRelationshipPropagated,
        target,
        source,
        &mut world.resource_mut::<PendingWorkState>(),
    );
}

pub(super) fn inflict_war_penalty(
    source: NationId,
    target: NationId,
    war_cut: bool,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    consortiums: &Query<&Consortium>,
) {
    let pair_standing = diplomacy.standings[source][target];
    if war_cut {
        if pair_standing - 0x32 < 0x31 {
            set_relationship(
                source,
                target,
                pair_standing - 0x32,
                diplomacy,
                nations,
                statuses,
            );
        } else {
            set_relationship(source, target, 0x31, diplomacy, nations, statuses);
        }
    } else {
        let adjustment = ((0x5a - i32::from(pair_standing)) * i32::from(pair_standing)) / 200;
        let delta = adjustment as i16;
        if delta < 0 {
            set_relationship(
                source,
                target,
                pair_standing + delta,
                diplomacy,
                nations,
                statuses,
            );
        }
    }

    for candidate in NationId::all() {
        if !event_eligible(candidate, nations, statuses)
            || candidate == source
            || candidate == target
            || !is_independent(candidate, nations, statuses)
        {
            continue;
        }
        let divisor = if MajorNationId::from_nation(target).is_none() {
            if MajorNationId::from_nation(candidate).is_none() {
                if in_consortium_with(candidate, source, nations, consortiums) {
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
        set_relationship(
            source,
            candidate,
            current + applied,
            diplomacy,
            nations,
            statuses,
        );
    }
}
