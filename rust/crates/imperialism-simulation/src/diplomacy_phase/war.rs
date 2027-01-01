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
use imperialism_model::{
    AiTargetState, AutoGreatPowerState, Consortium, CountryStatus, DiplomacyPolicy, DiplomacyState,
    DiplomacyWarJoinKind, DiplomacyWarJoinPrompt, DiplomaticRelationship, Fortification, Holdings,
    HomeTile, InterNationNewsKind, MAJOR_NATION_COUNT, MajorNationId, MapMgr, Ministers,
    NationEntities, NationId, Ocean, PendingWorkState, Production, ProvinceEntities, Rivals,
    SimulationRng, Stockpile, TechnologyState, TradePolicies, TurnContinuation, TurnState,
    WarTransition, Workforce, at_war,
};

pub(super) fn queue_war(
    source: NationId,
    target: NationId,
    annex: Option<NationId>,
    world: &mut World,
) {
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         ocean: Res<Ocean>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut pending: ResMut<PendingWorkState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         mut trade_policies: Query<&mut TradePolicies>,
         mut rivals: Query<&mut Rivals>,
         mut autos: Query<&mut AutoGreatPowerState>,
         consortiums: Query<&Consortium>| {
            if let Some(major) = MajorNationId::from_nation(source)
                && is_auto(major, &nations, &autos.as_readonly())
            {
                set_enemy(
                    major,
                    target,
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
    if let Some(minor) = annex
        && world.access(
            |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                owner_slot(minor, &nations, &statuses) != source
            },
        )
    {
        change_master(minor, source, world);
    }
}

pub(super) fn process_one_queued_war(world: &mut World) -> TurnContinuation {
    let Some(pair) = world
        .resource::<PendingWorkState>()
        .war_transitions
        .first()
        .copied()
    else {
        return TurnContinuation::None;
    };
    world.access(
        |turn: Res<TurnState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut pending: ResMut<PendingWorkState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut trade_policies: Query<&mut TradePolicies>,
         mut rivals: Query<&mut Rivals>,
         consortiums: Query<&Consortium>| {
            pending.war_transitions.remove(0);
            if !at_war(pair.first, pair.second, &diplomacy) {
                set_nation_pair_relationship(
                    pair.first,
                    pair.second,
                    DiplomaticRelationship::War,
                    false,
                    &turn,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut trade_policies,
                    &mut rivals,
                    &consortiums,
                    &mut pending,
                );
            }
        },
    );
    if let Some(target) = MajorNationId::from_nation(pair.second) {
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             ocean: Res<Ocean>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut pending: ResMut<PendingWorkState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>,
             mut trade_policies: Query<&mut TradePolicies>,
             mut rivals: Query<&mut Rivals>,
             mut autos: Query<&mut AutoGreatPowerState>,
             consortiums: Query<&Consortium>| {
                if is_auto(target, &nations, &autos.as_readonly()) {
                    set_enemy(
                        target,
                        pair.first,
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
        add_diplomacy_notice(
            target,
            pair.first,
            DiplomacyPolicy::DeclareWar.retail(),
            world,
        );
    }
    world.access(|mut pending: ResMut<PendingWorkState>| {
        add_treaty_event(
            InterNationNewsKind::WarDeclaredAgainstSubject,
            pair.second,
            pair.first,
            &mut pending,
        );
        add_treaty_event(
            InterNationNewsKind::WarDeclaredBySubject,
            pair.first,
            pair.second,
            &mut pending,
        );
    });
    if MajorNationId::from_nation(pair.second).is_some()
        && let Some(source) = MajorNationId::from_nation(pair.first)
    {
        add_diplomacy_notice(source, pair.second, 0xc8, world);
    }
    continue_war_reactions(pair.first, pair.second, 0, world)
}

pub(super) fn continue_war_reactions(
    first: NationId,
    second: NationId,
    start: u8,
    world: &mut World,
) -> TurnContinuation {
    if MajorNationId::from_nation(second).is_none() {
        if world.access(
            |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                start == 0 && is_independent(second, &nations, &statuses)
            },
        ) && let Some(favorite) = world.access(
            |mut rng: ResMut<SimulationRng>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                favorite_with_embassy(second, &mut rng, &diplomacy, &nations, &statuses)
            },
        ) {
            let kind = if at_war(favorite.nation(), first, world.resource()) {
                DiplomacyWarJoinKind::AnnexMinor
            } else {
                DiplomacyWarJoinKind::DefendMinor
            };
            if world.access(
                |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                    nations.get(favorite, &autos).is_none()
                },
            ) {
                return TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                    nation: favorite,
                    target: second,
                    source: first,
                    kind,
                    cursor: 1,
                });
            }
            ai_handle_minor_war(favorite, second, first, world);
        }
        return TurnContinuation::None;
    }

    let mut cursor = start;
    while cursor < MajorNationId::COUNT {
        let other = MajorNationId::new(cursor);
        cursor += 1;
        if world.resource::<DiplomacyState>().relationships[second][other.nation()]
            != DiplomaticRelationship::Alliance
            || at_war(other.nation(), first, world.resource())
        {
            continue;
        }
        if world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                nations.get(other, &autos).is_none()
            },
        ) {
            return TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                nation: other,
                target: second,
                source: first,
                kind: DiplomacyWarJoinKind::JoinTargetAlly,
                cursor,
            });
        }
        ai_handle_role_swap(other, second, first, false, world);
    }
    while cursor < MajorNationId::COUNT * 2 {
        let other = MajorNationId::new(cursor - MajorNationId::COUNT);
        cursor += 1;
        if world.resource::<DiplomacyState>().relationships[first][other.nation()]
            != DiplomaticRelationship::Alliance
            || at_war(other.nation(), second, world.resource())
        {
            continue;
        }
        if world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                nations.get(other, &autos).is_none()
            },
        ) {
            return TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                nation: other,
                target: second,
                source: first,
                kind: DiplomacyWarJoinKind::JoinSourceAlly,
                cursor,
            });
        }
        ai_handle_role_swap(other, second, first, true, world);
    }
    TurnContinuation::None
}

pub(super) fn apply_war_join_decision(
    prompt: DiplomacyWarJoinPrompt,
    accept: bool,
    world: &mut World,
) {
    let nation = prompt.nation.nation();
    match prompt.kind {
        DiplomacyWarJoinKind::DefendMinor if accept => {
            queue_war(nation, prompt.source, Some(prompt.target), world);
        }
        DiplomacyWarJoinKind::AnnexMinor if accept => {
            if world.access(
                |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                    owner_slot(prompt.target, &nations, &statuses) != nation
                },
            ) {
                change_master(prompt.target, nation, world);
            }
        }
        DiplomacyWarJoinKind::JoinTargetAlly if accept => {
            queue_war(nation, prompt.source, None, world);
        }
        DiplomacyWarJoinKind::JoinTargetAlly => {
            apply_peace_relationship(nation, prompt.target, true, world);
        }
        DiplomacyWarJoinKind::JoinSourceAlly if accept => {
            queue_war(nation, prompt.target, None, world);
        }
        DiplomacyWarJoinKind::JoinSourceAlly => {
            apply_peace_relationship(nation, prompt.source, false, world);
        }
        _ => {}
    }
}

pub(super) fn ai_handle_minor_war(
    nation: MajorNationId,
    minor: NationId,
    attacker: NationId,
    world: &mut World,
) {
    let mut beatable = [false; MAJOR_NATION_COUNT];
    let mut all_beatable = true;
    world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         units: Armies,
         navy: FightingShips,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         ministers: Query<&Ministers>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            for other in majors() {
                if !all_beatable {
                    break;
                }
                if !event_eligible(other.nation(), &nations, &statuses) || other == nation {
                    continue;
                }
                if at_war(nation.nation(), other.nation(), &diplomacy)
                    || !at_war(minor, other.nation(), &diplomacy)
                {
                    continue;
                }
                let score = if are_nations_border_linked(
                    minor,
                    nation.nation(),
                    &map,
                    &provinces,
                    &owners,
                    &nations,
                    &holdings,
                ) {
                    army_ratio_with_secondary(
                        nation,
                        attacker,
                        minor,
                        &map,
                        &provinces,
                        &owners,
                        &technology,
                        &diplomacy,
                        &nations,
                        &holdings,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units.as_readonly(),
                        &navy,
                    ) + army_standing_pair(
                        nation,
                        attacker,
                        minor,
                        &map,
                        &provinces,
                        &owners,
                        &technology,
                        &diplomacy,
                        &nations,
                        &holdings,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units.as_readonly(),
                        &navy,
                    )
                } else {
                    navy_ratio_with_secondary(
                        nation,
                        attacker,
                        minor,
                        &map,
                        &provinces,
                        &owners,
                        &technology,
                        &diplomacy,
                        &nations,
                        &holdings,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units.as_readonly(),
                        &navy,
                    ) + navy_standing_pair(
                        nation,
                        attacker,
                        minor,
                        &map,
                        &provinces,
                        &owners,
                        &technology,
                        &diplomacy,
                        &nations,
                        &holdings,
                        &production,
                        &stockpiles,
                        &workforces,
                        &units.as_readonly(),
                        &navy,
                    )
                };
                if war_number(nation, &nations, &ministers) > score {
                    all_beatable = false;
                } else {
                    beatable[usize::from(other.get())] = true;
                }
            }
        },
    );
    if !all_beatable {
        return;
    }
    for other in majors() {
        if beatable[usize::from(other.get())] {
            queue_war(nation.nation(), other.nation(), Some(minor), world);
        }
    }
    if world.access(
        |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
            owner_slot(minor, &nations, &statuses) != nation.nation()
        },
    ) {
        change_master(minor, nation.nation(), world);
    }
}

pub(super) fn ai_handle_role_swap(
    nation: MajorNationId,
    target: NationId,
    source: NationId,
    swap: bool,
    world: &mut World,
) {
    let already = if swap {
        at_war(nation.nation(), target, world.resource())
    } else {
        at_war(nation.nation(), source, world.resource())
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
    let combined = world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         units: Armies,
         navy: FightingShips,
         nations: Res<NationEntities>,
         holdings: Query<&Holdings>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            if are_nations_border_linked(
                source,
                nation.nation(),
                &map,
                &provinces,
                &owners,
                &nations,
                &holdings,
            ) {
                army_pair_ratio(
                    nation,
                    source_major,
                    target_major,
                    swap,
                    &technology,
                    &diplomacy,
                    &nations,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units.as_readonly(),
                    &navy,
                ) + army_pair_standing(
                    nation,
                    source_major,
                    target_major,
                    swap,
                    &technology,
                    &diplomacy,
                    &nations,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units.as_readonly(),
                    &navy,
                )
            } else {
                navy_pair_ratio(
                    nation,
                    source_major,
                    target_major,
                    swap,
                    &technology,
                    &diplomacy,
                    &nations,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units.as_readonly(),
                    &navy,
                ) + navy_pair_standing(
                    nation,
                    source_major,
                    target_major,
                    swap,
                    &technology,
                    &diplomacy,
                    &nations,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units.as_readonly(),
                    &navy,
                )
            }
        },
    );
    if world.access(
        |nations: Res<NationEntities>, ministers: Query<&Ministers>| {
            war_number(nation, &nations, &ministers) <= combined
        },
    ) {
        if swap {
            queue_war(nation.nation(), target, None, world);
        } else {
            queue_war(nation.nation(), source, None, world);
        }
        return;
    }
    if swap {
        apply_peace_relationship(nation.nation(), source, false, world);
    } else {
        apply_peace_relationship(nation.nation(), target, true, world);
    }
}

pub(super) fn evaluate_join_war(
    nation: MajorNationId,
    target: NationId,
    world: &mut World,
) -> bool {
    let Some(target_major) = MajorNationId::from_nation(target) else {
        return false;
    };
    if world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         forts: Query<&Fortification>,
         ocean: Res<Ocean>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         units: Armies,
         navy: FightingShips,
         landings: Landings,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>| {
            is_capitol_threatened(
                target_major,
                &map,
                &provinces,
                &owners,
                &forts,
                &ocean,
                &technology,
                &diplomacy,
                &nations,
                &homes,
                &units.as_readonly(),
                &navy,
                &landings,
            )
        },
    ) {
        return false;
    }
    if world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         units: Armies,
         navy: FightingShips,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         ministers: Query<&Ministers>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            accept_peace_number(nation, &nations, &ministers)
                < peace_threat(
                    nation,
                    target_major,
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
                    &navy,
                )
        },
    ) {
        peace_allies_fighting(nation.nation(), target, world);
        add_treaty_event(
            InterNationNewsKind::NationJoinedWar,
            target,
            nation.nation(),
            &mut world.resource_mut::<PendingWorkState>(),
        );
        return true;
    }
    false
}

pub(super) fn peace_allies_fighting(nation: NationId, enemy: NationId, world: &mut World) {
    let allies: Vec<_> = world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            majors()
                .filter(|&ally| {
                    event_eligible(ally.nation(), &nations, &statuses)
                        && diplomacy.relationships[nation][ally.nation()]
                            == DiplomaticRelationship::Alliance
                        && at_war(ally.nation(), enemy, &diplomacy)
                })
                .collect()
        },
    );
    for ally in allies {
        apply_peace_relationship(nation, ally.nation(), true, world);
    }
}

pub(super) fn queue_wars_against_enemies_of(
    nation: NationId,
    partner: NationId,
    annex: Option<NationId>,
    world: &mut World,
) {
    let enemies: Vec<_> = world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            majors()
                .filter(|&other| {
                    event_eligible(other.nation(), &nations, &statuses)
                        && at_war(other.nation(), partner, &diplomacy)
                        && !at_war(nation, other.nation(), &diplomacy)
                })
                .collect()
        },
    );
    for other in enemies {
        queue_war(nation, other.nation(), annex, world);
    }
}

pub(crate) fn set_enemy(
    nation: MajorNationId,
    target: NationId,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    trade_policies: &mut Query<&mut TradePolicies>,
    rivals: &mut Query<&mut Rivals>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    consortiums: &Query<&Consortium>,
    pending: &mut PendingWorkState,
) {
    if has_active_candidates(
        nation,
        turn,
        diplomacy,
        nations,
        statuses,
        holdings,
        trade_policies,
        rivals,
        consortiums,
        pending,
    ) {
        let others: Vec<_> = NationId::all()
            .filter(|&other| other != nation.nation() && !at_war(other, nation.nation(), diplomacy))
            .collect();
        for other in others {
            stop_being_enemies_with(nation, other, map, ocean, nations, holdings, rivals, autos);
        }
    }
    nations.write(nation, rivals).0[target] = 1;
    if nations
        .get(target, holdings)
        .is_none_or(|common| common.0.is_empty())
    {
        return;
    }
    if matches!(
        status_of(target, nations, statuses),
        CountryStatus::ProtectorateOf(_)
    ) {
        return;
    }
    set_ai_zone_target(
        nation,
        target,
        AiTargetState::Candidate,
        map,
        ocean,
        nations,
        autos,
    );
}

pub(crate) fn stop_being_enemies_with(
    nation: MajorNationId,
    target: NationId,
    map: &MapMgr,
    ocean: &Ocean,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    rivals: &mut Query<&mut Rivals>,
    autos: &mut Query<&mut AutoGreatPowerState>,
) {
    nations.write(nation, rivals).0[target] = 0;
    if nations
        .get(target, holdings)
        .is_none_or(|common| common.0.is_empty())
    {
        return;
    }
    set_ai_zone_target(
        nation,
        target,
        AiTargetState::Unmarked,
        map,
        ocean,
        nations,
        autos,
    );
}

pub(super) fn set_ai_zone_target(
    nation: MajorNationId,
    target: NationId,
    flag: AiTargetState,
    map: &MapMgr,
    ocean: &Ocean,
    nations: &NationEntities,
    autos: &mut Query<&mut AutoGreatPowerState>,
) {
    let Some(zone) = first_port_zone_for_nation(target, map, ocean) else {
        return;
    };
    if let Some(mut auto) = nations.get_mut(nation, autos)
        && let Some(entry) = auto.zone_targets.get_mut(usize::from(zone.get()))
    {
        *entry = flag;
    }
}
