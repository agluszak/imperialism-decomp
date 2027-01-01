use super::*;
use crate::ocean::first_port_zone_for_nation;

impl Treaties<'_, '_> {
    /// Discard eliminated enemies. A landless minor also ends the war.
    pub(super) fn has_rivals(&mut self, nation: MajorNationId) -> bool {
        let id = nation.nation();
        let mut active = false;
        for other in NationId::all() {
            if self[id].rivals.as_ref().unwrap().0[other] == 0 {
                continue;
            }
            let minor = MajorNationId::from_nation(other).is_none();
            if self.present(other) && (!minor || !self[other].holdings.0.is_empty()) {
                active = true;
            } else {
                self[id].rivals.as_mut().unwrap().0[other] = 0;
                if minor && at_war(id, other, self.state) {
                    self.sign(id, other, DiplomaticRelationship::Peace, false);
                }
            }
        }
        active
    }

    pub(super) fn set_enemy(
        &mut self,
        nation: MajorNationId,
        target: NationId,
        map: &MapMgr,
        ocean: &Ocean,
    ) {
        let id = nation.nation();

        // Clear all obsolete targets before marking the new one. Ports
        // belonging to different powers can share the same sea zone.
        if self.has_rivals(nation) {
            for other in NationId::all() {
                if other != id && !at_war(other, id, self.state) {
                    self[id].rivals.as_mut().unwrap().0[other] = 0;
                    self.mark_port(id, other, AiTargetState::Unmarked, map, ocean);
                }
            }
        }
        self[id].rivals.as_mut().unwrap().0[target] = 1;
        if self.present(target) && !matches!(*self[target].status, CountryStatus::ProtectorateOf(_))
        {
            self.mark_port(id, target, AiTargetState::Candidate, map, ocean);
        }
    }

    fn mark_port(
        &mut self,
        id: NationId,
        other: NationId,
        state: AiTargetState,
        map: &MapMgr,
        ocean: &Ocean,
    ) {
        if self.present(other)
            && !self[other].holdings.0.is_empty()
            && let Some(zone) = first_port_zone_for_nation(other, map, ocean)
            && let Some(entry) = self[id]
                .auto
                .as_mut()
                .and_then(|auto| auto.zone_targets.get_mut(usize::from(zone.get())))
        {
            *entry = state;
        }
    }

    /// The declaration changes the treaty now. Reactions are a separate
    /// turn event and the most recently posted declaration goes first.
    pub(super) fn queue_war(
        &mut self,
        first: NationId,
        second: NationId,
        map: &MapMgr,
        ocean: &Ocean,
    ) {
        if let Some(power) = MajorNationId::from_nation(first)
            && self[first].auto.is_some()
        {
            self.set_enemy(power, second, map, ocean);
        }
        self.pending
            .war_transitions
            .insert(0, WarTransition { first, second });
        self.sign(first, second, DiplomaticRelationship::War, true);
    }

    pub(super) fn leave_allies_at_war(
        &mut self,
        nation: NationId,
        enemy: NationId,
        rng: &mut SimulationRng,
    ) {
        for ally in MajorNationId::all().map(MajorNationId::nation) {
            if self.eligible(ally)
                && self.state.relationships[nation][ally] == DiplomaticRelationship::Alliance
                && at_war(ally, enemy, self.state)
            {
                self.peace(nation, ally, true, rng);
            }
        }
    }

    pub(super) fn enemies_of(&self, partner: NationId, nation: NationId) -> Vec<NationId> {
        MajorNationId::all()
            .map(MajorNationId::nation)
            .filter(|&other| {
                self.eligible(other)
                    && at_war(other, partner, self.state)
                    && !at_war(nation, other, self.state)
            })
            .collect()
    }
}

/// A military order declares war immediately, including against a colony's
/// owner. A player order on the diplomacy map merely posts a policy.
#[derive(Event)]
pub(crate) struct DeclareWar(pub NationId, pub NationId);

pub(super) fn declare_war(
    event: On<DeclareWar>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut countries: Query<TreatyParty>,
    mut powers: Query<(&NationId, DiplomacyAccount)>,
) {
    let &DeclareWar(source, target) = event.event();
    let Some(major) = MajorNationId::from_nation(source) else {
        return;
    };
    let Some((_, mut account)) = powers.iter_mut().find(|(id, _)| **id == source) else {
        return;
    };
    let war = DiplomacyPolicy::DeclareWar;
    if account.policies.diplomacy_policy_by_nation[target] == Some(war) {
        return;
    }
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    let mut opponent = target;
    loop {
        treaties.queue_war(source, opponent, &map, &ocean);
        if treaties[source].auto.is_none() {
            account.set_grant(opponent, None);
        }
        let _ = account.post_policy(major, opponent, war, treaties.state);
        if treaties.present(opponent)
            && let CountryStatus::ColonyOf(master) = *treaties[opponent].status
            && !at_war(source, master, treaties.state)
        {
            opponent = master;
        } else {
            break;
        }
    }
}

/// Announce only the top declaration. A saved decision resumes the same
/// war even if earlier replies have already posted more declarations.
pub(super) fn announce_war(
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut rng: ResMut<SimulationRng>,
    continuation: Res<TurnContinuation>,
    mut countries: Query<TreatyParty>,
    mut commands: Commands,
) -> Option<WarTransition> {
    let war = if let TurnContinuation::DiplomacyWarJoin(prompt) = *continuation {
        WarTransition {
            first: prompt.source,
            second: prompt.target,
        }
    } else {
        if pending.war_transitions.is_empty() {
            return None;
        }
        let mut treaties = Treaties::new(
            turn.economic_turn,
            &mut diplomacy,
            &mut pending,
            countries.iter_mut(),
        );
        let WarTransition { first, second } = treaties.pending.war_transitions.remove(0);
        // Elimination clears the country, but an older declaration can
        // still be at the head of the queue. Consume only this entry.
        if !treaties.present(first) || !treaties.present(second) {
            return None;
        }
        if !at_war(first, second, treaties.state) {
            treaties.sign(first, second, DiplomaticRelationship::War, false);
        }
        if let Some(target) = MajorNationId::from_nation(second) {
            if treaties[second].auto.is_some() {
                treaties.set_enemy(target, first, &map, &ocean);
            }
            treaties.notice(
                target,
                first,
                DiplomacyPolicy::DeclareWar.retail(),
                &mut rng,
            );
        }
        add_treaty_event(
            InterNationNewsKind::WarDeclaredAgainstSubject,
            second,
            first,
            treaties.pending,
        );
        add_treaty_event(
            InterNationNewsKind::WarDeclaredBySubject,
            first,
            second,
            treaties.pending,
        );
        if MajorNationId::from_nation(second).is_some()
            && let Some(source) = MajorNationId::from_nation(first)
        {
            treaties.notice(source, second, 0xc8, &mut rng);
        }
        WarTransition { first, second }
    };
    if MajorNationId::from_nation(war.second).is_none() {
        commands.trigger(DefendMinor(war));
        None
    } else {
        Some(war)
    }
}

#[derive(Event)]
pub(super) struct DefendMinor(WarTransition);

pub(super) fn defend_minor(
    event: On<DefendMinor>,
    turn: Res<TurnState>,
    mut map: ResMut<MapMgr>,
    ocean: Res<Ocean>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut rng: ResMut<SimulationRng>,
    mut continuation: ResMut<TurnContinuation>,
    answer: Option<Res<DiplomacyAnswer>>,
    mut forces: ResMut<MilitaryBalance>,
    mut countries: Query<TreatyParty>,
    mut offices: Query<ForeignOffice>,
    mut commands: Commands,
) {
    use DiplomacyWarJoinKind::{AnnexMinor, DefendMinor};
    let WarTransition { first, second } = event.0;
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    let (id, enemies) = if let TurnContinuation::DiplomacyWarJoin(prompt) = *continuation {
        *continuation = TurnContinuation::None;
        if !answer.unwrap().0
            || !treaties.present(prompt.nation.nation())
            || !treaties.present(second)
        {
            return;
        }
        let enemies = if prompt.kind == DefendMinor {
            vec![first]
        } else {
            Vec::new()
        };
        (prompt.nation.nation(), enemies)
    } else {
        if !treaties.independent(second) {
            return;
        }
        let Some(favorite) = treaties
            .ranked(second, true, &mut rng)
            .into_iter()
            .rev()
            .find(|&peer| {
                treaties.state.mission_levels[second][peer] == DiplomaticMissionLevel::Embassy
            })
            .and_then(MajorNationId::from_nation)
        else {
            return;
        };
        let id = favorite.nation();
        let kind = if at_war(id, first, treaties.state) {
            AnnexMinor
        } else {
            DefendMinor
        };
        if treaties[id].auto.is_none() {
            *continuation = TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                nation: favorite,
                target: second,
                source: first,
                kind,
                cursor: 1,
            });
            return;
        }
        let enemies: Vec<_> = MajorNationId::all()
            .map(MajorNationId::nation)
            .filter(|&other| {
                other != id
                    && treaties.eligible(other)
                    && !at_war(id, other, treaties.state)
                    && at_war(second, other, treaties.state)
            })
            .collect();
        if !enemies.is_empty() && !forces.defends_minor(favorite, first, second, treaties.state) {
            return;
        }
        (id, enemies)
    };

    // The first declaration annexes the minor. Later wars therefore
    // propagate to it as an existing colony.
    let mut enemies = enemies.into_iter();
    if let Some(enemy) = enemies.next() {
        treaties.queue_war(id, enemy, &map, &ocean);
    }
    if treaties.owner(second) != id {
        let mut office = offices.iter_mut().find(|p| *p.id == id).unwrap();
        treaties.annex(
            second,
            &mut office,
            &mut map,
            &mut rng,
            &mut forces,
            &mut commands,
        );
    }
    for enemy in enemies {
        treaties.queue_war(id, enemy, &map, &ocean);
    }
}

pub(super) fn call_allies(
    In(war): In<Option<WarTransition>>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut rng: ResMut<SimulationRng>,
    mut continuation: ResMut<TurnContinuation>,
    answer: Option<Res<DiplomacyAnswer>>,
    forces: Res<MilitaryBalance>,
    mut countries: Query<TreatyParty>,
) {
    use DiplomacyWarJoinKind::{JoinSourceAlly, JoinTargetAlly};
    let Some(WarTransition { first, second }) = war else {
        return;
    };
    let target = MajorNationId::new(second.get());
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    let mut start = 0;
    if let TurnContinuation::DiplomacyWarJoin(prompt) = *continuation {
        *continuation = TurnContinuation::None;
        let defending = prompt.kind == JoinTargetAlly;
        let (ally, enemy) = if defending {
            (second, first)
        } else {
            (first, second)
        };
        let id = prompt.nation.nation();
        if answer.unwrap().0 {
            treaties.queue_war(id, enemy, &map, &ocean);
        } else {
            treaties.peace(id, ally, defending, &mut rng);
        }
        start = prompt.cursor;
    }

    // Target's allies first, then the aggressor's. Each decision can
    // change the relationship inspected on the very next iteration.
    for index in start..MajorNationId::COUNT * 2 {
        let swap = index >= MajorNationId::COUNT;
        let nation = MajorNationId::new(index % MajorNationId::COUNT);
        let id = nation.nation();
        let (ally, enemy) = if swap {
            (first, second)
        } else {
            (second, first)
        };
        if !treaties.present(id)
            || treaties.state.relationships[ally][id] != DiplomaticRelationship::Alliance
            || at_war(id, enemy, treaties.state)
        {
            continue;
        }
        if treaties[id].auto.is_none() {
            let kind = if swap { JoinSourceAlly } else { JoinTargetAlly };
            *continuation = TurnContinuation::DiplomacyWarJoin(DiplomacyWarJoinPrompt {
                nation,
                target: second,
                source: first,
                kind,
                cursor: index + 1,
            });
            return;
        }
        let Some(source) = MajorNationId::from_nation(first) else {
            continue;
        };
        if forces.joins_ally(nation, source, target, swap, treaties.state) {
            treaties.queue_war(id, enemy, &map, &ocean);
        } else {
            treaties.peace(id, ally, !swap, &mut rng);
        }
    }
}
