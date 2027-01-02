use super::*;

/// A row is settled from left to right. The grant affects the standing
/// tested by that same cell's proposal. Only the cash receipts can wait
/// until the end of settlement, before recurring grants are renewed.
pub(super) fn settle_policies(
    turn: Res<TurnState>,
    mut map: ResMut<MapMgr>,
    ocean: Res<Ocean>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut rng: ResMut<SimulationRng>,
    mut countries: Query<TreatyParty>,
    mut offices: Query<ForeignOffice>,
    mut forces: ResMut<MilitaryBalance>,
    mut commands: Commands,
) -> NationTable<i32> {
    use DiplomacyPolicy::*;
    use InterNationNewsKind as News;
    let mut receipts = NationTable::default();
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    for mut office in offices.iter_mut().sort_unstable::<&NationId>() {
        let source = *office.id;
        let power = MajorNationId::new(source.get());
        for target in NationId::all() {
            if !treaties.present(target) {
                continue;
            }
            let orders = &mut office.account.policies;
            let recipient = MajorNationId::from_nation(target);
            if let Some(grant) = orders.diplomacy_grants_by_nation[target] {
                if let Some(major) = recipient {
                    treaties.receive_notice(
                        major,
                        source,
                        grant_notice_code(grant),
                        &mut rng,
                        &map,
                        &ocean,
                    );
                }
                if grant.amount > 0 {
                    receipts[target] += grant.amount;
                    orders.grant_total_cost -= grant.amount;
                    if treaties.state.mission_levels[target][source]
                        == DiplomaticMissionLevel::Embassy
                    {
                        let gain = match grant.amount {
                            1_000 => 2,
                            3_000 => 4,
                            5_000 => 6,
                            10_000 => 10,
                            _ => 0,
                        };
                        treaties.standing(
                            source,
                            target,
                            treaties.state.standings[source][target] + gain,
                        );
                    }
                }
            }
            let Some(policy) = orders.diplomacy_policy_by_nation[target] else {
                continue;
            };
            match policy {
                BuildConsulate | BuildEmbassy => {
                    let (level, event) = if policy == BuildEmbassy {
                        (DiplomaticMissionLevel::Embassy, News::EmbassyEstablished)
                    } else {
                        (
                            DiplomaticMissionLevel::TradeConsulate,
                            News::TradeConsulateEstablished,
                        )
                    };
                    set_mission_level(source, target, level, treaties.state);
                    add_treaty_event(event, source, target, treaties.pending);
                }
                DeclareWar => {
                    if !at_war(source, target, treaties.state) {
                        treaties.queue_war(source, target, &map, &ocean);
                    }
                }
                _ if recipient.is_some() => {
                    if treaties[target].auto.is_some()
                        && match policy {
                            JoinEmpire | NonAggressionPact => true,
                            Alliance | JoinEmpireWithWarEntanglements => {
                                has_alliance_guard(source, target, treaties.state)
                            }
                            _ => false,
                        }
                    {
                        continue;
                    }
                    insert_sorted_proposal(
                        recipient.unwrap(),
                        DiplomacyProposal { source, policy },
                        &mut rng,
                        treaties.pending,
                    );
                }
                JoinEmpire if treaties.would_join(target, source) => {
                    if has_alliance_guard(target, source, treaties.state) {
                        insert_sorted_proposal(
                            power,
                            DiplomacyProposal {
                                source: target,
                                policy: JoinEmpireWithWarEntanglements,
                            },
                            &mut rng,
                            treaties.pending,
                        );
                    } else {
                        treaties.annex(
                            target,
                            &mut office,
                            &mut map,
                            &mut rng,
                            &mut forces,
                            &mut commands,
                        );
                    }
                    add_treaty_event(News::JoinEmpireAccepted, target, source, treaties.pending);
                }
                JoinEmpire => {
                    treaties.notice(power, target, -policy.retail(), &mut rng);
                    add_treaty_event(News::JoinEmpireRejected, source, target, treaties.pending);
                }
                NonAggressionPact | PeaceTreaty if treaties.independent(target) => {
                    let (relation, event) = accepted_treaty(policy);
                    treaties.sign(target, source, relation, false);
                    treaties.notice(power, target, policy.retail(), &mut rng);
                    add_treaty_event(event, target, source, treaties.pending);
                }
                _ => {}
            }
        }
    }
    receipts
}

pub(super) fn pay_grants(
    In(receipts): In<NationTable<i32>>,
    mut countries: Query<(&NationId, &mut Treasury)>,
) {
    for (&id, mut treasury) in &mut countries {
        if receipts[id] != 0 {
            treasury.0 += receipts[id];
        }
    }
}

fn accepted_treaty(policy: DiplomacyPolicy) -> (DiplomaticRelationship, InterNationNewsKind) {
    use DiplomaticRelationship::*;
    use InterNationNewsKind::*;
    match policy {
        DiplomacyPolicy::Alliance => (Alliance, AllianceAccepted),
        DiplomacyPolicy::NonAggressionPact => (NonAggressionPact, NonAggressionPactAccepted),
        DiplomacyPolicy::PeaceTreaty => (Peace, PeaceTreatyAccepted),
        _ => unreachable!("only a bilateral treaty has a matching relationship"),
    }
}

impl Treaties<'_, '_> {
    /// AddNoticeFrom decodes a single numeric field for both treaties
    /// and grants. Legacy grants can have nonstandard face values.
    fn receive_notice(
        &mut self,
        recipient: MajorNationId,
        source: NationId,
        code: i16,
        rng: &mut SimulationRng,
        map: &MapMgr,
        ocean: &Ocean,
    ) {
        self.notice(recipient, source, code, rng);
        let id = recipient.nation();
        match DiplomacyPolicy::try_from_retail(code) {
            Some(DiplomacyPolicy::PeaceTreaty) => self.leave_allies_at_war(id, source, rng),
            Some(DiplomacyPolicy::Alliance) => {
                for enemy in self.enemies_of(source, id) {
                    self.queue_war(id, enemy, map, ocean);
                }
            }
            _ => {}
        }
    }

    fn reject(&mut self, id: NationId, proposal: DiplomacyProposal, rng: &mut SimulationRng) {
        use DiplomacyPolicy::*;
        use InterNationNewsKind::*;
        let DiplomacyProposal { source, policy } = proposal;
        if let Some(peer) = MajorNationId::from_nation(source) {
            self.notice(peer, id, -policy.retail(), rng);
        }
        let event = match policy {
            JoinEmpire => JoinEmpireRejected,
            Alliance => AllianceRejected,
            NonAggressionPact => NonAggressionPactRejected,
            PeaceTreaty => PeaceTreatyRejected,
            _ => return,
        };
        add_treaty_event(event, source, id, self.pending);
    }

    fn automatic_reply(
        &mut self,
        nation: MajorNationId,
        proposal: DiplomacyProposal,
        policies: &ForeignPolicies,
        turn: &mut TurnState,
        forces: &MilitaryBalance,
        rng: &mut SimulationRng,
    ) -> Option<bool> {
        use DiplomacyPolicy::*;
        let DiplomacyProposal { source, policy } = proposal;
        let id = nation.nation();
        let human = self[id].auto.is_none();
        if human {
            if turn.turn_cooldown_defer_counter > 0 {
                return Some(false);
            }
            turn.turn_cooldown_defer_counter = 0;
        }
        if policies.diplomacy_policy_by_nation[source] == Some(policy) {
            return Some(true);
        }
        if policy == Alliance
            && self.state.relationships[id][source] != DiplomaticRelationship::Peace
        {
            return Some(false);
        }
        if human {
            return None;
        }
        Some(match policy {
            Alliance => forces.passes_alliance_strength(nation, source, turn, self.state),
            NonAggressionPact => true,
            PeaceTreaty => {
                if !MajorNationId::from_nation(source)
                    .is_some_and(|peer| forces.accepts_peace(nation, peer, self.state))
                {
                    return Some(false);
                }
                self.leave_allies_at_war(id, source, rng);
                for (one, other) in [(source, id), (id, source)] {
                    add_treaty_event(
                        InterNationNewsKind::NationJoinedWar,
                        one,
                        other,
                        self.pending,
                    );
                }
                true
            }
            JoinEmpireWithWarEntanglements => !has_alliance_guard(source, id, self.state),
            _ => false,
        })
    }
}

/// A signed treaty can decide the very next letter. Renew the sender's
/// commitments only after their last reply, including across saved stops.
pub(super) fn reply_to_letters(
    mut turn: ResMut<TurnState>,
    mut map: ResMut<MapMgr>,
    ocean: Res<Ocean>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut rng: ResMut<SimulationRng>,
    mut countries: Query<TreatyParty>,
    mut offices: Query<ForeignOffice>,
    mut forces: ResMut<MilitaryBalance>,
    mut stop: ResMut<TurnContinuation>,
    answer: Option<Res<DiplomacyAnswer>>,
    mut commands: Commands,
) {
    use DiplomacyPolicy::*;
    use InterNationNewsKind as News;
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    for mut office in offices.iter_mut().sort_unstable::<&NationId>() {
        let id = *office.id;
        let nation = MajorNationId::new(id.get());
        let (start, mut reply) = match *stop {
            TurnContinuation::DiplomacyOffer {
                nation: recipient,
                index,
            } => {
                if nation != recipient {
                    continue;
                }
                (index, answer.as_ref().map(|input| input.0))
            }
            _ => (0, None),
        };
        *stop = TurnContinuation::None;
        for index in start..treaties.pending.nations[nation].proposals.len() {
            let letter = treaties.pending.nations[nation].proposals[index];
            let Some(accept) = reply.take().or_else(|| {
                treaties.automatic_reply(
                    nation,
                    letter,
                    &office.account.policies,
                    &mut turn,
                    &forces,
                    &mut rng,
                )
            }) else {
                *stop = TurnContinuation::DiplomacyOffer { nation, index };
                return;
            };
            if !accept {
                treaties.reject(id, letter, &mut rng);
                continue;
            }
            let DiplomacyProposal { source, policy } = letter;
            let peer = MajorNationId::from_nation(source);
            match policy {
                JoinEmpire => {
                    treaties.join_empire(id, source, &mut forces, &mut commands);
                    add_treaty_event(News::JoinEmpireAccepted, id, source, treaties.pending);
                }
                Alliance | NonAggressionPact | PeaceTreaty => {
                    let (relation, event) = accepted_treaty(policy);
                    treaties.sign(id, source, relation, false);
                    add_treaty_event(event, id, source, treaties.pending);
                    if policy == Alliance {
                        for enemy in treaties.enemies_of(source, id) {
                            treaties.queue_war(id, enemy, &map, &ocean);
                        }
                    } else if policy == PeaceTreaty && peer.is_some() {
                        treaties.leave_allies_at_war(id, source, &mut rng);
                    }
                }
                JoinEmpireWithWarEntanglements if treaties[id].auto.is_none() => {
                    for enemy in treaties.enemies_of(source, id) {
                        treaties.queue_war(id, enemy, &map, &ocean);
                        if treaties.owner(source) != id {
                            treaties.annex(
                                source,
                                &mut office,
                                &mut map,
                                &mut rng,
                                &mut forces,
                                &mut commands,
                            );
                        }
                    }
                    continue;
                }
                JoinEmpireWithWarEntanglements => {
                    treaties.annex(
                        source,
                        &mut office,
                        &mut map,
                        &mut rng,
                        &mut forces,
                        &mut commands,
                    );
                    add_treaty_event(News::JoinEmpireAccepted, source, id, treaties.pending);
                }
                _ => {}
            }
            if let Some(peer) = peer
                && treaties.eligible(source)
            {
                treaties.receive_notice(peer, id, policy.retail(), &mut rng, &map, &ocean);
            }
        }
        office.account.reset_commitments();
    }
}

fn grant_notice_code(grant: DiplomacyGrant) -> i16 {
    let amount = grant.amount as i16;
    if grant.recurring {
        amount | 0x4000
    } else {
        amount
    }
}
