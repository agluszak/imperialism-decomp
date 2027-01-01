//! A treaty changes both sides and their aligned minors immediately. Later
//! offers in the same pass read the resulting standings and embargoes.
use super::*;
use bevy_ecs::query::QueryData;
use std::ops::{Index, IndexMut};

#[derive(QueryData)]
#[query_data(mutable)]
pub(crate) struct TreatyParty {
    pub id: &'static NationId,
    pub status: &'static mut CountryStatus,
    pub trade: &'static mut TradePolicies,
    pub holdings: &'static Holdings,
    pub eligible: Option<&'static DiplomacyEligible>,
    pub rivals: Option<&'static mut Rivals>,
    pub auto: Option<&'static mut AutoGreatPowerState>,
    consortium: Option<&'static Consortium>,
}

/// The rows of the bilateral tables, borrowed once for an ordered pass.
/// Slot order matters for propagated treaties and third-party penalties.
pub(crate) struct Treaties<'a, 's> {
    parties: NationTable<Option<TreatyPartyItem<'a, 's>>>,
    turn: i16,
    pub state: &'a mut DiplomacyState,
    pub pending: &'a mut PendingWorkState,
}

impl<'a, 's> Index<NationId> for Treaties<'a, 's> {
    type Output = TreatyPartyItem<'a, 's>;

    fn index(&self, id: NationId) -> &Self::Output {
        self.parties[id].as_ref().expect("present treaty party")
    }
}

impl IndexMut<NationId> for Treaties<'_, '_> {
    fn index_mut(&mut self, id: NationId) -> &mut Self::Output {
        self.parties[id].as_mut().expect("present treaty party")
    }
}

impl<'a, 's> Treaties<'a, 's> {
    pub fn new(
        turn: i32,
        state: &'a mut DiplomacyState,
        pending: &'a mut PendingWorkState,
        countries: impl Iterator<Item = TreatyPartyItem<'a, 's>>,
    ) -> Self {
        let mut parties = NationTable::default();
        for party in countries {
            let id = *party.id;
            parties[id] = Some(party);
        }
        Self {
            parties,
            turn: turn as i16,
            state,
            pending,
        }
    }

    pub fn present(&self, id: NationId) -> bool {
        self.parties[id].is_some()
    }

    pub fn eligible(&self, id: NationId) -> bool {
        nation_is_eligible_for_optional_phase(id, self.parties[id].as_ref().map(|p| &*p.status))
    }

    pub fn independent(&self, id: NationId) -> bool {
        self.present(id) && *self[id].status == CountryStatus::Independent
    }

    pub fn owner(&self, id: NationId) -> NationId {
        match self.parties[id].as_ref().map(|p| *p.status) {
            Some(CountryStatus::ColonyOf(master) | CountryStatus::ProtectorateOf(master)) => master,
            _ => id,
        }
    }

    pub fn would_join(&self, minor: NationId, source: NationId) -> bool {
        let standings = &self.state.standings[minor];
        self.independent(minor)
            && standings[source] > 0xf9
            && MajorNationId::all().map(MajorNationId::nation).all(|peer| {
                peer == source
                    || !self.present(peer)
                    || (standings[peer] - standings[source]).abs() >= 10
            })
    }

    pub fn ranked(
        &self,
        source: NationId,
        majors_only: bool,
        rng: &mut SimulationRng,
    ) -> Vec<NationId> {
        ranked_independents(source, majors_only, rng, self.state, |id| {
            self.independent(id)
        })
    }

    pub(super) fn is_colony(&self, minor: NationId, master: NationId) -> bool {
        self.parties[minor]
            .as_ref()
            .is_some_and(|p| p.status.is_colony_of(master))
    }

    pub(super) fn standing(&mut self, source: NationId, target: NationId, value: i16) {
        set_relationship(source, target, value, self.state, |minor| {
            self.parties[minor].as_ref().map(|p| *p.status)
        });
    }

    pub(super) fn notice(
        &mut self,
        target: MajorNationId,
        source: NationId,
        code: i16,
        rng: &mut SimulationRng,
    ) {
        if self.parties[target.nation()]
            .as_ref()
            .and_then(|party| party.eligible)
            .is_some_and(|flag| flag.0)
        {
            insert_sorted_notice(target, DiplomacyNotice { source, code }, rng, self.pending);
        }
    }

    pub fn peace(
        &mut self,
        source: NationId,
        target: NationId,
        penalty: bool,
        rng: &mut SimulationRng,
    ) {
        self.sign(source, target, DiplomaticRelationship::Peace, false);
        if penalty {
            self.penalize(source, target, false);
        }
        if let Some(major) = MajorNationId::from_nation(target)
            && self[target].auto.is_none()
        {
            self.notice(major, source, 0x139, rng);
        }
        add_treaty_event(
            InterNationNewsKind::PeaceRelationshipPropagated,
            target,
            source,
            self.pending,
        );
    }

    pub fn sign(
        &mut self,
        source: NationId,
        target: NationId,
        relation: DiplomaticRelationship,
        war_penalty: bool,
    ) {
        use DiplomaticRelationship::*;
        if self.state.relationships[source][target] == relation {
            return;
        }
        for (one, other) in [(source, target), (target, source)] {
            self.state.relationships[one][other] = relation;
            self.state.relationship_turns[one][other] = Some(self.turn);
        }
        // Descendants sign before the principal pair settles its own terms.
        let aligned = if relation == War { War } else { Peace };
        for (master, other) in [(source, target), (target, source)] {
            if MajorNationId::from_nation(master).is_some() {
                for minor in MinorNationId::all().map(MinorNationId::nation) {
                    if self.is_colony(minor, master) {
                        self.sign(minor, other, aligned, false);
                    }
                }
            }
        }
        let standing = self.state.standings[source][target];
        match relation {
            Alliance => add_treaty_event(
                InterNationNewsKind::AllianceRelationshipEstablished,
                source,
                target,
                self.pending,
            ),
            NonAggressionPact => self.standing(source, target, standing + 10),
            JoinedEmpire => self.standing(source, target, 0xff),
            Peace => {
                if standing <= 0x31 {
                    self.standing(source, target, 0x32);
                }
                for (one, other) in [(source, target), (target, source)] {
                    if let Some(rivals) = self.parties[one].as_mut().and_then(|p| p.rivals.as_mut())
                    {
                        rivals.0[other] = 0;
                    }
                }
                if MajorNationId::from_nation(source).is_some()
                    && MajorNationId::from_nation(target).is_some()
                {
                    set_mission_level(source, target, DiplomaticMissionLevel::Embassy, self.state);
                    self.pair_trade(source, target, TradePolicyScore::NEUTRAL);
                }
            }
            War => {
                if self.independent(source)
                    && self.present(target)
                    && !matches!(*self[target].status, CountryStatus::ColonyOf(_))
                {
                    add_treaty_event(
                        InterNationNewsKind::WarWithIndependentMinor,
                        source,
                        target,
                        self.pending,
                    );
                }
                self.pair_trade(source, target, TradePolicyScore::BOYCOTT);
                set_mission_level(source, target, DiplomaticMissionLevel::None, self.state);
                if war_penalty {
                    self.penalize(source, target, true);
                }
            }
        }
    }

    fn pair_trade(&mut self, source: NationId, target: NationId, policy: TradePolicyScore) {
        if source != target {
            for (one, other) in [(source, target), (target, source)] {
                if let Some(party) = &mut self.parties[one] {
                    party.trade.0[other] = policy;
                }
            }
        }
    }

    fn penalize(&mut self, source: NationId, target: NationId, war: bool) {
        let pair = self.state.standings[source][target];
        if war {
            self.standing(source, target, (pair - 0x32).min(0x31));
        } else {
            let delta = ((0x5a - i32::from(pair)) * i32::from(pair) / 200) as i16;
            if delta < 0 {
                self.standing(source, target, pair + delta);
            }
        }
        for peer in NationId::all() {
            if peer == source || peer == target || !self.independent(peer) {
                continue;
            }
            let divisor = match (
                MajorNationId::from_nation(target),
                MajorNationId::from_nation(peer),
            ) {
                (None, None)
                    if self[peer]
                        .consortium
                        .is_some_and(|group| group.0.iter().any(|id| id.nation() == source)) =>
                {
                    2
                }
                (None, None) | (Some(_), Some(_)) => 4,
                _ => 8,
            };
            let current = self.state.standings[source][peer];
            let affinity = self.state.standings[target][peer];
            let mut delta =
                ((0x5a - i32::from(affinity)) * i32::from(pair) / (divisor * 0x32)) as i16;
            if source == NationId::new(0) {
                delta /= 2;
            }
            let revised = if current < 0x32 {
                (current + delta).min(0x31)
            } else {
                (current + delta).max(0x32)
            };
            self.standing(source, peer, revised);
        }
    }
}

pub(super) fn set_mission_level(
    source: NationId,
    target: NationId,
    level: DiplomaticMissionLevel,
    state: &mut DiplomacyState,
) {
    state.mission_levels[source][target] = level;
    state.mission_levels[target][source] = level;
}

pub(crate) fn set_relationship(
    source: NationId,
    target: NationId,
    value: i16,
    state: &mut DiplomacyState,
    status: impl Fn(NationId) -> Option<CountryStatus>,
) {
    if value == state.standings[source][target] {
        return;
    }
    let floor = if at_war(source, target, state) {
        0
    } else {
        0x32
    };
    let value = if source == target {
        value.max(floor)
    } else {
        value.clamp(floor, 0xff)
    };
    state.standings[source][target] = value;
    state.standings[target][source] = value;
    for master in [source, target] {
        if MajorNationId::from_nation(master).is_some() {
            for minor in MinorNationId::all().map(MinorNationId::nation) {
                if status(minor) == Some(CountryStatus::ColonyOf(master)) {
                    copy_standings(minor, master, state);
                }
            }
        }
    }
}

pub(super) fn copy_standings(subject: NationId, master: NationId, state: &mut DiplomacyState) {
    for other in NationId::all() {
        state.standings[subject][other] = state.standings[master][other];
        state.standings[other][subject] = state.standings[other][master];
    }
}
