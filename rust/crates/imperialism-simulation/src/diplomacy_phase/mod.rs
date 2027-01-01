//! Diplomacy resolution (`TDiplomacyMgr::ApplyDiplomacyInterNationStatesForTurn`
//! plus per-nation `ReplyToDiplomacyOffers` and one queued war transition).

mod change_master;
pub(crate) mod council;
mod offers;
mod planner;
pub(crate) mod relationships;
pub(crate) mod scores;
mod war;

#[cfg(test)]
mod tests;

use crate::news::add_treaty_event;
use crate::turn_flow::request_diplomacy_music;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
pub use council::StatusMetric;
use imperialism_model::*;
use relationships::set_mission_level;
pub(crate) use relationships::{Treaties, TreatyParty};
use scores::MilitaryBalance;
pub(crate) use war::DeclareWar;

pub(crate) fn register(app: &mut bevy_app::App) {
    app.init_resource::<MilitaryBalance>()
        .add_observer(war::declare_war)
        .add_observer(war::defend_minor)
        .add_observer(change_master::transfer_colony)
        .add_observer(change_master::expel_civilians);
}

#[derive(QueryData)]
#[query_data(mutable)]
struct ForeignOffice {
    id: &'static NationId,
    account: DiplomacyAccount,
    boycotts: &'static ColonyBoycotts,
}

/// The pending letter and cursor live in the save. Only the player's answer
/// is transient. A restored game must recompute force totals before replying.
#[derive(Resource)]
pub(crate) struct DiplomacyAnswer(pub bool);

pub(crate) fn diplomacy_phase() -> ScheduleConfigs<ScheduleSystem> {
    let joining =
        |stop: Res<TurnContinuation>| matches!(*stop, TurnContinuation::DiplomacyWarJoin(_));
    (
        national_borders.pipe(scores::assess_forces),
        (
            planner::plan_diplomacy,
            planner::order_colony_boycotts,
            offers::settle_policies.pipe(offers::pay_grants),
            open_letters,
        )
            .chain()
            .run_if(not(resource_exists::<DiplomacyAnswer>)),
        (scores::assess_capitals, offers::reply_to_letters)
            .chain()
            .run_if(not(joining)),
        war::announce_war
            .pipe(war::call_allies)
            .run_if(|stop: Res<TurnContinuation>| {
                !matches!(*stop, TurnContinuation::DiplomacyOffer { .. })
            }),
        (|mut commands: Commands| commands.remove_resource::<DiplomacyAnswer>())
            .run_if(resource_exists::<DiplomacyAnswer>),
    )
        .chain()
}

fn open_letters(
    mut turn: ResMut<TurnState>,
    mut rng: ResMut<SimulationRng>,
    pending: Res<PendingWorkState>,
    powers: Query<(&NationId, &DiplomacyEligible)>,
) {
    if powers.iter().any(|(&id, eligible)| {
        eligible.0
            && MajorNationId::from_nation(id)
                .is_some_and(|major| !pending.nations[major].proposals.is_empty())
    }) {
        request_diplomacy_music(&mut turn, &mut rng);
    }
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

pub(crate) fn has_alliance_guard(
    nation: NationId,
    guarded: NationId,
    diplomacy: &DiplomacyState,
) -> bool {
    if !MajorNationId::all().any(|index| at_war(nation, index.nation(), diplomacy)) {
        return false;
    }
    MajorNationId::all().any(|index| {
        let other = index.nation();
        at_war(other, nation, diplomacy) && !at_war(guarded, other, diplomacy)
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

pub(super) fn ranked_independents(
    source: NationId,
    majors_only: bool,
    rng: &mut SimulationRng,
    diplomacy: &DiplomacyState,
    independent: impl Fn(NationId) -> bool,
) -> Vec<NationId> {
    let mut ranked = Vec::new();
    for nation in NationId::all() {
        if MajorNationId::from_nation(nation).is_some() == majors_only
            && nation != source
            && independent(nation)
        {
            insert_sorted_by_key(rng, &mut ranked, nation, |&id| {
                diplomacy.standings[source][id]
            });
        }
    }
    ranked
}

pub(crate) fn select_priority_nations_for_minor_relations(
    turn: Res<TurnState>,
    mut pending: ResMut<PendingWorkState>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut rng: ResMut<SimulationRng>,
    countries: Query<(&NationId, &CountryStatus, Option<&DiplomacyEligible>)>,
) {
    let diplomacy = &mut *diplomacy;
    let mut contenders = MajorNationTable::default();
    let mut colonies = MinorNationTable::default();
    for (&id, status, player) in &countries {
        if let Some(major) = MajorNationId::from_nation(id) {
            pending.nations[major].proposals.clear();
            if crate::military_phase::eligible_great_power(status) {
                contenders[major] = Some(player.is_some_and(|player| player.0));
            }
        } else if let CountryStatus::ColonyOf(master) = status {
            colonies[MinorNationId::new(id.get())] = Some(*master);
        }
    }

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

        for major in MajorNationId::all() {
            if contenders[major].is_none() {
                continue;
            }
            let major_nation = major.nation();
            let mission = diplomacy.mission_levels[major_nation][minor_nation];
            let standing = diplomacy.standings[minor_nation][major_nation];
            let colony_of_major = colonies[minor] == Some(major_nation);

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
                            + i32::from(major.get())) as u32;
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
                    let seed =
                        (i32::from(standing) + 0x31 + turn.economic_turn + i32::from(major.get()))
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

        for (best, tied, prior, code) in [
            (
                best_offer_nation,
                offer_tied,
                &mut diplomacy.special_relation_sources[minor],
                0x13a,
            ),
            (
                best_relation_nation,
                relation_tied,
                &mut diplomacy.special_relation_targets[minor],
                0x13b,
            ),
        ] {
            let Some(best) = best else { continue };
            if let Some(previous) = prior.replace(best)
                && !tied
                && previous != best
                && contenders[previous] == Some(true)
                && diplomacy.mission_levels[previous.nation()][minor_nation]
                    != DiplomaticMissionLevel::None
            {
                insert_sorted_notice(
                    previous,
                    DiplomacyNotice {
                        source: minor_nation,
                        code,
                    },
                    &mut rng,
                    &mut pending,
                );
            }
        }
    }
}

pub(super) fn insert_sorted_proposal(
    nation: MajorNationId,
    proposal: DiplomacyProposal,
    rng: &mut SimulationRng,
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
    rng: &mut SimulationRng,
    pending: &mut PendingWorkState,
) {
    insert_sorted_by_key(
        rng,
        &mut pending.nations[nation].turn_events,
        notice,
        |entry| i16::from(entry.source.get()),
    );
}

fn insert_sorted_by_key<T>(
    rng: &mut SimulationRng,
    items: &mut Vec<T>,
    new_item: T,
    key: impl Fn(&T) -> i16,
) {
    // Equal entries draw once per comparison, in list order.
    let new_key = key(&new_item);
    let at = items
        .iter()
        .position(|existing| match key(existing).cmp(&new_key) {
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => rng.next_crt_rand() % 2 == 0,
        });
    items.insert(at.unwrap_or(items.len()), new_item);
}
