//! Advance from the saved phase until a gameplay system requests a decision.
//! A phase shares one run condition so posting its successor cannot cancel
//! the rest of its systems.

use crate::city_site::name_capitals;
use crate::city_transport_phase::city_phase;
use crate::civilian_work::{begin_town_naming, civilian_phase};
use crate::combat_moves::{do_combat_moves, enter_land_battle};
use crate::diplomacy_phase::do_diplomacy;
use crate::military_cleanup::military_cleanup_phase;
use crate::military_phase::military_phase;
use crate::news::construct_newspaper_pages;
use crate::pending::{dispatch_pending_status_prompts, mark_all_pending_status_flags_handled};
use crate::recruitment::finalize_home_city_setup;
use crate::tactical_battle::fight_unwatched_battles;
use crate::technology::{apply_technology_advances_phase, consume_interactive_technology_unlock};
use crate::trade_phase::{prepare::prepare_opening_trade, trade_phase};
use crate::turn_advice::{diplomatic_advice, present_newspaper};
use crate::turn_flow::{enter_strategic_map, request_diplomacy_music};
use crate::turn_tail::{
    advance_season_phase, diplomacy_offer_gate, do_great_power_pressure_phase, elimination_phase,
    quarter_gate, return_to_map_phase,
};
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::{
    IntoScheduleConfigs, ScheduleConfigs, ScheduleLabel, SingleThreadedExecutor, SystemSet,
};
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;

/// Runs the turn to the next decision of the player.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, ScheduleLabel)]
pub struct AdvanceTurn;

/// The parts of a turn in the order that retail resolves them.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, SystemSet)]
pub enum TurnSet {
    /// What the last stop left open, and the founding of the first cities.
    Opening,
    Diplomacy,
    Trade,
    Civilians,
    Military,
    /// Nations that fell in the fighting.
    Elimination,
    Economy,
    Council,
    Season,
    Newspaper,
}

/// Retail posts the next phase before it works on the current one, so a
/// decision inside a phase resumes after it.
fn phase<M>(
    due: PhaseCode,
    next: PhaseCode,
    work: impl IntoScheduleConfigs<ScheduleSystem, M>,
) -> ScheduleConfigs<ScheduleSystem> {
    let post_next = move |mut turn: ResMut<TurnState>| turn.phase = next;
    (post_next, work).chain().run_if(is_due(due))
}

fn is_due(phase: PhaseCode) -> impl Fn(Res<TurnState>, Res<TurnContinuation>) -> bool + Clone {
    move |turn, continuation| turn.phase == phase && *continuation == TurnContinuation::None
}

fn nothing_to_decide(continuation: Res<TurnContinuation>) -> bool {
    *continuation == TurnContinuation::None
}

pub(crate) fn advance_turn_schedule() -> Schedule {
    use TurnSet::*;
    let mut schedule = Schedule::new(AdvanceTurn);
    // Every draw from the random streams has its place in the turn.
    schedule.set_executor(SingleThreadedExecutor::new());
    schedule.configure_sets(
        (
            Opening,
            Diplomacy,
            Trade,
            Civilians,
            Military,
            Elimination,
            Economy,
            Council,
            Season,
            Newspaper,
        )
            .chain(),
    );
    schedule.add_systems((
        (
            fight_unwatched_battles,
            begin_town_naming.run_if(nothing_to_decide),
            (
                finish_home_cities,
                name_capitals.run_if(|turn: Res<TurnState>| turn.scenario_map.is_none()),
                prepare_opening_trade(),
            )
                .chain()
                .run_if(is_due(PhaseCode::CAPITAL_SELECTION)),
        )
            .chain()
            .in_set(Opening),
        phase(PhaseCode::DIPLOMACY, PhaseCode::TRADE, do_diplomacy).in_set(Diplomacy),
        phase(PhaseCode::TRADE, PhaseCode::CIVILIANS, trade_phase()).in_set(Trade),
        (
            phase(PhaseCode::CIVILIANS, PhaseCode::MILITARY, civilian_phase()),
            begin_town_naming.run_if(nothing_to_decide),
        )
            .chain()
            .in_set(Civilians),
        (
            phase(
                PhaseCode::MILITARY,
                PhaseCode::COMBAT_MOVES,
                military_phase(),
            ),
            phase(
                PhaseCode::COMBAT_MOVES,
                PhaseCode::MILITARY_CLEANUP,
                (combat_moves, fight_unwatched_battles).chain(),
            ),
            phase(
                PhaseCode::MILITARY_CLEANUP,
                PhaseCode::DIPLOMACY_OFFER,
                military_cleanup_phase(),
            ),
            phase(
                PhaseCode::DIPLOMACY_OFFER,
                PhaseCode::ELIMINATION,
                stop_at(TurnContinuation::PostCombatReports).run_if(diplomacy_offer_gate),
            ),
        )
            .chain()
            .in_set(Military),
        elimination_phase()
            .run_if(is_due(PhaseCode::ELIMINATION))
            .in_set(Elimination),
        (
            phase(
                PhaseCode::CITY_AND_TRANSPORT,
                PhaseCode::GREAT_POWER_PRESSURE,
                city_phase(),
            ),
            phase(
                PhaseCode::GREAT_POWER_PRESSURE,
                PhaseCode::DEAL_BOOK,
                do_great_power_pressure_phase.pipe(report_debt),
            ),
            phase(
                PhaseCode::DEAL_BOOK,
                PhaseCode::QUARTER_GATE,
                open_deal_book.run_if(active_nation_eligible),
            ),
        )
            .chain()
            .in_set(Economy),
        (
            call_council.run_if(is_due(PhaseCode::QUARTER_GATE)),
            // Case `0x16`: the "win" movie, then the council.
            stop_at(TurnContinuation::Victory).run_if(is_due(PhaseCode::COUNCIL_VICTORY)),
            // Case `0x17`: the "lose" movie, then the council.
            stop_at(TurnContinuation::PlayerEliminated).run_if(is_due(PhaseCode::COUNCIL_DEFEAT)),
        )
            .chain()
            .in_set(Council),
        (
            (|mut turn: ResMut<TurnState>| advance_season_phase(&mut turn))
                .run_if(is_due(PhaseCode::SEASON_ADVANCE)),
            phase(
                PhaseCode::TECHNOLOGY_ADVANCES,
                PhaseCode::NEWSPAPER,
                (apply_technology_advances_phase, report_next_technology).chain(),
            ),
        )
            .chain()
            .in_set(Season),
        (
            phase(
                PhaseCode::NEWSPAPER,
                PhaseCode::RETURN_TO_MAP,
                (
                    construct_newspaper_pages,
                    dispatch_pending_status_prompts,
                    mark_all_pending_status_flags_handled,
                    diplomatic_advice.pipe(present_newspaper),
                )
                    .chain(),
            ),
            (return_to_map_phase(), enter_strategic_map)
                .chain()
                .run_if(is_due(PhaseCode::RETURN_TO_MAP)),
        )
            .chain()
            .in_set(Newspaper),
    ));
    schedule
}

fn stop_at(stop: TurnContinuation) -> impl FnMut(ResMut<TurnContinuation>) {
    move |mut continuation| *continuation = stop.clone()
}

fn finish_home_cities(world: &mut World) {
    for nation in MajorNationId::all() {
        finalize_home_city_setup(nation, world);
    }
}

fn combat_moves(world: &mut World) {
    if let Some(continuation) = do_combat_moves(world) {
        enter_land_battle(continuation, &mut world.resource_mut::<TurnContinuation>());
    }
}

fn report_debt(
    In(notices): In<std::collections::VecDeque<DebtNotice>>,
    mut continuation: ResMut<TurnContinuation>,
) {
    if !notices.is_empty() {
        *continuation = TurnContinuation::DebtNotices(notices);
    }
}

fn active_nation_eligible(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
) -> bool {
    crate::diplomacy_phase::event_eligible(turn.active_nation, &nations, &statuses)
}

fn open_deal_book(
    mut turn: ResMut<TurnState>,
    mut rng: ResMut<SimulationRng>,
    mut continuation: ResMut<TurnContinuation>,
) {
    request_diplomacy_music(&mut turn, &mut rng);
    *continuation = TurnContinuation::DealBook;
}

fn call_council(
    mut turn: ResMut<TurnState>,
    diplomacy: Res<DiplomacyState>,
    mut continuation: ResMut<TurnContinuation>,
) {
    if quarter_gate(&mut turn, &diplomacy) == QuarterGateResult::DecadeCinematic {
        *continuation = TurnContinuation::DecadeCinematic;
    }
}

pub(crate) fn report_next_technology(world: &mut World) {
    *world.resource_mut::<TurnContinuation>() = consume_interactive_technology_unlock(world)
        .map(TurnContinuation::TechnologyReport)
        .unwrap_or_default();
}
