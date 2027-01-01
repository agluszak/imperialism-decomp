//! The schedule that resolves a turn. Every phase is a system that runs when
//! the saved phase is its own. A decision that the player has to make stops
//! the phases after it, and the next run starts from the phase that is due.

use crate::city_site::name_capitals;
use crate::city_transport_phase::do_city_and_transport;
use crate::civilian_work::{begin_town_naming, do_civilians};
use crate::combat_moves::{do_combat_moves, enter_land_battle};
use crate::diplomacy_phase::{do_diplomacy, event_eligible};
use crate::military_cleanup::do_military_cleanup;
use crate::military_phase::do_military;
use crate::news::construct_newspaper_pages;
use crate::pending::{dispatch_pending_status_prompts, mark_all_pending_status_flags_handled};
use crate::recruitment::finalize_home_city_setup;
use crate::tactical_battle::{fight_land_battle, next_land_battle_is_unwatched};
use crate::technology::{apply_technology_advances_phase, consume_interactive_technology_unlock};
use crate::trade_phase::begin_trade_phase;
use crate::trade_phase::prepare::{prepare_capital_trade_bids, reset_capital_trade_ledger};
use crate::turn_advice::choose_newspaper_advice;
use crate::turn_flow::request_diplomacy_music;
use crate::turn_tail::{
    advance_season_phase, diplomacy_offer_gate, do_elimination_phase,
    do_great_power_pressure_phase, quarter_gate, return_to_map,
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
            ask_for_town_name.run_if(nothing_to_decide),
            (
                finish_home_cities,
                name_capitals.run_if(|turn: Res<TurnState>| turn.scenario_map.is_none()),
                prepare_opening_trade,
            )
                .chain()
                .run_if(is_due(PhaseCode::CAPITAL_SELECTION)),
        )
            .chain()
            .in_set(Opening),
        phase(PhaseCode::DIPLOMACY, PhaseCode::TRADE, do_diplomacy).in_set(Diplomacy),
        phase(PhaseCode::TRADE, PhaseCode::CIVILIANS, trade).in_set(Trade),
        (
            phase(PhaseCode::CIVILIANS, PhaseCode::MILITARY, do_civilians),
            ask_for_town_name.run_if(nothing_to_decide),
        )
            .chain()
            .in_set(Civilians),
        (
            phase(PhaseCode::MILITARY, PhaseCode::COMBAT_MOVES, military),
            phase(
                PhaseCode::COMBAT_MOVES,
                PhaseCode::MILITARY_CLEANUP,
                (combat_moves, fight_unwatched_battles).chain(),
            ),
            phase(
                PhaseCode::MILITARY_CLEANUP,
                PhaseCode::DIPLOMACY_OFFER,
                do_military_cleanup,
            ),
            phase(
                PhaseCode::DIPLOMACY_OFFER,
                PhaseCode::ELIMINATION,
                show_battle_reports,
            ),
        )
            .chain()
            .in_set(Military),
        elimination
            .run_if(is_due(PhaseCode::ELIMINATION))
            .in_set(Elimination),
        (
            phase(
                PhaseCode::CITY_AND_TRANSPORT,
                PhaseCode::GREAT_POWER_PRESSURE,
                city_and_transport,
            ),
            phase(
                PhaseCode::GREAT_POWER_PRESSURE,
                PhaseCode::DEAL_BOOK,
                great_power_pressure,
            ),
            phase(
                PhaseCode::DEAL_BOOK,
                PhaseCode::QUARTER_GATE,
                open_deal_book,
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
                (print_newspaper, ask_ministers).chain(),
            ),
            return_to_map.run_if(is_due(PhaseCode::RETURN_TO_MAP)),
        )
            .chain()
            .in_set(Newspaper),
    ));
    schedule
}

fn stop_at(stop: TurnContinuation) -> impl FnMut(ResMut<TurnContinuation>) {
    move |mut continuation| *continuation = stop.clone()
}

/// Land battles that the player does not watch are fought on the way.
fn fight_unwatched_battles(world: &mut World) {
    while world.access(
        |options: Res<TurnOptions>,
         nations: Res<NationEntities>,
         eligible: Query<&DiplomacyEligible>,
         continuation: Res<TurnContinuation>| {
            next_land_battle_is_unwatched(
                options.tactical_battles,
                &nations,
                &eligible,
                &continuation,
            )
        },
    ) {
        fight_land_battle(world);
    }
}

fn ask_for_town_name(
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    development: Query<&Development>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    towns: Query<&Towns>,
    town_tiles: Query<&TownTile>,
    mut town_states: Query<&mut TownState>,
    mut continuation: ResMut<TurnContinuation>,
) {
    if let Some(naming) = begin_town_naming(
        &map,
        &provinces,
        &development,
        &mut rng,
        &nations,
        &towns,
        &town_tiles,
        &mut town_states,
    ) {
        *continuation = TurnContinuation::TownNaming(naming);
    }
}

fn finish_home_cities(world: &mut World) {
    for nation in MajorNationId::all() {
        finalize_home_city_setup(nation, world);
    }
}

fn prepare_opening_trade(
    mut turn: ResMut<TurnState>,
    mut rng: ResMut<SimulationRng>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    (treasuries, ministers, mut foreign_trade, mut capacities): (
        Query<&Treasury>,
        Query<&Ministers>,
        Query<&mut ForeignTradeState>,
        Query<&mut NationCapacities>,
    ),
    (mut ledgers, mut aid, mut budgets, mut pending_ships): (
        Query<&mut TradeLedger>,
        Query<&mut AidAllocation>,
        Query<&mut BudgetPool>,
        Query<&mut PendingShip>,
    ),
    (autos, stockpiles, output_counts): (
        Query<&AutoGreatPowerState>,
        Query<&Stockpile>,
        Query<&OutputCounts>,
    ),
) {
    if let Some(active) = MajorNationId::from_nation(turn.active_nation) {
        reset_capital_trade_ledger(
            active,
            &nations,
            &mut capacities,
            &mut ledgers,
            &mut aid,
            &mut budgets,
            &autos,
            &stockpiles,
            &output_counts,
        );
        prepare_capital_trade_bids(
            active,
            &turn,
            &mut rng,
            &market,
            &technology,
            &diplomacy,
            &nations,
            &treasuries,
            &ministers,
            &mut foreign_trade,
            &capacities.as_readonly(),
            &mut ledgers,
            &mut pending_ships,
            &autos,
            &stockpiles,
        );
    }
    turn.phase = PhaseCode::SEASON_ADVANCE;
}

fn trade(world: &mut World) {
    begin_trade_phase(world);
}

fn military(world: &mut World) {
    if let Some(continuation) = do_military(world) {
        *world.resource_mut::<TurnContinuation>() = TurnContinuation::NavalBattle(continuation);
    }
}

fn combat_moves(world: &mut World) {
    if let Some(continuation) = do_combat_moves(world) {
        enter_land_battle(continuation, &mut world.resource_mut::<TurnContinuation>());
    }
}

fn show_battle_reports(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    battle_reports: Res<BattleReports>,
    mut continuation: ResMut<TurnContinuation>,
) {
    if diplomacy_offer_gate(&turn, &nations, &statuses, &battle_reports) {
        *continuation = TurnContinuation::PostCombatReports;
    }
}

fn elimination(world: &mut World) {
    let stop = match do_elimination_phase(world) {
        EliminationOutcome::Continue => return,
        EliminationOutcome::PlayerEliminated => TurnContinuation::PlayerEliminated,
        EliminationOutcome::Victory => TurnContinuation::Victory,
    };
    *world.resource_mut::<TurnContinuation>() = stop;
}

pub(crate) fn city_and_transport(world: &mut World) {
    let notices = do_city_and_transport(world);
    if !notices.is_empty() {
        *world.resource_mut::<TurnContinuation>() = TurnContinuation::DebtNotices(notices);
    }
}

fn great_power_pressure(
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    nations: Res<NationEntities>,
    mut treasuries: Query<&mut Treasury>,
    needs: Query<&TransportNeeds>,
    aid: Query<&AidAllocation>,
    mut credits: Query<&mut Credit>,
    budgets: Query<&BudgetPool>,
    autos: Query<&AutoGreatPowerState>,
    mut stockpiles: Query<&mut Stockpile>,
    mut continuation: ResMut<TurnContinuation>,
) {
    let notices = do_great_power_pressure_phase(
        &turn,
        &market,
        &nations,
        &mut treasuries,
        &needs,
        &aid,
        &mut credits,
        &budgets,
        &autos,
        &mut stockpiles,
    );
    if !notices.is_empty() {
        *continuation = TurnContinuation::DebtNotices(notices);
    }
}

fn open_deal_book(
    mut turn: ResMut<TurnState>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut continuation: ResMut<TurnContinuation>,
) {
    if event_eligible(turn.active_nation, &nations, &statuses) {
        request_diplomacy_music(&mut turn, &mut rng);
        *continuation = TurnContinuation::DealBook;
    }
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

/// Writes the pages about the last turn and the prompts that go with them.
fn print_newspaper(
    mut turn: ResMut<TurnState>,
    mut rng: ResMut<SimulationRng>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    eligible: Query<&DiplomacyEligible>,
    mut pending_actions: Query<&mut PendingActions>,
    mut stockpiles: Query<&mut Stockpile>,
    mut news: ResMut<NewsState>,
    mut pending: ResMut<PendingWorkState>,
    battle_reports: Res<BattleReports>,
    data: Res<GameData>,
) {
    construct_newspaper_pages(
        &turn,
        &mut rng,
        &nations,
        &eligible,
        &mut news,
        &mut pending,
        &battle_reports,
        &data,
    );
    dispatch_pending_status_prompts(
        &mut turn,
        &technology,
        &nations,
        &pending_actions.as_readonly(),
        &mut stockpiles,
        &mut news,
    );
    mark_all_pending_status_flags_handled(&technology, &nations, &statuses, &mut pending_actions);
}

fn ask_ministers(
    (options, turn): (Res<TurnOptions>, Res<TurnState>),
    map: Res<MapMgr>,
    (provinces, owners): (Res<ProvinceEntities>, ProvinceOwners),
    ocean: Res<Ocean>,
    mut rng: ResMut<SimulationRng>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    trade_policies: Query<&TradePolicies>,
    (towns, town_tiles, town_states): (Query<&Towns>, Query<&TownTile>, Query<&TownState>),
    conditions: Query<&CityCondition>,
    navy: FightingShips,
    pending: Res<PendingWorkState>,
    mut continuation: ResMut<TurnContinuation>,
) {
    let advice = choose_newspaper_advice(
        options.alerts,
        &turn,
        &map,
        &provinces,
        &owners,
        &ocean,
        &mut rng,
        &technology,
        &diplomacy,
        &nations,
        &statuses,
        &trade_policies,
        &towns,
        &town_tiles,
        &town_states,
        &conditions,
        &navy,
        &pending,
    );
    *continuation = TurnContinuation::Newspaper { advice };
}
