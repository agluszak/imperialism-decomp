use crate::city_site::{keep_home_city, place_capital};
use crate::civilian_work::{activate_civilian_selection, name_town};
use crate::diplomacy_phase::resolve_diplomacy_prompt;
use crate::order_cycle::first_idle_civilian;
use crate::trade_phase::reply_to_trade_offer;
use crate::turn_schedule::{AdvanceTurn, report_next_technology};
use crate::turn_tail::{return_to_map, show_turn_alerts};
use crate::{CivilianPlaces, WorldAccess};
use bevy_ecs::prelude::*;
use imperialism_model::{
    AidAllocation, AutoGreatPowerState, BudgetPool, CampaignProgress, CouncilKind, CouncilStage,
    CountryStatus, CurrentWork, DealBook, DebtNotice, DiplomacyEligible, DiplomacyState,
    ForeignTradeState, MajorNationId, Ministers, MinorTradeState, NationCapacities, NationEntities,
    PhaseCode, SimulationRng, Stockpile, Technology, TechnologyState, TownNaming, TownState,
    TownTile, Towns, TradeLedger, TradeMarket, Treasury, TurnContinuation, TurnState, TurnStop,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CinematicKind {
    Vote,
    Win,
    Lose,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CouncilDecision {
    AcceptVictory,
    ContinuePlaying,
}

/// The preferences that affect how a turn runs. Retail reads them while it does.
/// Every run of [`AdvanceTurn`] is given them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Resource)]
pub struct TurnOptions {
    /// Warn before ending orders, and let the ministers comment on the news.
    pub alerts: bool,
    /// Stop at the land battles that involve a human player.
    pub tactical_battles: bool,
    /// Choosing a music track draws from the simulation's random stream.
    pub music: bool,
}

/// What the player can answer to a [`TurnStop`].
///
/// [`TurnStop::LandBattle`] and [`TurnStop::NavalBattle`] have no answer here.
/// They are played with the battle orders, and finishing one resumes the turn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TurnAnswer {
    /// To [`TurnStop::PlayerOrders`], and again after [`TurnStop::TurnAlerts`].
    EndOrders,
    CapitalSite(imperialism_model::CapitalSite),
    TownName(String),
    /// To a [`TurnStop::DiplomacyOffer`] or [`TurnStop::DiplomacyWarJoin`].
    Diplomacy {
        accept: bool,
    },
    Trade {
        quantity: i16,
        stop_buying: bool,
    },
    AcknowledgeDebt,
    AcknowledgeTechnology,
    CloseDealBook,
    CloseNewspaper,
    CloseBattleReports,
    /// To a [`TurnStop::DecadeCinematic`], [`TurnStop::Victory`],
    /// [`TurnStop::PlayerEliminated`] or [`TurnStop::GreatPowerLoss`].
    CloseCinematic,
    /// To a [`TurnStop::CouncilOfGovernors`] in [`CouncilStage::VictoryDecision`].
    CouncilVictory(CouncilDecision),
    /// To a [`TurnStop::CouncilOfGovernors`] in any other stage.
    CloseCouncil,
    CloseGameScore,
    CloseHighScores,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the turn is not waiting for this answer")]
pub struct InvalidTurnAnswer;

fn select_turn_music_track(turn: &TurnState, rng: &mut SimulationRng) {
    if !turn.music_muted && turn.turn_cooldown_defer_counter < 1 {
        rng.next_crt_rand();
    }
}

/// TSoundPlayer::SetActiveAudioCueAndResetQueue (0x593a10). During
/// uninterrupted turn resolution the previous track is still fading.
/// Every fifth request polls the CD and, with no disc playing, selects
/// from the old playlist before replacing it, even for a single track.
pub(crate) fn request_diplomacy_music(turn: &mut TurnState, rng: &mut SimulationRng) {
    turn.music_poll_count += 1;
    if turn.music_poll_count > 4 {
        turn.music_poll_count = 0;
        select_turn_music_track(turn, rng);
    }
}

/// Start a new game. It stops for the player to place their capital, or
/// runs the opening turn around the one that setup placed.
pub fn begin_campaign(options: TurnOptions, world: &mut World) -> TurnStop {
    if world.access(|turn: Res<TurnState>| {
        turn.scenario_map.is_none() && crate::requires_capital_site_selection(turn.difficulty)
    }) {
        return TurnStop::CapitalSite;
    }
    let player = MajorNationId::from_nation(world.resource::<TurnState>().active_nation)
        .expect("a new game starts with the human major nation");
    keep_home_city(player, world);
    advance_turn(options, world)
}

/// Give the player's answer to the current stop and run the turn until the
/// next one. An answer to anything else changes nothing.
pub fn answer(
    answer: TurnAnswer,
    options: TurnOptions,
    world: &mut World,
) -> Result<TurnStop, InvalidTurnAnswer> {
    use TurnAnswer as Answer;
    use imperialism_model::TurnContinuation as Pending;
    let phase = world.resource::<TurnState>().phase();
    match (answer, world.resource::<TurnContinuation>()) {
        (Answer::EndOrders, Pending::None) if phase == PhaseCode::STRATEGIC_MAP => {
            let alerts = show_turn_alerts(options.alerts, world);
            if !alerts.is_empty() {
                return Ok(TurnStop::TurnAlerts(alerts));
            }
            world.resource_mut::<TurnState>().phase = PhaseCode::DIPLOMACY;
        }
        (Answer::CapitalSite(site), Pending::None)
            if phase == PhaseCode::CAPITAL_SELECTION
                && site.nation().nation() == world.resource::<TurnState>().active_nation =>
        {
            place_capital(site, world);
        }
        (Answer::TownName(name), &Pending::TownNaming(naming)) => {
            world.access(
                |nations: Res<NationEntities>,
                 towns: Query<&Towns>,
                 town_tiles: Query<&TownTile>,
                 mut town_states: Query<&mut TownState>,
                 mut continuation: ResMut<TurnContinuation>| {
                    name_town(
                        naming,
                        name,
                        &nations,
                        &towns,
                        &town_tiles,
                        &mut town_states,
                    );
                    *continuation = Pending::None;
                },
            );
        }
        (
            Answer::Diplomacy { accept },
            Pending::DiplomacyOffer { .. } | Pending::DiplomacyWarJoin(_),
        ) => resolve_diplomacy_prompt(accept, world),
        (
            Answer::Trade {
                quantity,
                stop_buying,
            },
            Pending::Trade(_),
        ) => {
            world.access(
                |mut rng: ResMut<SimulationRng>,
                 mut market: ResMut<TradeMarket>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut aid: Query<&mut AidAllocation>,
                 mut budgets: Query<&mut BudgetPool>,
                 (statuses, eligible, ministers, mut foreign_trade): (
                    Query<&CountryStatus>,
                    Query<&DiplomacyEligible>,
                    Query<&Ministers>,
                    Query<&mut ForeignTradeState>,
                ),
                 (mut capacities, mut ledgers, mut deal_books, mut autos): (
                    Query<&mut NationCapacities>,
                    Query<&mut TradeLedger>,
                    Query<&mut DealBook>,
                    Query<&mut AutoGreatPowerState>,
                ),
                 (mut minor_trade, mut stockpiles): (
                    Query<&mut MinorTradeState>,
                    Query<&mut Stockpile>,
                ),
                 mut continuation: ResMut<TurnContinuation>| {
                    reply_to_trade_offer(
                        quantity,
                        stop_buying,
                        &mut rng,
                        &mut market,
                        &technology,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &ministers,
                        &mut foreign_trade,
                        &mut capacities,
                        &mut ledgers,
                        &mut deal_books,
                        &mut aid,
                        &mut budgets,
                        &mut autos,
                        &mut minor_trade,
                        &mut stockpiles,
                        &mut continuation,
                    )
                },
            );
        }
        // The interrupted case has already applied the sales and interest.
        // Dismiss one report at a time before resuming the saved phase or
        // the loss movie.
        (Answer::AcknowledgeDebt, Pending::DebtNotices(_)) => {
            world.access(|mut continuation: ResMut<TurnContinuation>| {
                let Pending::DebtNotices(notices) = &mut *continuation else {
                    unreachable!("matched above");
                };
                if notices.pop_front() == Some(DebtNotice::Bankruptcy) {
                    *continuation = Pending::GreatPowerLoss;
                } else if notices.is_empty() {
                    *continuation = Pending::None;
                }
            })
        }
        (Answer::AcknowledgeTechnology, Pending::TechnologyReport(_)) => {
            report_next_technology(world);
        }
        // The battle reports stay until the next military phase's `CleanUpStacks`.
        (Answer::CloseDealBook, Pending::DealBook)
        | (Answer::CloseBattleReports, Pending::PostCombatReports) => {
            *world.resource_mut::<TurnContinuation>() = Pending::None;
        }
        (Answer::CloseNewspaper, Pending::Newspaper { .. }) => {
            *world.resource_mut::<TurnContinuation>() = Pending::None;
            world
                .run_system_cached(return_to_map)
                .expect("the world runs a game");
            world.access(
                |mut turn: ResMut<TurnState>,
                 mut rng: ResMut<SimulationRng>,
                 mut civilians: CivilianPlaces,
                 work: CurrentWork| {
                    if let Some(unit) =
                        first_idle_civilian(turn.active_nation, &civilians.as_readonly(), &work)
                    {
                        activate_civilian_selection(unit, &mut civilians);
                    }
                    // Retail's map-entry music selection consumes the process-global
                    // CRT stream when music is enabled.
                    turn.music_muted = !options.music;
                    select_turn_music_track(&turn, &mut rng);
                },
            );
        }
        (
            Answer::CloseCinematic,
            Pending::DecadeCinematic
            | Pending::Victory
            | Pending::PlayerEliminated
            | Pending::GreatPowerLoss,
        ) => world.access(
            |turn: Res<TurnState>,
             diplomacy: Res<DiplomacyState>,
             mut continuation: ResMut<TurnContinuation>| {
                close_opening_cinematic(&turn, &diplomacy, &mut continuation)
            },
        ),
        (
            Answer::CouncilVictory(decision),
            Pending::CouncilOfGovernors(CouncilStage::VictoryDecision),
        ) => world.access(
            |mut turn: ResMut<TurnState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut continuation: ResMut<TurnContinuation>| {
                decide_council_victory(decision, &mut turn, &mut diplomacy, &mut continuation)
            },
        ),
        // `TCouncilView::StartVoting` replaces End with Score or Restart after
        // the result movie. Only the original vote advances the turn machine.
        (Answer::CloseCouncil, &Pending::CouncilOfGovernors(stage)) => {
            *world.resource_mut::<TurnContinuation>() = match stage {
                CouncilStage::Vote | CouncilStage::Decided => Pending::None,
                CouncilStage::Victory => Pending::GameScore,
                CouncilStage::Defeat => Pending::SessionEnded,
                CouncilStage::VictoryDecision => return Err(InvalidTurnAnswer),
            };
        }
        // Game Score `done` posts `kTurnEventHighScores` after reinitialize.
        (Answer::CloseGameScore, Pending::GameScore) => {
            *world.resource_mut::<TurnContinuation>() = Pending::HighScores;
        }
        // Retail reinitializes to the main menu.
        (Answer::CloseHighScores, Pending::HighScores) => {
            *world.resource_mut::<TurnContinuation>() = Pending::SessionEnded;
        }
        _ => return Err(InvalidTurnAnswer),
    }
    Ok(advance_turn(options, world))
}

/// Movie clip for `kTurnEventOpeningCinematic`. Switches on the entered mode, not
/// the already-updated `turnStateCode` (`HandleTurnEventDialogFactorySlotF4`).
pub fn opening_cinematic_movie(continuation: &TurnContinuation) -> CinematicKind {
    match *continuation {
        TurnContinuation::DecadeCinematic => CinematicKind::Vote,
        TurnContinuation::Victory => CinematicKind::Win,
        TurnContinuation::PlayerEliminated | TurnContinuation::GreatPowerLoss => {
            CinematicKind::Lose
        }
        _ => CinematicKind::Lose,
    }
}

/// After the opening cinematic: vote/win/lose from 0x0e/0x16/0x17 go to council;
/// elimination win goes to Game Score; elimination/pressure loss ends the session.
fn close_opening_cinematic(
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    continuation: &mut TurnContinuation,
) {
    *continuation = match continuation {
        TurnContinuation::DecadeCinematic => {
            let stage = if turn.phase() == PhaseCode::COUNCIL_VICTORY
                && turn.council_this_turn() == Some(CouncilKind::Regular)
            {
                CouncilStage::VictoryDecision
            } else if diplomacy.last_processed_nation.is_some() {
                CouncilStage::Decided
            } else {
                CouncilStage::Vote
            };
            TurnContinuation::CouncilOfGovernors(stage)
        }
        TurnContinuation::Victory if turn.phase() == PhaseCode::COUNCIL_VICTORY => {
            TurnContinuation::CouncilOfGovernors(CouncilStage::Victory)
        }
        TurnContinuation::Victory => TurnContinuation::GameScore,
        TurnContinuation::PlayerEliminated if turn.phase() == PhaseCode::COUNCIL_DEFEAT => {
            TurnContinuation::CouncilOfGovernors(CouncilStage::Defeat)
        }
        TurnContinuation::PlayerEliminated | TurnContinuation::GreatPowerLoss => {
            TurnContinuation::SessionEnded
        }
        other => {
            panic!("opening cinematic resume requires a cinematic continuation, got {other:?}")
        }
    };
}

pub fn council_stage(continuation: &TurnContinuation) -> Option<CouncilStage> {
    match *continuation {
        TurnContinuation::CouncilOfGovernors(stage) => Some(stage),
        _ => None,
    }
}

/// `TCouncilView::NextTick` lets the player decline a non-final victory.
/// Declining keeps the vote statistics visible until the council closes.
fn decide_council_victory(
    decision: CouncilDecision,
    turn: &mut TurnState,
    diplomacy: &mut DiplomacyState,
    continuation: &mut TurnContinuation,
) {
    *continuation = match decision {
        CouncilDecision::AcceptVictory => TurnContinuation::None,
        CouncilDecision::ContinuePlaying => {
            diplomacy.last_processed_nation = None;
            turn.phase = PhaseCode::SEASON_ADVANCE;
            TurnContinuation::CouncilOfGovernors(CouncilStage::Vote)
        }
    };
}

pub fn current_town_naming(continuation: &TurnContinuation) -> Option<TownNaming> {
    match *continuation {
        TurnContinuation::TownNaming(naming) => Some(naming),
        _ => None,
    }
}

pub fn current_debt_notice(continuation: &TurnContinuation) -> Option<&DebtNotice> {
    let TurnContinuation::DebtNotices(notices) = continuation else {
        return None;
    };
    notices.front()
}

pub fn current_technology_report(continuation: &TurnContinuation) -> Option<Technology> {
    match *continuation {
        TurnContinuation::TechnologyReport(tech_id) => Some(tech_id),
        _ => None,
    }
}

/// Runs the turn until the player's next decision. Asking again while it is
/// open returns the same stop and changes nothing.
pub fn advance_turn(options: TurnOptions, world: &mut World) -> TurnStop {
    world.resource_mut::<TurnState>().music_muted = !options.music;
    world.insert_resource(options);
    world.run_schedule(AdvanceTurn);
    if let Some(stop) = world.resource::<TurnContinuation>().stop() {
        return stop;
    }
    let phase = world.resource::<TurnState>().phase();
    assert_eq!(
        phase,
        PhaseCode::STRATEGIC_MAP,
        "unsupported internal turn phase"
    );
    TurnStop::PlayerOrders
}

/// Mirrors `TSimMgr::ResetTurnFlags`: only diplomacy-eligible live major nations
/// have their completion flag cleared.
pub fn reset_turn_flags(
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    progress: &mut Query<&mut CampaignProgress>,
) {
    for nation in MajorNationId::all() {
        if !nations.contains(nation) {
            continue;
        }

        reset_finished_flag(
            nations.read(nation, eligible).0,
            &mut nations.write(nation, progress).turn_finished,
        );
    }
}

fn reset_finished_flag(eligible: bool, finished: &mut bool) {
    if eligible {
        *finished = false;
    }
}

#[cfg(test)]
mod tests {
    use crate::StartGame;
    use crate::battle_report::{ReportedUnits, append_land_battle_report, battle_reports_pending};
    use crate::combat_moves::pending_land_battle;
    use crate::diplomacy_phase::diplomacy_phase_result;
    use crate::nations::NationAccess;
    use crate::test_support::{OPTIONS, WITH_ALERTS, WITHOUT_MUSIC, game_state};
    use crate::trade_phase::{begin_trade_phase, pending_trade_offer, pending_trade_offer_cursor};
    use crate::turn_flow::{
        advance_turn, answer, council_stage, current_debt_notice, opening_cinematic_movie,
        request_diplomacy_music,
    };
    use crate::{
        CinematicKind, CouncilDecision, DiplomacyPhaseResult, InvalidTurnAnswer, TradeProgress,
        TurnAnswer, WorldAccess,
    };
    use bevy_ecs::prelude::ResMut;
    use bevy_ecs::prelude::*;
    use imperialism_model::{
        AidAllocation, AutoGreatPowerState, BattleReports, BudgetPool, CampaignProgress,
        CouncilStage, CountryStatus, Credit, DealBook, DebtNotice, DiplomacyEligible,
        DiplomacyPolicy, DiplomacyState, DiplomaticRelationship, ForeignTradeState, GameSnapshot,
        LandBattleOutcome, MajorNationId, Ministers, MinorTradeState, NationCapacities,
        NationEntities, NationId, NewsState, PendingActions, PendingWorkState, PhaseCode,
        ProvinceId, ResourceKind, ShipType, SimulationRng, Stockpile, TechnologyState, TileId,
        TileOwnerTag, TradeCommodity, TradeLedger, TradeMarket, Treasury, TurnContinuation,
        TurnState, TurnStop,
    };

    fn reply_to_trade_offer(amount: i16, stop_buying: bool, world: &mut World) -> TradeProgress {
        world.access(
            |mut rng: ResMut<SimulationRng>,
             mut market: ResMut<TradeMarket>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             nations: Res<NationEntities>,
             (statuses, mut treasuries, eligible, ministers): (
                Query<&CountryStatus>,
                Query<&mut Treasury>,
                Query<&DiplomacyEligible>,
                Query<&Ministers>,
            ),
             (mut foreign_trade, mut capacities, mut ledgers, mut deal_books): (
                Query<&mut ForeignTradeState>,
                Query<&mut NationCapacities>,
                Query<&mut TradeLedger>,
                Query<&mut DealBook>,
            ),
             (mut aid, mut budgets, mut autos, mut minor_trade): (
                Query<&mut AidAllocation>,
                Query<&mut BudgetPool>,
                Query<&mut AutoGreatPowerState>,
                Query<&mut MinorTradeState>,
            ),
             mut stockpiles: Query<&mut Stockpile>,
             mut continuation: ResMut<TurnContinuation>| {
                crate::trade_phase::reply_to_trade_offer(
                    amount,
                    stop_buying,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &ministers,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut ledgers,
                    &mut deal_books,
                    &mut aid,
                    &mut budgets,
                    &mut autos,
                    &mut minor_trade,
                    &mut stockpiles,
                    &mut continuation,
                )
            },
        )
    }

    fn reset_turn_flags(world: &mut World) {
        world.access(
            |nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             mut progress: Query<&mut CampaignProgress>| {
                crate::turn_flow::reset_turn_flags(&nations, &eligible, &mut progress)
            },
        )
    }

    fn seed_town_tiles(state: &mut imperialism_model::GameSnapshot) {
        for major_id in MajorNationId::all() {
            let tile = TileId::new(u16::from(major_id.get()) + 1);
            let nation = major_id.nation();
            let major = &mut state.nations.majors[&major_id];
            let old_tile = major
                .towns
                .keys()
                .next()
                .copied()
                .expect("test major has its FrogCity marker");
            let (_, town) = major
                .towns
                .shift_remove_entry(&old_tile)
                .expect("test major has its FrogCity marker");
            major.towns.insert(tile, town);
            major.common.home_tile.0 = Some(tile);
            state
                .nations
                .common_mut(nation)
                .unwrap()
                .owned_regions
                .0
                .push(imperialism_model::ProvinceId::new(u16::from(
                    major_id.get(),
                )));
            state.map.provinces[imperialism_model::ProvinceId::new(u16::from(major_id.get()))]
                .region_class = Some(0);
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
        }
    }

    fn pose_alliance_offer(state: &mut imperialism_model::GameSnapshot) {
        state.nations.majors[&MajorNationId::new(1)].auto = Some(AutoGreatPowerState::default());
        state.nations.majors[&MajorNationId::new(1)]
            .economy
            .foreign_policies
            .diplomacy_policy_by_nation[NationId::new(0)] = Some(DiplomacyPolicy::Alliance);
    }

    #[test]
    fn reset_turn_flags_follows_diplomacy_eligibility_not_controller() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        {
            let economy = &mut state.nations.majors[&nation].economy;
            economy.diplomacy_eligible.0 = false;
            economy.progress.turn_finished = true;
        }
        let world = &mut state.start();
        reset_turn_flags(world);
        assert!(
            world.nation::<CampaignProgress>(nation).turn_finished,
            "ineligible nations keep their finished flag"
        );

        world.nation_mut::<DiplomacyEligible>(nation).0 = true;
        reset_turn_flags(world);
        assert!(!world.nation::<CampaignProgress>(nation).turn_finished);
    }

    #[test]
    fn city_and_transport_stops_at_deal_book_when_pressure_does_not_alert() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = imperialism_model::PhaseCode::CITY_AND_TRANSPORT;
        let world = &mut state.start();
        let stop = advance_turn(OPTIONS, world);
        assert_eq!(stop, imperialism_model::TurnStop::DealBook);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::QUARTER_GATE
        );
    }

    #[test]
    fn deal_book_polls_music_once_per_opening_and_draws_every_fifth_request() {
        let state = game_state();
        let mut expected = state.rng;
        let world = &mut state.start();
        for request in 1..=10 {
            world.resource_mut::<TurnState>().phase = PhaseCode::DEAL_BOOK;
            *world.resource_mut::<TurnContinuation>() = TurnContinuation::None;
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::DealBook);
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::DealBook);
            if request % 5 == 0 {
                expected.next_crt_rand();
            }
            assert_eq!(
                world.resource::<SimulationRng>().crt_rand,
                expected.crt_rand,
                "request {request}"
            );
        }
    }

    #[test]
    fn blocked_track_selection_still_resets_the_playlist_poll_counter() {
        for (enabled, cooldown) in [(false, 0), (true, 1)] {
            let mut state = game_state();
            let mut expected = state.rng;
            state.turn.music_muted = !enabled;
            state.turn.turn_cooldown_defer_counter = cooldown;
            for _ in 0..5 {
                request_diplomacy_music(&mut state.turn, &mut state.rng);
            }
            state.turn.music_muted = false;
            state.turn.turn_cooldown_defer_counter = 0;
            for _ in 0..4 {
                request_diplomacy_music(&mut state.turn, &mut state.rng);
            }
            assert_eq!(state.rng.crt_rand, expected.crt_rand);
            request_diplomacy_music(&mut state.turn, &mut state.rng);
            expected.next_crt_rand();
            assert_eq!(state.rng.crt_rand, expected.crt_rand);
        }
    }

    #[test]
    fn forced_sale_pauses_twice_without_reapplying_the_pressure_phase() {
        let mut state = game_state();
        let player = MajorNationId::new(0);
        state.turn.phase = PhaseCode::GREAT_POWER_PRESSURE;
        let major = state.nations.major_mut(player);
        major.common.treasury.0 = -100;
        major.economy.credit.pressure_counter = 4;
        major.city.stockpile[ResourceKind::Hardware] = 4;
        state.market.rows[TradeCommodity::Hardware].price = 100;

        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DebtNotice);
        assert_eq!(world.resource::<TurnState>().phase(), PhaseCode::DEAL_BOOK);
        assert_eq!(
            current_debt_notice(world.resource()),
            Some(&DebtNotice::ForcedSale)
        );
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DebtNotice);
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::DebtNotice
        );
        assert_eq!(
            current_debt_notice(world.resource()),
            Some(&DebtNotice::Sale {
                proceeds: 100,
                sold: vec![(ResourceKind::Hardware, 4)],
            })
        );
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::DealBook
        );
        assert_eq!(current_debt_notice(world.resource()), None);
        assert_eq!(world.nation::<Treasury>(player).0, 0);
        assert_eq!(world.nation::<Credit>(player).pressure_counter, 5);
    }

    #[test]
    fn an_answer_to_another_stop_changes_nothing() {
        let mut state = game_state();
        state.turn.phase = PhaseCode::STRATEGIC_MAP;
        let world = &mut state.start();
        for answer in [
            TurnAnswer::Diplomacy { accept: true },
            TurnAnswer::Trade {
                quantity: 1,
                stop_buying: false,
            },
            TurnAnswer::CloseNewspaper,
            TurnAnswer::CloseCouncil,
        ] {
            let before = GameSnapshot::capture(world);
            assert_eq!(
                crate::turn_flow::answer(answer, WITHOUT_MUSIC, world),
                Err(InvalidTurnAnswer)
            );
            assert_eq!(GameSnapshot::capture(world), before);
        }

        // The council first needs a decision about the victory.
        *world.resource_mut::<TurnContinuation>() =
            TurnContinuation::CouncilOfGovernors(CouncilStage::VictoryDecision);
        let before = GameSnapshot::capture(world);
        for answer in [TurnAnswer::CloseCouncil, TurnAnswer::EndOrders] {
            assert_eq!(
                crate::turn_flow::answer(answer, OPTIONS, world),
                Err(InvalidTurnAnswer)
            );
            assert_eq!(GameSnapshot::capture(world), before);
        }
    }

    #[test]
    fn city_liquidation_precedes_bankruptcy_and_loss_movie() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let player = MajorNationId::new(0);
        state.turn.phase = PhaseCode::CITY_AND_TRANSPORT;
        let major = state.nations.major_mut(player);
        major.common.treasury.0 = -100_000;
        major.economy.credit.pressure_counter = 5;
        major.city.stockpile[ResourceKind::Hardware] = 4;
        state.market.rows[TradeCommodity::Hardware].price = 100;

        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DebtNotice);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            PhaseCode::GREAT_POWER_PRESSURE
        );
        assert!(matches!(
            current_debt_notice(world.resource()),
            Some(DebtNotice::Sale { .. })
        ));
        let treasury = world.nation::<Treasury>(player).0;
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::DebtNotice
        );
        assert_eq!(
            current_debt_notice(world.resource()),
            Some(&DebtNotice::Bankruptcy)
        );
        assert_eq!(world.resource::<TurnState>().phase(), PhaseCode::DEAL_BOOK);
        assert_eq!(world.nation::<Treasury>(player).0, treasury);
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::GreatPowerLoss
        );
        assert_eq!(
            opening_cinematic_movie(world.resource()),
            CinematicKind::Lose
        );
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            TurnStop::SessionEnded
        );
    }

    #[test]
    fn closing_the_turn_deal_book_enters_the_quarter_gate() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = imperialism_model::PhaseCode::CITY_AND_TRANSPORT;
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::DealBook
        );
        let stop = answer(TurnAnswer::CloseDealBook, OPTIONS, world).unwrap();
        assert!(
            matches!(
                stop,
                imperialism_model::TurnStop::TechnologyAdvance
                    | imperialism_model::TurnStop::Newspaper
            ),
            "unexpected stop {stop:?}"
        );
        assert!(matches!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::NEWSPAPER | imperialism_model::PhaseCode::RETURN_TO_MAP
        ));
    }

    #[test]
    fn closing_the_deal_book_returns_to_player_orders_through_newspaper() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = imperialism_model::PhaseCode::CITY_AND_TRANSPORT;
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::DealBook
        );
        let start_turn = world.resource::<TurnState>().economic_turn;
        let mut stop = answer(TurnAnswer::CloseDealBook, OPTIONS, world).unwrap();
        while let imperialism_model::TurnStop::TechnologyAdvance = stop {
            stop = answer(TurnAnswer::AcknowledgeTechnology, OPTIONS, world).unwrap();
        }
        assert_eq!(stop, imperialism_model::TurnStop::Newspaper);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::RETURN_TO_MAP
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, start_turn + 1);
        assert_eq!(
            answer(TurnAnswer::CloseNewspaper, WITHOUT_MUSIC, world).unwrap(),
            imperialism_model::TurnStop::PlayerOrders
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::STRATEGIC_MAP
        );
    }

    #[test]
    fn answering_a_diplomacy_offer_uses_core_continuation_not_the_prompt() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        pose_alliance_offer(&mut state);

        let world = &mut state.start();
        let imperialism_model::TurnStop::DiplomacyOffer =
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap()
        else {
            panic!("expected a diplomacy offer stop");
        };
        assert_eq!(world.resource::<TurnState>().music_poll_count, 1);
        let DiplomacyPhaseResult::Offer(prompt) =
            diplomacy_phase_result(world.resource(), world.resource())
        else {
            panic!("expected a diplomacy offer continuation");
        };
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::TRADE
        );
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Offer(prompt)
        );
        let stop = answer(TurnAnswer::Diplomacy { accept: true }, OPTIONS, world).unwrap();
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Resolved
        );
        assert!(
            matches!(
                stop,
                imperialism_model::TurnStop::TradeOffer | imperialism_model::TurnStop::DealBook
            ),
            "unexpected stop {stop:?}"
        );
        assert_eq!(
            world.resource::<DiplomacyState>().relationships[NationId::new(0)][NationId::new(1)],
            DiplomaticRelationship::Alliance
        );
    }

    #[test]
    fn player_orders_resume_chain_reaches_deal_book() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        pose_alliance_offer(&mut state);

        let world = &mut state.start();
        let imperialism_model::TurnStop::DiplomacyOffer =
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap()
        else {
            panic!("expected a diplomacy offer stop");
        };
        let DiplomacyPhaseResult::Offer(prompt) =
            diplomacy_phase_result(world.resource(), world.resource())
        else {
            panic!("expected a diplomacy offer continuation");
        };
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::TRADE
        );
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Offer(prompt)
        );

        let mut stop = answer(TurnAnswer::Diplomacy { accept: true }, OPTIONS, world).unwrap();
        if let imperialism_model::TurnStop::TradeOffer = stop {
            assert_eq!(
                world.resource::<TurnState>().phase(),
                imperialism_model::PhaseCode::CIVILIANS
            );
            while let imperialism_model::TurnStop::TradeOffer = stop {
                stop = answer(
                    TurnAnswer::Trade {
                        quantity: 0,
                        stop_buying: false,
                    },
                    OPTIONS,
                    world,
                )
                .unwrap();
            }
        }
        assert_eq!(stop, imperialism_model::TurnStop::DealBook);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::QUARTER_GATE
        );
        assert!(pending_trade_offer(world.resource()).is_none());
        assert!(pending_land_battle(world.resource()).is_none());
    }

    #[test]
    fn completing_trade_continues_through_civilians_to_deal_book() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = imperialism_model::PhaseCode::TRADE;
        let world = &mut state.start();
        let mut stop = advance_turn(OPTIONS, world);
        while let imperialism_model::TurnStop::TradeOffer = stop {
            stop = answer(
                TurnAnswer::Trade {
                    quantity: 0,
                    stop_buying: false,
                },
                OPTIONS,
                world,
            )
            .unwrap();
        }
        assert!(pending_trade_offer(world.resource()).is_none());
        assert_eq!(stop, imperialism_model::TurnStop::DealBook);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::QUARTER_GATE
        );
    }

    #[test]
    fn semantic_state_round_trips_a_trade_continuation() {
        let mut state = game_state();
        let buyer = MajorNationId::new(0);
        let seller = MajorNationId::new(1);
        for nation in MajorNationId::all() {
            state.nations.majors[&nation]
                .city
                .output_counts
                .ship_order_count_by_type[ShipType::Trader] = 2;
            state.nations.majors[&nation]
                .city
                .output_counts
                .ship_order_count_by_type[ShipType::Paddlewheeler] = 1;
            state.nations.majors[&nation]
                .city
                .output_counts
                .ship_order_count_by_type[ShipType::Freighter] = 1;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Clothing] = 10;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Timber] = 12;
            state.nations.majors[&nation].common.treasury.0 = 20_000;
        }
        state.nations.majors[&buyer]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
        state.nations.majors[&buyer]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Timber] = 5;
        state.nations.majors[&seller]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = 4;
        let world = &mut state.start();
        let TradeProgress::Offer(_) = begin_trade_phase(world) else {
            panic!("game_state clothing-offer fixture must produce a pending trade offer");
        };
        let encoded = serde_json::to_vec(&GameSnapshot::capture(world)).expect("serialize");
        let restored: imperialism_model::GameSnapshot =
            serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(
            pending_trade_offer(&restored.continuation),
            pending_trade_offer(world.resource())
        );
        assert_eq!(
            pending_trade_offer_cursor(&restored.continuation),
            pending_trade_offer_cursor(world.resource())
        );
        let restored = &mut restored.start();
        assert_eq!(
            reply_to_trade_offer(1, false, restored),
            reply_to_trade_offer(1, false, world)
        );
        assert_eq!(
            GameSnapshot::capture(restored),
            GameSnapshot::capture(world)
        );
    }

    #[test]
    fn capital_selection_advances_season_and_builds_newspaper_before_stopping() {
        let mut state = game_state();
        state.turn.phase = imperialism_model::PhaseCode::CAPITAL_SELECTION;
        state.turn.economic_turn = 0;
        let world = &mut state.start();
        let stop = advance_turn(OPTIONS, world);
        assert!(
            matches!(
                stop,
                imperialism_model::TurnStop::TechnologyAdvance
                    | imperialism_model::TurnStop::Newspaper
            ),
            "unexpected stop {stop:?}"
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, 1);
        if stop == imperialism_model::TurnStop::Newspaper {
            assert_eq!(
                world.resource::<TurnState>().phase(),
                imperialism_model::PhaseCode::RETURN_TO_MAP
            );
            assert!(
                world
                    .resource::<PendingWorkState>()
                    .newspaper_events
                    .is_empty()
            );
        } else {
            assert_eq!(
                world.resource::<TurnState>().phase(),
                imperialism_model::PhaseCode::NEWSPAPER
            );
        }
    }

    #[test]
    fn only_a_new_edition_autosaves_and_deferred_turns_use_the_retail_schedule() {
        let mut state = game_state();
        state.turn.phase = PhaseCode::RETURN_TO_MAP;
        for (counter, turn, due) in [
            (-1, 1, true),
            (0, 9, true),
            (1, 9, false),
            (1, 10, true),
            (2, 11, false),
            (2, 26, true),
            (2, 42, true),
            (2, 43, false),
        ] {
            state.turn.turn_cooldown_defer_counter = counter;
            state.turn.economic_turn = turn;
            assert_eq!(
                state.turn.newspaper_autosave_due(),
                due,
                "counter={counter} turn={turn}"
            );
        }
        state.turn.turn_cooldown_defer_counter = 0;
        state.turn.phase = PhaseCode::STRATEGIC_MAP;
        assert!(!state.turn.newspaper_autosave_due());
    }

    #[test]
    fn newspaper_stop_constructs_pages_before_returning() {
        let mut state = game_state();
        state.turn.phase = imperialism_model::PhaseCode::NEWSPAPER;
        state.pending.queue_newspaper_event(
            imperialism_model::PendingNewspaperEvent::Miscellaneous {
                audience: None,
                story_code: 3,
            },
        );
        let mut story_ids = vec![1; imperialism_model::NEWS_TEMPLATE_COUNT];
        story_ids[0] = -1003;
        state.data = imperialism_model::GameData::from_news_story_ids(story_ids);
        let world = &mut state.start();
        let stop = advance_turn(OPTIONS, world);
        assert_eq!(stop, imperialism_model::TurnStop::Newspaper);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::RETURN_TO_MAP
        );
        assert!(
            world
                .resource::<PendingWorkState>()
                .newspaper_events
                .is_empty()
        );
        assert!(world.resource::<NewsState>().pages[MajorNationId::new(0)].is_some());
    }

    #[test]
    fn newspaper_marks_queued_navy_growth_as_handled_reward_level() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].economy.pending_actions.0
            [imperialism_model::PendingActionKind::NavyGrowthReward] =
            imperialism_model::PendingActionState::new(
                imperialism_model::PendingActionStatus::QUEUED,
                Some(1),
            );
        state.turn.phase = imperialism_model::PhaseCode::NEWSPAPER;
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::Newspaper
        );
        assert_eq!(
            world.nation::<PendingActions>(nation).0
                [imperialism_model::PendingActionKind::NavyGrowthReward]
                .status(),
            imperialism_model::PendingActionStatus::from_retail(0x34)
        );
    }

    #[test]
    fn post_combat_diplomacy_is_an_explicit_turn_stop() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let world = &mut state.start();
        world.access(
            |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
                append_land_battle_report(
                    LandBattleOutcome::Fought,
                    ProvinceId::new(0),
                    NationId::new(0),
                    NationId::new(1),
                    &[],
                    &[],
                    true,
                    &units,
                    &mut battle_reports,
                )
            },
        );
        world.resource_mut::<TurnState>().phase = imperialism_model::PhaseCode::DIPLOMACY_OFFER;
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::PostCombatReports
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::ELIMINATION
        );
    }

    #[test]
    fn elimination_outcomes_are_explicit_turn_stops() {
        let mut eliminated = game_state();
        seed_town_tiles(&mut eliminated);
        eliminated
            .nations
            .common_mut(eliminated.turn.active_nation)
            .unwrap()
            .status = imperialism_model::CountryStatus::ProtectorateOf(NationId::new(1));
        eliminated.turn.phase = imperialism_model::PhaseCode::ELIMINATION;
        let eliminated = &mut eliminated.start();
        assert_eq!(
            advance_turn(OPTIONS, eliminated),
            imperialism_model::TurnStop::PlayerEliminated
        );
        assert_eq!(
            eliminated.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::CITY_AND_TRANSPORT
        );

        let mut victory = game_state();
        let survivor = MajorNationId::new(0);
        victory.turn.active_nation = survivor.nation();
        victory
            .nations
            .common_mut(survivor.nation())
            .unwrap()
            .owned_regions
            .0
            .push(imperialism_model::ProvinceId::new(0));
        victory.turn.phase = imperialism_model::PhaseCode::ELIMINATION;
        let world = &mut victory.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::Victory
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::CITY_AND_TRANSPORT
        );
    }

    #[test]
    fn decade_cinematic_is_an_explicit_turn_stop() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.economic_turn = 40;
        state.turn.phase_state_by_decade[imperialism_model::Decade::Second as usize] = 1;
        state.turn.phase = imperialism_model::PhaseCode::QUARTER_GATE;
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::DecadeCinematic
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::SEASON_ADVANCE
        );
    }

    #[test]
    fn quiet_full_turn_stops_at_deal_book_then_returns_to_player_orders() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let world = &mut state.start();
        let stop = answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap();
        assert_eq!(stop, imperialism_model::TurnStop::DealBook);
        let paused = GameSnapshot::capture(world);
        assert_eq!(advance_turn(OPTIONS, world), stop);
        assert_eq!(GameSnapshot::capture(world), paused);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::QUARTER_GATE
        );
        let start_turn = world.resource::<TurnState>().economic_turn;
        let mut stop = answer(TurnAnswer::CloseDealBook, OPTIONS, world).unwrap();
        while let imperialism_model::TurnStop::TechnologyAdvance = stop {
            stop = answer(TurnAnswer::AcknowledgeTechnology, OPTIONS, world).unwrap();
        }
        assert_eq!(stop, imperialism_model::TurnStop::Newspaper);
        let paused = GameSnapshot::capture(world);
        assert_eq!(advance_turn(OPTIONS, world), stop);
        assert_eq!(GameSnapshot::capture(world), paused);
        assert_eq!(
            answer(TurnAnswer::CloseNewspaper, WITHOUT_MUSIC, world).unwrap(),
            imperialism_model::TurnStop::PlayerOrders
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::STRATEGIC_MAP
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, start_turn + 1);
    }

    #[test]
    fn turn_alert_outcome_requires_a_fresh_finish_player_orders() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.economic_turn = 3;
        state.turn.turn_flow_status_flags = 0x1010;
        state.diplomacy.last_diplomatic_effort_turn = 0;

        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap(),
            imperialism_model::TurnStop::TurnAlerts(vec![
                imperialism_model::TurnAlert::Treasury { prompt_code: 0x25 },
                imperialism_model::TurnAlert::Starvation,
            ])
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::STRATEGIC_MAP
        );

        assert!(!matches!(
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap(),
            imperialism_model::TurnStop::TurnAlerts(_)
        ));
        assert_ne!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::STRATEGIC_MAP
        );
    }

    #[test]
    fn opening_cinematic_movie_follows_entered_mode() {
        let mut state = game_state();
        state.continuation = imperialism_model::TurnContinuation::DecadeCinematic;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Vote
        );
        state.continuation = imperialism_model::TurnContinuation::Victory;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Win
        );
        state.continuation = imperialism_model::TurnContinuation::PlayerEliminated;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Lose
        );
        state.continuation = imperialism_model::TurnContinuation::GreatPowerLoss;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Lose
        );
    }

    #[test]
    fn decade_cinematic_close_enters_council() {
        let mut state = game_state();
        state.continuation = imperialism_model::TurnContinuation::DecadeCinematic;
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            imperialism_model::TurnStop::CouncilOfGovernors
        );
        assert!(matches!(
            *world.resource::<TurnContinuation>(),
            imperialism_model::TurnContinuation::CouncilOfGovernors(
                imperialism_model::CouncilStage::Vote
            )
        ));
    }

    fn open_council_vote(turn: i32, winner: u8) -> GameSnapshot {
        let mut state = game_state();
        state.turn.economic_turn = turn;
        state.turn.phase = PhaseCode::QUARTER_GATE;
        state.diplomacy.last_processed_nation = Some(MajorNationId::new(winner));
        let rng = state.rng;
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DecadeCinematic);
        assert_eq!(
            opening_cinematic_movie(world.resource()),
            CinematicKind::Vote
        );
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(*world.resource::<SimulationRng>(), rng);
        GameSnapshot::capture(world)
    }

    #[test]
    fn player_can_decline_a_regular_council_win_and_continue_next_season() {
        let state = open_council_vote(40, 0);
        let rng = state.rng;
        assert_eq!(
            council_stage(&state.continuation),
            Some(CouncilStage::VictoryDecision)
        );
        let world = &mut state.start();
        assert_eq!(
            answer(
                TurnAnswer::CouncilVictory(CouncilDecision::ContinuePlaying),
                OPTIONS,
                world
            )
            .unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(council_stage(world.resource()), Some(CouncilStage::Vote));
        assert_eq!(
            world.resource::<DiplomacyState>().last_processed_nation,
            None
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            PhaseCode::SEASON_ADVANCE
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, 40);
        assert_eq!(*world.resource::<SimulationRng>(), rng);
        assert_eq!(
            answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
            TurnStop::Newspaper
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, 41);
    }

    #[test]
    fn council_win_reaches_scores_once_whether_accepted_or_mandatory() {
        for turn in [40, 400] {
            let state = open_council_vote(turn, 0);
            let rng = state.rng;
            let world = &mut state.start();
            let outcome = if turn == 40 {
                assert_eq!(
                    council_stage(world.resource()),
                    Some(CouncilStage::VictoryDecision)
                );
                answer(
                    TurnAnswer::CouncilVictory(CouncilDecision::AcceptVictory),
                    OPTIONS,
                    world,
                )
                .unwrap()
            } else {
                assert_eq!(council_stage(world.resource()), Some(CouncilStage::Decided));
                answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap()
            };
            assert_eq!(outcome, TurnStop::Victory);
            assert_eq!(
                opening_cinematic_movie(world.resource()),
                CinematicKind::Win
            );
            assert_eq!(
                answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
                TurnStop::CouncilOfGovernors
            );
            assert_eq!(council_stage(world.resource()), Some(CouncilStage::Victory));
            assert_eq!(
                answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
                TurnStop::GameScore
            );
            assert_eq!(
                answer(TurnAnswer::CloseGameScore, OPTIONS, world).unwrap(),
                TurnStop::HighScores
            );
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::HighScores);
            assert_eq!(
                answer(TurnAnswer::CloseHighScores, OPTIONS, world).unwrap(),
                TurnStop::SessionEnded
            );
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::SessionEnded);
            assert_eq!(
                world.resource::<DiplomacyState>().last_processed_nation,
                Some(MajorNationId::new(0))
            );
            assert_eq!(world.resource::<TurnState>().economic_turn, turn);
            assert_eq!(*world.resource::<SimulationRng>(), rng);
        }
    }

    #[test]
    fn council_defeat_ends_the_session_instead_of_replaying_the_movie() {
        let state = open_council_vote(40, 1);
        let rng = state.rng;
        assert_eq!(
            council_stage(&state.continuation),
            Some(CouncilStage::Decided)
        );
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
            TurnStop::PlayerEliminated
        );
        assert_eq!(
            opening_cinematic_movie(world.resource()),
            CinematicKind::Lose
        );
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(council_stage(world.resource()), Some(CouncilStage::Defeat));
        assert_eq!(
            answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
            TurnStop::SessionEnded
        );
        assert_eq!(council_stage(world.resource()), None);
        assert_eq!(*world.resource::<SimulationRng>(), rng);
    }

    #[test]
    fn elimination_win_close_enters_game_score() {
        let mut state = game_state();
        state.continuation = imperialism_model::TurnContinuation::Victory;
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            imperialism_model::TurnStop::GameScore
        );
        assert_eq!(
            answer(TurnAnswer::CloseGameScore, OPTIONS, world).unwrap(),
            imperialism_model::TurnStop::HighScores
        );
        assert_eq!(
            answer(TurnAnswer::CloseHighScores, OPTIONS, world).unwrap(),
            imperialism_model::TurnStop::SessionEnded
        );
    }

    #[test]
    fn pressure_loss_close_ends_the_session() {
        let mut state = game_state();
        state.continuation = imperialism_model::TurnContinuation::GreatPowerLoss;
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            imperialism_model::TurnStop::SessionEnded
        );
    }

    #[test]
    fn reports_pending_follows_the_battle_report_collection() {
        let state = game_state();
        assert!(!battle_reports_pending(&state.battle_reports));
        let world = &mut state.start();
        world.access(
            |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
                append_land_battle_report(
                    LandBattleOutcome::Fought,
                    ProvinceId::new(0),
                    NationId::new(0),
                    NationId::new(1),
                    &[],
                    &[],
                    true,
                    &units,
                    &mut battle_reports,
                )
            },
        );
        assert!(battle_reports_pending(world.resource()));
    }
}
