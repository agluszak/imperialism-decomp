use super::GamePreferences;
use super::strategic_map::StrategicView;
use super::window::no_modal;
use crate::AppState;
use bevy::ecs::system::{IntoObserverSystem, SystemParam};
use bevy::ecs::world::World;
use bevy::prelude::*;
use bevy::ui_widgets::Activate;
use imperialism_core::{
    CityOrderUpdate, GameData, GameState, MajorNationId, PhaseCode, StrategicMapClick, TileId,
    TurnStop, capital_selection_view_origin, enter_strategic_map_without_capital_selection,
    requires_capital_site_selection,
};
use imperialism_formats::{CityWindowLayout, HelpIndex, LoadedGame};
use std::time::{SystemTime, UNIX_EPOCH};

/// Only live setup draws a fresh seed. Core operations accept an explicit
/// value so replay, fixtures and saved game restores remain deterministic.
pub(super) fn clock_seed() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as u32)
}

/// Immutable simulation inputs shared by new games and all save entry points.
/// The save format deliberately omits them.
#[derive(Resource)]
pub(crate) struct GameCatalog(pub GameData);

/// Authoritative in-memory game owned by the running Bevy app. Screens redraw
/// when its change tick moves, so the state can only be written through `edit`,
/// `order` and `draw`, which decide whether it does.
#[derive(Resource, Debug, PartialEq)]
pub(crate) struct GameSession {
    game: GameState,
}

/// What core made of an order. A rejected order leaves the game as it was.
pub(super) trait OrderOutcome {
    fn accepted(&self) -> bool;
}

impl OrderOutcome for bool {
    fn accepted(&self) -> bool {
        *self
    }
}

impl<T, E> OrderOutcome for Result<T, E> {
    fn accepted(&self) -> bool {
        self.is_ok()
    }
}

impl OrderOutcome for CityOrderUpdate {
    fn accepted(&self) -> bool {
        *self == Self::Applied
    }
}

impl OrderOutcome for StrategicMapClick {
    fn accepted(&self) -> bool {
        matches!(
            self,
            Self::Marched | Self::CivilianOrderIssued(_) | Self::OrdersIssued
        )
    }
}

pub(super) trait GameOrders {
    /// Issue an order that core can reject. Only an accepted one redraws.
    fn order<T: OrderOutcome>(&mut self, order: impl FnOnce(&mut GameState) -> T) -> T;

    /// Consume a random number for an animation. This advances a stream the
    /// simulation shares, but changes nothing that a screen displays.
    fn draw<T>(&mut self, draw: impl FnOnce(&mut GameState) -> T) -> T;
}

impl<S: DetectChangesMut<Inner = GameSession>> GameOrders for S {
    fn order<T: OrderOutcome>(&mut self, order: impl FnOnce(&mut GameState) -> T) -> T {
        let outcome = order(&mut self.bypass_change_detection().game);
        if outcome.accepted() {
            self.set_changed();
        }
        outcome
    }

    fn draw<T>(&mut self, draw: impl FnOnce(&mut GameState) -> T) -> T {
        draw(&mut self.bypass_change_detection().game)
    }
}

/// Preferences and Load can be opened from either menu. Only the flag
/// menu has a running game to return to.
pub(super) fn menu_destination(session: Option<&GameSession>) -> AppState {
    if session.is_some() {
        AppState::StrategicMap
    } else {
        AppState::MainMenu
    }
}

/// Controls remain alive until Bevy applies the first requested transition.
pub(super) fn no_pending_transition(next: Res<NextState<AppState>>) -> bool {
    matches!(*next, NextState::Unchanged)
}

pub(super) fn screen_accepts_input() -> impl SystemCondition<()> {
    // There may be no modal between the dismissal of a notice and the
    // presentation of the next one. Its queue still owns input for this screen.
    no_modal
        .and_then(no_pending_transition)
        .and_then(super::turn_messages::no_pending_messages)
}

/// A screen control can be activated directly, without a pointer hit.
pub(super) fn screen_control_accepts_input(entity: Entity) -> impl SystemCondition<()> {
    screen_accepts_input()
        .and_then(move |controls: super::widgets::EnabledControls| controls.contains(entity))
}

/// A button press applied in command order, after earlier controls have
/// installed their editors, changed the foreground window or left the screen.
#[derive(EntityEvent)]
pub(super) struct ScreenAction {
    pub entity: Entity,
}

fn enqueue_screen_action(press: On<Activate>, mut commands: Commands) {
    commands.trigger(ScreenAction {
        entity: press.entity,
    });
}

pub(super) fn bind_screen_action<M: 'static>(
    commands: &mut Commands,
    entity: Entity,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    bind_control_action(commands, entity, screen_accepts_input, action);
}

/// Button eligibility must hold at both boundaries. Bevy evaluates each
/// condition independently, so use a factory for the scope's live checks.
pub(super) fn bind_control_action<M: 'static, C: SystemCondition<()>>(
    commands: &mut Commands,
    button: Entity,
    scope: impl Fn() -> C,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    let accepts = || {
        scope().and_then(move |controls: super::widgets::EnabledControls| controls.contains(button))
    };
    commands
        .entity(button)
        .observe(enqueue_screen_action.run_if(accepts()))
        .observe(action.run_if(accepts()));
}

#[test]
fn screen_actions_require_a_live_button_at_both_ends_of_the_queue() {
    #[derive(Component, Default)]
    struct Count(usize);
    let mut app = super::test_support::scene_app();
    app.init_resource::<NextState<AppState>>();
    let button = app
        .world_mut()
        .spawn((Node::default(), Count::default()))
        .id();
    bind_screen_action(
        &mut app.world_mut().commands(),
        button,
        |event: On<ScreenAction>, mut counts: Query<&mut Count>| {
            counts.get_mut(event.entity).unwrap().0 += 1;
        },
    );
    app.update();
    let world = app.world_mut();
    for (before, after) in [
        (Visibility::Hidden, Visibility::Inherited),
        (Visibility::Inherited, Visibility::Hidden),
    ] {
        *world.get_mut::<Visibility>(button).unwrap() = before;
        world.trigger(Activate { entity: button });
        *world.get_mut::<Visibility>(button).unwrap() = after;
        world.flush();
        assert_eq!(world.get::<Count>(button).unwrap().0, 0);
    }
    *world.get_mut::<Visibility>(button).unwrap() = Visibility::Inherited;
    world.trigger(Activate { entity: button });
    world.flush();
    assert_eq!(world.get::<Count>(button).unwrap().0, 1);
}

/// Saved city-dialog positions. Presentation only; not gameplay.
#[derive(Resource, Debug, Default, PartialEq)]
pub(crate) struct CityWindows(pub CityWindowLayout);

/// Retail minister briefing selection and reading history, saved with the game.
#[derive(Resource, Debug, Default, PartialEq)]
pub(crate) struct Briefings(pub HelpIndex);

impl GameSession {
    pub(crate) fn new(game: GameState) -> Self {
        Self { game }
    }

    pub(crate) fn game(&self) -> &GameState {
        &self.game
    }

    /// Advance the game with an operation that always takes effect.
    pub(crate) fn edit<T>(&mut self, edit: impl FnOnce(&mut GameState) -> T) -> T {
        edit(&mut self.game)
    }

    pub(crate) fn active_major_nation(&self) -> MajorNationId {
        MajorNationId::from_nation(self.game.turn().active_nation)
            .expect("interactive screens require an active major nation")
    }
}

/// Saves and optional reports can resume one of the two interactive map phases.
/// Reports encountered during turn processing must instead resume their continuation.
pub(super) fn player_map(game: &GameState) -> Option<AppState> {
    match game.turn().phase() {
        PhaseCode::STRATEGIC_MAP => Some(AppState::StrategicMap),
        PhaseCode::CAPITAL_SELECTION => Some(AppState::CitySite),
        _ => None,
    }
}

pub(crate) fn restore_game(world: &mut World, mut loaded: LoadedGame) {
    loaded
        .game
        .set_game_data(world.resource::<GameCatalog>().0.clone());
    install_session(world, loaded);
}

fn install_session(world: &mut World, loaded: LoadedGame) {
    super::retail::select_map_art(world, loaded.game.turn().selected_asset_set);
    world.init_resource::<GamePreferences>();
    world
        .resource_mut::<GamePreferences>()
        .restore_settings(loaded.settings);
    world.insert_resource(GameSession::new(loaded.game));
    world.insert_resource(StrategicView::Detailed {
        origin: loaded.map_view_origin,
    });
    world.insert_resource(CityWindows(loaded.city_windows));
    world.insert_resource(Briefings(loaded.help_index));
}

#[cfg(test)]
pub(crate) fn insert_game_session_world(world: &mut World, game: GameState) {
    new_session(world, game, TileId::new(1));
}

pub(crate) fn remove_game_session(commands: &mut Commands) {
    commands.queue(|world: &mut World| super::retail::select_map_art(world, 0));
    commands.remove_resource::<GameSession>();
    commands.remove_resource::<StrategicView>();
    commands.remove_resource::<CityWindows>();
    commands.insert_resource(Briefings::default());
}

fn new_session(world: &mut World, game: GameState, map_view_origin: TileId) {
    // TSimMgr::SetDifficultyLevel runs for both random and scenario starts.
    let settings = imperialism_formats::SavedSettings {
        automatic_help: Some(game.turn().difficulty == imperialism_core::Difficulty::Introductory),
        language_code: world
            .get_resource::<crate::RetailAssetsResource>()
            .map_or_else(
                || imperialism_formats::SavedSettings::default().language_code,
                |retail| retail.assets().language_code(),
            ),
    };
    install_session(
        world,
        LoadedGame {
            settings,
            game,
            map_view_origin,
            city_windows: CityWindowLayout::default(),
            help_index: HelpIndex::default(),
        },
    );
}

/// A screen can answer its current prompt once. The operation and routing of
/// its resulting stop always use the same session, including for repeated prompts.
#[derive(SystemParam)]
pub(super) struct TurnResponse<'w, 's> {
    session: ResMut<'w, GameSession>,
    navigation: TurnNavigation<'w, 's>,
}

impl TurnResponse<'_, '_> {
    pub(super) fn game(&self) -> &GameState {
        self.session.game()
    }

    pub(super) fn answer(self, action: impl FnOnce(&mut GameState) -> TurnStop) {
        self.answer_if(|game| Some(action(game)));
    }

    /// Answer with a decision that core can refuse. The prompt then stays open.
    pub(super) fn answer_if(mut self, action: impl FnOnce(&mut GameState) -> Option<TurnStop>) {
        if self.navigation.transition_pending() {
            return;
        }
        self.session.edit(|game| {
            if let Some(stop) = action(game) {
                self.navigation.apply(game, stop);
            }
        });
    }

    pub(super) fn close_report(mut self, resume: impl FnOnce(&mut GameState) -> TurnStop) {
        if let Some(map) = player_map(self.game()) {
            if !self.navigation.transition_pending() {
                self.navigation.enter(map);
            }
        } else {
            self.answer(resume);
        }
    }
}

/// Route a core continuation before scheduling any screen or playing its music.
#[derive(SystemParam)]
pub(super) struct TurnNavigation<'w, 's> {
    commands: Commands<'w, 's>,
    preferences: Res<'w, GamePreferences>,
    pub(super) next: ResMut<'w, NextState<AppState>>,
}

impl TurnNavigation<'_, '_> {
    /// Observers can receive another activation before Bevy replaces the screen,
    /// including when consecutive prompts re-enter the same state.
    pub(super) fn transition_pending(&self) -> bool {
        !matches!(*self.next, NextState::Unchanged)
    }

    pub(super) fn start_game(&mut self, mut game: GameState, catalog: &GameCatalog) {
        game.set_game_data(catalog.0.clone());
        let nation = MajorNationId::from_nation(game.turn().active_nation)
            .expect("a new game starts with the human major nation");
        let origin = if game.turn().scenario_map.is_none()
            && requires_capital_site_selection(game.turn().difficulty)
        {
            self.next.set(AppState::CitySite);
            capital_selection_view_origin(game.map(), nation)
        } else {
            let stop = enter_strategic_map_without_capital_selection(&mut game, nation);
            self.apply(&mut game, stop);
            TileId::new(1)
        };
        self.commands
            .queue(move |world: &mut World| new_session(world, game, origin));
    }

    pub(super) fn apply(&mut self, game: &mut GameState, stop: TurnStop) {
        let screen = self.destination(game, stop);
        self.enter(screen);
    }

    /// The battlefield can finish playing its animation before switching screens.
    pub(super) fn destination(&mut self, game: &mut GameState, stop: TurnStop) -> AppState {
        let stop =
            game.apply_land_battle_watch_policy(stop, self.preferences.tactical_battles_enabled());
        match stop {
            TurnStop::PlayerOrders => AppState::StrategicMap,
            TurnStop::TurnAlerts(alerts) => {
                super::turn_messages::queue_alerts(&mut self.commands, alerts);
                AppState::StrategicMap
            }
            TurnStop::TownNaming => AppState::TownNaming,
            TurnStop::TradeOffer => AppState::OfferSheet,
            TurnStop::DealBook => AppState::DealBook,
            TurnStop::DebtNotice => AppState::DebtNotice,
            TurnStop::TechnologyAdvance => AppState::TechnologyAdvance,
            TurnStop::Newspaper => AppState::Newspaper,
            TurnStop::DiplomacyOffer | TurnStop::DiplomacyWarJoin => AppState::Diplomacy,
            TurnStop::LandBattle => AppState::LandBattle,
            TurnStop::NavalBattle => AppState::NavalBattle,
            TurnStop::GreatPowerLoss
            | TurnStop::PlayerEliminated
            | TurnStop::Victory
            | TurnStop::DecadeCinematic => AppState::OpeningCinematic,
            TurnStop::PostCombatReports => AppState::BattleReport,
            TurnStop::CouncilOfGovernors => AppState::CouncilOfGovernors,
            TurnStop::GameScore => AppState::GameScore,
            TurnStop::HighScores => AppState::HighScore,
            TurnStop::SessionEnded => AppState::MainMenu,
        }
    }

    /// Commit the resolved stop, including handoffs delayed by tactical playback.
    /// PendingIfDifferent locks input immediately, then runs OnTransition without
    /// tearing down the current screen if the next prompt uses the same scene.
    pub(super) fn enter(&mut self, screen: AppState) {
        match screen {
            AppState::MainMenu => {
                remove_game_session(&mut self.commands);
                self.next.set(screen);
            }
            AppState::StrategicMap
            | AppState::Diplomacy
            | AppState::CouncilOfGovernors
            | AppState::OfferSheet
            | AppState::TechnologyAdvance
            | AppState::LandBattle
            | AppState::NavalBattle => self.next.set_if_different(screen),
            // Consecutive town names, for example, require a new editor.
            _ => self.next.set(screen),
        }
    }
}

/// A second stop on a retained screen. The first is presented during OnEnter.
pub(super) const fn next_prompt(screen: AppState) -> OnTransition<AppState> {
    OnTransition {
        exited: screen,
        entered: screen,
    }
}
