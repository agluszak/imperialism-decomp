use super::GamePreferences;
use super::strategic_map::StrategicView;
use crate::AppState;
use bevy::ecs::query::QueryFilter;
use bevy::ecs::system::SystemParam;
use bevy::prelude::*;
use imperialism_core::{
    Change, GameData, GameState, MajorNationId, PhaseCode, PlayerActions, TileId, TurnStop,
    capital_selection_view_origin, enter_strategic_map_without_capital_selection,
    requires_capital_site_selection,
};
use imperialism_formats::{CityWindowLayout, HelpIndex, LoadedGame};
use std::time::{SystemTime, UNIX_EPOCH};

/// The game ends on reaching the main menu, after its last screen has closed.
pub(crate) struct GameSessionPlugin;

impl Plugin for GameSessionPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(OnEnter(AppState::MainMenu), |mut commands: Commands| {
            remove_game_session(&mut commands);
        });
    }
}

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
/// when its change tick moves, so the state can only be written through
/// [`GameActions`] and [`TurnNavigation`], which decide whether it does.
#[derive(Resource, Debug, PartialEq)]
pub(crate) struct GameSession {
    game: GameState,
}

/// Redraw condition for a view of the game: the game changed or a view matches
/// `F`. Bevy evaluates it every frame, even when another condition skips the
/// system. Pair it with the screen's state, whose views are new on each entry.
/// A system also held back by a modal must check its inputs itself, or it would
/// miss what changed in the meantime.
pub(super) fn game_or_view_changed<F: QueryFilter + 'static>(
    session: Option<Res<GameSession>>,
    views: Query<(), F>,
) -> bool {
    session.is_some_and(|session| session.is_changed()) || !views.is_empty()
}

pub(super) trait GameActions {
    /// Perform one action of the player or the current screen. Core reports
    /// whether the game changed, and only a change redraws the screen.
    fn act<T>(&mut self, action: impl FnOnce(PlayerActions<'_>) -> Change<T>) -> T;

    /// Animations draw from a random stream that they share with the simulation.
    /// This changes nothing that a screen displays.
    fn next_civilian_animation_rand(&mut self) -> i32;
}

impl<S: DetectChangesMut<Inner = GameSession>> GameActions for S {
    fn act<T>(&mut self, action: impl FnOnce(PlayerActions<'_>) -> Change<T>) -> T {
        let game = &mut self.bypass_change_detection().game;
        #[cfg(test)]
        let before = game.clone();
        let change = action(game.player_action());
        #[cfg(test)]
        assert!(
            change.is_changed() || *game == before,
            "an action changed the game without reporting it"
        );
        if change.is_changed() {
            self.set_changed();
        }
        change.into_inner()
    }

    fn next_civilian_animation_rand(&mut self) -> i32 {
        self.bypass_change_detection()
            .game
            .next_civilian_animation_rand()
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

    /// Arrange a test with an operation that no screen offers.
    #[cfg(test)]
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

pub(crate) fn restore_game(
    In(mut loaded): In<LoadedGame>,
    catalog: Res<GameCatalog>,
    mut commands: Commands,
) {
    loaded.game.set_game_data(catalog.0.clone());
    commands.run_system_cached_with(install_session, loaded);
}

fn install_session(
    In(loaded): In<LoadedGame>,
    mut preferences: ResMut<GamePreferences>,
    mut commands: Commands,
) {
    commands.run_system_cached_with(
        super::retail::select_map_art,
        loaded.game.turn().selected_asset_set,
    );
    preferences.restore_settings(loaded.settings);
    commands.insert_resource(GameSession::new(loaded.game));
    commands.insert_resource(StrategicView::Detailed {
        origin: loaded.map_view_origin,
    });
    commands.insert_resource(CityWindows(loaded.city_windows));
    commands.insert_resource(Briefings(loaded.help_index));
}

#[cfg(test)]
pub(crate) fn insert_game_session_world(world: &mut World, game: GameState) {
    world.init_resource::<GamePreferences>();
    world
        .run_system_cached_with(new_session, (game, TileId::new(1)))
        .unwrap();
}

pub(crate) fn remove_game_session(commands: &mut Commands) {
    commands.run_system_cached_with(super::retail::select_map_art, 0);
    commands.remove_resource::<GameSession>();
    commands.remove_resource::<StrategicView>();
    commands.remove_resource::<CityWindows>();
    commands.insert_resource(Briefings::default());
}

fn new_session(
    In((game, map_view_origin)): In<(GameState, TileId)>,
    retail: Option<Res<crate::RetailAssetsResource>>,
    mut commands: Commands,
) {
    // TSimMgr::SetDifficultyLevel runs for both random and scenario starts.
    let settings = imperialism_formats::SavedSettings {
        automatic_help: Some(game.turn().difficulty == imperialism_core::Difficulty::Introductory),
        language_code: retail.map_or_else(
            || imperialism_formats::SavedSettings::default().language_code,
            |retail| retail.assets().language_code(),
        ),
    };
    commands.run_system_cached_with(
        install_session,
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

    pub(super) fn answer(mut self, action: impl FnOnce(&mut GameState) -> TurnStop) {
        if self.navigation.transition_pending() {
            return;
        }
        self.navigation.advance(&mut self.session, action);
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
            let stop = self.resolve_game(&mut game, stop);
            self.present(stop);
            TileId::new(1)
        };
        self.commands
            .run_system_cached_with(new_session, (game, origin));
    }

    /// Resume the turn and go where it stops next.
    pub(super) fn advance(
        &mut self,
        session: &mut GameSession,
        resume: impl FnOnce(&mut GameState) -> TurnStop,
    ) {
        let stop = resume(&mut session.game);
        self.follow(session, stop);
    }

    /// Go where the turn stopped.
    pub(super) fn follow(&mut self, session: &mut GameSession, stop: TurnStop) {
        let stop = self.resolve(session, stop);
        self.present(stop);
    }

    /// Fight the battles that the player does not watch, and choose the messages
    /// of a new edition. Its screen only displays them.
    pub(super) fn resolve(&self, session: &mut GameSession, stop: TurnStop) -> TurnStop {
        self.resolve_game(&mut session.game, stop)
    }

    fn resolve_game(&self, game: &mut GameState, stop: TurnStop) -> TurnStop {
        let stop =
            game.apply_land_battle_watch_policy(stop, self.preferences.tactical_battles_enabled());
        game.deliver_newspaper(self.preferences.turn_alerts_enabled());
        stop
    }

    /// Show a resolved stop. A battlefield can finish its animation first.
    pub(super) fn present(&mut self, stop: TurnStop) {
        let screen = turn_screen(&stop);
        if let TurnStop::TurnAlerts(alerts) = stop {
            super::turn_messages::queue_alerts(&mut self.commands, alerts);
        }
        self.enter(screen);
    }

    /// PendingIfDifferent locks input immediately, then runs OnTransition without
    /// tearing down the current screen if the next prompt uses the same scene.
    pub(super) fn enter(&mut self, screen: AppState) {
        match screen {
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

const fn turn_screen(stop: &TurnStop) -> AppState {
    match stop {
        TurnStop::PlayerOrders | TurnStop::TurnAlerts(_) => AppState::StrategicMap,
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

/// A second stop on a retained screen. The first is presented during OnEnter.
pub(super) const fn next_prompt(screen: AppState) -> OnTransition<AppState> {
    OnTransition {
        exited: screen,
        entered: screen,
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support;
    use super::*;
    use imperialism_core::{
        CityFacilitySlot, CityOrderId, ProductionConstraint, TradeCommodity, TradeOrderEdit,
    };
    use imperialism_formats::{CityWindowPosition, SavedSettings};

    #[test]
    fn screens_redraw_exactly_when_the_stored_game_can_have_changed() {
        let nation = MajorNationId::new(0);
        let recruits = CityOrderId::PopulationGrowth;
        let mut world = World::new();
        world.insert_resource(GameSession::new(test_support::beginning_of_game()));
        let mut changes = |write: &dyn Fn(&mut Mut<GameSession>)| {
            world.clear_trackers();
            let mut session = world.resource_mut::<GameSession>();
            let before = session.game().clone();
            write(&mut session);
            let changed = session.is_changed();
            assert!(changed || *session.game() == before);
            changed
        };

        // Retail records why it rejected a city order.
        let reject = |session: &mut Mut<GameSession>| {
            let limit = session.game().city_order_limit(nation, recruits);
            assert_ne!(limit.constraint, ProductionConstraint::Resources);
            let result =
                session.act(|player| player.set_city_order_quantity(nation, recruits, i16::MAX));
            assert_eq!(result, Err(limit));
        };
        assert!(changes(&reject));
        assert!(!changes(&reject));
        assert!(changes(&|session| {
            let result = session.act(|player| player.set_city_order_quantity(nation, recruits, 0));
            assert_eq!(result, Ok(()));
        }));

        // An offer has to exist before its quantity can be edited.
        assert!(!changes(&|session| {
            let edit = TradeOrderEdit::StepOffer(1);
            let result =
                session.act(|player| player.edit_trade_order(nation, TradeCommodity::Food, edit));
            assert!(result.is_err());
        }));

        // An animation frame alone does not redraw anything.
        world.clear_trackers();
        let mut session = world.resource_mut::<GameSession>();
        session.next_civilian_animation_rand();
        assert!(!session.is_changed());
        session.edit(|_| ());
        assert!(session.is_changed());
    }

    fn saved_game(economic_turn: i32, origin: u16) -> LoadedGame {
        let mut parts = test_support::beginning_of_game_parts();
        parts.turn.economic_turn = economic_turn;
        let mut city_windows = CityWindowLayout::default();
        city_windows[MajorNationId::new(0)][CityFacilitySlot::Shipyard] =
            Some(CityWindowPosition {
                left: origin as i16,
                top: 0,
            });
        let mut help_index = HelpIndex::default();
        help_index.mark_shown(0x1a0a, parts.turn.active_nation);
        LoadedGame {
            settings: SavedSettings::default(),
            game: GameState::from_parts(parts),
            map_view_origin: TileId::new(origin),
            city_windows,
            help_index,
        }
    }

    type SessionState = (
        Option<GameState>,
        Option<StrategicView>,
        Option<CityWindowLayout>,
        HelpIndex,
    );

    /// The game and its presentation after entering a screen.
    fn enter(app: &mut App, screen: AppState) -> SessionState {
        app.world_mut()
            .run_system_cached_with(
                |In(screen): In<AppState>, mut navigation: TurnNavigation| {
                    navigation.enter(screen);
                },
                screen,
            )
            .unwrap();
        app.update();
        app.update();
        let world = app.world_mut();
        assert_eq!(*world.resource::<State<AppState>>().get(), screen);
        let mut owned = world.query::<&DespawnOnExit<AppState>>();
        assert!(owned.iter(world).all(|owner| owner.0 == screen));
        (
            world.get_resource::<GameSession>().map(|s| s.game.clone()),
            world.get_resource::<StrategicView>().copied(),
            world.get_resource::<CityWindows>().map(|windows| windows.0),
            world.resource::<Briefings>().0.clone(),
        )
    }

    fn play(app: &mut App, saved: LoadedGame) -> [SessionState; 2] {
        app.world_mut()
            .run_system_cached_with(restore_game, saved)
            .unwrap();
        [AppState::StrategicMap, AppState::City].map(|screen| enter(app, screen))
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn a_second_game_starts_as_it_would_in_a_new_process() -> anyhow::Result<()> {
        let saves = tempfile::tempdir()?;
        let mut fresh = test_support::game_app(saves.path().to_owned())?;
        let expected = play(&mut fresh, saved_game(3, 900));
        let mut app = test_support::game_app(saves.path().to_owned())?;
        let first = play(&mut app, saved_game(12, 700));
        assert!(first != expected);
        // Load over a running game, then again after leaving for the menu.
        assert!(play(&mut app, saved_game(3, 900)) == expected);
        play(&mut app, saved_game(12, 700));
        assert_eq!(
            enter(&mut app, AppState::MainMenu),
            (None, None, None, HelpIndex::default())
        );
        assert!(play(&mut app, saved_game(3, 900)) == expected);
        Ok(())
    }
}
