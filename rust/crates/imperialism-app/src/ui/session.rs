use super::GamePreferences;
use super::strategic_map::StrategicView;
use crate::AppState;
use bevy::ecs::query::QueryFilter;
use bevy::ecs::system::{ReadOnlySystemParam, StaticSystemParam, SystemParam, SystemParamItem};
use bevy::prelude::*;
use imperialism_core::{
    GameData, GameSnapshot, MajorNationId, MilitaryUnitChanges, NavyChanges, PhaseCode,
    ProvinceChanges, TileId, TurnAnswer, TurnState, TurnStop, begin_campaign,
    capital_selection_view_origin,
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

/// Whether one of the parts `R` of the game changed.
pub(super) fn game_changed<R: GameParts>(game: StaticSystemParam<R::Param>) -> bool {
    R::changed(&game)
}

/// Redraw condition for a view of the game: one of the parts `R` that it shows
/// changed, or a view matches `F`. Bevy evaluates it every frame, even when
/// another condition skips the system. Pair it with the screen's state, whose views are new on each entry.
/// A system also held back by a modal must check its inputs itself, or it would
/// miss what changed in the meantime.
pub(super) fn game_or_view_changed<R: GameParts, F: QueryFilter + 'static>(
    game: StaticSystemParam<R::Param>,
    views: Query<(), F>,
) -> bool {
    R::changed(&game) || !views.is_empty()
}

/// The parts of the game that a view shows. None exist before a game starts.
pub(super) trait GameParts {
    type Param: ReadOnlySystemParam + 'static;

    fn changed(parts: &SystemParamItem<Self::Param>) -> bool;
}

/// A resource of the game, or a kind of game object.
pub(super) trait GamePart {
    type Param: ReadOnlySystemParam + 'static;

    fn changed(part: &SystemParamItem<Self::Param>) -> bool;
}

impl<R: Resource> GamePart for R {
    type Param = Option<Res<'static, R>>;

    fn changed(part: &SystemParamItem<Self::Param>) -> bool {
        part.as_ref().is_some_and(|part| part.is_changed())
    }
}

/// Ships, admirals and task forces.
pub(super) struct Fleet;

impl GamePart for Fleet {
    type Param = NavyChanges<'static, 'static>;

    fn changed(navy: &SystemParamItem<Self::Param>) -> bool {
        navy.is_changed()
    }
}

/// Military units.
pub(super) struct Army;

impl GamePart for Army {
    type Param = MilitaryUnitChanges<'static, 'static>;

    fn changed(military_units: &SystemParamItem<Self::Param>) -> bool {
        military_units.is_changed()
    }
}

/// Provinces: who holds them, and how far they are developed and fortified.
pub(super) struct Territory;

impl GamePart for Territory {
    type Param = ProvinceChanges<'static, 'static>;

    fn changed(provinces: &SystemParamItem<Self::Param>) -> bool {
        provinces.is_changed()
    }
}

macro_rules! game_parts {
    ($($part:ident)+) => {
        impl<$($part: GamePart),+> GameParts for ($($part,)+) {
            type Param = ($($part::Param,)+);

            #[expect(non_snake_case)]
            fn changed(($($part,)+): &SystemParamItem<Self::Param>) -> bool {
                false $(|| $part::changed($part))+
            }
        }
    };
}

game_parts!(A);
game_parts!(A B);
game_parts!(A B C);
game_parts!(A B C D);
game_parts!(A B C D E);
game_parts!(A B C D E G);
game_parts!(A B C D E G H);
game_parts!(A B C D E G H I);
game_parts!(A B C D E G H I J);

/// Preferences and Load can be opened from either menu. Only the flag
/// menu has a running game to return to.
pub(super) fn menu_destination(game: Option<Res<TurnState>>) -> AppState {
    if game.is_some() {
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

/// Saves and optional reports can resume one of the two interactive map phases.
/// Reports encountered during turn processing must instead resume their continuation.
pub(super) fn player_map(turn: &TurnState) -> Option<AppState> {
    match turn.phase() {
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
    loaded.game.data = catalog.0.clone();
    commands.run_system_cached_with(install_session, loaded);
}

fn install_session(
    In(loaded): In<LoadedGame>,
    mut preferences: ResMut<GamePreferences>,
    mut commands: Commands,
) {
    commands.run_system_cached_with(
        super::retail::select_map_art,
        loaded.game.turn.selected_asset_set,
    );
    preferences.restore_settings(loaded.settings);
    commands.queue(|world: &mut World| loaded.game.install(world));
    commands.insert_resource(StrategicView::Detailed {
        origin: loaded.map_view_origin,
    });
    commands.insert_resource(CityWindows(loaded.city_windows));
    commands.insert_resource(Briefings(loaded.help_index));
}

#[cfg(test)]
pub(crate) fn insert_game_session_world(world: &mut World, game: GameSnapshot) {
    world.init_resource::<GamePreferences>();
    world
        .run_system_cached_with(new_session, (game, TileId::new(1)))
        .unwrap();
}

pub(crate) fn remove_game_session(commands: &mut Commands) {
    commands.run_system_cached_with(super::retail::select_map_art, 0);
    commands.queue(GameSnapshot::remove);
    commands.remove_resource::<StrategicView>();
    commands.remove_resource::<CityWindows>();
    commands.insert_resource(Briefings::default());
}

fn new_session(
    In((game, map_view_origin)): In<(GameSnapshot, TileId)>,
    retail: Option<Res<crate::RetailAssetsResource>>,
    mut commands: Commands,
) {
    // TSimMgr::SetDifficultyLevel runs for both random and scenario starts.
    let settings = imperialism_formats::SavedSettings {
        automatic_help: Some(game.turn.difficulty == imperialism_core::Difficulty::Introductory),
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
    turn: Option<Res<'w, TurnState>>,
    navigation: TurnNavigation<'w, 's>,
}

impl TurnResponse<'_, '_> {
    pub(super) fn answer(mut self, answer: TurnAnswer) {
        if self.navigation.transition_pending() {
            return;
        }
        self.navigation.answer(answer);
    }

    pub(super) fn close_report(mut self, answer: TurnAnswer) {
        if let Some(map) = self.turn.as_deref().and_then(player_map) {
            if !self.navigation.transition_pending() {
                self.navigation.enter(map);
            }
        } else {
            self.answer(answer);
        }
    }
}

/// Only the first answer reaches the stop that the current screen shows.
fn answer_turn(In(answer): In<TurnAnswer>, world: &mut World) {
    if !matches!(
        world.resource::<NextState<AppState>>(),
        NextState::Unchanged
    ) {
        return;
    }
    let options = world.resource::<GamePreferences>().turn_options();
    let stop = imperialism_core::answer(answer, options, world)
        .expect("a screen answers the stop it shows");
    world
        .run_system_cached_with(present_stop, stop)
        .expect("navigation needs only resources");
}

pub(super) fn present_stop(In(stop): In<TurnStop>, mut navigation: TurnNavigation) {
    navigation.present(stop);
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

    pub(super) fn start_game(&mut self, mut game: GameSnapshot, catalog: &GameCatalog) {
        game.data = catalog.0.clone();
        let nation = MajorNationId::from_nation(game.turn.active_nation)
            .expect("a new game starts with the human major nation");
        let (game, stop) =
            game.set_up(|world| begin_campaign(self.preferences.turn_options(), world));
        let origin = if stop == TurnStop::CapitalSite {
            capital_selection_view_origin(&game.map, nation)
        } else {
            TileId::new(1)
        };
        self.present(stop);
        self.commands
            .run_system_cached_with(new_session, (game, origin));
    }

    /// Answer the stop that the current screen shows, and go to the next one.
    pub(super) fn answer(&mut self, answer: TurnAnswer) {
        self.commands.run_system_cached_with(answer_turn, answer);
    }

    /// Go where the turn stopped. A battlefield can finish its animation first.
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
        TurnStop::CapitalSite => AppState::CitySite,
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
    use imperialism_core::CityFacilitySlot;
    use imperialism_formats::{CityWindowPosition, SavedSettings};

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
            game: parts.with_loaded_stacks(),
            map_view_origin: TileId::new(origin),
            city_windows,
            help_index,
        }
    }

    type SessionState = (
        Option<GameSnapshot>,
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
            world
                .contains_resource::<TurnState>()
                .then(|| GameSnapshot::capture(world)),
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
