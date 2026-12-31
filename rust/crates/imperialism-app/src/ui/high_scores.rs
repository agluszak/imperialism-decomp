//! THighScoresPicture draws directly over the main picture in Startup.rsrc:1504.

use super::generated;
use super::input::{ScreenAction, bind_screen_action};
use super::load_save::SaveDirectory;
use super::retail::RetailBaseline;
use super::retail::RetailTextAssets;
use super::session::{GameSession, TurnNavigation};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui_widgets::Button;
use imperialism_formats::{HighScoreTable, RetailTextStylePreset, read_scores_dat};
use std::path::{Path, PathBuf};

impl SaveDirectory {
    /// TAssetMgr uses Data/scores.dat. A separate --save-dir keeps test
    /// games isolated from the installed leaderboard as well as the slots.
    pub(super) fn scores_path(&self, installation: &Path) -> PathBuf {
        if self.0 == installation.join("Save") {
            installation.join("Data/scores.dat")
        } else {
            self.0.join("scores.dat")
        }
    }
}

pub(super) fn register(app: &mut App) {
    app.add_systems(OnEnter(AppState::HighScore), (spawn, bind).chain());
}

fn spawn(mut commands: Commands) {
    let root = commands.spawn_scene(generated::startup_1504()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::HighScore));
}

fn bind(
    mut commands: Commands,
    scene: Single<&generated::Startup1504, Added<generated::Startup1504>>,
    assets: RetailTextAssets,
    directory: Option<Res<SaveDirectory>>,
) {
    let scene = *scene;
    let main = scene.main;
    // The entire picture sends command 10, including when scores.dat is absent.
    commands.entity(main).insert((Button, Pickable::default()));
    bind_screen_action(&mut commands, main, close);
    commands.entity(scene.labl).insert(Pickable::IGNORE);
    let Some(bytes) =
        directory.and_then(|dir| std::fs::read(dir.scores_path(assets.assets().root())).ok())
    else {
        return;
    };
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(24, -2));
    let foreground = TextColor(assets.palette_color(0x13));
    for (x, baseline, text) in score_cells(read_scores_dat(&bytes)) {
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(x),
                top: px(baseline - 24),
                ..default()
            },
            RetailBaseline(baseline as f32),
            Text::new(text),
            font.clone(),
            layout.with_no_wrap(),
            height,
            foreground,
            TextShadow {
                offset: Vec2::ONE,
                color: Color::BLACK,
            },
            Pickable::IGNORE,
            ChildOf(main),
        ));
    }
}

fn score_cells(table: HighScoreTable) -> impl Iterator<Item = (i32, i32, String)> {
    table
        .into_iter()
        .take_while(|entry| entry.score > 0)
        .enumerate()
        .flat_map(|(index, entry)| {
            let baseline = 100 + 32 * index as i32;
            [
                (150, baseline, format!("{}. ", index + 1)),
                (190, baseline, entry.name),
                (430, baseline, entry.score.to_string()),
            ]
        })
}

fn close(
    _: On<ScreenAction>,
    session: Option<ResMut<GameSession>>,
    mut navigation: TurnNavigation,
) {
    if navigation.transition_pending() {
        return;
    }
    if let Some(mut session) = session {
        session.edit(|game| {
            let stop = game.close_high_scores();
            navigation.apply(game, stop);
        });
    } else {
        navigation.next.set(AppState::MainMenu);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_formats::empty_high_score_table;

    #[test]
    fn a_separate_save_directory_keeps_the_installed_scores_untouched() {
        let root = Path::new("Imperialism");
        let installed = SaveDirectory(root.join("Save"));
        let custom = SaveDirectory(root.join("test"));
        assert_eq!(installed.scores_path(root), root.join("Data/scores.dat"));
        assert_eq!(custom.scores_path(root), root.join("test/scores.dat"));
    }

    #[test]
    fn score_cells_end_at_first_nonpositive_entry() {
        let mut table = empty_high_score_table();
        assert_eq!(score_cells(table.clone()).count(), 0);
        table[0].score = 800;
        table[0].name = "Ada".into();
        table[1].score = 750;
        table[2].score = -1;
        table[3].score = 500;
        let cells = score_cells(table).collect::<Vec<_>>();
        assert_eq!(cells.len(), 6);
        assert_eq!(cells[0], (150, 100, "1. ".into()));
        assert_eq!(cells[1], (190, 100, "Ada".into()));
        assert_eq!(cells[5], (430, 132, "750".into()));
    }

    #[test]
    fn closing_endgame_scores_removes_the_entire_session() {
        use crate::ui::session::{CityWindows, insert_game_session_world};
        use crate::ui::strategic_map::StrategicView;
        use imperialism_core::{GameState, TurnContinuation};

        let mut app = App::new();
        app.add_plugins((
            MinimalPlugins,
            bevy::state::app::StatesPlugin,
            crate::ui::GameSessionPlugin,
        ))
        .init_resource::<crate::ui::GamePreferences>()
        .insert_state(AppState::HighScore);
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        parts.continuation = TurnContinuation::HighScores;
        insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        let entity = app.world_mut().spawn_empty().observe(close).id();
        app.world_mut().trigger(ScreenAction {
            entity,
            ctrl: false,
        });
        app.update();
        let world = app.world();
        assert_eq!(
            *world.resource::<State<AppState>>().get(),
            AppState::MainMenu
        );
        assert!(!world.contains_resource::<GameSession>());
        assert!(!world.contains_resource::<StrategicView>());
        assert!(!world.contains_resource::<CityWindows>());
    }

    #[test]
    fn clicking_an_empty_scoreboard_returns_to_the_menu_without_a_session() {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
            .init_resource::<crate::ui::GamePreferences>()
            .insert_state(AppState::HighScore);
        let entity = app.world_mut().spawn_empty().observe(close).id();
        app.world_mut().trigger(ScreenAction {
            entity,
            ctrl: false,
        });
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::MainMenu
        );
    }
}
