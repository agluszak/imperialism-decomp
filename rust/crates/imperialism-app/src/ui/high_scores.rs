//! THighScoresPicture draws directly over the main picture in Startup.rsrc:1504.

use super::generated;
use super::load_save::SaveDirectory;
use super::retail::RetailBaseline;
use super::retail::{RetailTree, RetailUiAssets};
use super::session::{GameSession, remove_game_session};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui_widgets::{Activate, Button};
use imperialism_formats::{HighScoreTable, RetailTextStylePreset, fourcc, read_scores_dat};

#[derive(Component)]
struct HighScoreRoot;

pub(super) fn register(app: &mut App) {
    app.add_systems(OnEnter(AppState::HighScore), (spawn, bind).chain());
}

fn spawn(mut commands: Commands) {
    let root = commands.spawn_scene(generated::startup_1504()).id();
    commands
        .entity(root)
        .insert((HighScoreRoot, DespawnOnExit(AppState::HighScore)));
}

fn bind(
    mut commands: Commands,
    root: Single<Entity, Added<HighScoreRoot>>,
    tree: RetailTree,
    assets: RetailUiAssets,
    directory: Option<Res<SaveDirectory>>,
) {
    let main = tree.find(*root, fourcc!("main"));
    // The entire picture sends command 10, including when scores.dat is absent.
    commands
        .entity(main)
        .insert((Button, Pickable::default()))
        .observe(close);
    commands
        .entity(tree.find(*root, fourcc!("labl")))
        .insert(Pickable::IGNORE);
    let Some(bytes) = directory.and_then(|dir| std::fs::read(dir.0.join("scores.dat")).ok()) else {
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
    _: On<Activate>,
    mut commands: Commands,
    mut session: Option<ResMut<GameSession>>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    if let Some(session) = session.as_mut() {
        session.game.close_high_scores();
        remove_game_session(&mut commands);
    }
    next_state.set(AppState::MainMenu);
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_formats::empty_high_score_table;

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
    fn clicking_an_empty_scoreboard_returns_to_the_menu_without_a_session() {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
            .insert_state(AppState::HighScore);
        let entity = app.world_mut().spawn_empty().observe(close).id();
        app.world_mut().trigger(Activate { entity });
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::MainMenu
        );
    }
}
