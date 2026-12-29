//! Retail cinematics, Council of Governors, Game Score, and high-score screens.

use super::generated;
use super::retail::{RetailTree, RetailUiAssets};
use super::session::{GameSession, apply_turn_stop, remove_game_session};
use crate::media::{MovieBackend, MusicDirector, rgba_frame_to_image};
use crate::ui::load_save::SaveDirectory;
use crate::{AppState, RetailAssetsResource};
use bevy::prelude::*;
use bevy::ui::widget::NodeImageMode;
use bevy::ui_widgets::Activate;
use imperialism_core::*;
use imperialism_formats::{
    FourCc, MovieId, RetailTextStylePreset, empty_high_score_table, fourcc, insert_high_score,
    read_scores_dat, write_scores_dat,
};
use std::time::Duration;

#[derive(Resource)]
struct ActiveCinematic {
    movie: MovieBackend,
    image: Handle<Image>,
}

#[derive(Component)]
struct GameScoreRoot;

pub(crate) struct EndgamePlugin;

impl Plugin for EndgamePlugin {
    fn build(&self, app: &mut App) {
        super::council::register(app);
        super::high_scores::register(app);
        app.add_systems(OnEnter(AppState::OpeningCinematic), spawn_opening_cinematic)
            .add_systems(
                Update,
                pump_opening_cinematic.run_if(in_state(AppState::OpeningCinematic)),
            )
            .add_systems(
                OnExit(AppState::OpeningCinematic),
                cleanup_opening_cinematic,
            )
            .add_systems(
                OnEnter(AppState::GameScore),
                (spawn_game_score, bind_game_score).chain(),
            );
    }
}

fn spawn_opening_cinematic(
    mut commands: Commands,
    retail: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    mut music: ResMut<MusicDirector>,
    save_dir: Res<SaveDirectory>,
    mut session: Option<ResMut<GameSession>>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    music.stop_all();
    let movie_id = session.as_ref().map_or(MovieId::Open, |session| {
        match session.game.opening_cinematic_movie() {
            CinematicKind::Vote => MovieId::Vote,
            CinematicKind::Win => MovieId::Win,
            CinematicKind::Lose => MovieId::Lose,
        }
    });
    // TSimMgr::StartNextPhase records either kind of victory before the movie,
    // even if playback fails or the player quits before the score screen.
    if movie_id == MovieId::Win
        && let Some(session) = session.as_deref()
        && let Some(nation) = MajorNationId::from_nation(session.game.turn().active_nation)
    {
        let game = &session.game;
        let name = game
            .nations()
            .display_name(nation.nation())
            .unwrap_or_default();
        if let Err(error) =
            persist_high_score(&save_dir.0, game.generate_game_score(nation).total, name)
        {
            warn!(
                "could not save high score in {}: {error}",
                save_dir.0.display()
            );
        }
    }
    let path = retail.assets().movie_path(movie_id);
    let movie = match MovieBackend::open(&path) {
        Ok(movie) => movie,
        Err(error) => {
            warn!("skipping unavailable retail movie {movie_id}: {error}");
            finish_opening_cinematic(&mut commands, &mut session, &mut next_state);
            return;
        }
    };
    if let Err(error) = movie.play() {
        warn!("skipping unplayable retail movie {movie_id}: {error}");
        finish_opening_cinematic(&mut commands, &mut session, &mut next_state);
        return;
    }

    let image = images.add(Image::default());
    commands.spawn_scene(opening_cinematic_scene(movie_id, image.clone()));
    commands.insert_resource(ActiveCinematic { movie, image });
}

fn opening_cinematic_scene(movie_id: MovieId, image: Handle<Image>) -> impl Scene {
    bsn! {
        template(move |_context| Ok(Name::new(format!("Retail movie: {movie_id}"))))
        template(|_context| Ok(DespawnOnExit(AppState::OpeningCinematic)))
        Node {
            position_type: PositionType::Absolute,
            width: Val::Percent(100.0),
            height: Val::Percent(100.0),
            justify_content: JustifyContent::Center,
            align_items: AlignItems::Center,
        }
        BackgroundColor(Color::BLACK)
        GlobalZIndex(100)
        Pickable::IGNORE
        Children [
            Node {
                width: Val::Px(640.0),
                height: Val::Px(480.0),
            }
            template(move |_context| Ok(ImageNode::new(image.clone()).with_mode(NodeImageMode::Stretch)))
            Pickable::IGNORE
        ]
    }
}

fn pump_opening_cinematic(
    active: Option<Res<ActiveCinematic>>,
    keyboard: Res<ButtonInput<KeyCode>>,
    mouse: Res<ButtonInput<MouseButton>>,
    mut images: ResMut<Assets<Image>>,
    mut commands: Commands,
    mut session: Option<ResMut<GameSession>>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    let Some(active) = active else {
        return;
    };
    let skip = keyboard.just_pressed(KeyCode::Escape)
        || keyboard.just_pressed(KeyCode::Space)
        || keyboard.just_pressed(KeyCode::Enter)
        || keyboard.just_pressed(KeyCode::NumpadEnter)
        || mouse.get_just_pressed().next().is_some();

    let mut finished = skip;
    if !finished {
        match active.movie.pull_video_frame(Duration::ZERO) {
            Ok(Some(frame)) => {
                if let Some(mut image) = images.get_mut(&active.image) {
                    *image = rgba_frame_to_image(&frame);
                }
            }
            Ok(None) => {}
            Err(error) => {
                warn!("retail movie playback failed: {error}");
                finished = true;
            }
        }
        finished |= active.movie.reached_eos();
    }

    if finished {
        active.movie.stop();
        finish_opening_cinematic(&mut commands, &mut session, &mut next_state);
    }
}

fn cleanup_opening_cinematic(mut commands: Commands) {
    commands.remove_resource::<ActiveCinematic>();
}

fn finish_opening_cinematic(
    commands: &mut Commands,
    session: &mut Option<ResMut<GameSession>>,
    next_state: &mut NextState<AppState>,
) {
    commands.remove_resource::<ActiveCinematic>();
    let Some(session) = session.as_mut() else {
        next_state.set(AppState::MainMenu);
        return;
    };
    let stop = session.game.close_opening_cinematic();
    if stop == TurnStop::SessionEnded {
        remove_game_session(commands);
        next_state.set(AppState::MainMenu);
    } else {
        apply_turn_stop(stop, next_state);
    }
}

fn spawn_game_score(mut commands: Commands) {
    let root = commands.spawn_scene(generated::startup_1515()).id();
    commands
        .entity(root)
        .insert((GameScoreRoot, DespawnOnExit(AppState::GameScore)));
}

fn bind_game_score(
    mut commands: Commands,
    root: Single<Entity, Added<GameScoreRoot>>,
    tree: RetailTree,
    session: Res<GameSession>,
    assets: RetailUiAssets,
) {
    let view = tree.view(*root);
    commands
        .entity(view.find(fourcc!("done")))
        .observe(on_game_score_close);
    let game = &session.game;
    let Some(nation) = MajorNationId::from_nation(game.turn().active_nation) else {
        return;
    };
    let name = game
        .nations()
        .display_name(nation.nation())
        .unwrap_or_default();
    let mut set_text = |tag, text: String, size| {
        // TDropShadowText draws the brown copy last, one pixel up and left.
        // Keep the picture's per-control alignment (labels left, values right).
        let (font, _, height, _) = assets.text_style(RetailTextStylePreset::built(size, 0));
        commands.entity(view.find(tag)).insert((
            Text::new(text),
            font,
            height,
            TextColor(assets.palette_color(0x5c)),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(0x13),
            },
        ));
    };
    set_text(
        fourcc!("vict"),
        super::fill_brackets(&assets.get_string(0x2761, 0), &[name]),
        24,
    );
    set_text(fourcc!("ptfr"), assets.get_string(0x2761, 1), 14);
    let rows = game.generate_game_score(nation).rows();
    for (index, ((label_tag, value_tag), value)) in SCORE_ROWS.into_iter().zip(rows).enumerate() {
        let mut label = assets.get_string(0x2761, index as u16 + 2);
        let value = if index == 10 {
            let difficulty =
                assets.get_string(0x2737, 13 + u16::from(game.turn().difficulty.retail()));
            label = super::fill_brackets(&label, &[&difficulty]);
            difficulty_multiplier(value)
        } else {
            value.to_string()
        };
        let size = if index == 11 { 18 } else { 14 };
        set_text(label_tag, label, size);
        set_text(value_tag, value, size);
    }
    // The difficulty name can extend into the gap before the multiplier.
    // Avoid wrapping "Nigh-on Impossible" across the rule above the total.
    commands
        .entity(view.find(fourcc!("scrk")))
        .insert(TextLayout::default().with_no_wrap());
}

fn difficulty_multiplier(tenths: i32) -> String {
    format!("x{}", f64::from(tenths) / 10.0)
}

const SCORE_ROWS: [(FourCc, FourCc); 12] = [
    (fourcc!("scra"), fourcc!("numa")),
    (fourcc!("scrb"), fourcc!("numb")),
    (fourcc!("scrc"), fourcc!("numc")),
    (fourcc!("scrd"), fourcc!("numd")),
    (fourcc!("scre"), fourcc!("nume")),
    (fourcc!("scrf"), fourcc!("numf")),
    (fourcc!("scrg"), fourcc!("numg")),
    (fourcc!("scrh"), fourcc!("numh")),
    (fourcc!("scri"), fourcc!("numi")),
    (fourcc!("scrj"), fourcc!("numj")),
    (fourcc!("scrk"), fourcc!("numk")),
    (fourcc!("scrl"), fourcc!("numl")),
];

fn on_game_score_close(
    _activate: On<Activate>,
    mut session: ResMut<GameSession>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    apply_turn_stop(session.game.close_game_score(), &mut next_state);
}

fn persist_high_score(directory: &std::path::Path, score: i32, name: &str) -> std::io::Result<()> {
    let path = directory.join("scores.dat");
    let mut table = match std::fs::read(&path) {
        Ok(bytes) => read_scores_dat(&bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => empty_high_score_table(),
        Err(error) => return Err(error),
    };
    if insert_high_score(&mut table, score, name).is_some() {
        std::fs::create_dir_all(directory)?;
        std::fs::write(&path, write_scores_dat(&table))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_multipliers_omit_trailing_zero() {
        assert_eq!(
            [10, 15, 20, 25, 30].map(difficulty_multiplier),
            ["x1", "x1.5", "x2", "x2.5", "x3"]
        );
    }

    #[test]
    fn first_win_creates_score_directory_and_ties_preserve_order() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("saves");
        persist_high_score(&directory, 0, "Empty").unwrap();
        assert!(!directory.exists());
        persist_high_score(&directory, 110, "First").unwrap();
        persist_high_score(&directory, 110, "Second").unwrap();
        let table = read_scores_dat(&std::fs::read(directory.join("scores.dat")).unwrap());
        assert_eq!(table[0].name, "First");
        assert_eq!(table[1].name, "Second");
        assert_eq!(table[2].score, 0);
    }
}
