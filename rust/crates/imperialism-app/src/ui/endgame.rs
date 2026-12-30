//! Retail cinematics, Council of Governors, Game Score, and high-score screens.

use super::generated;
use super::retail::{RetailTextAssets, RetailTree};
use super::session::{GameSession, ScreenAction, TurnNavigation, TurnResponse, bind_screen_action};
use crate::media::{MovieBackend, MusicDirector};
use crate::ui::load_save::SaveDirectory;
use crate::{AppState, RetailAssetsResource};
use bevy::prelude::*;
use bevy::ui::widget::NodeImageMode;
use imperialism_core::*;
use imperialism_formats::{
    FourCc, MovieId, OverwritePolicy, RetailTextStylePreset, SaveFileError, empty_high_score_table,
    fourcc, insert_high_score, read_scores_dat, write_save_file, write_scores_dat,
};
use std::time::Duration;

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
                cinematic_skip_requested
                    .pipe(pump_opening_cinematic)
                    .run_if(in_state(AppState::OpeningCinematic)),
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
    session: Option<ResMut<GameSession>>,
    navigation: TurnNavigation,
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
        let name = retail.assets().language().plain_country_name(name);
        let path = save_dir.scores_path(retail.assets().root());
        if let Err(error) = persist_high_score(&path, game.generate_game_score(nation).total, name)
        {
            warn!("could not save high score in {}: {error}", path.display());
        }
    }
    let path = retail.assets().movie_path(movie_id);
    let movie = match MovieBackend::open(&path) {
        Ok(movie) => movie,
        Err(error) => {
            warn!("skipping unavailable retail movie {movie_id}: {error}");
            finish_opening_cinematic(session, navigation);
            return;
        }
    };
    if let Err(error) = movie.play() {
        warn!("skipping unplayable retail movie {movie_id}: {error}");
        finish_opening_cinematic(session, navigation);
        return;
    }

    commands.spawn((
        Name::new(format!("Retail movie: {movie_id}")),
        DespawnOnExit(AppState::OpeningCinematic),
        Node {
            position_type: PositionType::Absolute,
            width: percent(100),
            height: percent(100),
            justify_content: JustifyContent::Center,
            align_items: AlignItems::Center,
            ..default()
        },
        BackgroundColor(Color::BLACK),
        GlobalZIndex(100),
        Pickable::IGNORE,
        children![(
            Node {
                width: px(640),
                height: px(480),
                ..default()
            },
            ImageNode::new(images.add(Image::default())).with_mode(NodeImageMode::Stretch),
            Pickable::IGNORE,
            movie,
        )],
    ));
}

fn cinematic_skip_requested(
    screen: Res<State<AppState>>,
    session: Option<Res<GameSession>>,
    keyboard: Res<ButtonInput<KeyCode>>,
    mouse: Res<ButtonInput<MouseButton>>,
) -> bool {
    // PreUpdate can dismiss a dialog and start a movie in the same frame.
    // That activation belongs to the dialog. The startup movie has no caller.
    if session.is_some() && screen.is_changed() {
        return false;
    }
    keyboard.just_pressed(KeyCode::Escape)
        || keyboard.just_pressed(KeyCode::Space)
        || keyboard.just_pressed(KeyCode::Enter)
        || keyboard.just_pressed(KeyCode::NumpadEnter)
        || mouse.get_just_pressed().next().is_some()
}

fn pump_opening_cinematic(
    In(skip): In<bool>,
    active: Single<(&MovieBackend, &ImageNode)>,
    mut images: ResMut<Assets<Image>>,
    session: Option<ResMut<GameSession>>,
    navigation: TurnNavigation,
) {
    let (movie, node) = active.into_inner();
    if !skip {
        let image = images.get_mut(&node.image).expect("live movie image");
        match movie.update_image(image, Duration::ZERO) {
            Ok(_) if !movie.reached_eos() => return,
            Ok(_) => {}
            Err(error) => warn!("retail movie playback failed: {error}"),
        }
    }
    finish_opening_cinematic(session, navigation);
}

fn finish_opening_cinematic(session: Option<ResMut<GameSession>>, mut navigation: TurnNavigation) {
    let Some(mut session) = session else {
        navigation.next.set(AppState::MainMenu);
        return;
    };
    let stop = session.game.close_opening_cinematic();
    navigation.apply(&mut session.game, stop);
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
    assets: RetailTextAssets,
) {
    let view = tree.view(*root);
    bind_screen_action(
        &mut commands,
        view.find(fourcc!("done")),
        on_game_score_close,
    );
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
        assets.fill_brackets(&assets.get_string(0x2761, 0), &[name]),
        24,
    );
    set_text(fourcc!("ptfr"), assets.get_string(0x2761, 1), 14);
    let rows = game.generate_game_score(nation).rows();
    for (index, ((label_tag, value_tag), value)) in SCORE_ROWS.into_iter().zip(rows).enumerate() {
        let mut label = assets.get_string(0x2761, index as u16 + 2);
        let value = if index == 10 {
            let difficulty =
                assets.get_string(0x2737, 13 + u16::from(game.turn().difficulty.retail()));
            label = assets.fill_brackets(&label, &[&difficulty]);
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

fn on_game_score_close(_: On<ScreenAction>, turn: TurnResponse) {
    turn.answer(GameState::close_game_score);
}

fn persist_high_score(path: &std::path::Path, score: i32, name: &str) -> Result<(), SaveFileError> {
    let mut table = match std::fs::read(path) {
        Ok(bytes) => read_scores_dat(&bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => empty_high_score_table(),
        Err(error) => return Err(error.into()),
    };
    if insert_high_score(&mut table, score, name).is_some() {
        write_save_file(path, &write_scores_dat(&table), OverwritePolicy::Replace)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn covered_score_screens_preserve_the_endgame_until_dismissed() -> anyhow::Result<()> {
        use crate::ui::{self, retail::RetailTag, test_support, window::ModalWindow};
        use bevy::ui_widgets::{Activate, Button};

        let mut parts = test_support::beginning_of_game_parts();
        parts.continuation = TurnContinuation::GameScore;
        let mut app = test_support::retail_app(AppState::GameScore)?;
        ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.add_plugins(EndgamePlugin);
        app.update();

        for (screen, tag) in [
            (AppState::GameScore, fourcc!("done")),
            (AppState::HighScore, fourcc!("main")),
        ] {
            let entity = app
                .world_mut()
                .query_filtered::<(Entity, &RetailTag), With<Button>>()
                .iter(app.world())
                .find(|(_, t)| t.0 == tag)
                .unwrap()
                .0;
            let modal = app.world_mut().spawn(ModalWindow).id();
            app.world_mut().trigger(Activate { entity });
            app.update();
            assert_eq!(*app.world().resource::<State<AppState>>().get(), screen);
            assert!(app.world().contains_resource::<GameSession>());
            app.world_mut().despawn(modal);
            app.world_mut().trigger(Activate { entity });
            app.update();
        }
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::MainMenu
        );
        assert!(!app.world().contains_resource::<GameSession>());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn enter_dismissing_bankruptcy_does_not_skip_the_loss_movie() -> anyhow::Result<()> {
        use crate::ui::{self, test_support, window::ModalWindow};
        use bevy::input::{
            ButtonState,
            keyboard::{Key, KeyboardInput},
        };
        use bevy::input_focus::FocusedInput;

        let mut parts = test_support::beginning_of_game_parts();
        parts.continuation = TurnContinuation::DebtNotices([DebtNotice::Bankruptcy].into());
        let mut app = test_support::retail_app(AppState::DebtNotice)?;
        ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.add_plugins(ui::TurnMessagesPlugin)
            .init_resource::<ButtonInput<KeyCode>>()
            .init_resource::<ButtonInput<MouseButton>>()
            // Exercise the real skip and close paths without requiring a movie decoder.
            .add_systems(
                Update,
                finish_opening_cinematic
                    .run_if(in_state(AppState::OpeningCinematic))
                    .run_if(cinematic_skip_requested),
            );
        app.update();

        let world = app.world_mut();
        let modal = world
            .query_filtered::<Entity, With<ModalWindow>>()
            .single(world)?;
        let window = world.spawn(Window::default()).id();
        world
            .resource_mut::<ButtonInput<KeyCode>>()
            .press(KeyCode::Enter);
        world.trigger(FocusedInput::new(
            modal,
            KeyboardInput {
                key_code: KeyCode::Enter,
                logical_key: Key::Enter,
                state: ButtonState::Pressed,
                text: None,
                repeat: false,
                window,
            },
            window,
        ));
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::OpeningCinematic
        );
        assert_eq!(
            app.world()
                .resource::<GameSession>()
                .game
                .opening_cinematic_movie(),
            CinematicKind::Lose
        );
        assert!(matches!(
            app.world().resource::<NextState<AppState>>(),
            NextState::Unchanged
        ));

        let mut keys = app.world_mut().resource_mut::<ButtonInput<KeyCode>>();
        keys.reset_all();
        keys.press(KeyCode::Enter);
        app.update();
        assert!(matches!(
            app.world().resource::<NextState<AppState>>(),
            NextState::Pending(AppState::MainMenu)
        ));
        Ok(())
    }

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
        let path = directory.join("scores.dat");
        persist_high_score(&path, 0, "Empty").unwrap();
        assert!(!directory.exists());
        persist_high_score(&path, 110, "First").unwrap();
        persist_high_score(&path, 110, "Second").unwrap();
        let table = read_scores_dat(&std::fs::read(path).unwrap());
        assert_eq!(table[0].name, "First");
        assert_eq!(table[1].name, "Second");
        assert_eq!(table[2].score, 0);
    }
}
