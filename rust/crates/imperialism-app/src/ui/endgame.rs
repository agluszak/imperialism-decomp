//! Retail cinematics, Council of Governors, Game Score, and high-score screens.

use super::generated;
use super::input::{ScreenAction, bind_screen_action};
use super::retail::RetailTextAssets;
use super::session::{TurnNavigation, TurnResponse};
use crate::media::{MovieBackend, MusicDirector};
use crate::ui::load_save::SaveDirectory;
use crate::{AppState, RetailAssetsResource};
use bevy::prelude::*;
use bevy::ui::widget::NodeImageMode;
use imperialism_formats::{
    MovieId, OverwritePolicy, RetailTextStylePreset, SaveFileError, empty_high_score_table,
    insert_high_score, read_scores_dat, write_save_file, write_scores_dat,
};
use imperialism_model::*;
use imperialism_simulation::*;
use std::time::Duration;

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
    retail: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    mut music: ResMut<MusicDirector>,
    _save_dir: Res<SaveDirectory>,
    continuation: Option<Res<TurnContinuation>>,
    navigation: TurnNavigation,
    mut commands: Commands,
) {
    music.stop_all();
    let movie_id =
        continuation
            .as_ref()
            .map_or(
                MovieId::Open,
                |continuation| match opening_cinematic_movie(continuation) {
                    CinematicKind::Vote => MovieId::Vote,
                    CinematicKind::Win => MovieId::Win,
                    CinematicKind::Lose => MovieId::Lose,
                },
            );
    // TSimMgr::StartNextPhase records either kind of victory before the movie,
    // even if playback fails or the player quits before the score screen.
    if movie_id == MovieId::Win {
        commands.run_system_cached(record_victory);
    }
    let path = retail.assets().movie_path(movie_id);
    let movie = match MovieBackend::open(&path) {
        Ok(movie) => movie,
        Err(error) => {
            warn!("skipping unavailable retail movie {movie_id}: {error}");
            finish_opening_cinematic(continuation.is_some(), navigation);
            return;
        }
    };
    if let Err(error) = movie.play() {
        warn!("skipping unplayable retail movie {movie_id}: {error}");
        finish_opening_cinematic(continuation.is_some(), navigation);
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

fn record_victory(
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    statuses: Query<&CountryStatus>,
    holdings: Query<&Holdings>,
    capacities: Query<&NationCapacities>,
    production: Query<&Production>,
    workforces: Query<&Workforce>,
    units: FightingUnits,
    navy: FightingShips,
    retail: Res<RetailAssetsResource>,
    save_dir: Res<SaveDirectory>,
) {
    let Some(nation) = MajorNationId::from_nation(turn.active_nation) else {
        return;
    };
    let name = nations
        .get(nation.nation(), &names)
        .map(|name| name.0.as_str())
        .unwrap_or_default();
    let name = retail.assets().language().plain_country_name(name);
    let path = save_dir.scores_path(retail.assets().root());
    if let Err(error) = persist_high_score(
        &path,
        generate_game_score(
            nation,
            &turn,
            &diplomacy,
            &nations,
            &statuses,
            &holdings,
            &capacities,
            &production,
            &workforces,
            &units,
            &navy,
        )
        .total,
        name,
    ) {
        warn!("could not save high score in {}: {error}", path.display());
    }
}

fn cinematic_skip_requested(
    screen: Res<State<AppState>>,
    session: Option<Res<TurnState>>,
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
    session: Option<Res<TurnState>>,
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
    finish_opening_cinematic(session.is_some(), navigation);
}

fn finish_opening_cinematic(in_game: bool, mut navigation: TurnNavigation) {
    if in_game {
        navigation.answer(TurnAnswer::CloseCinematic);
    } else {
        navigation.next.set(AppState::MainMenu);
    }
}

fn spawn_game_score(mut commands: Commands) {
    let root = commands.spawn_scene(generated::startup_1515()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::GameScore));
}

fn bind_game_score(
    mut commands: Commands,
    scene: Single<&generated::Startup1515, Added<generated::Startup1515>>,
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    statuses: Query<&CountryStatus>,
    holdings: Query<&Holdings>,
    capacities: Query<&NationCapacities>,
    production: Query<&Production>,
    workforces: Query<&Workforce>,
    units: FightingUnits,
    navy: FightingShips,
    assets: RetailTextAssets,
) {
    bind_screen_action(&mut commands, scene.done, on_game_score_close);

    let Some(nation) = MajorNationId::from_nation(turn.active_nation) else {
        return;
    };
    let name = nations
        .get(nation.nation(), &names)
        .map(|name| name.0.as_str())
        .unwrap_or_default();
    let mut set_text = |control, text: String, size| {
        // TDropShadowText draws the brown copy last, one pixel up and left.
        // Keep the picture's per-control alignment (labels left, values right).
        let (font, _, height, _) = assets.text_style(RetailTextStylePreset::built(size, 0));
        commands.entity(control).insert((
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
        scene.vict,
        assets.fill_brackets(&assets.get_string(0x2761, 0), &[name]),
        24,
    );
    set_text(scene.ptfr, assets.get_string(0x2761, 1), 14);
    let rows = generate_game_score(
        nation,
        &turn,
        &diplomacy,
        &nations,
        &statuses,
        &holdings,
        &capacities,
        &production,
        &workforces,
        &units,
        &navy,
    )
    .rows();
    for (index, ((label_control, value_control), value)) in [
        (scene.scra, scene.numa),
        (scene.scrb, scene.numb),
        (scene.scrc, scene.numc),
        (scene.scrd, scene.numd),
        (scene.scre, scene.nume),
        (scene.scrf, scene.numf),
        (scene.scrg, scene.numg),
        (scene.scrh, scene.numh),
        (scene.scri, scene.numi),
        (scene.scrj, scene.numj),
        (scene.scrk, scene.numk),
        (scene.scrl, scene.numl),
    ]
    .into_iter()
    .zip(rows)
    .enumerate()
    {
        let mut label = assets.get_string(0x2761, index as u16 + 2);
        let value = if index == 10 {
            let difficulty = assets.get_string(0x2737, 13 + u16::from(turn.difficulty.retail()));
            label = assets.fill_brackets(&label, &[&difficulty]);
            difficulty_multiplier(value)
        } else {
            value.to_string()
        };
        let size = if index == 11 { 18 } else { 14 };
        set_text(label_control, label, size);
        set_text(value_control, value, size);
    }
    // The difficulty name can extend into the gap before the multiplier.
    // Avoid wrapping "Nigh-on Impossible" across the rule above the total.
    commands
        .entity(scene.scrk)
        .insert(TextLayout::default().with_no_wrap());
}

fn difficulty_multiplier(tenths: i32) -> String {
    format!("x{}", f64::from(tenths) / 10.0)
}

fn on_game_score_close(_: On<ScreenAction>, turn: TurnResponse) {
    turn.answer(TurnAnswer::CloseGameScore);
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
        use crate::ui::{self, test_support, window::ModalWindow};
        use bevy::ui_widgets::Activate;

        let mut parts = test_support::beginning_of_game_parts();
        parts.continuation = TurnContinuation::GameScore;
        let mut app = test_support::retail_app(AppState::GameScore)?;
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.add_plugins((ui::GameSessionPlugin, EndgamePlugin));
        app.update();

        let score_done =
            |world: &mut World| test_support::scene::<generated::Startup1515>(world).done;
        let high_main =
            |world: &mut World| test_support::scene::<generated::Startup1504>(world).main;
        for (screen, exit) in [
            (AppState::GameScore, score_done as fn(&mut World) -> Entity),
            (AppState::HighScore, high_main),
        ] {
            let entity = exit(app.world_mut());
            let modal = app.world_mut().spawn(ModalWindow).id();
            app.world_mut().trigger(Activate { entity });
            app.update();
            assert_eq!(*app.world().resource::<State<AppState>>().get(), screen);
            assert!(app.world().contains_resource::<TurnState>());
            app.world_mut().despawn(modal);
            app.world_mut().trigger(Activate { entity });
            app.update();
        }
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::MainMenu
        );
        assert!(!app.world().contains_resource::<TurnState>());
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
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.add_plugins(ui::TurnMessagesPlugin)
            .init_resource::<ButtonInput<KeyCode>>()
            .init_resource::<ButtonInput<MouseButton>>()
            // Exercise the real skip and close paths without requiring a movie decoder.
            .add_systems(
                Update,
                (|navigation: TurnNavigation| finish_opening_cinematic(true, navigation))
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
            imperialism_simulation::opening_cinematic_movie(
                &GameSnapshot::capture(app.world()).continuation
            ),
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
