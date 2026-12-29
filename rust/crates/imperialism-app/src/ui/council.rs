//! Council of Governors. The original vote and the result movie's follow-up
//! share the same scene, but only the first screen animates the ballot.

use super::council_map::{spawn_council_map, update_council_vote_flags};
use super::cursor::{RequestedCursor, request_arrow_cursor, request_turn_event_cursor};
use super::diplomacy_map::layout_diplomacy_nation_label_entities;
use super::game_shell::GameNavigation;
use super::generated;
use super::hover_help::HoverHelpText;
use super::linger::{bind_linger_dialog, spawn_linger_dialog};
use super::retail::{RetailPictureSwap, RetailTree, RetailUiAssets, RetailView};
use super::session::{GameSession, TurnNavigation, remove_game_session};
use crate::AppState;
use crate::media::RetailAudioAssets;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
use imperialism_core::{CouncilDecision, CouncilStage, GameState, MajorNationId, TurnStop};
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId, fourcc};
use std::time::Duration;

pub(super) fn register(app: &mut App) {
    app.add_systems(
        OnEnter(AppState::CouncilOfGovernors),
        (spawn_council, bind_council).chain(),
    )
    .add_systems(
        Update,
        (
            layout_diplomacy_nation_label_entities,
            (
                tick_ballot,
                update_council_vote_flags,
                finish_ballot,
                bind_victory_prompt,
            )
                .chain(),
        )
            .run_if(in_state(AppState::CouncilOfGovernors)),
    );
}

#[derive(Component)]
struct CouncilRoot;

#[derive(Component)]
struct CouncilControls {
    end: Entity,
    stats: Vec<Entity>,
}

#[derive(Component)]
struct VictoryPrompt;

#[derive(Component)]
pub(super) struct CouncilTicker {
    pub(super) tier: i16,
    finish: i16,
    timer: Timer,
}

impl CouncilTicker {
    fn new(game: &GameState) -> Self {
        let tiers = game.diplomacy().council_vote_tiers.as_array();
        // GetTickCountDiv16 -> TAnimator::Install (2) -> TCouncilTickerAnimation (2).
        Self {
            tier: 0,
            finish: tiers.iter().flatten().copied().max().unwrap_or(0) + 2,
            timer: Timer::new(Duration::from_millis(16 * 2 * 2), TimerMode::Repeating),
        }
    }
}

fn spawn_council(mut commands: Commands) {
    let root = commands.spawn_scene(generated::diplo_2016()).id();
    commands
        .entity(root)
        .insert((CouncilRoot, DespawnOnExit(AppState::CouncilOfGovernors)));
}

fn bind_council(
    mut commands: Commands,
    root: Single<Entity, Added<CouncilRoot>>,
    tree: RetailTree,
    mut session: ResMut<GameSession>,
    mut assets: RetailUiAssets,
    mut audio: RetailAudioAssets,
) {
    let view = tree.view(*root);
    let game = &mut session.game;
    let stage = game.council_stage().expect("council continuation");
    let result = matches!(stage, CouncilStage::Victory | CouncilStage::Defeat);
    let end = view.find(fourcc!("end "));
    commands.entity(end).observe(on_council_close);
    let query = view.find(fourcc!("quer"));
    commands
        .entity(query)
        .observe(|_: On<Activate>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::CouncilOfGovernors);
        });

    let title = if result {
        let winner = game
            .diplomacy()
            .last_processed_nation
            .expect("decided ballot");
        let name = game
            .nations()
            .display_name(winner.nation())
            .unwrap_or_default();
        let sound = if stage == CouncilStage::Victory {
            0x1f43
        } else {
            0x1f44
        };
        audio.play(&mut commands, SoundId::new(sound));
        super::fill_brackets(&assets.get_string(0x275d, 3), &[name])
    } else {
        assets.get_string(0x2733, 0x5e)
    };
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(16, -2));
    commands.entity(view.find(fourcc!("titl"))).insert((
        Text::new(title),
        font,
        layout,
        height,
        TextColor(assets.palette_color(0x28)),
        TextShadow {
            offset: Vec2::ONE,
            color: assets.palette_color(0),
        },
    ));
    spawn_council_map(
        &mut commands,
        &mut assets,
        view.find(fourcc!("main")),
        game,
        (!result).then_some(0),
    );
    let stats = bind_vote_counts(&mut commands, &mut assets, &view, game);
    if !result {
        commands.entity(end).insert((
            InteractionDisabled,
            HoverHelpText(assets.ui_string(0x2746, 6)),
        ));
        commands
            .entity(query)
            .insert(HoverHelpText(assets.ui_string(0x2730, 3)));
        for &entity in &stats {
            commands.entity(entity).insert(Visibility::Hidden);
        }
        commands.entity(*root).insert(CouncilTicker::new(game));
    }
    // Score/Restart replace the End command after a result movie.
    commands.entity(*root).insert((
        CouncilControls { end, stats },
        GameNavigation::Report {
            end: (!result).then_some(end),
        },
    ));
}

// TCouncilView::StartVoting and DisplayStats. Bind once so the ticker can
// reveal the fields together without searching for tags again.
fn bind_vote_counts(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    view: &RetailView,
    game: &GameState,
) -> Vec<Entity> {
    let counts = game.council_vote_counts();
    let congress = game.diplomacy().congress;
    let candidates = [
        (
            congress.chairman,
            congress.chairman_support,
            fourcc!("can0"),
            fourcc!("coa0"),
            fourcc!("sco0"),
            [
                fourcc!("num0"),
                fourcc!("num1"),
                fourcc!("num2"),
                fourcc!("num3"),
            ],
        ),
        (
            congress.counterpart,
            congress.counterpart_support,
            fourcc!("can1"),
            fourcc!("coa1"),
            fourcc!("sco1"),
            [
                fourcc!("num4"),
                fourcc!("num5"),
                fourcc!("num6"),
                fourcc!("num7"),
            ],
        ),
    ];
    let label_color = assets.palette_color(0x5c);
    let mut stats = Vec::with_capacity(14);
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 1));
    for (row, tag) in [
        fourcc!("ttl0"),
        fourcc!("ttl1"),
        fourcc!("ttl2"),
        fourcc!("ttl3"),
    ]
    .into_iter()
    .enumerate()
    {
        let entity = view.find(tag);
        commands.entity(entity).insert((
            Text::new(assets.ui_string(0x2733, 0x5a + row as u16)),
            font.clone(),
            layout,
            height,
            TextColor(label_color),
        ));
        stats.push(entity);
    }
    for (column, (candidate, total, name, coat, score, numbers)) in
        candidates.into_iter().enumerate()
    {
        let candidate = candidate.expect("council requires two candidates");
        bind_candidate(
            commands,
            assets,
            view.find(name),
            view.find(coat),
            game,
            candidate,
        );
        let score = view.find(score);
        commands.entity(score).insert((
            Text::new(total.to_string()),
            TextColor(label_color),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(0x13),
            },
        ));
        stats.push(score);
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(
            12,
            if column == 0 { -1 } else { 0 },
        ));
        for (tag, count) in numbers.into_iter().zip(counts[column]) {
            let entity = view.find(tag);
            commands.entity(entity).insert((
                Text::new(count.to_string()),
                font.clone(),
                layout,
                height,
                TextColor(label_color),
            ));
            stats.push(entity);
        }
    }
    stats
}

fn bind_candidate(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    name: Entity,
    coat: Entity,
    game: &GameState,
    candidate: MajorNationId,
) {
    let (font, _, height, _) = assets.text_style(RetailTextStylePreset::built(14, 0));
    let text = game
        .nations()
        .display_name(candidate.nation())
        .unwrap_or_default();
    commands.entity(name).insert((
        Text::new(text),
        font,
        height,
        TextColor(assets.palette_color(0x5c)),
    ));
    let picture = assets.picture(PictureId::new(0x1105 + i16::from(candidate.get())));
    commands.entity(coat).remove::<RetailPictureSwap>().insert((
        ImageNode::new(picture),
        InteractionDisabled,
        Pickable::IGNORE,
    ));
}

fn tick_ballot(
    time: Res<Time>,
    ticker: Single<&mut CouncilTicker>,
    mut cursor: ResMut<RequestedCursor>,
) {
    let mut ticker = ticker.into_inner();
    // A partial timer tick should not recompute the flags.
    if ticker
        .bypass_change_detection()
        .timer
        .tick(time.delta())
        .just_finished()
    {
        ticker.tier += 1;
    }
    // TCouncilView::AdjustCursor holds turnEventCursors[26] until the last tick.
    if ticker.tier < ticker.finish {
        request_turn_event_cursor(&mut cursor, 1026);
    } else {
        request_arrow_cursor(&mut cursor);
    }
}

fn finish_ballot(
    ticker: Single<(Entity, &CouncilTicker, &CouncilControls)>,
    mut session: ResMut<GameSession>,
    mut commands: Commands,
    mut audio: RetailAudioAssets,
    mut navigation: TurnNavigation,
) {
    let (root, ticker, controls) = ticker.into_inner();
    if ticker.tier < ticker.finish {
        return;
    }
    commands.entity(root).remove::<CouncilTicker>();
    match session.game.council_stage().expect("council continuation") {
        CouncilStage::Vote => reveal_stats(&mut commands, controls, &mut audio),
        CouncilStage::Decided => {
            let stop = session.game.close_council_of_governors();
            navigation.apply(&mut session.game, stop)
        }
        CouncilStage::VictoryDecision => {
            spawn_linger_dialog(&mut commands, VictoryPrompt, AppState::CouncilOfGovernors);
        }
        CouncilStage::Victory | CouncilStage::Defeat => {
            unreachable!("result screens have no ticker")
        }
    }
}

fn reveal_stats(
    commands: &mut Commands,
    controls: &CouncilControls,
    audio: &mut RetailAudioAssets,
) {
    for &entity in &controls.stats {
        commands.entity(entity).insert(Visibility::Inherited);
    }
    commands
        .entity(controls.end)
        .remove::<InteractionDisabled>();
    audio.play(commands, SoundId::new(0x1f42));
}

fn bind_victory_prompt(
    prompt: Single<Entity, Added<VictoryPrompt>>,
    session: Res<GameSession>,
    tree: RetailTree,
    mut commands: Commands,
    mut assets: RetailUiAssets,
) {
    let linger = bind_linger_dialog(&mut commands, *prompt, &tree);
    linger.set_minister(
        &mut commands,
        &mut assets,
        session.game.turn().active_nation,
        crate::ui::linger::Minister::Foreign,
    );
    let message = assets.ui_string(0x275d, 7);
    linger.set_body(&mut commands, &mut assets, message);
    for (button, decision) in [
        (linger.okay, CouncilDecision::AcceptVictory),
        (linger.cancel, CouncilDecision::ContinuePlaying),
    ] {
        commands
            .entity(button)
            .remove::<InteractionDisabled>()
            .observe(
                move |_: On<Activate>,
                      controls: Single<&CouncilControls>,
                      mut session: ResMut<GameSession>,
                      mut navigation: TurnNavigation,
                      mut commands: Commands,
                      mut audio: RetailAudioAssets| {
                    let stop = session.game.answer_council_victory(decision);
                    if stop == TurnStop::CouncilOfGovernors {
                        reveal_stats(&mut commands, &controls, &mut audio);
                    } else {
                        navigation.apply(&mut session.game, stop);
                    }
                },
            );
    }
}

fn on_council_close(
    _activate: On<Activate>,
    mut commands: Commands,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    let stop = session.game.close_council_of_governors();
    if stop == TurnStop::SessionEnded {
        remove_game_session(&mut commands);
    }
    navigation.apply(&mut session.game, stop);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, test_support};
    use imperialism_core::TurnContinuation;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn retail_council_reveals_votes_before_offering_the_player_victory() -> anyhow::Result<()> {
        use crate::ui::retail::RetailTag;
        use bevy::time::TimeUpdateStrategy;
        use imperialism_core::ProvinceId;

        let mut parts = test_support::beginning_of_game_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let opponent = MajorNationId::all().find(|&id| id != player).unwrap();
        let province = ProvinceId::all()
            .find(|&id| parts.map.provinces[id].city_tile().is_some())
            .unwrap();
        parts.diplomacy.congress.chairman = Some(player);
        parts.diplomacy.congress.chairman_support = 1;
        parts.diplomacy.congress.counterpart = Some(opponent);
        parts.diplomacy.influence_sides[province] = Some(player);
        parts.diplomacy.council_vote_tiers[province] = Some(2);
        parts.diplomacy.last_processed_nation = Some(player);
        parts.continuation = TurnContinuation::CouncilOfGovernors(CouncilStage::VictoryDecision);
        let rng = parts.rng;

        let mut app = test_support::retail_app(AppState::CouncilOfGovernors)?;
        app.insert_resource(TimeUpdateStrategy::ManualDuration(Duration::from_millis(
            64,
        )));
        ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        register(&mut app);
        app.update();
        assert_eq!(
            *app.world().resource::<RequestedCursor>(),
            RequestedCursor::TurnEvent(1026)
        );
        let controls = app
            .world_mut()
            .query::<&CouncilControls>()
            .single(app.world())
            .unwrap();
        let end = controls.end;
        let stats = controls.stats.clone();
        assert!(app.world().get::<InteractionDisabled>(end).is_some());
        assert!(
            stats
                .iter()
                .all(|&id| app.world().get::<Visibility>(id) == Some(&Visibility::Hidden))
        );
        for _ in 0..3 {
            app.update();
            assert!(
                app.world_mut()
                    .query::<&VictoryPrompt>()
                    .iter(app.world())
                    .next()
                    .is_none()
            );
        }
        app.update();
        assert_eq!(
            *app.world().resource::<RequestedCursor>(),
            RequestedCursor::Arrow
        );
        let cancel = app
            .world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find(|(_, tag)| tag.0 == fourcc!("cncl"))
            .expect("victory prompt")
            .0;
        assert!(app.world().get::<InteractionDisabled>(cancel).is_none());
        app.world_mut().trigger(Activate { entity: cancel });
        app.update();
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(game.council_stage(), Some(CouncilStage::Vote));
        assert_eq!(game.rng(), &rng);
        assert!(app.world().get::<InteractionDisabled>(end).is_none());
        assert!(
            stats
                .iter()
                .all(|&id| app.world().get::<Visibility>(id) == Some(&Visibility::Inherited))
        );
        Ok(())
    }

    #[test]
    fn closing_a_result_keeps_only_winning_sessions_for_scoring() {
        for (stage, destination) in [
            (CouncilStage::Victory, AppState::GameScore),
            (CouncilStage::Defeat, AppState::MainMenu),
        ] {
            let mut parts = test_support::beginning_of_game_parts();
            parts.continuation = TurnContinuation::CouncilOfGovernors(stage);
            let mut app = App::new();
            app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
                .init_resource::<crate::ui::GamePreferences>()
                .insert_state(AppState::CouncilOfGovernors);
            ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
            let entity = app.world_mut().spawn_empty().observe(on_council_close).id();
            app.world_mut().trigger(Activate { entity });
            app.update();
            assert_eq!(
                app.world().resource::<State<AppState>>().get(),
                &destination
            );
            let scoring = stage == CouncilStage::Victory;
            assert_eq!(app.world().contains_resource::<GameSession>(), scoring);
            assert_eq!(
                app.world().contains_resource::<ui::StrategicMapSession>(),
                scoring
            );
            assert_eq!(app.world().contains_resource::<ui::CityWindows>(), scoring);
            assert_eq!(
                app.world()
                    .contains_resource::<ui::BattleReportPresentation>(),
                scoring
            );
        }
    }
}
