//! Council of Governors. The original vote and the result movie's follow-up
//! share the same scene, but only the first screen animates the ballot.

use super::council_map::{spawn_council_map, update_council_vote_flags};
use super::cursor::RequestedCursor;
use super::diplomacy_map::layout_diplomacy_nation_label_entities;
use super::game_shell::GameNavigation;
use super::generated;
use super::hover_help::HoverHelpText;
use super::input::{ScreenAction, bind_screen_action};
use super::linger::{bind_linger_dialog, open_linger_dialog};
use super::retail::{RetailUiAssets, SceneParts};
use super::session::{TurnResponse, next_prompt};
use super::widgets::RetailPictureSwap;
use super::window::DialogChoice;
use crate::AppState;
use crate::media::RetailAudioAssets;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId};
use imperialism_model::{
    CouncilStage, CountryName, CountryStatus, DiplomacyState, MajorNationId, MapMgr,
    NationEntities, OverlayAnchor, ProvinceEntities, TurnContinuation, TurnState,
};
use imperialism_simulation::{
    CouncilDecision, ProvinceOwners, TurnAnswer, council_stage, council_vote_counts,
};

pub(super) fn register(app: &mut App) {
    app.add_systems(
        OnEnter(AppState::CouncilOfGovernors),
        (
            super::diplomacy_map::prepare_map_labels,
            spawn_council,
            bind_council,
        )
            .chain(),
    )
    .add_systems(
        next_prompt(AppState::CouncilOfGovernors),
        |mut commands: Commands,
         scene: Single<&generated::Diplo2016>,
         mut audio: RetailAudioAssets| {
            reveal_stats(&mut commands, &scene, &mut audio);
        },
    )
    .add_systems(
        Update,
        (
            layout_diplomacy_nation_label_entities,
            (tick_ballot.pipe(update_council_vote_flags), finish_ballot).chain(),
        )
            .run_if(in_state(AppState::CouncilOfGovernors)),
    );
}

/// TCouncilView::DisplayStats reveals the captions and counts together.
fn vote_stats(scene: &generated::Diplo2016) -> [Entity; 14] {
    [
        scene.ttl0, scene.ttl1, scene.ttl2, scene.ttl3, scene.sco0, scene.num0, scene.num1,
        scene.num2, scene.num3, scene.sco1, scene.num4, scene.num5, scene.num6, scene.num7,
    ]
}

#[derive(Component)]
struct CouncilTicker {
    tier: i16,
    finish: i16,
    timer: Timer,
}

impl CouncilTicker {
    fn new(diplomacy: &DiplomacyState) -> Self {
        let tiers = diplomacy.council_vote_tiers.as_array();
        // GetTickCountDiv16 -> TAnimator::Install (2) -> TCouncilTickerAnimation (2).
        Self {
            tier: 0,
            finish: tiers.iter().flatten().copied().max().unwrap_or(0) + 2,
            timer: Timer::new(super::ANIMATOR_TICK * 2, TimerMode::Repeating),
        }
    }
}

fn spawn_council(mut commands: Commands) {
    let root = commands.spawn_scene(generated::diplo_2016()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::CouncilOfGovernors));
}

fn bind_council(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Diplo2016), Added<generated::Diplo2016>>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    statuses: Query<&CountryStatus>,
    anchors: Query<&OverlayAnchor>,
    continuation: Res<TurnContinuation>,
    mut assets: RetailUiAssets,
    mut audio: RetailAudioAssets,
) {
    let (root, scene) = *scene;

    let stage = council_stage(&continuation).expect("council continuation");
    let result = matches!(stage, CouncilStage::Victory | CouncilStage::Defeat);
    let end = scene.end;
    bind_screen_action(&mut commands, end, on_council_close);
    let query = scene.quer;
    bind_screen_action(
        &mut commands,
        query,
        |_: On<ScreenAction>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::CouncilOfGovernors);
        },
    );

    let title = if result {
        let winner = diplomacy.last_processed_nation.expect("decided ballot");
        let name = nations
            .get(winner.nation(), &names)
            .map(|name| name.0.as_str())
            .unwrap_or_default();
        let sound = if stage == CouncilStage::Victory {
            0x1f43
        } else {
            0x1f44
        };
        audio.play(&mut commands, SoundId::new(sound));
        assets.fill_brackets(&assets.get_string(0x275d, 3), &[name])
    } else {
        assets.get_string(0x2733, 0x5e)
    };
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(16, -2));
    commands.entity(scene.titl).insert((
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
        scene.main,
        (!result).then_some(0),
        &turn,
        &map,
        &provinces,
        &owners,
        &diplomacy,
        &nations,
        &names,
        &statuses,
        &anchors,
    );
    bind_vote_counts(
        &mut commands,
        &mut assets,
        scene,
        &provinces,
        &owners,
        &diplomacy,
        &nations,
        &names,
        &statuses,
    );
    if !result {
        commands.entity(end).insert((
            InteractionDisabled,
            HoverHelpText(assets.ui_string(0x2746, 6)),
        ));
        commands
            .entity(query)
            .insert(HoverHelpText(assets.ui_string(0x2730, 3)));
        for entity in vote_stats(scene) {
            commands.entity(entity).insert(Visibility::Hidden);
        }
        // TCouncilView holds turnEventCursors[26] for the life of the ballot.
        commands.entity(root).insert((
            CouncilTicker::new(&diplomacy),
            RequestedCursor::TurnEvent(1026),
        ));
    }
    // Score/Restart replace the End command after a result movie.
    commands.entity(root).insert(GameNavigation::Report {
        end: (!result).then_some(end),
    });
}

// TCouncilView::StartVoting and DisplayStats.
fn bind_vote_counts(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    scene: &generated::Diplo2016,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    statuses: &Query<&CountryStatus>,
) {
    let counts = council_vote_counts(provinces, owners, diplomacy, nations, statuses);
    let congress = diplomacy.congress;
    let candidates = [
        (
            congress.chairman,
            congress.chairman_support,
            scene.can0,
            scene.coa0,
            scene.sco0,
            [scene.num0, scene.num1, scene.num2, scene.num3],
        ),
        (
            congress.counterpart,
            congress.counterpart_support,
            scene.can1,
            scene.coa1,
            scene.sco1,
            [scene.num4, scene.num5, scene.num6, scene.num7],
        ),
    ];
    let label_color = assets.palette_color(0x5c);
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 1));
    for (row, entity) in [scene.ttl0, scene.ttl1, scene.ttl2, scene.ttl3]
        .into_iter()
        .enumerate()
    {
        commands.entity(entity).insert((
            Text::new(assets.ui_string(0x2733, 0x5a + row as u16)),
            font.clone(),
            layout,
            height,
            TextColor(label_color),
        ));
    }
    for (column, (candidate, total, name, coat, score, numbers)) in
        candidates.into_iter().enumerate()
    {
        let candidate = candidate.expect("council requires two candidates");
        bind_candidate(commands, assets, name, coat, candidate, nations, names);
        commands.entity(score).insert((
            Text::new(total.to_string()),
            TextColor(label_color),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(0x13),
            },
        ));
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(
            12,
            if column == 0 { -1 } else { 0 },
        ));
        for (entity, count) in numbers.into_iter().zip(counts[column]) {
            commands.entity(entity).insert((
                Text::new(count.to_string()),
                font.clone(),
                layout,
                height,
                TextColor(label_color),
            ));
        }
    }
}

fn bind_candidate(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    name: Entity,
    coat: Entity,
    candidate: MajorNationId,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) {
    let (font, _, height, _) = assets.text_style(RetailTextStylePreset::built(14, 0));
    let text = nations
        .get(candidate.nation(), names)
        .map(|name| name.0.as_str())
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

fn tick_ballot(time: Res<Time>, ticker: Single<&mut CouncilTicker>) -> Option<i16> {
    let mut ticker = ticker.into_inner();
    let advanced = ticker.timer.tick(time.delta()).just_finished();
    if advanced {
        ticker.tier += 1;
    }
    advanced.then_some(ticker.tier)
}

fn finish_ballot(
    ticker: Single<(Entity, &CouncilTicker, &generated::Diplo2016)>,
    continuation: Res<TurnContinuation>,
    turn: TurnResponse,
    mut commands: Commands,
    mut audio: RetailAudioAssets,
) {
    let (root, ticker, scene) = ticker.into_inner();
    if ticker.tier < ticker.finish {
        return;
    }
    commands
        .entity(root)
        .remove::<(CouncilTicker, RequestedCursor)>();
    match council_stage(&continuation).expect("council continuation") {
        CouncilStage::Vote => reveal_stats(&mut commands, scene, &mut audio),
        CouncilStage::Decided => turn.answer(TurnAnswer::CloseCouncil),
        CouncilStage::VictoryDecision => {
            open_linger_dialog(
                &mut commands,
                AppState::CouncilOfGovernors,
                bind_victory_prompt,
                |root| root,
            );
        }
        CouncilStage::Victory | CouncilStage::Defeat => {
            unreachable!("result screens have no ticker")
        }
    }
}

fn reveal_stats(
    commands: &mut Commands,
    scene: &generated::Diplo2016,
    audio: &mut RetailAudioAssets,
) {
    for entity in vote_stats(scene) {
        commands.entity(entity).insert(Visibility::Inherited);
    }
    commands.entity(scene.end).remove::<InteractionDisabled>();
    audio.play(commands, SoundId::new(0x1f42));
}

fn bind_victory_prompt(
    In(root): In<Entity>,
    turn_state: Res<TurnState>,
    scenes: SceneParts<generated::Linger2020>,
    mut commands: Commands,
    mut assets: RetailUiAssets,
) {
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    linger.set_minister(
        &mut commands,
        &mut assets,
        turn_state.active_nation,
        crate::ui::linger::Minister::Foreign,
    );
    let message = assets.ui_string(0x275d, 7);
    linger.set_confirmation_body(&mut commands, &assets, message);
    for (button, decision) in [
        (linger.okay, CouncilDecision::AcceptVictory),
        (linger.cancel, CouncilDecision::ContinuePlaying),
    ] {
        let answer = move |_: On<DialogChoice>, turn: TurnResponse| {
            turn.answer(TurnAnswer::CouncilVictory(decision));
        };
        commands.entity(button).observe(answer);
    }
}

fn on_council_close(_: On<ScreenAction>, turn: TurnResponse) {
    turn.answer(TurnAnswer::CloseCouncil);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, test_support, window::ModalWindow};
    use bevy::ui_widgets::Activate;
    use imperialism_model::{GameSnapshot, TurnContinuation};
    use std::time::Duration;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn retail_council_reveals_votes_before_offering_the_player_victory() -> anyhow::Result<()> {
        use crate::ui::council_map::BallotFlag;
        use bevy::time::TimeUpdateStrategy;
        use imperialism_model::ProvinceId;

        let mut parts = test_support::beginning_of_game_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let opponent = MajorNationId::all().find(|&id| id != player).unwrap();
        let province = ProvinceId::all()
            .find(|&id| {
                parts.provinces[id].owner.is_some() && parts.map.provinces[id].city_tile.is_some()
            })
            .unwrap();
        parts.diplomacy.congress.chairman = Some(player);
        parts.diplomacy.congress.chairman_support = 1;
        parts.diplomacy.congress.counterpart = Some(opponent);
        parts.diplomacy.influence_sides = Default::default();
        parts.diplomacy.influence_sides[province] = Some(player);
        parts.diplomacy.council_vote_tiers[province] = Some(2);
        parts.diplomacy.last_processed_nation = Some(player);
        parts.continuation = TurnContinuation::CouncilOfGovernors(CouncilStage::VictoryDecision);
        let rng = parts.rng;

        let mut app = test_support::retail_app(AppState::CouncilOfGovernors)?;
        app.insert_resource(TimeUpdateStrategy::ManualDuration(Duration::from_millis(
            64,
        )));
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        register(&mut app);
        app.update();
        let flag = app
            .world_mut()
            .query_filtered::<Entity, With<BallotFlag>>()
            .single(app.world())?;
        let frame = |app: &App| app.world().get::<ImageNode>(flag).unwrap().rect.unwrap();
        let normal = frame(&app);
        assert_eq!(
            app.world().get::<Visibility>(flag),
            Some(&Visibility::Hidden)
        );
        let mut cursors = app.world_mut().query::<&RequestedCursor>();
        assert_eq!(
            *cursors.single(app.world())?,
            RequestedCursor::TurnEvent(1026)
        );
        let scene = test_support::scene::<generated::Diplo2016>(app.world_mut());
        let end = scene.end;
        let stats = vote_stats(&scene);
        assert!(app.world().get::<InteractionDisabled>(end).is_some());
        assert!(
            stats
                .iter()
                .all(|&id| app.world().get::<Visibility>(id) == Some(&Visibility::Hidden))
        );
        let mut dialogs = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>();
        // A directly activated End cannot bypass voting or its pending decision.
        app.world_mut().trigger(Activate { entity: end });
        for tier in 1..=3 {
            app.update();
            assert!(dialogs.iter(app.world()).next().is_none());
            let visible = app.world().get::<Visibility>(flag) == Some(&Visibility::Inherited);
            assert_eq!(visible, tier >= 2);
            assert_eq!(frame(&app) != normal, tier == 2);
        }
        assert!(app.world().get::<BallotFlag>(flag).is_none());
        app.update();
        let prompt = dialogs.single(app.world())?;
        app.world_mut().trigger(Activate { entity: end });
        app.world_mut().flush();
        assert_eq!(dialogs.single(app.world())?, prompt);
        assert!(cursors.iter(app.world()).next().is_none());
        let cancel = test_support::scene::<generated::Linger2020>(app.world_mut()).cncl;
        assert!(app.world().get::<InteractionDisabled>(cancel).is_none());
        app.world_mut().trigger(Activate { entity: cancel });
        app.update();
        assert!(app.world().get_entity(prompt).is_err());
        let game = GameSnapshot::capture(app.world());
        assert_eq!(council_stage(&game.continuation), Some(CouncilStage::Vote));
        assert_eq!(&game.rng, &rng);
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
            app.add_plugins(imperialism_simulation::SimulationPlugin);
            app.init_resource::<ButtonInput<KeyCode>>();
            app.add_plugins((
                MinimalPlugins,
                bevy::state::app::StatesPlugin,
                ui::GameSessionPlugin,
            ))
            .init_resource::<crate::ui::GamePreferences>()
            .insert_state(AppState::CouncilOfGovernors);
            ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
            let entity = app
                .world_mut()
                .spawn((Visibility::Inherited, InheritedVisibility::VISIBLE))
                .id();
            bind_screen_action(&mut app.world_mut().commands(), entity, on_council_close);
            app.world_mut().flush();
            app.world_mut().trigger(Activate { entity });
            app.update();
            assert_eq!(
                app.world().resource::<State<AppState>>().get(),
                &destination
            );
            let scoring = stage == CouncilStage::Victory;
            assert_eq!(app.world().contains_resource::<TurnState>(), scoring);
            assert_eq!(
                app.world().contains_resource::<ui::StrategicView>(),
                scoring
            );
            assert_eq!(app.world().contains_resource::<ui::CityWindows>(), scoring);
        }
    }
}
