use super::*;
use crate::battle_report::ReportedUnits;
use crate::battle_report::append_land_battle_report;
use crate::test_support::game_state;
use bevy_ecs::prelude::{Res, ResMut};

const READER: MajorNationId = MajorNationId::new(0);

fn one_reader(ids: Vec<i32>) -> GameSnapshot {
    let mut game = game_state();
    // Only the active player gets a page, but every other major can appear in it.
    for nation in MajorNationId::all() {
        game.nations.major_mut(nation).economy.diplomacy_eligible = false;
    }
    game.data = GameData::from_news_story_ids(ids);
    game
}

#[test]
fn no_possible_filler_or_repeat_preserves_events_without_drawing() {
    // All negative, too early for the decade, invalid codes, and a decade
    // whose lower bound would overflow if narrowed to i16 before subtraction.
    for other in [-1003, 20, 0, 7, 32_770] {
        let mut game = one_reader(vec![-1003, other]);
        game.pending
            .queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
                audience: None,
                story_code: 3,
            });
        let before = game.rng;

        construct_newspaper_pages(
            &game.turn,
            &mut game.rng,
            &game.nations,
            &mut game.news,
            &mut game.pending,
            &game.battle_reports,
            &game.data,
        );

        let page = game.news.pages[READER].as_ref().unwrap();
        let event = page.stories[0][0].as_ref().unwrap();
        assert_eq!((event.story_id, event.template_index), (-1003, 0));
        assert!(page.stories[1][0].is_none());
        assert!(game.pending.newspaper_events.is_empty());
        assert_eq!(game.rng, before, "other template {other}");
    }
}

#[test]
fn a_repeat_counts_as_a_miss_even_outside_its_decade() {
    let mut game = one_reader(vec![20]);
    game.news.last_used_turn_by_nation_and_template[READER][0] = 1;
    let mut expected = game.rng;
    for _ in 0..4 {
        expected.next_crt_rand();
        expected.next_crt_rand();
    }

    construct_newspaper_pages(
        &game.turn,
        &mut game.rng,
        &game.nations,
        &mut game.news,
        &mut game.pending,
        &game.battle_reports,
        &game.data,
    );

    assert!(game.news.pages[READER].is_none());
    assert_eq!(game.rng, expected);
}

#[test]
fn duplicate_features_keep_separate_history_and_retail_tie_order() {
    let mut game = one_reader(vec![1, 1, 1]);
    game.turn.economic_turn = 2;
    game.news.last_used_turn_by_nation_and_template[READER][..3].copy_from_slice(&[1, 1, 0]);
    // Retail swaps slot 2 with 0, leaving the tied slots in reverse order.
    // The first three draws of template ranks with this seed are 2, 1, 0.
    game.rng.seed_crt(1);

    construct_newspaper_pages(
        &game.turn,
        &mut game.rng,
        &game.nations,
        &mut game.news,
        &mut game.pending,
        &game.battle_reports,
        &game.data,
    );

    let page = game.news.pages[READER].as_ref().unwrap();
    let slots = page
        .stories
        .each_ref()
        .map(|column| column[0].as_ref().unwrap().template_index);
    assert_eq!(slots, [0, 1, 2]);
    assert_eq!(
        &game.news.last_used_turn_by_nation_and_template[READER][..3],
        &[2, 2, 2]
    );
}

#[test]
fn events_fill_the_grid_by_priority_then_queue_order_before_any_filler_draws() {
    let mut game = one_reader(vec![
        -100, -102, -1001, -1002, -1003, -1004, -1005, -1006, -1007, -1008, 1,
    ]);
    add_treaty_event(
        InterNationNewsKind::WarDeclaredBySubject,
        READER.nation(),
        NationId::new(1),
        &mut game.pending,
    );
    add_treaty_event(
        InterNationNewsKind::PeaceTreatyAccepted,
        READER.nation(),
        NationId::new(2),
        &mut game.pending,
    );
    for story_code in 1..=8 {
        game.pending
            .queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
                audience: (story_code <= 2).then_some(READER),
                story_code,
            });
    }
    let before = game.rng;

    construct_newspaper_pages(
        &game.turn,
        &mut game.rng,
        &game.nations,
        &mut game.news,
        &mut game.pending,
        &game.battle_reports,
        &game.data,
    );

    let page = game.news.pages[READER].as_ref().unwrap();
    let stories: [i16; 9] =
        std::array::from_fn(|i| page.stories[i % 3][i / 3].as_ref().unwrap().story_id);
    assert_eq!(
        stories,
        [-100, -102, -1002, -1001, -1008, -1007, -1006, -1005, -1004]
    );
    assert_eq!(game.rng, before);
}

fn joined_war(counterpart: MajorNationId) -> PendingNewspaperEvent {
    inter_nation_event(
        InterNationNewsKind::NationJoinedWar,
        MajorNationId::new(0),
        counterpart.nation(),
    )
}

#[test]
fn foreign_story_naming_only_the_reader_skips_the_rest_of_its_kind() {
    let mut state = game_state();
    let reader = MajorNationId::new(1);
    let other = MajorNationId::new(2);
    state.pending.newspaper_events = vec![
        joined_war(reader),
        joined_war(other),
        inter_nation_event(
            InterNationNewsKind::NationTransferred,
            MajorNationId::new(0),
            other.nation(),
        ),
    ];
    state.turn.active_nation = reader.nation();
    state.data = GameData::from_news_story_ids(vec![-128, -129]);
    construct_newspaper_pages(
        &state.turn,
        &mut state.rng,
        &state.nations,
        &mut state.news,
        &mut state.pending,
        &state.battle_reports,
        &state.data,
    );
    let page = state.news.pages[reader].as_ref().unwrap();
    assert_eq!(page.stories[0][0].as_ref().unwrap().story_id, -129);
    assert!(page.stories[1][0].is_none());
}

fn filler_catalog() -> GameData {
    let mut ids = vec![1; NEWS_TEMPLATE_COUNT];
    ids[0] = -1003;
    GameData::from_news_story_ids(ids)
}

#[test]
fn phase_six_news_records_use_the_retail_lifo_order() {
    let first = joined_war(MajorNationId::new(1));
    let second = joined_war(MajorNationId::new(2));
    let mut pending = PendingWorkState::default();

    pending.queue_newspaper_event(first.clone());
    assert_eq!(pending.newspaper_events, vec![first.clone()]);
    pending.queue_newspaper_event(second.clone());

    assert_eq!(pending.newspaper_events, vec![second, first]);
}

#[test]
fn world_misc_event_occupies_the_first_slot_on_every_human_page() {
    let mut state = game_state();
    state
        .pending
        .queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
            audience: None,
            story_code: 3,
        });
    state.data = filler_catalog();
    construct_newspaper_pages(
        &state.turn,
        &mut state.rng,
        &state.nations,
        &mut state.news,
        &mut state.pending,
        &state.battle_reports,
        &state.data,
    );

    let page = state.news.pages[MajorNationId::new(0)]
        .as_ref()
        .expect("human nation 0 receives a newspaper");
    let story = page.stories[0][0]
        .as_ref()
        .expect("misc event is placed first");
    assert_eq!(story.template_index, 0);
    assert_eq!(story.story_id, -1003);
    assert!(!story.feature);
    assert_eq!(story.arguments[0], nation_mask_arg(1i32.wrapping_shl(999)));
}

#[test]
fn features_draw_only_present_companions_and_stop_at_the_last_power() {
    let mut game = game_state();
    let player = MajorNationId::new(0);
    let other = MajorNationId::new(4);
    for id in MajorNationId::all().filter(|&id| id != player && id != other) {
        game.nations.remove_major(id);
    }
    game.turn.economic_turn = 5;
    game.data = filler_catalog();
    construct_newspaper_pages(
        &game.turn,
        &mut game.rng,
        &game.nations,
        &mut game.news,
        &mut game.pending,
        &game.battle_reports,
        &game.data,
    );
    let page = game.news.pages[player].as_ref().unwrap();
    for story in page.stories.iter().flatten().flatten() {
        assert_eq!(story.arguments[1], nation_mask_arg(1 << other.get()));
    }
    game.nations.remove_major(other);
    let rng = game.rng;
    construct_newspaper_pages(
        &game.turn,
        &mut game.rng,
        &game.nations,
        &mut game.news,
        &mut game.pending,
        &game.battle_reports,
        &game.data,
    );
    assert_eq!(game.rng, rng);
    assert!(game.news.pages[player].is_none());
}

#[test]
fn shortage_story_preserves_the_resource_and_affected_countries() {
    let mut game = game_state();
    let player = MajorNationId::new(0);
    let mut affected_nations = NationTable::default();
    affected_nations[NationId::new(2)] = true;
    affected_nations[NationId::new(4)] = true;
    game.pending
        .queue_newspaper_event(PendingNewspaperEvent::Shortage {
            subject: player,
            affected_nations: affected_nations.clone(),
            resource: ResourceKind::Gold,
        });
    let mut ids = vec![1; NEWS_TEMPLATE_COUNT];
    ids[0] = -0x15;
    game.data = GameData::from_news_story_ids(ids);
    construct_newspaper_pages(
        &game.turn,
        &mut game.rng,
        &game.nations,
        &mut game.news,
        &mut game.pending,
        &game.battle_reports,
        &game.data,
    );
    let page = game.news.pages[player].as_ref().unwrap();
    let story = page.stories[0][0].as_ref().unwrap();
    assert_eq!(
        story.arguments[0],
        NewsArgument::ResourceList {
            resources: vec![ResourceKind::Gold]
        }
    );
    assert_eq!(
        story.arguments[1],
        NewsArgument::NationMask {
            nations: affected_nations
        }
    );
}

#[test]
fn newspaper_construction_does_not_own_the_turn_phase() {
    let mut state = game_state();
    state.turn.phase = PhaseCode::RETURN_TO_MAP;
    assert!(!can_reopen_newspaper(&state.turn, &state.news));
    state
        .pending
        .queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
            audience: None,
            story_code: 3,
        });
    state.data = filler_catalog();
    construct_newspaper_pages(
        &state.turn,
        &mut state.rng,
        &state.nations,
        &mut state.news,
        &mut state.pending,
        &state.battle_reports,
        &state.data,
    );
    assert_eq!(state.turn.phase, PhaseCode::RETURN_TO_MAP);
    assert!(can_reopen_newspaper(&state.turn, &state.news));
    assert!(state.pending.newspaper_events.is_empty());
    assert!(state.news.pages[MajorNationId::new(0)].is_some());
}

#[test]
fn newspaper_uses_battle_location_participants_and_report_variant() {
    let world = &mut game_state().start();
    world.access(
        |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
            append_land_battle_report(
                LandBattleOutcome::Fought,
                ProvinceId::new(4),
                NationId::new(1),
                NationId::new(2),
                &[],
                &[],
                false,
                &units,
                &mut battle_reports,
            )
        },
    );
    let mut ids = vec![1; NEWS_TEMPLATE_COUNT];
    ids[0] = -1003;
    ids[1] = -0x19;
    *world.resource_mut::<GameData>() = GameData::from_news_story_ids(ids);

    world.access(
        |turn: Res<TurnState>,
         nations: Res<Nations>,
         mut pending: ResMut<PendingWorkState>,
         mut news: ResMut<NewsState>,
         mut rng: ResMut<RngState>,
         battle_reports: Res<BattleReports>,
         data: Res<GameData>| {
            construct_newspaper_pages(
                &turn,
                &mut rng,
                &nations,
                &mut news,
                &mut pending,
                &battle_reports,
                &data,
            )
        },
    );

    let story = world.resource::<NewsState>().pages[MajorNationId::new(0)]
        .as_ref()
        .unwrap()
        .stories[0][0]
        .as_ref()
        .unwrap();
    assert_eq!(story.story_id, -0x19);
    assert!(story.feature);
    assert_eq!(
        story.arguments,
        [
            NewsArgument::Province {
                province: ProvinceId::new(4),
            },
            nation_mask_arg(1 << 1),
            nation_mask_arg(1 << 2),
            NewsArgument::Empty,
        ]
    );
}

#[test]
fn the_battle_draw_depends_on_space_even_when_its_template_is_missing() {
    let world = &mut one_reader(vec![-0x14]).start();
    world.access(
        |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
            append_land_battle_report(
                LandBattleOutcome::Fought,
                ProvinceId::new(4),
                NationId::new(1),
                NationId::new(2),
                &[],
                &[],
                false,
                &units,
                &mut battle_reports,
            )
        },
    );
    let mut affected_nations = NationTable::default();
    affected_nations[NationId::new(2)] = true;
    world.resource_mut::<PendingWorkState>().newspaper_events = vec![
        PendingNewspaperEvent::Shortage {
            subject: READER,
            affected_nations,
            resource: ResourceKind::Gold,
        };
        9
    ];
    let mut expected = *world.resource::<RngState>();
    world.access(
        |turn: Res<TurnState>,
         nations: Res<Nations>,
         mut pending: ResMut<PendingWorkState>,
         mut news: ResMut<NewsState>,
         mut rng: ResMut<RngState>,
         battle_reports: Res<BattleReports>,
         data: Res<GameData>| {
            construct_newspaper_pages(
                &turn,
                &mut rng,
                &nations,
                &mut news,
                &mut pending,
                &battle_reports,
                &data,
            )
        },
    );
    let page = world.resource::<NewsState>().pages[READER]
        .as_ref()
        .unwrap();
    assert!(page.stories.iter().flatten().all(Option::is_some));
    assert_eq!(*world.resource::<RngState>(), expected);

    // With no shortages in the next issue, a report is drawn before the
    // missing text row is discovered. The empty page replaces the old one.
    expected.next_crt_rand();
    world.access(
        |turn: Res<TurnState>,
         nations: Res<Nations>,
         mut pending: ResMut<PendingWorkState>,
         mut news: ResMut<NewsState>,
         mut rng: ResMut<RngState>,
         battle_reports: Res<BattleReports>,
         data: Res<GameData>| {
            construct_newspaper_pages(
                &turn,
                &mut rng,
                &nations,
                &mut news,
                &mut pending,
                &battle_reports,
                &data,
            )
        },
    );
    assert!(world.resource::<NewsState>().pages[READER].is_none());
    assert_eq!(*world.resource::<RngState>(), expected);
}

#[test]
fn usage_history_requires_a_tick_for_every_template() {
    let news = NewsState::default();
    let mut value = serde_json::to_value(&news).unwrap();
    assert_eq!(
        serde_json::from_value::<NewsState>(value.clone()).unwrap(),
        news
    );
    for length in [NEWS_TEMPLATE_COUNT - 1, NEWS_TEMPLATE_COUNT + 1] {
        value["last_used_turn_by_nation_and_template"][0] = serde_json::json!(vec![0; length]);
        assert!(serde_json::from_value::<NewsState>(value.clone()).is_err());
    }
}

#[test]
fn invalid_miscellaneous_codes_do_not_suppress_valid_events() {
    let mut game = one_reader(vec![-1003]);
    game.pending.newspaper_events = [i32::MAX, 3]
        .map(|story_code| PendingNewspaperEvent::Miscellaneous {
            audience: None,
            story_code,
        })
        .into();
    construct_newspaper_pages(
        &game.turn,
        &mut game.rng,
        &game.nations,
        &mut game.news,
        &mut game.pending,
        &game.battle_reports,
        &game.data,
    );
    let page = game.news.pages[READER].as_ref().unwrap();
    assert_eq!(page.stories[0][0].as_ref().unwrap().story_id, -1003);
    assert!(page.stories[1][0].is_none());
}
