use super::map::{
    DIPLOMACY_IDLE_CURSOR, DiplomacyNationIcon, DiplomacyNationIconKind,
    diplomacy_grant_icon_offset, diplomacy_map_cursor_resource_id, relationship_type_palette,
    trade_policy_icon_offset,
};
use super::orders::{DiplomacyNotice, spawn_diplomacy_notice};
use super::panel::DiplomacyPanelContent;
use super::*;
use crate::ui::test_support;
use crate::ui::test_support::OPTIONS;
use bevy::ui_widgets::ValueChange;
use imperialism_core::GameSnapshot;
use indexmap::IndexMap;

#[test]
fn relationship_type_fill_uses_get_color_of_retail_relation_codes() {
    assert_eq!(
        relationship_type_palette(DiplomaticRelationship::Alliance),
        0x1b
    );
    assert_eq!(
        relationship_type_palette(DiplomaticRelationship::NonAggressionPact),
        0x21
    );
    assert_eq!(
        relationship_type_palette(DiplomaticRelationship::Peace),
        0x29
    );
    assert_eq!(
        relationship_type_palette(DiplomaticRelationship::JoinedEmpire),
        0x22
    );
    assert_eq!(relationship_type_palette(DiplomaticRelationship::War), 0x17);
}

#[test]
fn treaty_radio_value_change_selects_that_pact() {
    let mut app = App::new();
    app.init_resource::<ButtonInput<KeyCode>>();
    app.init_resource::<NextState<AppState>>();
    let screen = app.world_mut().spawn(DiplomacyScreen {
        framed_nation: NationId::new(0),
        mode: DiplomacyMode::Treaty(DiplomacyPolicy::BuildConsulate),
    });
    let screen_id = screen.id();
    let mode = DiplomacyMode::Treaty(DiplomacyPolicy::NonAggressionPact);
    let radio = app
        .world_mut()
        .spawn((Visibility::Inherited, InheritedVisibility::VISIBLE))
        .id();
    bind_diplomacy_radio(&mut app.world_mut().commands(), radio, mode);
    app.world_mut().commands().trigger(ValueChange {
        source: radio,
        value: true,
        is_final: true,
    });
    app.world_mut().flush();

    let screen = app
        .world()
        .entity(screen_id)
        .get::<DiplomacyScreen>()
        .unwrap();
    assert_eq!(
        screen.mode,
        DiplomacyMode::Treaty(DiplomacyPolicy::NonAggressionPact)
    );
    assert_eq!(screen.map_action(), DiplomacyMapAction::NonAggressionPact);
}

#[test]
fn idle_cursor_when_the_pointer_is_not_over_a_nation() {
    let mut parts = fixture_parts();
    parts.map[TileId::new(0)].owner_nation = None;
    let game = parts.with_loaded_stacks();
    let mut app = App::new();
    app.init_resource::<ButtonInput<KeyCode>>();
    app.world_mut().spawn(DiplomacyScreen::open(
        &game.turn,
        &game.pending,
        &game.continuation,
    ));
    let map = app
        .world_mut()
        .spawn((
            DiplomacyMapPicture::default(),
            RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(Vec2::splat(-0.5)),
            },
        ))
        .id();
    game.install(app.world_mut());
    app.add_systems(Update, sync_diplomacy_map_cursor);
    app.update();
    assert_eq!(
        *app.world().get::<RequestedCursor>(map).unwrap(),
        RequestedCursor::TurnEvent(DIPLOMACY_IDLE_CURSOR)
    );
}

#[test]
fn invalid_target_uses_the_idle_diplomacy_cursor() {
    assert_eq!(
        diplomacy_map_cursor_resource_id(DiplomacyMapAction::Alliance, 0, false),
        DIPLOMACY_IDLE_CURSOR
    );
}

#[test]
fn inspect_and_treaty_actions_use_the_retail_cursor_ids() {
    assert_eq!(
        diplomacy_map_cursor_resource_id(DiplomacyMapAction::InspectNation, 0, true),
        0x3f3
    );
    assert_eq!(
        diplomacy_map_cursor_resource_id(DiplomacyMapAction::DeclareWar, 0, true),
        0x405
    );
    assert_eq!(
        diplomacy_map_cursor_resource_id(DiplomacyMapAction::BuildEmbassy, 0, true),
        0x41a
    );
}

#[test]
fn grant_and_subsidy_rows_offset_the_base_cursor_id() {
    assert_eq!(
        diplomacy_map_cursor_resource_id(DiplomacyMapAction::OneTimeGrant, 3, true),
        0x414
    );
    assert_eq!(
        diplomacy_map_cursor_resource_id(DiplomacyMapAction::RecurringGrant, 1, true),
        0x416
    );
    assert_eq!(
        diplomacy_map_cursor_resource_id(DiplomacyMapAction::TradeSubsidy, 2, true),
        0x40b
    );
}

#[test]
fn diplomacy_choices_use_the_same_row_for_controls_cursors_and_icons() {
    for (row, amount) in DiplomacyGrant::PLAYER_AMOUNTS.into_iter().enumerate() {
        for recurring in [false, true] {
            let mode = diplomacy_grant_mode(row * 2 + usize::from(recurring));
            let grant = DiplomacyGrant { amount, recurring };
            assert_eq!(mode, DiplomacyMode::Grant(grant));
            assert_eq!(mode.cursor_offset(), row);
            let base = if recurring { 0x110 } else { 0xd0 };
            assert_eq!(diplomacy_grant_icon_offset(grant), Some(base + row * 16));
        }
    }
    for (row, score) in TradePolicyScore::PLAYER_CHOICES.into_iter().enumerate() {
        let mode = DiplomacyMode::Trade(TradePolicyChoice::Policy(score));
        assert_eq!(mode.cursor_offset(), row);
        assert_eq!(trade_policy_icon_offset(score), Some(0x50 + row * 16));
    }
    assert_eq!(trade_policy_icon_offset(TradePolicyScore::NEUTRAL), None);
}

use crate::ui::test_support::beginning_of_game_parts;

fn fixture_parts() -> GameSnapshot {
    beginning_of_game_parts()
}

fn rebuild_nations(parts: &mut GameSnapshot, mutate: impl Fn(MajorNationId, &mut MajorNation)) {
    let majors = MajorNationTable::from_fn(|id| {
        let mut major = parts.nations.major(id).clone();
        mutate(id, &mut major);
        major
    });
    let minors = MinorNationId::all()
        .filter_map(|id| parts.nations.minor(id).cloned().map(|minor| (id, minor)))
        .collect::<IndexMap<_, _>>();
    parts.nations = Nations::new(majors, minors);
}

#[test]
fn diplomacy_icons_share_the_saved_label_anchor_but_missions_stay_at_home() {
    use DiplomacyNationIconKind::*;

    let mut parts = fixture_parts();
    let home = TileId::new(53);
    let saved = TileId::new(1400);
    rebuild_nations(&mut parts, |id, major| {
        major.common.home_tile = Some(home);
        major.common.overlay_anchor_tile = (id.get() == 0).then_some(saved);
    });
    let anchor = |slot, kind| {
        DiplomacyNationIcon {
            nation: NationId::new(slot),
            kind,
        }
        .anchor(&parts.nations)
    };
    for kind in [Order, Boycott] {
        assert_eq!(anchor(0, kind), Some(saved));
        assert_eq!(anchor(1, kind), None);
    }
    assert_eq!(anchor(0, Compatibility), Some(home));
    assert_eq!(anchor(1, Compatibility), Some(home));
}

fn alliance_offer_state() -> GameSnapshot {
    alliance_offers(1)
}

fn alliance_offers(count: usize) -> GameSnapshot {
    let mut parts = fixture_parts();
    let player = MajorNationId::from_nation(parts.turn.active_nation)
        .expect("beginning-of-game fixture names a major nation");
    let computers = MajorNationId::all()
        .filter(|id| *id != player)
        .take(count)
        .collect::<Vec<_>>();
    rebuild_nations(&mut parts, |id, major| {
        if !computers.contains(&id) {
            return;
        }
        major.auto = Some(AutoGreatPowerState::default());
        major.economy.diplomacy_policy_by_nation[player.nation()] = Some(DiplomacyPolicy::Alliance);
    });
    let mut state = parts.with_loaded_stacks();
    let TurnStop::DiplomacyOffer = state
        .run(|world| answer(imperialism_core::TurnAnswer::EndOrders, OPTIONS, world))
        .unwrap()
    else {
        panic!("alliance offer must stop for the diplomacy-offer dialog");
    };
    state
}

fn war_join_state() -> GameSnapshot {
    let mut parts = fixture_parts();
    let player = MajorNationId::from_nation(parts.turn.active_nation)
        .expect("beginning-of-game fixture names a major nation");
    let computer = MajorNationId::new(if player.get() == 0 { 1 } else { 0 });
    let minor = NationId::new(7);
    rebuild_nations(&mut parts, |id, major| {
        if id != computer {
            return;
        }
        major.auto = Some(AutoGreatPowerState::default());
        major.economy.diplomacy_policy_by_nation[minor] = Some(DiplomacyPolicy::DeclareWar);
    });
    parts.diplomacy.mission_levels[player.nation()][minor] = DiplomaticMissionLevel::Embassy;
    parts.diplomacy.mission_levels[minor][player.nation()] = DiplomaticMissionLevel::Embassy;
    parts.diplomacy.standings[player.nation()][minor] = 0xff;
    parts.diplomacy.standings[minor][player.nation()] = 0xff;
    for other in MajorNationId::all() {
        if other == player {
            continue;
        }
        parts.diplomacy.mission_levels[minor][other.nation()] = DiplomaticMissionLevel::None;
        parts.diplomacy.standings[minor][other.nation()] = 0x5a;
    }
    let mut state = parts.with_loaded_stacks();
    set_country_status(minor, CountryStatus::Independent, &mut state.nations);
    let TurnStop::DiplomacyWarJoin = state
        .run(|world| answer(imperialism_core::TurnAnswer::EndOrders, OPTIONS, world))
        .unwrap()
    else {
        panic!("declare-war on the favorite's minor must stop for the war-join dialog");
    };
    state
}

fn dialog_app(state: GameSnapshot) -> (App, Entity, Entity) {
    let screen = DiplomacyScreen::open(&state.turn, &state.pending, &state.continuation);
    let mut app = App::new();
    app.init_resource::<ButtonInput<KeyCode>>();
    app.add_plugins(MinimalPlugins)
        .add_plugins(bevy::state::app::StatesPlugin)
        .init_resource::<crate::ui::GamePreferences>()
        .insert_state(AppState::Diplomacy);
    state.install(app.world_mut());
    app.world_mut().spawn(screen);
    let world = app.world_mut();
    let [accept, reject] = std::array::from_fn(|_| world.spawn(InheritedVisibility::VISIBLE).id());
    let mut commands = world.commands();
    for button in [accept, reject] {
        commands.entity(button).insert(Visibility::Visible);
    }
    bind_screen_action(&mut commands, accept, answer_diplomacy_offer::<true>);
    bind_screen_action(&mut commands, reject, answer_diplomacy_offer::<false>);
    app.world_mut().spawn(DiplomacyLetter { accept, reject });
    (app, accept, reject)
}

fn activate(app: &mut App, entity: Entity) {
    app.world_mut().commands().trigger(Activate { entity });
    app.world_mut().flush();
    app.update();
}

#[test]
fn only_management_mode_allows_new_orders_while_browsing_topics() {
    use DiplomacyTopic::*;
    for (tab, incoming) in [
        (Information, Some(Information)),
        (Treaties, Some(Offers)),
        (Grants, None),
        (Trade, None),
        (Council, Some(Council)),
    ] {
        assert_eq!(tab.destination(false), Some(tab));
        assert_eq!(tab.destination(true), incoming);
    }
}

#[test]
fn inspecting_another_nation_resets_the_overlay_but_preserves_the_letter() {
    let player = NationId::new(1);
    let other = NationId::new(6);
    let trade = DiplomacyMode::Information {
        overlay: DiplomacyInformationOverlay::Trade,
    };
    let mut screen = DiplomacyScreen {
        framed_nation: player,
        mode: trade,
    };
    screen = screen.inspecting(player);
    assert_eq!(screen.mode, trade);
    screen = screen.inspecting(other);
    assert_eq!(screen.framed_nation, other);
    assert_eq!(
        screen.mode,
        DiplomacyMode::from_topic(DiplomacyTopic::Information)
    );
    screen = screen
        .with_topic(DiplomacyTopic::Offers, player)
        .inspecting(NationId::new(7));
    assert_eq!(screen.framed_nation, NationId::new(7));
    assert_eq!(screen.mode, DiplomacyMode::Offers);
}

fn diplomacy_app(state: GameSnapshot) -> anyhow::Result<(App, Entity)> {
    let mut app = crate::ui::test_support::retail_app(AppState::Diplomacy)?;
    crate::ui::insert_game_session_world(app.world_mut(), state);
    app.add_plugins(DiplomacyPlugin);
    let window = app
        .world_mut()
        .spawn((Window::default(), PrimaryWindow))
        .id();
    app.update();
    Ok((app, window))
}

#[test]
#[ignore = "requires an installed retail game directory"]
fn a_game_without_cached_anchors_still_labels_every_country() -> anyhow::Result<()> {
    use crate::ui::diplomacy_map::DiplomacyNationLabel;

    let game = crate::ui::test_support::beginning_of_game();
    assert!(NationId::all().all(|nation| game.nations.overlay_anchor_tile(nation).is_none()));
    let mut labelled = game.clone();
    labelled.access(
        |map: Res<MapMgr>, provinces: Provinces, mut nations: ResMut<Nations>| {
            remember_overlay_anchors(&map, &provinces, &mut nations)
        },
    );
    let expected = NationId::all()
        .filter(|&nation| labelled.nations.overlay_anchor_tile(nation).is_some())
        .count();
    assert_ne!(expected, 0);

    let (mut app, _) = diplomacy_app(game)?;
    let world = app.world_mut();
    let labels = world.query::<&DiplomacyNationLabel>().iter(world).count();
    assert_eq!(labels, expected);
    Ok(())
}

fn controls(app: &mut App) -> generated::Diplo2008 {
    crate::ui::test_support::scene(app.world_mut())
}

fn notice(app: &mut App) -> generated::Linger2020 {
    crate::ui::test_support::scene(app.world_mut())
}

fn press_key(app: &mut App, window: Entity, key_code: KeyCode) {
    use bevy::input::keyboard::Key;
    let key = KeyboardInput {
        key_code,
        logical_key: match key_code {
            KeyCode::Escape => Key::Escape,
            KeyCode::Space => Key::Space,
            _ => Key::Enter,
        },
        state: ButtonState::Pressed,
        text: None,
        repeat: false,
        window,
    };
    app.world_mut()
        .trigger(FocusedInput::new(window, key, window));
    app.update();
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn only_the_first_foreground_choice_can_confirm_an_alliance() -> anyhow::Result<()> {
    use crate::ui::window::ModalWindow;

    let mut parts = fixture_parts();
    let player = parts.turn.active_nation;
    let source = MajorNationId::from_nation(player).unwrap();
    let mut others = MajorNationId::all()
        .map(MajorNationId::nation)
        .filter(|&nation| nation != player);
    let target = others.next().unwrap();
    let enemy = others.next().unwrap();
    parts.diplomacy.mission_levels[player][target] = DiplomaticMissionLevel::Embassy;
    parts.diplomacy.relationships[target][enemy] = DiplomaticRelationship::War;
    parts.diplomacy.relationships[enemy][target] = DiplomaticRelationship::War;
    let mut game = parts.with_loaded_stacks();
    let policy = DiplomacyPolicy::Alliance;
    assert_eq!(
        game.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>| toggle_player_diplomacy_policy(
                source,
                target,
                policy,
                false,
                &turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &mut pending
            )
        ),
        Err(PlayerDiplomacyRefusal::NeedsEntanglementConfirmation)
    );
    let (mut app, _) = diplomacy_app(game)?;
    let order = |app: &App| {
        GameSnapshot::capture(app.world())
            .nations
            .major(source)
            .economy
            .diplomacy_policy_by_nation[target]
    };
    let treaties = controls(&mut app).trtt;
    activate(&mut app, treaties);
    let alliance = controls(&mut app).scr1;
    app.world_mut().trigger(ValueChange {
        source: alliance,
        value: true,
        is_final: true,
    });
    for accept in [false, true] {
        for _ in 0..2 {
            click_nation(app.world_mut(), target)?;
        }
        app.world_mut().flush();
        app.update();
        let root = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>()
            .single(app.world())?;
        let generated::Linger2020 {
            okay, cncl: cancel, ..
        } = notice(&mut app);

        let cover = app.world_mut().spawn(ModalWindow).id();
        app.world_mut().trigger(Activate { entity: okay });
        app.world_mut().flush();
        assert!(app.world().get_entity(root).is_ok());
        assert_eq!(order(&app), None);
        app.world_mut().despawn(cover);

        // A second confirmation would toggle the just-posted alliance off.
        for entity in [if accept { okay } else { cancel }, okay] {
            app.world_mut().trigger(Activate { entity });
        }
        app.world_mut().flush();
        assert!(app.world().get_entity(root).is_err());
        assert_eq!(order(&app), accept.then_some(policy));
    }
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn switching_overlays_replaces_the_map_key_and_restores_owner_names() -> anyhow::Result<()> {
    let mut parts = fixture_parts();
    let player = parts.turn.active_nation;
    for (good, count) in [
        (TradeCommodity::Clothing, 0),
        (TradeCommodity::Furniture, 5),
        (TradeCommodity::Hardware, 0),
        (TradeCommodity::Arms, 1),
    ] {
        parts.market.rows[good].maximum_offer_by_nation[player] = count;
    }
    let (mut app, _) = diplomacy_app(parts.with_loaded_stacks())?;
    let mut keys = app
        .world_mut()
        .query::<(&DiplomacyView, &DiplomacyPanelContent)>();
    let info = controls(&mut app).info;
    let owner_names = [
        info.nam0, info.nam1, info.nam2, info.nam3, info.nam4, info.nam5, info.nam6,
    ];
    for (radio, offsets) in [
        (info.ovr4, &[6, 7, 8, 9, 10, 11, 12][..]),
        (info.ovr1, &[0xe, 0xf, 0x10]),
        (info.ovr2, &[0x12, 0x13, 0x14, 0x15, 0x60]),
        (info.ovr0, &[0x1e, 5]),
    ] {
        app.world_mut().trigger(ValueChange {
            source: radio,
            value: true,
            is_final: true,
        });
        app.update();

        let world = app.world();
        let (view, panel) = keys.single(world)?;
        let assets = world.resource::<RetailAssetsResource>();
        let owner = radio == info.ovr0;
        let mut labels = Vec::new();
        let mut names = 0;
        for &(_, entity) in &view.map_key_labels {
            if world.get::<Visibility>(entity) == Some(&Visibility::Hidden) {
                continue;
            }
            if owner_names.contains(&entity) {
                names += 1;
            } else {
                labels.push(world.get::<Text>(entity).unwrap().0.clone());
            }
        }
        assert_eq!(names, if owner { 7 } else { 0 });
        let showing = panel
            .export_icons
            .map(|entity| world.get::<Visibility>(entity) != Some(&Visibility::Hidden));
        let trade = radio == info.ovr2;
        assert_eq!(showing, [trade, trade, false, false]);
        assert_eq!(
            labels,
            offsets
                .iter()
                .map(|&offset| assets.get_string(0x2733, offset))
                .collect::<Vec<_>>(),
        );
        let caption = &world.get::<Text>(panel.overlay_title).unwrap().0;
        assert_eq!(caption.is_empty(), owner);
        assert!(!caption.contains('['));
    }
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn minister_notice_blocks_topic_changes_until_dismissed() -> anyhow::Result<()> {
    let (mut app, _) = diplomacy_app(fixture_parts().with_loaded_stacks())?;
    let treaties = controls(&mut app).trtt;
    let mut screens = app.world_mut().query::<&DiplomacyScreen>();
    let initial = screens.single(app.world())?.mode;
    let modal = spawn_diplomacy_notice(
        &mut app.world_mut().commands(),
        DiplomacyNotice::Rejected(PlayerDiplomacyRejection::EmbassyRequired),
    );
    app.world_mut().flush();
    app.update();
    let body = crate::ui::test_support::linger_body(app.world_mut(), modal);
    assert!(!app.world().get::<Text>(body).unwrap().0.is_empty());
    activate(&mut app, treaties);
    assert_eq!(screens.single(app.world())?.mode, initial);
    let generated::Linger2020 {
        okay, cncl: cancel, ..
    } = notice(&mut app);
    activate(&mut app, cancel);
    assert!(app.world().get_entity(modal).is_ok());
    activate(&mut app, okay);
    activate(&mut app, treaties);
    assert_eq!(
        screens.single(app.world())?.mode.topic(),
        DiplomacyTopic::Treaties
    );
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn loaded_unilateral_order_keeps_an_empty_sheet_and_resumes_at_the_next_offer() -> anyhow::Result<()>
{
    let mut parts = fixture_parts();
    let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
    let source = MajorNationId::all()
        .find(|&nation| nation != player)
        .unwrap()
        .nation();
    parts.pending.nations[player].proposals =
        [DiplomacyPolicy::BuildEmbassy, DiplomacyPolicy::Alliance]
            .map(|policy| DiplomacyProposal { source, policy })
            .into();
    let mut state = parts.with_loaded_stacks();
    assert_eq!(
        state
            .run(|world| answer(imperialism_core::TurnAnswer::EndOrders, OPTIONS, world))
            .unwrap(),
        TurnStop::DiplomacyOffer
    );
    let (mut app, _) = diplomacy_app(state)?;
    let mut letters = app.world_mut().query::<(&DiplomacyLetter, &Text)>();
    let (letter, text) = letters.single(app.world())?;
    assert!(text.0.is_empty());
    let reject = letter.reject;
    activate(&mut app, reject);
    let (letter, text) = letters.single(app.world())?;
    assert_eq!(letter.reject, reject);
    assert!(!text.0.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn only_a_displayed_letter_can_be_answered() -> anyhow::Result<()> {
    let (mut app, _) = diplomacy_app(alliance_offers(2))?;
    let mut expected = GameSnapshot::capture(app.world());
    let mut letters = app.world_mut().query::<(&DiplomacyLetter, &Text)>();
    let (letter, text) = letters.single(app.world())?;
    let first = text.0.clone();
    let (accept, reject) = (letter.accept, letter.reject);
    for button in [accept, reject] {
        assert_eq!(
            app.world().get::<ButtonClickSound>(button).unwrap().0,
            SoundId::new(5000)
        );
    }
    assert_eq!(
        expected
            .run(|world| answer(
                imperialism_core::TurnAnswer::Diplomacy { accept: true },
                OPTIONS,
                world
            ))
            .unwrap(),
        TurnStop::DiplomacyOffer
    );
    let info = controls(&mut app).inft;
    for entity in [accept, info, reject] {
        app.world_mut().trigger(Activate { entity });
    }
    app.update();
    assert!(GameSnapshot::capture(app.world()) == expected);
    let screen = app
        .world_mut()
        .query::<&DiplomacyScreen>()
        .single(app.world())?;
    assert_eq!(screen.mode, DiplomacyMode::Offers);
    let DiplomacyPhaseResult::Offer(prompt) =
        diplomacy_phase_result(&expected.pending, &expected.continuation)
    else {
        panic!("expected second alliance offer");
    };
    assert_eq!(screen.framed_nation, prompt.source);
    let (letter, text) = letters.single(app.world())?;
    assert_eq!((letter.accept, letter.reject), (accept, reject));
    assert_ne!(text.0, first);
    expected
        .run(|world| {
            answer(
                imperialism_core::TurnAnswer::Diplomacy { accept: false },
                OPTIONS,
                world,
            )
        })
        .unwrap();
    activate(&mut app, reject);
    assert!(GameSnapshot::capture(app.world()) == expected);
    Ok(())
}

fn click_nation(world: &mut World, target: NationId) -> anyhow::Result<()> {
    let game = GameSnapshot::capture(world);
    let tile = TileId::all()
        .find(|&tile| game.map[tile].owner_nation == Some(TileOwnerTag::from_nation(target)))
        .unwrap();
    let (row, column) = game.map.geometry().row_column(tile);
    let point =
        crate::ui::diplomacy_map::diplomacy_tile_pixel(row, column).as_vec2() + Vec2::splat(1.);

    let map = world
        .query_filtered::<Entity, With<DiplomacyMapPicture>>()
        .single(world)?;
    world.init_resource::<ButtonInput<KeyCode>>();
    let normalized = point / Vec2::new(DIPLOMACY_MAP_WIDTH as f32, DIPLOMACY_MAP_HEIGHT as f32)
        - Vec2::splat(0.5);
    // Delivery can occur after the pointer has moved off the original target.
    *world.get_mut::<RelativeCursorPosition>(map).unwrap() = RelativeCursorPosition::default();
    world.trigger(crate::ui::test_support::primary_click(map, normalized));
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn alliance_warning_blocks_map_orders_until_cancelled_or_confirmed() -> anyhow::Result<()> {
    let mut parts = fixture_parts();
    let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
    let mut others = MajorNationId::all().filter(|&nation| nation != player);
    let target = others.next().unwrap().nation();
    let enemy = others.next().unwrap().nation();
    parts.diplomacy.mission_levels[player.nation()][target] = DiplomaticMissionLevel::Embassy;
    parts.diplomacy.relationships[target][enemy] = DiplomaticRelationship::War;
    parts.diplomacy.relationships[enemy][target] = DiplomaticRelationship::War;
    let (mut app, _) = diplomacy_app(parts.with_loaded_stacks())?;
    let treaties = controls(&mut app).trtt;
    activate(&mut app, treaties);
    let alliance = controls(&mut app).scr1;
    app.world_mut().trigger(ValueChange {
        source: alliance,
        value: true,
        is_final: true,
    });
    let policy = |app: &App| {
        GameSnapshot::capture(app.world())
            .nations
            .major(player)
            .economy
            .diplomacy_policy_by_nation[target]
    };
    click_nation(app.world_mut(), target)?;
    app.update();
    let mut warnings = app
        .world_mut()
        .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>();
    let warning = warnings.single(app.world())?;
    let title = notice(&mut app).titl;
    let assets = app.world().resource::<RetailAssetsResource>();
    let heading = assets.fill_brackets(
        &assets.get_string(0x2749, 3),
        &[&assets.get_string(0x2749, 0)],
    );
    let suffix = assets.get_string(0x275d, 5);
    assert_eq!(
        app.world().get::<Text>(title).unwrap().0,
        format!("{heading}\n\n{suffix}")
    );
    click_nation(app.world_mut(), target)?;
    app.update();
    assert_eq!(warnings.single(app.world())?, warning);
    let cancel = notice(&mut app).cncl;
    activate(&mut app, cancel);
    assert_eq!(warnings.iter(app.world()).count(), 0);
    assert_eq!(policy(&app), None);
    click_nation(app.world_mut(), target)?;
    app.update();
    let okay = notice(&mut app).okay;
    activate(&mut app, okay);
    assert_eq!(policy(&app), Some(DiplomacyPolicy::Alliance));
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn control_click_on_a_minor_sets_the_first_winning_subsidy() -> anyhow::Result<()> {
    let mut parts = fixture_parts();
    let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
    let target = NationId::new(7);
    parts.diplomacy.mission_levels[player.nation()][target] =
        DiplomaticMissionLevel::TradeConsulate;
    for major in MajorNationId::all() {
        parts.diplomacy.standings[target][major.nation()] = if major == player { 80 } else { 110 };
    }
    let mut state = parts.with_loaded_stacks();
    set_country_status(target, CountryStatus::Independent, &mut state.nations);
    for major in MajorNationId::all() {
        set_trade_policy(major, target, TradePolicyScore::NEUTRAL, &mut state.nations);
    }
    let (mut app, _) = diplomacy_app(state)?;
    let trade = controls(&mut app).trat;
    activate(&mut app, trade);
    let other_policy = controls(&mut app).trad.trab;
    let world = app.world_mut();
    world.init_resource::<ButtonInput<KeyCode>>();
    world
        .resource_mut::<ButtonInput<KeyCode>>()
        .press(KeyCode::ControlRight);
    let policy = |world: &World| {
        GameSnapshot::capture(world)
            .nations
            .major(player)
            .common
            .trade_policy_by_nation[target]
    };
    click_nation(world, target)?;
    world
        .resource_mut::<ButtonInput<KeyCode>>()
        .release(KeyCode::ControlRight);
    world.flush();
    assert_eq!(policy(world), TradePolicyScore::new(50));

    click_nation(world, target)?;
    world.trigger(ValueChange {
        source: other_policy,
        value: true,
        is_final: true,
    });
    world.flush();
    assert_eq!(policy(world), TradePolicyScore::new(95));
    Ok(())
}

/// Every press here arrives before the commands of the first one are applied.
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn a_country_click_issues_the_order_selected_by_the_presses_before_it() -> anyhow::Result<()> {
    let mut parts = fixture_parts();
    let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
    let target = NationId::new(7);
    parts.diplomacy.mission_levels[player.nation()][target] =
        DiplomaticMissionLevel::TradeConsulate;
    let mut state = parts.with_loaded_stacks();
    set_country_status(target, CountryStatus::Independent, &mut state.nations);
    set_trade_policy(
        player,
        target,
        TradePolicyScore::NEUTRAL,
        &mut state.nations,
    );
    let (mut app, _) = diplomacy_app(state)?;
    let scene = controls(&mut app);
    activate(&mut app, scene.trat);
    let world = app.world_mut();
    let policy = |world: &World| {
        GameSnapshot::capture(world)
            .nations
            .major(player)
            .common
            .trade_policy_by_nation[target]
    };
    let screen = |world: &mut World| *world.query::<&DiplomacyScreen>().single(world).unwrap();

    // The radio decides what the click orders, and the tab leaves it alone.
    world.trigger(ValueChange {
        source: scene.trad.trab,
        value: true,
        is_final: true,
    });
    click_nation(world, target)?;
    world.trigger(Activate { entity: scene.inft });
    world.flush();
    let chosen = policy(world);
    assert_ne!(chosen, TradePolicyScore::NEUTRAL);
    assert_eq!(screen(world).mode.topic(), DiplomacyTopic::Information);

    // The same click cannot order anything once the tab has been left.
    app.update();
    activate(&mut app, scene.trat);
    let world = app.world_mut();
    let framed = screen(world).framed_nation;
    assert_ne!(framed, target);
    world.trigger(Activate { entity: scene.inft });
    click_nation(world, target)?;
    world.flush();
    assert_eq!(policy(world), chosen);
    assert_eq!(screen(world).framed_nation, target);
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn council_tab_reveals_previous_province_votes_only_while_open() -> anyhow::Result<()> {
    let mut parts = fixture_parts();
    let province = ProvinceId::all()
        .find(|&id| {
            let p = &parts.provinces[id];
            p.owner.is_some() && p.city_tile.is_some()
        })
        .unwrap();
    parts.diplomacy.influence_sides = ProvinceTable::default();
    parts.diplomacy.influence_sides[province] = Some(MajorNationId::new(3));
    parts.diplomacy.council_vote_tiers[province] = Some(6);
    let (mut app, _) = diplomacy_app(parts.with_loaded_stacks())?;
    let layer = app
        .world_mut()
        .query::<&DiplomacyView>()
        .single(app.world())?
        .vote_layer;
    let [flag] = **app.world().get::<Children>(layer).unwrap() else {
        panic!("one province voted");
    };
    let visible = |app: &App| app.world().get::<InheritedVisibility>(flag).unwrap().get();
    assert!(!visible(&app));
    let council = controls(&mut app).cout;
    activate(&mut app, council);
    assert!(visible(&app));
    let info = controls(&mut app).inft;
    activate(&mut app, info);
    assert!(!visible(&app));
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn treaty_radio_changes_keep_the_map_and_border_changes_refresh_picking() -> anyhow::Result<()> {
    let mut parts = fixture_parts();
    let tile = TileId::new(0);
    parts.map[tile].owner_nation = None;
    let (mut app, _) = diplomacy_app(parts.with_loaded_stacks())?;
    let mut maps = app
        .world_mut()
        .query_filtered::<Entity, With<DiplomacyMapPicture>>();
    let map = maps.single(app.world())?;
    let image = app.world().get::<ImageNode>(map).unwrap().image.clone();
    let map_tick = |app: &App| {
        app.world()
            .entity(map)
            .get_ref::<DiplomacyMapPicture>()
            .unwrap()
            .last_changed()
    };
    // An unrelated simulation change should leave the country textures
    // untouched, just as selecting another treaty leaves the fills alone.
    let textured = map_tick(&app);
    test_support::touch_game(app.world_mut());
    app.update();
    assert_eq!(map_tick(&app), textured);
    let treaties = controls(&mut app).trtt;
    activate(&mut app, treaties);
    let before = map_tick(&app);
    assert_ne!(before, textured);
    let (root, &screen) = app
        .world_mut()
        .query::<(Entity, &DiplomacyScreen)>()
        .single(app.world())?;
    let (radio, &DiplomacyRadio(mode)) = app
        .world_mut()
        .query::<(Entity, &DiplomacyRadio)>()
        .iter(app.world())
        .find(|(_, mode)| mode.0.topic() == DiplomacyTopic::Treaties && mode.0 != screen.mode)
        .unwrap();
    let click = ValueChange {
        source: radio,
        value: true,
        is_final: true,
    };
    app.world_mut().trigger(click);
    app.update();
    let current = app
        .world()
        .entity(root)
        .get_ref::<DiplomacyScreen>()
        .unwrap();
    assert_eq!(current.mode, mode);
    let tick = current.last_changed();
    assert_eq!(map_tick(&app), before);
    app.world_mut().trigger(click);
    test_support::touch_game(app.world_mut());
    app.update();
    assert_eq!(
        app.world()
            .entity(root)
            .get_ref::<DiplomacyScreen>()
            .unwrap()
            .last_changed(),
        tick
    );
    assert_eq!(map_tick(&app), before);
    let mut changed = fixture_parts();
    let owner = changed.turn.active_nation;
    changed.map[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
    let top_left = Vec2::splat(-0.5);
    assert_eq!(
        nation_at_normalized(top_left, app.world().resource(), app.world().resource()),
        None
    );
    changed.with_loaded_stacks().install(app.world_mut());
    // Input can arrive while the rendered image still shows the previous borders.
    assert_eq!(
        nation_at_normalized(top_left, app.world().resource(), app.world().resource()),
        Some(owner)
    );
    assert_eq!(map_tick(&app), before);
    app.update();
    assert_ne!(map_tick(&app), before);
    assert_eq!(app.world().get::<ImageNode>(map).unwrap().image, image);
    let pixels = app
        .world()
        .resource::<Assets<Image>>()
        .get(&image)
        .unwrap()
        .data
        .as_ref()
        .unwrap();
    assert_eq!(pixels[3], 255);
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn inspecting_an_eliminated_power_hides_its_orders_and_missions() -> anyhow::Result<()> {
    let mut parts = fixture_parts();
    let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
    let eliminated = MajorNationId::all()
        .find(|&id| id != player)
        .unwrap()
        .nation();
    parts.nations = Nations::new(
        indexmap::indexmap! { player => parts.nations.major(player).clone() },
        IndexMap::new(),
    );
    parts.diplomacy.mission_levels[eliminated][player.nation()] = DiplomaticMissionLevel::Embassy;
    let (mut app, _) = diplomacy_app(parts.with_loaded_stacks())?;
    let root = app
        .world_mut()
        .query_filtered::<Entity, With<DiplomacyScreen>>()
        .single(app.world())?;
    for overlay in [
        DiplomacyInformationOverlay::RelationshipType,
        DiplomacyInformationOverlay::RelationshipNotch,
        DiplomacyInformationOverlay::Trade,
    ] {
        let mut screen = app.world_mut().get_mut::<DiplomacyScreen>(root).unwrap();
        screen.framed_nation = eliminated;
        screen.mode = DiplomacyMode::Information { overlay };
        app.update();
        let mut icons = app
            .world_mut()
            .query::<(&DiplomacyNationIcon, &Visibility)>();
        assert_eq!(icons.iter(app.world()).count(), 3);
        for (icon, visibility) in icons.iter(app.world()) {
            assert_eq!(icon.nation, player.nation());
            assert_eq!(*visibility, Visibility::Hidden);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn browse_information_and_council_then_return_to_the_same_offer() -> anyhow::Result<()> {
    let (mut app, window) = diplomacy_app(alliance_offer_state())?;
    let root = app
        .world_mut()
        .query_filtered::<Entity, With<DiplomacyScreen>>()
        .single(app.world())?;
    let screen = |app: &App| *app.world().get::<DiplomacyScreen>(root).unwrap();
    let mut expected = GameSnapshot::capture(app.world());
    let DiplomacyPhaseResult::Offer(prompt) =
        diplomacy_phase_result(&expected.pending, &expected.continuation)
    else {
        panic!("expected alliance letter")
    };
    assert_eq!(screen(&app).framed_nation, prompt.source);
    let view = app.world().get::<DiplomacyView>(root).unwrap();
    let picture = view.panels[DiplomacyTopic::Offers].bracket.clone();
    let bracket = controls(&mut app).rtab;
    let (letter, message) = app
        .world_mut()
        .query::<(&DiplomacyLetter, &Text)>()
        .single(app.world())?;
    let accept = letter.accept;
    assert!(!message.0.is_empty() && !message.0.contains('['));
    assert_eq!(
        app.world().get::<ImageNode>(bracket).unwrap().image,
        picture
    );
    let info = controls(&mut app).inft;
    let council = controls(&mut app).cout;
    let letter = controls(&mut app).trtt;
    activate(&mut app, letter);
    assert_eq!(screen(&app).framed_nation, prompt.source);
    press_key(&mut app, window, KeyCode::Space);
    activate(&mut app, info);
    assert_eq!(screen(&app).topic(), DiplomacyTopic::Information);
    assert_eq!(screen(&app).framed_nation, prompt.nation.nation());
    let scene = controls(&mut app);
    for control in [scene.grat, scene.trat] {
        assert!(app.world().get::<InteractionDisabled>(control).is_some());
        activate(&mut app, control);
        assert_eq!(screen(&app).topic(), DiplomacyTopic::Information);
    }
    activate(&mut app, accept);
    press_key(&mut app, window, KeyCode::Enter);
    activate(&mut app, council);
    assert_eq!(screen(&app).topic(), DiplomacyTopic::Council);
    press_key(&mut app, window, KeyCode::Escape);
    activate(&mut app, letter);
    assert_eq!(screen(&app).topic(), DiplomacyTopic::Offers);
    assert_eq!(screen(&app).framed_nation, prompt.nation.nation());
    assert!(GameSnapshot::capture(app.world()) == expected);
    expected
        .run(|world| {
            answer(
                imperialism_core::TurnAnswer::Diplomacy { accept: true },
                OPTIONS,
                world,
            )
        })
        .unwrap();
    press_key(&mut app, window, KeyCode::NumpadEnter);
    assert!(GameSnapshot::capture(app.world()) == expected);
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn escape_rejects_an_incoming_war_join() -> anyhow::Result<()> {
    let (mut app, window) = diplomacy_app(war_join_state())?;
    let mut expected = GameSnapshot::capture(app.world());
    expected
        .run(|world| {
            answer(
                imperialism_core::TurnAnswer::Diplomacy { accept: false },
                OPTIONS,
                world,
            )
        })
        .unwrap();
    press_key(&mut app, window, KeyCode::Escape);
    assert!(GameSnapshot::capture(app.world()) == expected);
    Ok(())
}

#[test]
fn accepting_a_diplomacy_offer_calls_the_core_offer_answer() {
    let state = alliance_offer_state();
    let DiplomacyPhaseResult::Offer(prompt) =
        diplomacy_phase_result(&state.pending, &state.continuation)
    else {
        panic!("alliance fixture poses an offer")
    };
    let (mut app, accept, _) = dialog_app(state);
    activate(&mut app, accept);
    let game = GameSnapshot::capture(app.world());
    assert_eq!(
        diplomacy_phase_result(&game.pending, &game.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        game.diplomacy.relationships[prompt.nation.nation()][prompt.source],
        DiplomaticRelationship::Alliance
    );
}

#[test]
fn rejecting_a_war_join_calls_the_core_war_join_answer() {
    let state = war_join_state();
    assert!(matches!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::WarJoin(_)
    ));
    let (mut app, _, reject) = dialog_app(state);
    activate(&mut app, reject);
    let game = GameSnapshot::capture(app.world());
    assert_eq!(
        diplomacy_phase_result(&game.pending, &game.continuation),
        DiplomacyPhaseResult::Resolved
    );
}
