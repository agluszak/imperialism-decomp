use super::super::retail::RetailTag;
use super::projection::trench_sprite_cell;
use super::*;
use crate::ui::test_support::beginning_of_game_parts;
use crate::ui::window::ModalWindow;
use bevy::ecs::system::RunSystemOnce;
use bevy::state::app::StatesPlugin;
use std::time::Duration;

fn idle_unit(unit: &MilitaryUnitState) -> MilitaryUnitState {
    let stationed = unit.stationed_province();
    MilitaryUnitState::new(
        unit.nation(),
        unit.unit_type(),
        stationed,
        MilitaryOrder::at(MilitaryOrderCode::Idle, stationed),
        unit.owner_nation(),
        unit.roster_id(),
        unit.registered(),
        unit.name().to_string(),
        unit.strength(),
        unit.era(),
        unit.experience(),
        unit.battle_flags(),
    )
}

fn redeploy_unit(
    nation: NationId,
    kind: MilitaryUnitKind,
    from: ProvinceId,
    to: ProvinceId,
    strength: i16,
) -> MilitaryUnitState {
    MilitaryUnitState::new(
        nation,
        kind,
        Some(from),
        MilitaryOrder {
            target: Some(to),
            ..MilitaryOrder::at(MilitaryOrderCode::Redeploy, Some(to))
        },
        nation,
        0,
        true,
        String::new(),
        strength,
        MilitaryEra::First,
        0,
        0,
    )
}

fn garrison_unit(
    nation: NationId,
    kind: MilitaryUnitKind,
    province: ProvinceId,
    strength: i16,
) -> MilitaryUnitState {
    MilitaryUnitState::new(
        nation,
        kind,
        Some(province),
        // Sleeping infantry provides layered cover on an unfortified field.
        MilitaryOrder::at(MilitaryOrderCode::Sleep, Some(province)),
        nation,
        0,
        true,
        String::new(),
        strength,
        MilitaryEra::First,
        0,
        0,
    )
}

fn adjacent_major_frontiers(map: &MapMgr) -> Vec<(ProvinceId, ProvinceId, NationId, NationId)> {
    let mut pairs = Vec::new();
    for province in ProvinceId::all() {
        let Some(owner) = map.provinces[province].owner() else {
            continue;
        };
        if MajorNationId::from_nation(owner).is_none() {
            continue;
        }
        for &neighbor in map.provinces[province].adjacency() {
            if neighbor.get() <= province.get() {
                continue;
            }
            let Some(other) = map.provinces[neighbor].owner() else {
                continue;
            };
            if other == owner || MajorNationId::from_nation(other).is_none() {
                continue;
            }
            pairs.push((province, neighbor, owner, other));
        }
    }
    pairs
}

fn two_land_battles_state() -> GameState {
    battle_fixture(Vec::new(), None)
}

fn battle_fixture(
    reports: Vec<BattleReport>,
    reinforcement: Option<MilitaryUnitKind>,
) -> GameState {
    let mut parts = beginning_of_game_parts();
    parts.battle_reports = reports;
    let frontiers = adjacent_major_frontiers(&parts.map);
    let first = frontiers
        .first()
        .copied()
        .expect("beginning-of-game map has a major-power border");
    let second = frontiers
        .iter()
        .copied()
        .find(|&(from, to, ..)| {
            from != first.0 && from != first.1 && to != first.0 && to != first.1
        })
        .expect("beginning-of-game map has two distinct major-power borders");

    parts.military_units = parts
        .military_units
        .iter()
        .map(|(id, unit)| (*id, idle_unit(unit)))
        .collect();
    parts.diplomacy.relationships[first.2][first.3] = DiplomaticRelationship::War;
    parts.diplomacy.relationships[first.3][first.2] = DiplomaticRelationship::War;
    parts.diplomacy.relationships[second.2][second.3] = DiplomaticRelationship::War;
    parts.diplomacy.relationships[second.3][second.2] = DiplomaticRelationship::War;
    parts.diplomacy.relationship_turns[first.2][first.3] = None;
    parts.diplomacy.relationship_turns[first.3][first.2] = None;
    parts.diplomacy.relationship_turns[second.2][second.3] = None;
    parts.diplomacy.relationship_turns[second.3][second.2] = None;

    let mut next = parts.unit_ids.current();
    let mut add = |unit| {
        next += 1;
        parts
            .military_units
            .insert(MilitaryUnitId::from_serialized(next), unit);
    };
    for (from, to, attacker, defender) in [first, second] {
        add(redeploy_unit(
            attacker,
            MilitaryUnitKind::Regulars,
            from,
            to,
            500,
        ));
        add(garrison_unit(defender, MilitaryUnitKind::Militia, to, 100));
    }
    if let Some(kind) = reinforcement {
        add(redeploy_unit(first.2, kind, first.0, first.1, 500));
    }
    parts.unit_ids = UnitIdAllocator::from_retail(next);

    parts.turn = TurnState::new(
        parts.turn.scenario_map,
        parts.turn.economic_turn,
        parts.turn.diplomacy_year_term_raw,
        parts.turn.selected_asset_set,
        PhaseCode::COMBAT_MOVES,
        parts.turn.turn_flow_status_flags,
        parts.turn.phase_state_by_decade,
        parts.turn.difficulty,
        parts.turn.active_nation,
    );

    let mut state = GameState::from_parts(parts);
    assert_eq!(state.advance_turn(), TurnStop::LandBattle);
    assert!(state.pending_land_battle().is_some());
    state
}

fn test_app(state: GameState) -> App {
    let mut app = App::new();
    let mut preferences = super::super::preferences::GamePreferences::default();
    preferences.set_tactical_battles_enabled(true);
    app.add_plugins(MinimalPlugins)
        .add_plugins(StatesPlugin)
        .insert_resource(preferences)
        .insert_resource(GameSession::new(state))
        .init_resource::<MusicDirector>()
        .init_resource::<ButtonInput<KeyCode>>()
        .insert_state(AppState::LandBattle)
        .add_systems(
            OnEnter(AppState::LandBattle),
            (spawn_test_land_battle, bind_test_land_battle).chain(),
        )
        .add_systems(
            Update,
            (
                synchronize_interactive_army_battle,
                bind_test_visuals,
                position_land_battle,
                scroll_land_battle.run_if(battle_accepts_input()),
                track_land_battle_hover.run_if(no_modal),
                project_land_battle,
                animate_land_battle_selection,
                |mut portraits: BattlePortraits, session: Res<GameSession>| {
                    portraits.project(&session, |_| default());
                },
                finish_land_battle_animations.run_if(no_modal),
                advance_tactical_glides,
                hide_gliding_units,
                land_battle_keyboard.run_if(battle_accepts_input()),
            )
                .chain()
                .run_if(in_state(AppState::LandBattle).and_then(resource_exists::<GameSession>)),
        );
    crate::ui::test_support::enable_visibility(&mut app);
    app
}

fn bind_test_visuals(
    mut commands: Commands,
    fields: Query<Entity, (With<LandBattlefield>, Without<LandBattleVisuals>)>,
) {
    for entity in &fields {
        commands.entity(entity).insert(LandBattleVisuals {
            selection_color: Color::WHITE,
            inset_color: Color::BLACK,
            ..default()
        });
    }
}

#[test]
fn help_and_unfinished_actions_ignore_prior_sea_reports() {
    for participant in [None, Some(BattleReportSideSlot::Left)] {
        let report = BattleReport {
            kind: BattleReportKind::SeaBattle(OceanZoneId::new(0)),
            participant,
            displayed_side: BattleReportSideSlot::Left,
            sides: BattleReportSideTable::from_array([0, 1].map(|index| BattleReportSide {
                nation: NationId::new(index),
                children: vec![],
                task_force_order: None,
                caption: None,
            })),
        };
        let mut app = test_app(battle_fixture(vec![report], None));
        app.update();
        let original = app.world().resource_ref::<MusicDirector>().last_changed();
        for key in [KeyCode::KeyH, KeyCode::KeyD] {
            app.world_mut()
                .resource_mut::<ButtonInput<KeyCode>>()
                .press(key);
            app.update();
            app.world_mut()
                .resource_mut::<ButtonInput<KeyCode>>()
                .reset_all();
            assert_eq!(
                app.world().resource_ref::<MusicDirector>().last_changed(),
                original
            );
            assert_eq!(
                app.world()
                    .resource::<GameSession>()
                    .game
                    .battle_reports()
                    .len(),
                1
            );
        }
    }
}

#[test]
fn idle_hover_and_pan_keep_the_battle_entities() {
    let mut app = test_app(deployed_battle());
    app.update();
    let hover = app
        .world_mut()
        .query_filtered::<Entity, With<BattleHover>>()
        .single(app.world())
        .unwrap();
    let (field, surface, scenery, pieces) = app
        .world_mut()
        .query::<(Entity, &LandBattlefield)>()
        .single(app.world())
        .map(|(field, view)| (field, view.surface, view.scenery, view.pieces))
        .unwrap();
    let scenery_children: Vec<_> = app
        .world()
        .get::<Children>(scenery)
        .unwrap()
        .iter()
        .collect();
    let piece_children: Vec<_> = app
        .world()
        .get::<Children>(pieces)
        .unwrap()
        .iter()
        .collect();
    assert!(!scenery_children.is_empty() && !piece_children.is_empty());
    assert!(
        piece_children
            .iter()
            .any(|id| app.world().get::<LandBattleUnit>(*id).is_some())
    );
    // Only the active unit receives a blinking outline, even if several can fire.
    assert_eq!(
        app.world_mut()
            .query_filtered::<&Children, With<projection::LandBattleSelection>>()
            .single(app.world())
            .unwrap()
            .len(),
        8
    );
    let bar = app
        .world_mut()
        .query::<&LandBattleView>()
        .single(app.world())
        .unwrap()
        .current_portrait
        .experience;
    assert!(app.world().get::<ImageNode>(bar).unwrap().rect.is_some());
    let bar_changed = app
        .world()
        .entity(bar)
        .get_ref::<Node>()
        .unwrap()
        .last_changed();
    app.update();
    assert_eq!(
        app.world().get::<Visibility>(hover),
        Some(&Visibility::Hidden)
    );
    app.world_mut()
        .entity_mut(field)
        .insert(RelativeCursorPosition {
            cursor_over: true,
            normalized: Some(Vec2::ZERO),
        });
    app.update();
    assert_eq!(
        app.world().get::<Visibility>(hover),
        Some(&Visibility::Inherited)
    );
    let hover_tick = |app: &App| {
        app.world()
            .entity(hover)
            .get_ref::<BattleHover>()
            .unwrap()
            .last_changed()
    };
    let tick = hover_tick(&app);
    app.world_mut()
        .get_mut::<LandBattlefield>(field)
        .unwrap()
        .set_changed();
    app.update();
    assert_eq!(hover_tick(&app), tick);
    let before = node_left_top(app.world().get::<Node>(hover).unwrap());
    let origin = app
        .world()
        .get::<LandBattlefield>(field)
        .unwrap()
        .view_origin_x;
    app.world_mut()
        .get_mut::<LandBattlefield>(field)
        .unwrap()
        .view_origin_x = origin + 50;
    app.update();
    // Refreshing game data without a selection change must not undo the pan.
    app.world_mut().resource_mut::<GameSession>().set_changed();
    app.update();
    let after = node_left_top(app.world().get::<Node>(hover).unwrap());
    assert_eq!(after.0, before.0 + 50);
    assert_ne!(hover_tick(&app), tick);
    assert_eq!(
        app.world().get::<Node>(surface).unwrap().left,
        px(-origin - 50)
    );
    assert_eq!(
        app.world()
            .entity(bar)
            .get_ref::<Node>()
            .unwrap()
            .last_changed(),
        bar_changed
    );
    for (root, children) in [(scenery, scenery_children), (pieces, piece_children)] {
        assert_eq!(
            app.world()
                .get::<Children>(root)
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            children
        );
    }
}

fn resume_battle(mut session: ResMut<GameSession>, mut navigation: TurnNavigation) {
    let stop = session.game.advance_turn();
    navigation.apply(&mut session.game, stop);
}

#[test]
fn resuming_an_offer_routes_only_watched_battles_to_tactics() {
    let game = two_land_battles_state();
    let mut resolved = game.clone();
    assert_eq!(resolved.auto_resolve_land_battle(), TurnStop::LandBattle);
    assert_eq!(
        resolved.auto_resolve_land_battle(),
        TurnStop::PostCombatReports
    );

    for (enabled, destination, expected) in [
        (false, AppState::BattleReport, &resolved),
        (true, AppState::LandBattle, &game),
    ] {
        let mut app = App::new();
        let mut preferences = crate::ui::GamePreferences::default();
        preferences.set_tactical_battles_enabled(enabled);
        app.add_plugins((MinimalPlugins, StatesPlugin))
            .insert_state(AppState::OfferSheet)
            .insert_resource(preferences)
            .insert_resource(GameSession::new(game.clone()));
        app.world_mut().run_system_once(resume_battle).unwrap();
        app.update();

        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &destination
        );
        assert_eq!(&app.world().resource::<GameSession>().game, expected);
    }
}

#[test]
fn watched_continuation_keeps_the_current_battlefield_and_units() {
    let mut app = test_app(two_land_battles_state());
    app.update();
    let field = app
        .world_mut()
        .query_filtered::<Entity, With<LandBattlefield>>()
        .single(app.world())
        .unwrap();
    let game = app.world().resource::<GameSession>().game.clone();

    app.world_mut().run_system_once(resume_battle).unwrap();
    app.update();

    assert!(app.world().get::<LandBattlefield>(field).is_some());
    assert_eq!(app.world().resource::<GameSession>().game, game);
}

#[test]
fn animation_defers_only_the_report_after_an_unwatched_followup() {
    let mut app = test_app(two_land_battles_state());
    app.update();
    app.world_mut()
        .resource_mut::<crate::ui::GamePreferences>()
        .set_tactical_battles_enabled(false);
    let field = app
        .world_mut()
        .run_system_once(
            |mut session: ResMut<GameSession>,
             mut navigation: TurnNavigation,
             mut music: ResMut<MusicDirector>,
             field: Single<(Entity, &mut BattleTimeline)>| {
                let (entity, mut field) = field.into_inner();
                let stop = session.game.auto_resolve_land_battle();
                assert_eq!(stop, TurnStop::LandBattle);
                queue_land_battle_progress(
                    &mut field,
                    ArmyBattleProgress {
                        completion: Some(TacticalResult { stop, winner: None }),
                        events: vec![ArmyBattleEvent::Rally],
                    },
                    &mut navigation,
                    &mut session.game,
                    &mut music,
                );
                entity
            },
        )
        .unwrap();
    app.update();
    let world = app.world();
    assert_eq!(
        world.resource::<GameSession>().game.battle_reports().len(),
        2
    );
    assert_eq!(
        world.resource::<State<AppState>>().get(),
        &AppState::LandBattle
    );
    let mut field = app.world_mut().get_mut::<BattleTimeline>(field).unwrap();
    let queue = field.active.as_mut().expect("playing the committed result");
    assert_eq!(queue.destination, Some(AppState::BattleReport));
    assert_eq!(queue.events.next(), Some(ArmyBattleEvent::Rally));
    app.update();
    app.update();
    assert_eq!(
        app.world().resource::<State<AppState>>().get(),
        &AppState::BattleReport
    );
}

fn spawn_test_land_battle(mut commands: Commands) {
    let root = commands
        .spawn((
            LandBattleRoot,
            Node::default(),
            DespawnOnExit(AppState::LandBattle),
        ))
        .id();
    commands.spawn((RetailTag(fourcc!("curs")), Node::default(), ChildOf(root)));
    commands.spawn((RetailTag(fourcc!("help")), Node::default(), ChildOf(root)));
    commands.spawn((RetailTag(fourcc!("targ")), Node::default(), ChildOf(root)));
    commands.spawn((RetailTag(fourcc!("done")), Node::default(), ChildOf(root)));
    commands.spawn((RetailTag(fourcc!("auto")), Node::default(), ChildOf(root)));
    commands.spawn((RetailTag(fourcc!("retr")), Node::default(), ChildOf(root)));
    commands.spawn((RetailTag(fourcc!("coat")), Node::default(), ChildOf(root)));
    commands.spawn((
        RetailTag(fourcc!("curr")),
        ImageNode::default(),
        ChildOf(root),
    ));
    commands.spawn((
        RetailTag(fourcc!("tpic")),
        ImageNode::default(),
        ChildOf(root),
    ));
    commands.spawn((
        RetailTag(fourcc!("DLOG")),
        Node {
            position_type: PositionType::Absolute,
            width: px(BATTLEFIELD_WIDTH_PX),
            height: px(BATTLEFIELD_HEIGHT_PX),
            ..default()
        },
        ChildOf(root),
    ));
}

fn bind_test_land_battle(
    mut commands: Commands,
    root: Option<Single<Entity, Added<LandBattleRoot>>>,
    tree: RetailTree,
) {
    let Some(root) = root else {
        return;
    };
    let view = bind_land_battle_controls(&mut commands, *root, &tree);
    commands.entity(*root).insert(view);
}

#[test]
fn land_battle_toolbar_queries_are_disjoint() {
    let mut world = World::new();
    let mut schedule = Schedule::default();
    schedule.add_systems(project_land_battle_toolbar);
    schedule
        .initialize(&mut world)
        .expect("land battle toolbar system parameters are compatible");
}

fn node_left_top(node: &Node) -> (i32, i32) {
    let Val::Px(left) = node.left else {
        panic!("unit node uses pixel left");
    };
    let Val::Px(top) = node.top else {
        panic!("unit node uses pixel top");
    };
    (left as i32, top as i32)
}

#[test]
fn hex_pixel_round_trip_uses_retail_stagger() {
    let map = land_viewport(16, 100);
    let hex = TacticalHex::from_row_column(2, 4).unwrap();
    let (x, y, width, height) = hex_cell_xywh(&map, hex);
    let center = IVec2::new(x + width / 2, y + height / 2);
    assert_eq!(hex_at_pixel(&map, center), Some(hex));
    let odd = TacticalHex::from_row_column(3, 4).unwrap();
    let (ox, oy, ow, oh) = hex_cell_xywh(&map, odd);
    assert_eq!(
        ox,
        4 * TACTICAL_TILE_WIDTH_PX + TACTICAL_TILE_WIDTH_PX / 2 - 100
    );
    assert_eq!(
        hex_at_pixel(&map, IVec2::new(ox + ow / 2, oy + oh / 2)),
        Some(odd)
    );
}

#[test]
fn center_selected_snaps_and_clamps_the_retail_view_origin() {
    let selected = TacticalHex::from_row_column(4, 14).unwrap();
    let origin = center_land_origin(0, 20, selected);
    assert_eq!(origin % TACTICAL_TILE_WIDTH_PX, 0);
    assert_eq!(origin, 400);
    assert_eq!(
        center_land_origin(origin, 20, TacticalHex::from_row_column(4, 10).unwrap()),
        origin
    );
}

#[test]
fn edge_scroll_stops_at_tactical_bounds() {
    assert_eq!(tactical_scroll_origin(50, 20, -1), 0);
    assert_eq!(tactical_scroll_origin(0, 20, -1), 0);
    assert_eq!(tactical_scroll_origin(0, 20, 1), 50);
    assert_eq!(tactical_scroll_origin(400, 20, 1), 450);
    assert_eq!(tactical_scroll_origin(450, 20, 1), 450);
}

#[test]
fn glide_temporarily_hides_the_retained_unit() {
    let mut app = test_app(two_land_battles_state());
    app.update();
    app.update();
    let (unit, hex) = app
        .world_mut()
        .resource_scope(|_, mut session: Mut<GameSession>| {
            let unit = session
                .game
                .selected_army_unit()
                .expect("core selected unit")
                .id;
            let hex = session
                .game
                .selected_army_unit_reachable_hexes()
                .next()
                .expect("attacker has a deployment hex");
            session
                .game
                .army_action_at(hex)
                .expect("deploy action succeeds");
            (unit, hex)
        });
    app.update();
    app.update();
    let sprite = app
        .world_mut()
        .query::<(Entity, &LandBattleUnit)>()
        .iter(app.world())
        .find_map(|(entity, id)| (id.id == unit).then_some(entity))
        .unwrap();
    let glide = app
        .world_mut()
        .spawn(LandBattleGlide {
            unit,
            from: hex,
            to: hex,
            frame: 0,
            next_tick: 0,
        })
        .id();
    app.update();
    assert_eq!(
        app.world().get::<Visibility>(sprite),
        Some(&Visibility::Hidden)
    );
    app.world_mut().despawn(glide);
    app.update();
    assert_eq!(
        app.world().get::<Visibility>(sprite),
        Some(&Visibility::Inherited)
    );
}

#[test]
fn multi_step_glide_keeps_the_intermediate_sprite_during_reaction_fire() {
    let game = deployed_battle();
    let mover = game.selected_army_unit().unwrap();
    let reactor = game
        .army_battle()
        .unwrap()
        .units()
        .find(|unit| unit.side != mover.side)
        .unwrap();
    let [start, middle, end] =
        [1, 2, 3].map(|column| TacticalHex::from_row_column(4, column).unwrap());
    let mut app = test_app(game);
    app.update();
    let sprite = app
        .world_mut()
        .query::<(Entity, &LandBattleUnit)>()
        .iter(app.world())
        .find_map(|(entity, unit)| (unit.id == mover.id).then_some(entity))
        .unwrap();
    let field = app
        .world_mut()
        .query_filtered::<Entity, With<LandBattlefield>>()
        .single(app.world())
        .unwrap();
    let playback = BattlePlayback {
        destination: None,
        events: vec![
            ArmyBattleEvent::Attack {
                attacker: reactor.id,
                unit_type: reactor.unit_type,
                target: middle,
                fort_target: false,
            },
            ArmyBattleEvent::Move {
                unit: mover.id,
                unit_type: mover.unit_type,
                from: middle,
                to: end,
            },
        ]
        .into_iter(),
    };
    app.world_mut()
        .get_mut::<BattleTimeline>(field)
        .unwrap()
        .active = Some(playback);
    let glide = |from, to, frame| {
        (
            LandBattleGlide {
                unit: mover.id,
                from,
                to,
                frame,
                next_tick: 0,
            },
            Node::default(),
        )
    };
    let first = app.world_mut().spawn(glide(start, middle, 3)).id();
    app.update();
    assert!(app.world().get::<LandBattleGlide>(first).is_some());
    assert_eq!(
        app.world().get::<Visibility>(sprite),
        Some(&Visibility::Hidden)
    );

    // The effect consumes the attack, leaving the next move in the queue.
    let pop = |app: &mut App| {
        app.world_mut()
            .get_mut::<BattleTimeline>(field)
            .unwrap()
            .active
            .as_mut()
            .unwrap()
            .events
            .next()
            .unwrap();
    };
    pop(&mut app);
    app.update();
    assert!(app.world().get::<LandBattleGlide>(first).is_some());
    assert_eq!(
        app.world().get::<Visibility>(sprite),
        Some(&Visibility::Hidden)
    );

    pop(&mut app);
    let second = app.world_mut().spawn(glide(middle, end, 0)).id();
    app.update();
    assert!(app.world().get_entity(first).is_err());
    assert_eq!(
        app.world().get::<Visibility>(sprite),
        Some(&Visibility::Hidden)
    );
    let mut last = app.world_mut().get_mut::<LandBattleGlide>(second).unwrap();
    last.frame = 3;
    last.next_tick = 0;
    app.update();
    assert!(app.world().get_entity(second).is_err());
    assert_eq!(
        app.world().get::<Visibility>(sprite),
        Some(&Visibility::Inherited)
    );
}

#[test]
fn trench_cells_follow_the_retail_direction_tables() {
    assert_eq!(trench_sprite_cell(1), Some(0x19));
    assert_eq!(trench_sprite_cell(1 | 4), Some(0x0a));
    assert_eq!(trench_sprite_cell(0x80 | 8), Some(4));
}

#[test]
fn hover_actions_map_to_retail_turn_event_cursor_ids() {
    let cases = [
        (HoverAction::None, None),
        (HoverAction::Wait, Some(0x402)),
        (HoverAction::Invalid, Some(0x3f0)),
        (HoverAction::Done, Some(0x3f0)),
        (HoverAction::Deploy, Some(0x3ec)),
        (HoverAction::Move, Some(0x3ed)),
        (HoverAction::Attack, Some(0x3fc)),
        (HoverAction::Dig, Some(0x3ff)),
        (HoverAction::Rally, Some(0x41d)),
        (HoverAction::Mine, Some(0x3fe)),
        (HoverAction::Melee, Some(0x3fd)),
        (HoverAction::CanAttack, Some(0x403)),
        (HoverAction::Unreachable, Some(0x400)),
        (HoverAction::Undeploy, Some(0x41c)),
    ];
    for (action, resource) in cases {
        assert_eq!(
            land_battle_cursor_resource_id(action),
            resource,
            "{action:?}"
        );
    }
}

#[test]
fn deployed_units_show_their_own_flag_and_bars_at_their_feet() {
    let mut app = test_app(deployed_battle());
    app.update();
    let mut units = app.world_mut().query::<(&LandBattleUnit, &Children)>();
    let world = app.world();
    let battle = world.resource::<GameSession>().game.army_battle().unwrap();
    let mut sides = [false; 2];
    for (parts, children) in units.iter(world) {
        let unit = battle.unit(parts.id).unwrap();
        sides[usize::from(unit.side == BattleSide::Defender)] = true;
        let owner = battle.nation(unit.side);
        let x = f32::from(owner.get().min(7)) * 9.0;
        let (flag, image) = children
            .iter()
            .find_map(|entity| {
                let node = world.get::<Node>(entity)?;
                let image = world.get::<ImageNode>(entity)?;
                (node.width == px(9) && node.height == px(6)).then_some((node, image))
            })
            .expect("9 by 6 national flag");
        assert_eq!(image.rect, Some(Rect::new(x, 0.0, x + 9.0, 6.0)));
        assert_eq!(node_left_top(flag), (3, 42));
        for bar in [parts.strength, parts.morale] {
            assert_eq!(node_left_top(world.get::<Node>(bar).unwrap()), (15, 45));
        }
    }
    assert_eq!(sides, [true, true]);
}

#[test]
fn land_battle_projects_units_onto_retail_hex_anchors() {
    let state = two_land_battles_state();
    let mut probe = state.clone();
    probe.ensure_army_battle();
    let expected: Vec<_> = probe
        .army_battle()
        .expect("interactive battle starts on enter")
        .units()
        .filter_map(|unit| {
            let hex = unit.hex?;
            let (x, y, _, _) = hex_unit_xywh(
                &land_viewport(probe.army_battle().unwrap().column_count(), 0),
                hex,
            );
            Some((x, y))
        })
        .collect();
    assert_eq!(
        probe.army_battle().unwrap().stage(),
        ArmyBattleStage::Deploying
    );

    let mut app = test_app(state);
    app.update();
    app.update();

    let mut projected: Vec<_> = app
        .world_mut()
        .query::<(&LandBattleUnit, &Node)>()
        .iter(app.world())
        .map(|(_, node)| node_left_top(node))
        .collect();
    projected.sort();
    let mut expected = expected;
    expected.sort();
    assert_eq!(projected, expected);
}

fn click_hex(app: &mut App, destination: TacticalHex) {
    let (field, origin) = app
        .world_mut()
        .query::<(Entity, &LandBattlefield)>()
        .single(app.world())
        .map(|(id, field)| (id, field.view_origin_x))
        .unwrap();
    let game = &app.world().resource::<GameSession>().game;
    let mut map = land_viewport(
        game.army_battle().expect("live battle").column_count(),
        origin,
    );
    let cell = |map: &TacticalViewport| {
        map.cell_rect(destination.row(), destination.column())
            .center()
    };
    // The defender can deploy beyond the right edge of the opening view.
    // An off-field hit must not issue an order. Pan to the hex before clicking it.
    if !(0..BATTLEFIELD_WIDTH_PX).contains(&cell(&map).x) {
        let tick = app.world().resource_ref::<GameSession>().last_changed();
        app.world_mut()
            .trigger(crate::ui::tactical_viewport::click_at_pixel(
                field,
                cell(&map),
            ));
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            tick
        );
        map.center_on(destination.row(), destination.column());
        app.world_mut()
            .get_mut::<LandBattlefield>(field)
            .unwrap()
            .view_origin_x = map.origin.x;
        app.world_mut()
            .run_system_once(position_land_battle)
            .unwrap();
    }
    let point = cell(&map);
    assert!(
        (0..BATTLEFIELD_WIDTH_PX).contains(&point.x),
        "{point:?} for {destination:?}"
    );
    assert_eq!(hex_at_pixel(&map, point), Some(destination));
    // A later cursor position may already be outside the field.
    app.world_mut()
        .trigger(crate::ui::tactical_viewport::click_at_pixel(field, point));
}

fn deployed_battle() -> GameState {
    deploy(two_land_battles_state())
}

fn deploy(mut game: GameState) -> GameState {
    game.ensure_army_battle();
    while game.army_battle().unwrap().stage() == ArmyBattleStage::Deploying {
        let target = game.selected_army_unit_reachable_hexes().next().unwrap();
        game.army_action_at(target).unwrap();
    }
    game
}

fn retail_battle_app(game: GameState) -> anyhow::Result<App> {
    let mut app = crate::ui::test_support::retail_app(AppState::LandBattle)?;
    crate::ui::insert_game_session_world(app.world_mut(), game);
    app.world_mut()
        .resource_mut::<crate::ui::GamePreferences>()
        .set_tactical_battles_enabled(true);
    app.init_resource::<ButtonInput<KeyCode>>()
        .insert_resource(bevy::time::TimeUpdateStrategy::ManualDuration(
            Duration::from_millis(100),
        ))
        .add_plugins(LandBattlePlugin);
    app.update();
    Ok(app)
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn deployment_choice_preserves_manual_placement_or_deploys_without_surrendering_control()
-> anyhow::Result<()> {
    for auto in [false, true] {
        let mut app = retail_battle_app(two_land_battles_state())?;
        let world = app.world_mut();
        let modal = world
            .query_filtered::<Entity, With<ModalWindow>>()
            .single(world)?;
        let [map, okay, cancel] = world
            .run_system_once(move |tree: RetailTree| {
                [fourcc!("pmap"), fourcc!("okay"), fourcc!("cncl")].map(|tag| tree.find(modal, tag))
            })
            .unwrap();
        let initial = world.resource::<GameSession>().game.clone();
        let pending = initial.pending_land_battle().unwrap();
        let province = &initial.map().provinces[pending.province];
        let enemy = if initial.turn().active_nation == pending.attacker_nation {
            pending.defender_nation
        } else {
            pending.attacker_nation
        };
        let opponent = initial.nations().display_name(enemy).unwrap();
        assert!(
            world
                .query::<&Text>()
                .iter(world)
                .any(|line| { line.contains(&province.name) && line.contains(opponent) })
        );
        let image = world.get::<ImageNode>(map).unwrap();
        assert_eq!(
            world
                .resource::<Assets<Image>>()
                .get(&image.image)
                .unwrap()
                .size(),
            UVec2::new(324, 180)
        );
        assert!(world.get::<Children>(map).unwrap().iter().any(|id| {
            world
                .get::<ImageNode>(id)
                .is_some_and(|node| node.rect == Some(Rect::new(72., 0., 90., 18.)))
        }));

        let done = world.query::<&LandBattleView>().single(world)?.done;
        world.trigger(Activate { entity: done });
        world.flush();
        assert_eq!(world.resource::<GameSession>().game, initial);
        // A second Auto after deployment would hand command to the AI.
        // A queued OK must also leave a prior manual choice alone.
        for entity in [if auto { okay } else { cancel }, okay] {
            world.commands().trigger(Activate { entity });
        }
        world.flush();
        app.update();
        let world = app.world_mut();
        assert!(
            world
                .query_filtered::<Entity, With<ModalWindow>>()
                .iter(world)
                .next()
                .is_none()
        );
        let view = world.query::<&LandBattleView>().single(world)?;
        let (otto, target) = (view.auto, view.target);
        assert_eq!(
            *world.get::<Visibility>(otto).unwrap() != Visibility::Hidden,
            auto
        );
        assert_eq!(world.get::<ImageNode>(otto).unwrap().color.alpha(), 1.0);
        if !auto {
            // Direct activation bypasses picking on hidden toolbar controls.
            let before = world.resource_ref::<GameSession>().last_changed();
            for entity in [target, otto] {
                world.trigger(Activate { entity });
            }
            world.flush();
            assert_eq!(world.resource_ref::<GameSession>().last_changed(), before);
        }
        let game = &world.resource::<GameSession>().game;
        if auto {
            let battle = game.army_battle().expect("player still commands the army");
            assert_eq!(battle.stage(), ArmyBattleStage::Live);
            assert_eq!(
                battle.nation(battle.active_side()),
                game.turn().active_nation
            );
            assert!(game.selected_army_unit().is_some());
        } else {
            assert_eq!(*game, initial);
            let hex = game.selected_army_unit_reachable_hexes().next().unwrap();
            click_hex(&mut app, hex);
            assert!(
                app.world()
                    .resource::<GameSession>()
                    .game
                    .army_battle()
                    .unwrap()
                    .unit_at(hex)
                    .is_some()
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn retail_result_shows_both_sides_before_the_next_battle() -> anyhow::Result<()> {
    let mut app = retail_battle_app(deployed_battle())?;
    let retreat = app
        .world_mut()
        .query::<&LandBattleView>()
        .single(app.world())?
        .retreat;
    app.world_mut().trigger(Activate { entity: retreat });
    app.update();
    let prompt = app
        .world_mut()
        .query_filtered::<Entity, With<ModalWindow>>()
        .single(app.world())?;
    let confirm = app
        .world_mut()
        .run_system_once(move |tree: RetailTree| tree.find(prompt, fourcc!("okay")))
        .unwrap();
    app.world_mut().trigger(Activate { entity: confirm });
    app.world_mut().flush();
    assert!(app.world().get_entity(prompt).is_err());
    let queue = app
        .world_mut()
        .query::<&BattleTimeline>()
        .single(app.world())?
        .active
        .as_ref()
        .expect("result playback");
    let Some(&ArmyBattleEvent::Result(summary)) = queue.events.as_slice().last() else {
        panic!("battle playback must end with the result");
    };
    // At most six frames per attack, plus a tick to dispatch each event.
    let ticks = 7 * queue.events.len();
    let mut fields = app.world_mut().query::<Ref<LandBattlefield>>();
    let view_tick = fields.single(app.world())?.last_changed();
    let mut dialogs = app
        .world_mut()
        .query_filtered::<Entity, With<ModalWindow>>();
    for _ in 0..ticks {
        app.update();
        if dialogs.single(app.world()).is_ok() {
            break;
        }
    }
    app.update();
    let modal = dialogs.single(app.world()).expect("result waits for OK");
    assert_eq!(
        fields.single(app.world())?.last_changed(),
        view_tick,
        "dispatching effects and the result must not invalidate camera or hover"
    );
    let mut texts = app.world_mut().query::<&Text>();
    let game = &app.world().resource::<GameSession>().game;
    assert!(game.pending_land_battle().is_some());
    assert!(game.army_battle().is_none());
    assert_eq!(summary.winner, summary.defender);
    let (attacker, defender) = texts
        .iter(app.world())
        .find_map(|text| text.split_once("\n\n"))
        .expect("one casualty line per side");
    assert!(attacker.contains(game.nations().display_name(summary.attacker).unwrap()));
    assert!(defender.contains(game.nations().display_name(summary.defender).unwrap()));
    let okay = app
        .world_mut()
        .run_system_once(move |tree: RetailTree| tree.find(modal, fourcc!("okay")))
        .unwrap();
    assert!(app.world().get::<InteractionDisabled>(okay).is_none());
    app.world_mut().trigger(Activate { entity: okay });
    app.update();
    app.update();
    assert!(app.world().get_entity(modal).is_err());
    let deployment = dialogs
        .single(app.world())
        .expect("deployment for next encounter");
    let preview = app
        .world_mut()
        .run_system_once(move |tree: RetailTree| tree.find(deployment, fourcc!("pmap")))
        .unwrap();
    assert!(app.world().get::<ImageNode>(preview).is_some());
    assert!(
        app.world()
            .resource::<GameSession>()
            .game
            .army_battle()
            .is_some()
    );
    Ok(())
}

#[test]
fn finishing_by_keyboard_or_pointer_cues_only_the_completed_encounter() {
    let mut before_finish = deployed_battle();
    let mut expected = before_finish.clone();
    while expected
        .apply_army_control(ArmyBattleControl::Done)
        .unwrap()
        .completion
        .is_none()
    {
        before_finish
            .apply_army_control(ArmyBattleControl::Done)
            .unwrap();
    }
    for keyboard in [true, false] {
        let mut app = test_app(before_finish.clone());
        app.update();
        let original = app.world().resource_ref::<MusicDirector>().last_changed();
        if keyboard {
            app.world_mut()
                .resource_mut::<ButtonInput<KeyCode>>()
                .press(KeyCode::KeyD);
            app.update();
        } else {
            let hex = before_finish.selected_army_unit().unwrap().hex.unwrap();
            click_hex(&mut app, hex);
        }
        assert!(
            app.world().resource::<GameSession>().game == expected,
            "keyboard={keyboard}"
        );
        assert_ne!(
            app.world().resource_ref::<MusicDirector>().last_changed(),
            original
        );
    }
}

#[test]
fn battlefield_hit_places_the_selected_unit_even_after_the_cursor_leaves() {
    let mut app = test_app(two_land_battles_state());
    app.update();
    app.update();

    let unit_id = {
        let session = app.world().resource::<GameSession>();
        let unit = session
            .game
            .selected_army_unit()
            .expect("core selected unit");
        assert_eq!(unit.hex, None);
        unit.id
    };
    let destination = app
        .world_mut()
        .resource_scope(|_, session: Mut<GameSession>| {
            session
                .game
                .selected_army_unit_reachable_hexes()
                .next()
                .expect("attacker has a deployment hex")
        });
    click_hex(&mut app, destination);
    let after = app
        .world()
        .resource::<GameSession>()
        .game
        .army_battle()
        .and_then(|battle| battle.unit(unit_id))
        .and_then(|unit| unit.hex)
        .expect("unit still on the grid");
    assert_eq!(after, destination);
}

#[test]
fn cycling_units_reparents_the_same_selection_outline() {
    let mut app = test_app(deploy(battle_fixture(
        Vec::new(),
        Some(MilitaryUnitKind::Regulars),
    )));
    app.update();
    let outline = |app: &mut App| {
        let (outline, parent) = app
            .world_mut()
            .query_filtered::<(Entity, &ChildOf), With<projection::LandBattleSelection>>()
            .single(app.world())
            .unwrap();
        let unit = app.world().get::<LandBattleUnit>(parent.parent()).unwrap();
        let selected = app
            .world()
            .resource::<GameSession>()
            .game
            .selected_army_unit()
            .unwrap();
        assert_eq!(unit.id, selected.id);
        (outline, unit.id)
    };
    let (initial, first) = outline(&mut app);
    let done = app
        .world_mut()
        .query::<&LandBattleView>()
        .single(app.world())
        .unwrap()
        .done;
    app.world_mut().trigger(Activate { entity: done });
    app.update();
    let (retained, second) = outline(&mut app);
    assert_ne!(first, second);
    assert_eq!(initial, retained);
}

#[test]
fn rejected_deployment_does_not_invalidate_the_board() {
    let mut app = test_app(two_land_battles_state());
    app.update();
    let game = &app.world().resource::<GameSession>().game;
    let battle = game.army_battle().unwrap();
    assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
    let rejected = TacticalHex::all()
        .find(|&hex| {
            hex.column() < battle.column_count()
                && !matches!(
                    battle.hover_action(hex, game.turn().active_nation),
                    HoverAction::Deploy | HoverAction::Undeploy
                )
        })
        .unwrap();
    let tick = app.world().resource_ref::<GameSession>().last_changed();
    click_hex(&mut app, rejected);
    app.update();
    assert_eq!(
        app.world().resource_ref::<GameSession>().last_changed(),
        tick
    );
}

#[test]
fn rejected_battlefield_click_preserves_pieces_and_the_blink_clock() {
    let game = deployed_battle();
    let battle = game.army_battle().unwrap();
    let rejected = TacticalHex::all()
        .find(|&hex| {
            hex.column() < battle.column_count()
                && battle.hover_action(hex, game.turn().active_nation) == HoverAction::None
        })
        .unwrap();
    let mut app = test_app(game);
    app.insert_resource(bevy::time::TimeUpdateStrategy::ManualDuration(
        Duration::from_millis(170),
    ));
    app.update();
    let pieces = app
        .world_mut()
        .query::<&LandBattlefield>()
        .single(app.world())
        .unwrap()
        .pieces;
    let ids = |app: &App| {
        let world = app.world();
        world
            .get::<Children>(pieces)
            .unwrap()
            .iter()
            .map(|entity| {
                let item = world.entity(entity);
                (
                    entity,
                    item.get_ref::<Node>().unwrap().last_changed(),
                    item.get::<Children>()
                        .map(|children| children.iter().collect::<Vec<_>>()),
                )
            })
            .collect::<Vec<_>>()
    };
    let before = ids(&app);
    assert!(before.iter().any(|(entity, ..)| {
        app.world()
            .get::<projection::BattleGuide>(*entity)
            .is_some()
    }));
    assert!(before.iter().any(|(entity, ..)| {
        app.world()
            .get::<projection::TileGraphic>(*entity)
            .is_some()
    }));
    let (outline, line) = app
        .world_mut()
        .query_filtered::<(Entity, &Children), With<projection::LandBattleSelection>>()
        .single(app.world())
        .map(|(entity, children)| (entity, children[0]))
        .unwrap();
    assert_eq!(
        app.world().get::<BackgroundColor>(line).unwrap().0,
        Color::WHITE
    );
    let before_game = app.world().resource::<GameSession>().game.clone();
    click_hex(&mut app, rejected);
    app.update();
    assert!(app.world().resource::<GameSession>().game == before_game);
    assert_eq!(ids(&app), before);
    assert!(
        app.world()
            .get::<projection::LandBattleSelection>(outline)
            .is_some()
    );
    assert_eq!(
        app.world().get::<BackgroundColor>(line).unwrap().0,
        Color::BLACK
    );
}

fn nearby_move(game: &GameState) -> TacticalHex {
    let origin = game.selected_army_unit().unwrap().hex.unwrap();
    game.selected_army_unit_reachable_hexes()
        .filter(|&hex| {
            game.army_battle()
                .unwrap()
                .hover_action(hex, game.turn().active_nation)
                == HoverAction::Move
        })
        .min_by_key(|hex| (hex.column() - origin.column()).abs() + (hex.row() - origin.row()).abs())
        .expect("nearby reachable hex")
}

#[test]
fn a_second_control_cannot_replace_movement_before_commands_flush() {
    let mut expected = deployed_battle();
    let destination = nearby_move(&expected);
    let mut app = test_app(expected.clone());
    app.update();
    let (_, progress) = expected.army_action_at(destination).unwrap();
    assert!(matches!(
        progress.events.first(),
        Some(ArmyBattleEvent::Move { .. })
    ));
    let done = app
        .world_mut()
        .query::<&LandBattleView>()
        .single(app.world())
        .unwrap()
        .done;
    click_hex(&mut app, destination);
    app.world_mut().trigger(Activate { entity: done });
    app.world_mut().flush();
    assert_eq!(app.world().resource::<GameSession>().game, expected);
    let field = app
        .world_mut()
        .query::<&BattleTimeline>()
        .single(app.world())
        .unwrap();
    assert_eq!(
        field.active.as_ref().unwrap().events.as_slice(),
        progress.events
    );
}

#[test]
fn movement_reuses_the_unit_and_projects_the_current_reachability() {
    let game = deployed_battle();
    let selected = game.selected_army_unit().unwrap();
    let destination = nearby_move(&game);
    let mut app = test_app(game);
    app.update();
    let (root, sprite) = app
        .world_mut()
        .query::<(Entity, &LandBattleUnit)>()
        .iter(app.world())
        .find_map(|(entity, unit)| (unit.id == selected.id).then_some((entity, unit.sprite)))
        .unwrap();
    let before = node_left_top(app.world().get::<Node>(root).unwrap());
    click_hex(&mut app, destination);
    app.update();
    let world = app.world();
    let game = &world.resource::<GameSession>().game;
    let battle = game.army_battle().unwrap();
    assert_eq!(battle.unit(selected.id).unwrap().hex, Some(destination));
    let unit = world.get::<LandBattleUnit>(root).unwrap();
    assert_eq!(unit.sprite, sprite);
    let (x, y, ..) = hex_unit_xywh(&land_viewport(battle.column_count(), 0), destination);
    assert_ne!((x, y), before);
    assert_eq!(node_left_top(world.get::<Node>(root).unwrap()), (x, y));
    let pieces = app
        .world_mut()
        .query::<&LandBattlefield>()
        .single(app.world())
        .unwrap()
        .pieces;
    let reachable = app
        .world()
        .resource::<GameSession>()
        .game
        .selected_army_unit_reachable_hexes();
    let projected = app
        .world()
        .get::<Children>(pieces)
        .unwrap()
        .iter()
        .filter_map(|entity| {
            app.world()
                .get::<projection::BattleGuide>(entity)
                .map(|guide| guide.hex)
        });
    assert!(projected.eq(reachable));
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn retreat_modal_blocks_background_input_until_cancelled() -> anyhow::Result<()> {
    let mut game = deployed_battle();
    let selected = game.selected_army_unit().unwrap().hex.unwrap();
    let mut app = retail_battle_app(game.clone())?;
    let [retreat, done, auto, target, help] = app
        .world_mut()
        .query::<&LandBattleView>()
        .single(app.world())
        .map(|v| [v.retreat, v.done, v.auto, v.target, v.help])?;
    for entity in [retreat, done, retreat] {
        app.world_mut().commands().trigger(Activate { entity });
    }
    app.update();
    let modal = app
        .world_mut()
        .query_filtered::<Entity, With<ModalWindow>>()
        .single(app.world())?;
    let field = app
        .world_mut()
        .query_filtered::<Entity, With<LandBattlefield>>()
        .single(app.world())?;
    let edges = app
        .world_mut()
        .query_filtered::<Entity, With<TacticalEdgeScroll>>()
        .single(app.world())?;
    // Keep the selected hex inside the field so only the modal blocks
    // this otherwise valid order. Dismissing it restores edge scrolling.
    let origin = app
        .world()
        .get::<LandBattlefield>(field)
        .unwrap()
        .view_origin_x;
    assert!(origin >= TACTICAL_TILE_WIDTH_PX);
    app.world_mut()
        .entity_mut(edges)
        .insert(RelativeCursorPosition {
            cursor_over: true,
            normalized: Some(Vec2::new(-0.499, 0.0)),
        });
    let tick = app.world().resource_ref::<GameSession>().last_changed();
    click_hex(&mut app, selected);
    for entity in [done, auto, target, help, retreat] {
        app.world_mut().trigger(Activate { entity });
    }
    for key in [KeyCode::KeyD, KeyCode::KeyS, KeyCode::Space, KeyCode::KeyH] {
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .press(key);
        app.update();
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .reset_all();
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            tick,
            "{key:?}"
        );
        assert_eq!(
            app.world()
                .get::<LandBattlefield>(field)
                .unwrap()
                .view_origin_x,
            origin
        );
    }
    assert!(app.world().resource::<GameSession>().game == game);
    let cancel = app
        .world_mut()
        .run_system_once(move |tree: RetailTree| tree.find(modal, fourcc!("cncl")))
        .unwrap();
    app.world_mut().trigger(Activate { entity: cancel });
    app.update();
    assert!(app.world().get_entity(modal).is_err());
    assert_eq!(
        app.world()
            .get::<LandBattlefield>(field)
            .unwrap()
            .view_origin_x,
        origin - TACTICAL_TILE_WIDTH_PX
    );
    game.apply_army_control(ArmyBattleControl::Done).unwrap();
    app.world_mut()
        .resource_mut::<ButtonInput<KeyCode>>()
        .press(KeyCode::KeyD);
    app.update();
    assert!(app.world().resource::<GameSession>().game == game);
    Ok(())
}
