use super::projection::trench_sprite_cell;
use super::*;
use crate::ui::test_support::{self, OPTIONS, beginning_of_game_parts};
use crate::ui::window::ModalWindow;
use bevy::ecs::system::RunSystemOnce;
use bevy::state::app::StatesPlugin;
use imperialism_model::GameSnapshot;
use imperialism_simulation::StartGame;
use std::time::Duration;

fn idle_unit(unit: &MilitaryUnitRecord) -> MilitaryUnitRecord {
    let stationed = unit.stationed_province;
    MilitaryUnitRecord {
        nation: unit.nation,
        unit_type: unit.unit_type,
        stationed_province: stationed,
        order: MilitaryOrderRecord::at(MilitaryOrderCode::Idle, stationed),
        roster_id: unit.roster_id,
        registered: unit.registered,
        name: unit.name.to_string(),
        strength: unit.strength,
        era: unit.era,
        experience: unit.experience,
        battle_flags: unit.battle_flags,
    }
}

fn redeploy_unit(
    nation: NationId,
    kind: MilitaryUnitKind,
    from: ProvinceId,
    to: ProvinceId,
    strength: i16,
) -> MilitaryUnitRecord {
    MilitaryUnitRecord {
        nation,
        unit_type: kind,
        stationed_province: Some(from),
        order: MilitaryOrderRecord {
            target: Some(to),
            ..MilitaryOrderRecord::at(MilitaryOrderCode::Redeploy, Some(to))
        },
        roster_id: 0,
        registered: true,
        name: String::new(),
        strength,
        era: MilitaryEra::First,
        experience: 0,
        battle_flags: 0,
    }
}

fn garrison_unit(
    nation: NationId,
    kind: MilitaryUnitKind,
    province: ProvinceId,
    strength: i16,
) -> MilitaryUnitRecord {
    MilitaryUnitRecord {
        nation,
        unit_type: kind,
        stationed_province: Some(province),
        // Sleeping infantry provides layered cover on an unfortified field.
        order: MilitaryOrderRecord::at(MilitaryOrderCode::Sleep, Some(province)),
        roster_id: 0,
        registered: true,
        name: String::new(),
        strength,
        era: MilitaryEra::First,
        experience: 0,
        battle_flags: 0,
    }
}

fn adjacent_major_frontiers(
    game: &GameSnapshot,
) -> Vec<(ProvinceId, ProvinceId, NationId, NationId)> {
    let mut pairs = Vec::new();
    for province in ProvinceId::all() {
        let Some(owner) = game.provinces[province].owner else {
            continue;
        };
        if MajorNationId::from_nation(owner).is_none() {
            continue;
        }
        for &neighbor in &game.map.provinces[province].adjacency {
            if neighbor.get() <= province.get() {
                continue;
            }
            let Some(other) = game.provinces[neighbor].owner else {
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

fn two_land_battles_state() -> GameSnapshot {
    battle_fixture(BattleReports::default(), None)
}

fn battle_fixture(reports: BattleReports, reinforcement: Option<MilitaryUnitKind>) -> GameSnapshot {
    let mut parts = beginning_of_game_parts();
    parts.battle_reports = reports;
    let frontiers = adjacent_major_frontiers(&parts);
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

    let state = &mut parts.with_loaded_stacks().start();
    assert_eq!(advance_turn(OPTIONS, state), TurnStop::LandBattle);
    assert!(pending_land_battle(state.resource()).is_some());
    GameSnapshot::capture(state)
}

fn test_app(state: GameSnapshot) -> App {
    let mut app = App::new();
    app.add_plugins(imperialism_simulation::SimulationPlugin);
    state.install(app.world_mut());
    let mut preferences = crate::ui::preferences::GamePreferences::default();
    preferences.set_tactical_battles_enabled(true);
    app.add_plugins(MinimalPlugins)
        .add_plugins(StatesPlugin)
        .insert_resource(preferences)
        .init_resource::<MusicDirector>()
        .init_resource::<ButtonInput<KeyCode>>()
        .insert_state(AppState::LandBattle)
        .add_systems(
            OnEnter(AppState::LandBattle),
            (
                crate::ui::test_support::spawn_plain_tactical,
                bind_test_land_battle,
            )
                .chain(),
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
                |mut portraits: BattlePortraits,
                 experience: Query<(&MilitaryUnitId, &Experience)>,
                 continuation: Res<TurnContinuation>| {
                    portraits.project_portraits(
                        continuation.is_changed(),
                        |_| default(),
                        &experience,
                        &continuation,
                    );
                },
                finish_land_battle_animations.run_if(no_modal),
                advance_tactical_glides,
                hide_gliding_units,
                land_battle_keyboard.run_if(battle_accepts_input()),
            )
                .chain()
                .run_if(in_state(AppState::LandBattle).and_then(resource_exists::<TurnState>)),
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
        let mut app = test_app(battle_fixture([report].into_iter().collect(), None));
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
            assert_eq!(GameSnapshot::capture(app.world()).battle_reports.len(), 1);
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
        .query::<&BattlePortraitPair>()
        .single(app.world())
        .unwrap()
        .current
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
    test_support::touch_game(app.world_mut());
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

fn resume_battle(world: &mut World) {
    let options = world
        .resource::<super::super::GamePreferences>()
        .turn_options();
    let stop = imperialism_simulation::advance_turn(options, world);
    world
        .run_system_cached_with(super::super::session::present_stop, stop)
        .unwrap();
}

#[test]
fn resuming_an_offer_routes_only_watched_battles_to_tactics() {
    let game = two_land_battles_state();
    let resolved = &mut game.clone().start();
    assert_eq!(
        auto_resolve_land_battle(OPTIONS, resolved),
        TurnStop::LandBattle
    );
    assert_eq!(
        auto_resolve_land_battle(OPTIONS, resolved),
        TurnStop::PostCombatReports
    );

    for (enabled, destination, expected) in [
        (
            false,
            AppState::BattleReport,
            &GameSnapshot::capture(resolved),
        ),
        (true, AppState::LandBattle, &game),
    ] {
        let mut app = App::new();
        app.add_plugins(imperialism_simulation::SimulationPlugin);
        let mut preferences = crate::ui::GamePreferences::default();
        preferences.set_tactical_battles_enabled(enabled);
        app.add_plugins((MinimalPlugins, StatesPlugin))
            .insert_state(AppState::OfferSheet)
            .insert_resource(preferences);
        game.clone().install(app.world_mut());
        app.world_mut().run_system_once(resume_battle).unwrap();
        app.update();

        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &destination
        );
        assert_eq!(&GameSnapshot::capture(app.world()), expected);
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
    let game = GameSnapshot::capture(app.world());

    app.world_mut().run_system_once(resume_battle).unwrap();
    app.update();

    assert!(app.world().get::<LandBattlefield>(field).is_some());
    assert_eq!(GameSnapshot::capture(app.world()), game);
}

#[test]
fn animation_defers_only_the_report_after_an_unwatched_followup() {
    let mut app = test_app(two_land_battles_state());
    app.update();
    app.world_mut()
        .resource_mut::<crate::ui::GamePreferences>()
        .set_tactical_battles_enabled(false);
    let options = app
        .world()
        .resource::<crate::ui::GamePreferences>()
        .turn_options();
    let stop = auto_resolve_land_battle(options, app.world_mut());
    assert_eq!(stop, TurnStop::PostCombatReports);
    let field = app
        .world_mut()
        .run_system_once(
            move |turn: Res<TurnState>,
                  mut navigation: TurnNavigation,
                  mut music: ResMut<MusicDirector>,
                  field: Single<(Entity, &mut BattleTimeline)>| {
                let (entity, mut field) = field.into_inner();
                let progress = ArmyBattleProgress {
                    completion: Some(TacticalResult {
                        stop: stop.clone(),
                        winner: None,
                    }),
                    events: vec![ArmyBattleEvent::Rally],
                };
                queue_land_battle_progress(
                    &mut field,
                    progress,
                    &mut navigation,
                    &mut music,
                    &turn,
                );
                entity
            },
        )
        .unwrap();
    app.update();
    let world = app.world();
    assert_eq!(GameSnapshot::capture(world).battle_reports.len(), 2);
    assert_eq!(
        world.resource::<State<AppState>>().get(),
        &AppState::LandBattle
    );
    let mut field = app.world_mut().get_mut::<BattleTimeline>(field).unwrap();
    let queue = field.active.as_mut().expect("playing the committed result");
    assert_eq!(queue.stop, Some(TurnStop::PostCombatReports));
    assert_eq!(queue.events.next(), Some(ArmyBattleEvent::Rally));
    app.update();
    app.update();
    assert_eq!(
        app.world().resource::<State<AppState>>().get(),
        &AppState::BattleReport
    );
}

fn bind_test_land_battle(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Tactical3800)>,
) {
    let (root, scene) = *scene;
    let portraits = bind_land_battle_controls(&mut commands, scene);
    commands.entity(root).insert(portraits);
}

fn controls(world: &mut World) -> generated::Tactical3800 {
    test_support::scene(world)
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
    let world = app.world_mut();
    let unit = selected_army_unit(world.resource())
        .expect("core selected unit")
        .id;
    let hex = selected_army_unit_reachable_hexes(world.resource(), world.resource())
        .next()
        .expect("attacker has a deployment hex");
    army_action_at(hex, OPTIONS, world).expect("deploy action succeeds");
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
    let mover = selected_army_unit(&game.continuation).unwrap();
    let reactor = army_battle(&game.continuation)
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
        stop: None,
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
    let battle = imperialism_simulation::army_battle(world.resource()).unwrap();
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
    let probe = &mut state.clone().start();
    ensure_army_battle(OPTIONS, probe);
    let expected: Vec<_> = army_battle(probe.resource())
        .expect("interactive battle starts on enter")
        .units()
        .filter_map(|unit| {
            let hex = unit.hex?;
            let (x, y, _, _) = hex_unit_xywh(
                &land_viewport(army_battle(probe.resource()).unwrap().column_count(), 0),
                hex,
            );
            Some((x, y))
        })
        .collect();
    assert_eq!(
        army_battle(probe.resource()).unwrap().stage(),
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
    let game = GameSnapshot::capture(app.world());
    let mut map = land_viewport(
        army_battle(&game.continuation)
            .expect("live battle")
            .column_count(),
        origin,
    );
    let cell = |map: &TacticalViewport| {
        map.cell_rect(destination.row(), destination.column())
            .center()
    };
    // The defender can deploy beyond the right edge of the opening view.
    // An off-field hit must not issue an order. Pan to the hex before clicking it.
    if !(0..BATTLEFIELD_WIDTH_PX).contains(&cell(&map).x) {
        let tick = test_support::game_ticks(app.world_mut());
        app.world_mut()
            .trigger(crate::ui::tactical_viewport::click_at_pixel(
                field,
                cell(&map),
            ));
        app.world_mut().flush();
        assert_eq!(test_support::game_ticks(app.world_mut()), tick);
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
    app.world_mut().flush();
}

fn deployed_battle() -> GameSnapshot {
    deploy(two_land_battles_state())
}

fn deploy(game: GameSnapshot) -> GameSnapshot {
    let world = &mut game.start();
    ensure_army_battle(OPTIONS, world);
    while army_battle(world.resource()).unwrap().stage() == ArmyBattleStage::Deploying {
        let target = selected_army_unit_reachable_hexes(world.resource(), world.resource())
            .next()
            .unwrap();
        army_action_at(target, OPTIONS, world).unwrap();
    }
    GameSnapshot::capture(world)
}

fn retail_battle_app(game: GameSnapshot) -> anyhow::Result<App> {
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
        let generated::Tactical3865 {
            pmap: map,
            okay,
            cncl: cancel,
            ..
        } = test_support::scene(world);
        let initial = GameSnapshot::capture(world);
        let pending = pending_land_battle(&initial.continuation).unwrap();
        let province = &initial.provinces[pending.province];
        let enemy = if initial.turn.active_nation == pending.attacker_nation {
            pending.defender_nation
        } else {
            pending.attacker_nation
        };
        let opponent = initial
            .nations
            .common(enemy)
            .unwrap()
            .display_name
            .0
            .as_str();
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

        let done = controls(world).done;
        world.trigger(Activate { entity: done });
        world.flush();
        assert_eq!(GameSnapshot::capture(world), initial);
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
        let generated::Tactical3800 {
            auto: otto,
            targ: target,
            ..
        } = controls(world);
        assert_eq!(
            *world.get::<Visibility>(otto).unwrap() != Visibility::Hidden,
            auto
        );
        assert_eq!(world.get::<ImageNode>(otto).unwrap().color.alpha(), 1.0);
        if !auto {
            // Direct activation bypasses picking on hidden toolbar controls.
            let before = test_support::game_ticks(world);
            for entity in [target, otto] {
                world.trigger(Activate { entity });
            }
            world.flush();
            assert_eq!(test_support::game_ticks(world), before);
        }
        let game = GameSnapshot::capture(world);
        if auto {
            let battle = army_battle(&game.continuation).expect("player still commands the army");
            assert_eq!(battle.stage(), ArmyBattleStage::Live);
            assert_eq!(battle.nation(battle.active_side()), game.turn.active_nation);
            assert!(selected_army_unit(&game.continuation).is_some());
        } else {
            assert_eq!(game, initial);
            let hex = selected_army_unit_reachable_hexes(&game.turn, &game.continuation)
                .next()
                .unwrap();
            click_hex(&mut app, hex);
            assert!(
                imperialism_simulation::army_battle(
                    &GameSnapshot::capture(app.world()).continuation
                )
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
    let retreat = controls(app.world_mut()).retr;
    app.world_mut().trigger(Activate { entity: retreat });
    app.update();
    let prompt = app
        .world_mut()
        .query_filtered::<Entity, With<ModalWindow>>()
        .single(app.world())?;
    let confirm = test_support::scene::<generated::Linger2020>(app.world_mut()).okay;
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
    let game = GameSnapshot::capture(app.world());
    assert!(pending_land_battle(&game.continuation).is_some());
    assert!(army_battle(&game.continuation).is_none());
    assert_eq!(summary.winner, summary.defender);
    let (attacker, defender) = texts
        .iter(app.world())
        .find_map(|text| text.split_once("\n\n"))
        .expect("one casualty line per side");
    assert!(
        attacker.contains(
            game.nations
                .common(summary.attacker)
                .unwrap()
                .display_name
                .0
                .as_str()
        )
    );
    assert!(
        defender.contains(
            game.nations
                .common(summary.defender)
                .unwrap()
                .display_name
                .0
                .as_str()
        )
    );
    let okay = test_support::scene::<generated::Tactical3821>(app.world_mut()).okay;
    assert!(app.world().get::<InteractionDisabled>(okay).is_none());
    app.world_mut().trigger(Activate { entity: okay });
    app.update();
    app.update();
    assert!(app.world().get_entity(modal).is_err());
    let deployment = dialogs
        .single(app.world())
        .expect("deployment for next encounter");
    let preview =
        test_support::scene_in::<generated::Tactical3865>(app.world_mut(), deployment).pmap;
    assert!(app.world().get::<ImageNode>(preview).is_some());
    assert!(
        imperialism_simulation::army_battle(&GameSnapshot::capture(app.world()).continuation)
            .is_some()
    );
    Ok(())
}

#[test]
fn finishing_by_keyboard_or_pointer_cues_only_the_completed_encounter() {
    let before_finish = deployed_battle();
    let expected = &mut before_finish.clone().start();
    let before_finish = &mut before_finish.start();
    while apply_army_control(ArmyBattleControl::Done, OPTIONS, expected)
        .unwrap()
        .completion
        .is_none()
    {
        apply_army_control(ArmyBattleControl::Done, OPTIONS, before_finish).unwrap();
    }
    for keyboard in [true, false] {
        let mut app = test_app(GameSnapshot::capture(before_finish));
        app.update();
        let original = app.world().resource_ref::<MusicDirector>().last_changed();
        if keyboard {
            app.world_mut()
                .resource_mut::<ButtonInput<KeyCode>>()
                .press(KeyCode::KeyD);
            app.update();
        } else {
            let hex = selected_army_unit(before_finish.resource())
                .unwrap()
                .hex
                .unwrap();
            click_hex(&mut app, hex);
        }
        assert!(
            GameSnapshot::capture(app.world()) == GameSnapshot::capture(expected),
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
        let session = GameSnapshot::capture(app.world());
        let unit = selected_army_unit(&session.continuation).expect("core selected unit");
        assert_eq!(unit.hex, None);
        unit.id
    };
    let destination =
        selected_army_unit_reachable_hexes(app.world().resource(), app.world().resource())
            .next()
            .expect("attacker has a deployment hex");
    click_hex(&mut app, destination);
    let after =
        imperialism_simulation::army_battle(&GameSnapshot::capture(app.world()).continuation)
            .and_then(|battle| battle.unit(unit_id))
            .and_then(|unit| unit.hex)
            .expect("unit still on the grid");
    assert_eq!(after, destination);
}

#[test]
fn cycling_units_reparents_the_same_selection_outline() {
    let mut app = test_app(deploy(battle_fixture(
        BattleReports::default(),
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
        let selected = imperialism_simulation::selected_army_unit(
            &GameSnapshot::capture(app.world()).continuation,
        )
        .unwrap();
        assert_eq!(unit.id, selected.id);
        (outline, unit.id)
    };
    let (initial, first) = outline(&mut app);
    let done = controls(app.world_mut()).done;
    app.world_mut().trigger(Activate { entity: done });
    app.update();
    let (retained, second) = outline(&mut app);
    assert_ne!(first, second);
    assert_eq!(initial, retained);
}

#[test]
fn rejected_deployment_leaves_the_battle_alone() {
    let mut app = test_app(two_land_battles_state());
    app.update();
    let game = GameSnapshot::capture(app.world());
    let battle = army_battle(&game.continuation).unwrap();
    assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
    let rejected = TacticalHex::all()
        .find(|&hex| {
            hex.column() < battle.column_count()
                && !matches!(
                    battle.hover_action(hex, game.turn.active_nation),
                    HoverAction::Deploy | HoverAction::Undeploy
                )
        })
        .unwrap();
    let before = game.clone();
    click_hex(&mut app, rejected);
    app.update();
    assert!(GameSnapshot::capture(app.world()) == before);
}

#[test]
fn rejected_battlefield_click_preserves_pieces_and_the_blink_clock() {
    let game = deployed_battle();
    let battle = army_battle(&game.continuation).unwrap();
    let rejected = TacticalHex::all()
        .find(|&hex| {
            hex.column() < battle.column_count()
                && battle.hover_action(hex, game.turn.active_nation) == HoverAction::None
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
    let before_game = GameSnapshot::capture(app.world());
    click_hex(&mut app, rejected);
    app.update();
    assert!(GameSnapshot::capture(app.world()) == before_game);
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

fn nearby_move(game: &GameSnapshot) -> TacticalHex {
    let origin = selected_army_unit(&game.continuation).unwrap().hex.unwrap();
    selected_army_unit_reachable_hexes(&game.turn, &game.continuation)
        .filter(|&hex| {
            army_battle(&game.continuation)
                .unwrap()
                .hover_action(hex, game.turn.active_nation)
                == HoverAction::Move
        })
        .min_by_key(|hex| (hex.column() - origin.column()).abs() + (hex.row() - origin.row()).abs())
        .expect("nearby reachable hex")
}

#[test]
fn a_second_control_cannot_replace_movement_before_commands_flush() {
    let expected = deployed_battle();
    let destination = nearby_move(&expected);
    let mut app = test_app(expected.clone());
    app.update();
    let expected = &mut expected.start();
    let (_, progress) = army_action_at(destination, OPTIONS, expected).unwrap();
    assert!(matches!(
        progress.events.first(),
        Some(ArmyBattleEvent::Move { .. })
    ));
    let done = controls(app.world_mut()).done;
    click_hex(&mut app, destination);
    app.world_mut().trigger(Activate { entity: done });
    app.world_mut().flush();
    assert_eq!(
        GameSnapshot::capture(app.world()),
        GameSnapshot::capture(expected)
    );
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
    let selected = selected_army_unit(&game.continuation).unwrap();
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
    let game = GameSnapshot::capture(world);
    let battle = army_battle(&game.continuation).unwrap();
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
    let reachable = imperialism_simulation::selected_army_unit_reachable_hexes(
        app.world().resource(),
        app.world().resource(),
    );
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
    let game = deployed_battle();
    let selected = selected_army_unit(&game.continuation).unwrap().hex.unwrap();
    let mut app = retail_battle_app(game.clone())?;
    let generated::Tactical3800 {
        retr: retreat,
        done,
        auto,
        targ: target,
        help,
        ..
    } = controls(app.world_mut());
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
    let tick = test_support::game_ticks(app.world_mut());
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
        assert_eq!(test_support::game_ticks(app.world_mut()), tick, "{key:?}");
        assert_eq!(
            app.world()
                .get::<LandBattlefield>(field)
                .unwrap()
                .view_origin_x,
            origin
        );
    }
    assert!(GameSnapshot::capture(app.world()) == game);
    let cancel = test_support::scene::<generated::Linger2020>(app.world_mut()).cncl;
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
    let game = &mut game.start();
    apply_army_control(ArmyBattleControl::Done, OPTIONS, game).unwrap();
    app.world_mut()
        .resource_mut::<ButtonInput<KeyCode>>()
        .press(KeyCode::KeyD);
    app.update();
    assert!(GameSnapshot::capture(app.world()) == GameSnapshot::capture(game));
    Ok(())
}
