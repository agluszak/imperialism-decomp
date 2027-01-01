use super::caption::{land_overlay_counts, sea_overlay_order_string_index};
use super::detail::{DETAIL_ROWS_PER_PAGE, stock_bar_source};
use super::map::{BattleReportMarker, battle_report_marker_tile, battle_report_tile, marker_rect};
use super::*;
use crate::ui::test_support::{self, beginning_of_game};
use crate::ui::window::ModalWindow;
use bevy::ui_widgets::Activate;
use imperialism_model::GameSnapshot;
use imperialism_simulation::StartGame;

#[test]
fn stock_bar_source_switches_strips_and_caps_width() {
    assert_eq!(stock_bar_source(4), (0, 26, 16, 7));
    assert_eq!(stock_bar_source(5), (0, 18, 20, 7));
    assert_eq!(stock_bar_source(14), (0, 18, 56, 7));
    assert_eq!(stock_bar_source(15), (0, 10, 60, 7));
    assert_eq!(stock_bar_source(21), (0, 10, 80, 7));
}

#[test]
fn battle_report_marker_spiral_matches_retail_placement_order() {
    let geometry = MapGeometry::new(MapTopology::Bounded);
    let mut crowd = vec![0u8; STRATEGIC_TILE_COUNT];
    assert_eq!(
        battle_report_marker_tile(geometry, TileId::new(1000), &mut crowd),
        TileId::new(1000)
    );
    assert_eq!(
        battle_report_marker_tile(geometry, TileId::new(1000), &mut crowd),
        TileId::new(1109)
    );
    let mut crowd = vec![0u8; STRATEGIC_TILE_COUNT];
    assert_eq!(
        battle_report_marker_tile(geometry, TileId::new(1000), &mut crowd),
        TileId::new(1000)
    );
    assert_eq!(
        battle_report_marker_tile(geometry, TileId::new(1001), &mut crowd),
        TileId::new(1110)
    );
    assert_eq!(
        battle_report_marker_tile(geometry, TileId::new(999), &mut crowd),
        TileId::new(996)
    );
}

fn result_string_index(report: &BattleReport, world: &mut World) -> (u16, u16) {
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>| {
            battle_report_result_string_index(report, &turn, &map, &nations, &homes)
        },
    )
}

#[test]
fn battle_report_result_string_index_follows_retail_decision_tree() {
    let state = beginning_of_game();
    let world = &mut state.clone().start();
    let report = land_report(state.turn.active_nation, NationId::new(0), 0);
    assert_eq!(result_string_index(&report, world), (0x273d, 47));
    // The enemy's capitol, won by that enemy while the active nation is the
    // displayed other side.
    let report = BattleReport {
        participant: Some(BattleReportSideSlot::Right),
        kind: BattleReportKind::Land(ProvinceId::new(80), LandBattleOutcome::Fought),
        ..report
    };
    assert_eq!(result_string_index(&report, world), (0x273d, 1));
    // Sea-battle strings key off the winner/active relation alone.
    let report = BattleReport {
        participant: Some(BattleReportSideSlot::Left),
        kind: BattleReportKind::SeaBattle(OceanZoneId::new(0)),
        ..report
    };
    assert_eq!(result_string_index(&report, world), (0x273c, 8));
}

#[test]
fn land_overlay_counts_preserve_retail_summary_order() {
    let unit = |kind, stock_or_required| BattleReportUnit {
        kind: BattleReportUnitKind::Military(kind),
        stock_or_required,
        name: String::new(),
        strength_bucket: 1,
        detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
    };
    let side = BattleReportSide {
        nation: NationId::new(1),
        children: vec![
            unit(MilitaryUnitKind::Regulars, 100),
            unit(MilitaryUnitKind::Minutemen, -86),
            unit(MilitaryUnitKind::Regulars, 0),
        ],
        task_force_order: None,
        caption: None,
    };
    assert_eq!(
        land_overlay_counts(&side).collect::<Vec<_>>(),
        vec![
            (MilitaryUnitKind::Minutemen, 1, 1),
            (MilitaryUnitKind::Regulars, 2, 1)
        ]
    );
}

fn land_report(player: NationId, opponent: NationId, count: usize) -> BattleReport {
    let mut children = Vec::new();
    for index in 0..count {
        children.push(BattleReportUnit {
            kind: BattleReportUnitKind::Military(MilitaryUnitKind::Regulars),
            stock_or_required: 100,
            name: format!("Unit {index}"),
            strength_bucket: 1,
            detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
        });
    }
    BattleReport {
        participant: Some(BattleReportSideSlot::Left),
        displayed_side: BattleReportSideSlot::Left,
        kind: BattleReportKind::Land(ProvinceId::new(21), LandBattleOutcome::Fought),
        sides: BattleReportSideTable::from_array([
            BattleReportSide {
                nation: player,
                children,
                task_force_order: None,
                caption: None,
            },
            BattleReportSide {
                nation: opponent,
                children: Vec::new(),
                task_force_order: None,
                caption: None,
            },
        ]),
    }
}

#[test]
fn detail_page_count_uses_six_rows_per_page() {
    use crate::ui::retail::stub_picture;

    let mut app = test_support::scene_app();
    let mut fonts = Assets::default();
    app.insert_resource(crate::fonts::load_test_fonts(&mut fonts))
        .insert_resource(fonts);
    app.init_resource::<NextState<AppState>>();
    for id in [4071, 4070, 4424, 4423] {
        stub_picture(&mut app, id);
    }
    let root = app
        .world_mut()
        .spawn_scene(generated::diplo_1352())
        .unwrap()
        .id();
    let detail = test_support::scene::<generated::Diplo1352>(app.world_mut());
    let (left, right, next) = (detail.page, detail.pagf, detail.rcor);
    for (panel, count) in [(left, 1), (right, 13)] {
        for _ in 0..count {
            app.world_mut().spawn((Node::default(), ChildOf(panel)));
        }
    }
    bind_paged_rows(
        &mut app.world_mut().commands(),
        root,
        [detail.lcor, detail.rcor],
        [left, right],
        DETAIL_ROWS_PER_PAGE,
    );
    app.update();
    let visible = |world: &World, panel| {
        world
            .get::<Children>(panel)
            .unwrap()
            .iter()
            .filter(|&row| world.get::<InheritedVisibility>(row).unwrap().get())
            .count()
    };
    for expected in [[1, 6], [0, 6], [0, 1], [0, 1]] {
        assert_eq!(
            [left, right].map(|panel| visible(app.world(), panel)),
            expected
        );
        app.world_mut().trigger(Activate { entity: next });
        app.update();
    }
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn intercepted_convoys_list_the_partner_and_merchant_and_cargo_losses() -> anyhow::Result<()> {
    let app = test_support::retail_app(AppState::BattleReport)?;
    let assets = app.world().resource::<RetailAssetsResource>();
    let state = beginning_of_game();
    let partner = state.turn.active_nation;
    let mut report = land_report(partner, NationId::new(1), 0);
    report.kind = BattleReportKind::MerchantInterception(OceanZoneId::new(0));
    let convoy = BattleReportSideSlot::Right;
    let row = |kind, amount, tag| BattleReportUnit {
        kind,
        stock_or_required: amount,
        name: String::new(),
        strength_bucket: i16::from(partner.get()),
        detail_identity: tag,
    };
    let resource = BattleReportUnitKind::Resource(ResourceKind::Timber);
    let trader = BattleReportUnitKind::Ship(ShipType::Trader);
    report.sides[convoy].children = vec![
        row(resource, 7, BATTLE_REPORT_RUPT_IDENTITY),
        row(trader, 1, BATTLE_REPORT_MERC_IDENTITY),
        row(trader, 1, BATTLE_REPORT_MERC_IDENTITY),
        row(resource, 4, BATTLE_REPORT_ITEM_IDENTITY),
    ];
    let overlay = state
        .clone()
        .start()
        .access(
            |ocean: Res<Ocean>, nations: Res<NationEntities>, names: Query<&CountryName>| {
                generate_battle_report_caption(assets, &report, convoy, &ocean, &nations, &names)
            },
        )
        .overlay;
    let lines = overlay.lines().collect::<Vec<_>>();
    let timber = assets.get_string(0x2711, u16::from(ResourceKind::Timber.retail()));
    assert_eq!(lines.len(), 3);
    assert!(lines[0].contains(&timber));
    assert!(
        lines[0].contains(
            state
                .nations
                .common(partner)
                .unwrap()
                .display_name
                .0
                .as_str()
        )
    );
    assert!(lines[1].contains(&assets.get_string(0x271a, u16::from(ShipType::Trader.retail()))));
    assert!(lines[2].ends_with(&format!("4 {timber}")));
    Ok(())
}

fn report_app() -> anyhow::Result<App> {
    use bevy::time::TimeUpdateStrategy;
    let mut parts = test_support::beginning_of_game_parts();
    let player = parts.turn.active_nation;
    let mut others = NationId::all().filter(|nation| *nation != player);
    parts.battle_reports = [
        land_report(player, NationId::new(2), 7),
        land_report(player, NationId::new(2), 1),
        land_report(others.next().unwrap(), others.next().unwrap(), 1),
    ]
    .into_iter()
    .collect();
    // The middle report was saved with one deliberately blank side.
    parts.battle_reports[1].sides[BattleReportSideSlot::Left].children[0].name = "Old Guard".into();
    parts.battle_reports[1].sides[BattleReportSideSlot::Left].caption =
        Some(BattleReportCaption::default());
    parts.battle_reports[1].sides[BattleReportSideSlot::Right].caption =
        Some(BattleReportCaption {
            name: "Original opponent".into(),
            overlay: "Imported summary".into(),
        });
    let mut app = test_support::retail_app(AppState::BattleReport)?;
    crate::ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
    app.add_plugins(BattleReportPlugin)
        .insert_resource(TimeUpdateStrategy::ManualDuration(
            std::time::Duration::ZERO,
        ));
    app.update();
    Ok(app)
}

fn first_two_markers(app: &mut App) -> [Entity; 2] {
    let mut markers = app.world_mut().query::<(Entity, &BattleReportMarker)>();
    [0, 1].map(|index| {
        markers
            .iter(app.world())
            .find(|(_, marker)| marker.report == index)
            .unwrap()
            .0
    })
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn land_report_resolves_the_province_and_country_in_the_location_caption() -> anyhow::Result<()> {
    let mut app = report_app()?;
    let location = test_support::scene::<generated::Diplo1351>(app.world_mut()).loca;
    let text = &app.world().get::<Text>(location).unwrap().0;
    let game = GameSnapshot::capture(app.world());
    let province = &game.provinces[ProvinceId::new(21)];
    let name = game
        .nations
        .common(province.owner.unwrap())
        .unwrap()
        .display_name
        .0
        .as_str();
    let assets = app.world().resource::<RetailAssetsResource>();
    let country = assets.assets().language().plain_country_name(name);
    assert!(
        text.contains(&province.name) && text.contains(country),
        "{text}"
    );
    assert!(!text.contains('['), "{text}");
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn only_the_selected_report_blinks_and_idle_markers_stay_unchanged() -> anyhow::Result<()> {
    use bevy::time::TimeUpdateStrategy;
    use std::time::Duration;
    let mut app = report_app()?;
    let [first, second] = first_two_markers(&mut app);
    let generated::Diplo1351 {
        next,
        prev: previous,
        ..
    } = test_support::scene(app.world_mut());
    let changed = |world: &World, entity: Entity| {
        world
            .entity(entity)
            .get_ref::<ImageNode>()
            .unwrap()
            .last_changed()
    };
    let rect = |world: &World, entity: Entity| world.get::<ImageNode>(entity).unwrap().rect;
    let initial = [first, second].map(|entity| changed(app.world(), entity));
    assert_eq!(rect(app.world(), first), Some(marker_rect(1)));
    assert_eq!(rect(app.world(), second), Some(marker_rect(0)));

    test_support::touch_game(app.world_mut());
    app.world_mut().trigger(Activate { entity: previous });
    app.update();
    assert_eq!(
        [first, second].map(|entity| changed(app.world(), entity)),
        initial
    );
    app.world_mut().trigger(Activate { entity: next });
    app.update();
    assert_eq!(rect(app.world(), first), Some(marker_rect(0)));
    assert_eq!(rect(app.world(), second), Some(marker_rect(1)));
    let idle_tick = changed(app.world(), first);
    app.insert_resource(TimeUpdateStrategy::ManualDuration(Duration::from_millis(
        250,
    )));
    app.update();
    assert_eq!(changed(app.world(), first), idle_tick);
    assert_eq!(rect(app.world(), second), Some(marker_rect(0)));
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn report_selection_uses_the_picked_marker_and_respects_the_modal() -> anyhow::Result<()> {
    use bevy::camera::NormalizedRenderTarget;
    use bevy::picking::backend::HitData;
    use bevy::picking::pointer::{Location, PointerId};
    let mut app = report_app()?;
    // PointerTraversal reads Window even when bubbling between UI nodes.
    app.world_mut().register_component::<Window>();
    let [first, second] = first_two_markers(&mut app);
    let map = app.world().get::<ChildOf>(first).unwrap().parent();
    assert_eq!(
        app.world().get::<Children>(map).unwrap().last(),
        Some(&first)
    );
    let mut views = app.world_mut().query::<&BattleReportView>();
    let click = |entity, button| PointerClick {
        entity,
        pointer: Pointer::new(
            PointerId::Mouse,
            Location {
                target: NormalizedRenderTarget::None {
                    width: 640,
                    height: 480,
                },
                position: Vec2::ZERO,
            },
        ),
        button,
        hit: HitData::new(Entity::PLACEHOLDER, 0.0, None, None),
        duration: std::time::Duration::ZERO,
        count: 1,
    };
    app.world_mut()
        .trigger(click(second, PointerButton::Secondary));
    app.world_mut().flush();
    assert_eq!(views.single(app.world())?.selected, 0);
    app.world_mut()
        .trigger(click(second, PointerButton::Primary));
    app.world_mut().flush();
    assert_eq!(views.single(app.world())?.selected, 1);
    let info = test_support::scene::<generated::Diplo1351>(app.world_mut()).info;
    app.world_mut().trigger(Activate { entity: info });
    app.world_mut()
        .trigger(click(first, PointerButton::Primary));
    app.update();
    assert_eq!(views.single(app.world())?.selected, 1);
    app.world_mut()
        .trigger(click(first, PointerButton::Primary));
    app.world_mut().flush();
    assert_eq!(views.single(app.world())?.selected, 1);
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn detail_eligibility_follows_selection_even_before_the_next_render() -> anyhow::Result<()> {
    let mut app = report_app()?;
    let generated::Diplo1351 { next, info, .. } = test_support::scene(app.world_mut());
    app.world_mut().trigger(Activate { entity: next });
    app.world_mut().trigger(Activate { entity: next });
    assert!(app.world().get::<InteractionDisabled>(info).is_none());
    app.world_mut().trigger(Activate { entity: info });
    app.update();
    assert!(app.world().get::<InteractionDisabled>(info).is_some());
    assert!(
        app.world_mut()
            .query::<&ModalWindow>()
            .iter(app.world())
            .next()
            .is_none()
    );
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn repeated_info_opens_one_book_with_the_selected_captions() -> anyhow::Result<()> {
    let mut app = report_app()?;
    let mut views = app.world_mut().query::<&BattleReportView>();
    let summary = test_support::scene::<generated::Diplo1351>(app.world_mut());
    let (next, info) = (summary.next, summary.info);
    // The next button is still enabled on the middle report. Only the
    // earlier Info activation should be able to consume the remaining input.
    for entity in [next, info, info, next] {
        app.world_mut().trigger(Activate { entity });
    }
    // A complete book is available as soon as the command queue drains.
    app.world_mut().flush();
    let detail = test_support::scene::<generated::Diplo1352>(app.world_mut());
    let (page, left, right) = (detail.page, detail.natl, detail.natr);
    let rows = app.world().get::<Children>(page).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        app.world()
            .get::<Children>(rows[0])
            .unwrap()
            .iter()
            .any(|child| {
                app.world()
                    .get::<Text>(child)
                    .is_some_and(|text| text.0 == "Old Guard")
            })
    );
    assert_eq!(app.world().get::<Text>(left).unwrap().0, "");
    assert_eq!(
        app.world().get::<Text>(right).unwrap().0,
        "Original opponent"
    );

    app.update();

    let view = views.single(app.world())?;
    assert_eq!(view.selected, 1);
    let text = |entity| app.world().get::<Text>(entity).unwrap().0.as_str();
    assert_eq!(text(summary.fadm), "");
    assert_eq!(text(summary.fshp), "");
    assert_eq!(text(summary.eadm), "Original opponent");
    assert_eq!(text(summary.eshp), "Imported summary");
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn detail_book_blocks_summary_navigation_and_close_until_dismissed() -> anyhow::Result<()> {
    let mut app = report_app()?;
    let mut views = app.world_mut().query::<(Entity, &BattleReportView)>();
    let (root, _) = views.single(app.world())?;
    let summary = test_support::scene::<generated::Diplo1351>(app.world_mut());
    let (next, info, close) = (summary.next, summary.info, summary.okay);
    app.world_mut().trigger(Activate { entity: info });
    app.update();
    let detail = test_support::scene::<generated::Diplo1352>(app.world_mut());
    let (corner, done) = (detail.rcor, detail.okay);
    app.world_mut().trigger(Activate { entity: corner });
    app.world_mut().trigger(Activate { entity: next });
    app.world_mut().trigger(Activate { entity: close });
    app.update();
    assert_eq!(views.single(app.world())?.1.selected, 0);
    assert_eq!(
        app.world().get::<Visibility>(corner),
        Some(&Visibility::Hidden)
    );

    app.world_mut().trigger(Activate { entity: done });
    app.update();
    app.world_mut().trigger(Activate { entity: next });
    app.world_mut().flush();
    assert_eq!(views.single(app.world())?.1.selected, 1);
    app.world_mut().trigger(Activate { entity: close });
    app.world_mut().trigger(Activate { entity: info });
    app.world_mut().flush();
    assert!(
        app.world_mut()
            .query::<&ModalWindow>()
            .iter(app.world())
            .next()
            .is_none()
    );
    app.update();
    assert!(app.world().get_entity(root).is_err());
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn detail_book_binds_the_first_page_and_retains_headers_when_paging() -> anyhow::Result<()> {
    let mut app = report_app()?;
    let info = test_support::scene::<generated::Diplo1351>(app.world_mut()).info;
    app.world_mut().trigger(Activate { entity: info });
    app.update();
    let generated::Diplo1352 {
        natl: name,
        flgl: flag,
        page: panel,
        lcor: previous,
        rcor: next,
        ..
    } = test_support::scene(app.world_mut());
    let headers = |world: &World| {
        (
            world.entity(name).get_ref::<Text>().unwrap().last_changed(),
            world
                .entity(flag)
                .get_ref::<ImageNode>()
                .unwrap()
                .last_changed(),
        )
    };
    let rows = app.world().get::<Children>(panel).unwrap().to_vec();
    assert_eq!(rows.len(), 7);
    let visible = |world: &World| {
        rows.iter()
            .copied()
            .filter(|&entity| world.get::<InheritedVisibility>(entity).unwrap().get())
            .collect::<Vec<_>>()
    };
    assert_eq!(visible(app.world()), rows[..6]);
    assert!(!app.world().get::<Text>(name).unwrap().0.is_empty());
    let before = headers(app.world());
    for (button, expected) in [
        (next, &rows[6..]),
        (next, &rows[6..]),
        (previous, &rows[..6]),
    ] {
        app.world_mut().trigger(Activate { entity: button });
        app.update();
        assert_eq!(visible(app.world()), expected);
        assert_eq!(&app.world().get::<Children>(panel).unwrap()[..], &rows);
        assert_eq!(headers(app.world()), before);
    }
    Ok(())
}

#[test]
fn sea_overlay_order_string_index_uses_task_force_order() {
    assert_eq!(sea_overlay_order_string_index(TaskForceOrder::None), 0x13);
    assert_eq!(sea_overlay_order_string_index(TaskForceOrder::Sail), 0x14);
    assert_eq!(sea_overlay_order_string_index(TaskForceOrder::Patrol), 0x16);
    assert_eq!(
        sea_overlay_order_string_index(TaskForceOrder::Blockade),
        0x19
    );
}

#[test]
fn battle_report_tile_zone_prefers_target_tile() {
    let target = TileId::new(42);
    let mut parts = test_support::beginning_of_game_parts();
    for (index, target_tile) in [Some(target), None].into_iter().enumerate() {
        parts.ocean.zones[index] = ZoneKind::Zone(Zone {
            target_tile,
            active_tile: Some(TileId::new(1)),
            ..default()
        });
    }
    let game = parts.with_loaded_stacks();
    let battle = BattleReportKind::SeaBattle(OceanZoneId::new(0));
    let interception = BattleReportKind::MerchantInterception(OceanZoneId::new(1));
    assert_eq!(
        battle_report_tile(battle, &game.map, &game.ocean),
        Some(target)
    );
    assert_eq!(
        battle_report_tile(interception, &game.map, &game.ocean),
        None
    );
}
