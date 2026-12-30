use super::*;

pub(super) fn bind_added_civilian_ledgers(
    mut commands: Commands,
    added: Query<Entity, Added<CivilianLedger>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    for root in &added {
        let mut roster = RosterBuilder::new(&tree, root, CIVILIAN_LAYOUT);
        spawn_roster_title(
            &mut commands,
            tree.view(root).find(fourcc!("DLOG")),
            &assets,
            0x2746,
            0xa,
        );
        let nation = session.game.turn().active_nation;
        for (_, unit) in session.game.civilian_units() {
            if unit.owner_nation() != nation {
                continue;
            }
            let Some(tile) = unit.location().tile() else {
                continue;
            };
            let row = roster.spawn_row_container(&mut commands);
            let mut location = city_name(&session.game, tile);
            if let Some(country) = session.game.map()[tile]
                .owner_nation
                .and_then(TileOwnerTag::nation)
                .and_then(|owner| session.game.nations().display_name(owner))
            {
                location.push_str(", ");
                location.push_str(country);
            }
            let (work, _) = work_description(&assets, &session.game, unit, tile, "");
            if let Some(picture) = super::super::units::civilian_ledger_picture(unit) {
                commands.spawn((
                    ChildOf(row),
                    rect(0, 0, 64, 64),
                    ImageNode::new(assets.keyed_picture(picture, 0x10)),
                    Pickable::IGNORE,
                ));
            }
            // TMiniCivView::Draw places the three baselines at y=24, 38 and 52.
            for (top, line, color) in [
                (10, assets.string(unit.unit_type().name_string()), 0),
                (24, location, 0x5c),
                (38, work, 0x5c),
            ] {
                if line.is_empty() {
                    continue;
                }
                let (font, layout, height, _) =
                    assets.text_style(RetailTextStylePreset::explicit(3, 0, 12, -2));
                commands.spawn((
                    ChildOf(row),
                    Node {
                        overflow: Overflow::clip(),
                        ..rect(64, top, 165, 18)
                    },
                    Text::new(line),
                    font,
                    layout.with_no_wrap(),
                    height,
                    TextColor(assets.palette_color(color)),
                    Pickable::IGNORE,
                ));
            }
            // TMiniCivView selects the tile. Resolve its current stack on activation.
            bind_roster_action(
                &mut commands,
                root,
                row,
                row,
                move |_: On<ScreenAction>,
                      mut map: MapInteraction,
                      mut session: ResMut<GameSession>,
                      mut commands: Commands,
                      mut audio: RetailAudioAssets| {
                    map.center_on(&session.game, tile);
                    let nation = session.game.turn().active_nation;
                    if let Some((id, unit)) = session.game.civilian_on_tile_for_nation(tile, nation)
                        && unit.order().is_selectable()
                    {
                        map.select(&mut session.game, StrategicSelection::Civilian(Some(id)));
                        session.game.activate_civilian_selection(id);
                        audio.play(&mut commands, SoundId::new(0x2338));
                    }
                    commands.entity(root).try_despawn();
                },
            );
        }
        roster.bind(&mut commands, root);
    }
}

pub(super) fn bind_civilian_report(
    commands: &mut Commands,
    root: Entity,
    unit: CivilianUnitId,
    tree: &RetailTree,
    assets: &RetailTextAssets,
    state: &GameState,
) {
    for (tag, text, size) in [
        (fourcc!("ttl0"), assets.ui_string(0x2724, 12), 14),
        (fourcc!("ttl1"), assets.ui_string(0x2724, 13), 12),
        (fourcc!("ttl2"), assets.ui_string(0x2724, 14), 12),
    ] {
        let entity = tree.find(root, tag);
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(size, 1));
        commands.entity(entity).insert((
            Text::new(text),
            font,
            layout,
            height,
            TextColor(assets.palette_color(0x5c)),
        ));
    }
    let info = tree.find(root, fourcc!("info"));
    commands
        .entity(info)
        .entry::<Node>()
        .and_modify(|mut node| node.align_items = AlignItems::Center);
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 1));
    commands.spawn((
        ChildOf(info),
        Node {
            width: percent(100),
            ..default()
        },
        Text::new(civilian_report_text(assets, state, unit)),
        font,
        layout,
        height,
        TextColor(assets.palette_color(0x5c)),
        Pickable::IGNORE,
    ));
    let okay = tree.find(root, fourcc!("okay"));
    bind_dialog_choice(commands, okay, root);
    let cancel = tree.find(root, fourcc!("canc"));
    commands.entity(cancel).observe(
        move |_: On<DialogChoice>, mut map: MapInteraction, mut session: ResMut<GameSession>| {
            if session.game.cancel_civilian_work_order(unit).is_ok() {
                map.select(&mut session.game, StrategicSelection::Civilian(Some(unit)));
            }
        },
    );
    bind_dialog_choice(commands, cancel, root);
    bind_modal_keys(commands, root, Some(okay), Some(cancel));
}

fn civilian_report_text(
    assets: &crate::RetailAssetsResource,
    state: &GameState,
    unit: CivilianUnitId,
) -> String {
    let civilian = state
        .civilian_unit(unit)
        .expect("civilian report retains its order");
    let tile = civilian
        .location()
        .tile()
        .expect("reported civilian is on the strategic map");
    let kind = assets.string(civilian.unit_type().name_string());
    let city = city_name(state, tile);
    let mut report = assets.fill_brackets(&assets.get_string(0x2724, 0), &[&kind, &city]);
    report.push('\n');
    let (line, turns) = work_description(assets, state, civilian, tile, &kind);
    report.push_str(&line);
    if let Some(turns) = turns {
        if !line.is_empty() {
            report.push('\n');
        }
        report.push_str(&assets.fill_brackets(
            &assets.get_string(0x2724, 9),
            &[&(i32::from(turns) * 3).to_string()],
        ));
    }
    report
}

// TCivReport and TMiniCivView use the same localized description. Only
// the full report appends the remaining number of months. Its first
// resource buffer starts with the profession and the ledger's starts empty.
fn work_description(
    assets: &crate::RetailAssetsResource,
    state: &GameState,
    civilian: &CivilianUnitState,
    tile: TileId,
    initial_resource_text: &str,
) -> (String, Option<i16>) {
    match civilian.order() {
        CivilianWorkOrder::Redeploy { .. } => (assets.get_string(0x2724, 8), None),
        CivilianWorkOrder::LayRail { turns, .. } => (assets.get_string(0x2724, 1), Some(*turns)),
        CivilianWorkOrder::BuildDepot { turns, .. } => (assets.get_string(0x2724, 2), Some(*turns)),
        CivilianWorkOrder::BuildPort { turns, .. } => (assets.get_string(0x2724, 3), Some(*turns)),
        CivilianWorkOrder::Prospect { turns, .. } => (assets.get_string(0x2724, 4), Some(*turns)),
        CivilianWorkOrder::DevelopResource { turns, .. } => {
            if civilian.unit_type() == CivilianUnitKind::Miner
                && state.map()[tile].development.extractive.get() == 0
            {
                let names = state.map()[tile].edge_resources.map(|kind| {
                    kind.filter(|kind| kind.is_extractive())
                        .map(|kind| assets.string(kind.name_string()))
                });
                let line = match &names {
                    [Some(first), Some(second)] => {
                        assets.fill_brackets(&assets.get_string(0x2724, 6), &[first, second])
                    }
                    _ => assets.fill_brackets(
                        &assets.get_string(0x2724, 10),
                        &[names[0].as_deref().unwrap_or(initial_resource_text)],
                    ),
                };
                (line, Some(*turns))
            } else {
                let action = assets.string(civilian.unit_type().work_action_string());
                let template = assets.string(civilian.unit_type().work_report_template_string());
                (assets.fill_brackets(&template, &[&action]), Some(*turns))
            }
        }
        CivilianWorkOrder::BuildFort { turns, .. }
        | CivilianWorkOrder::PurchaseLand { turns, .. } => (String::new(), Some(*turns)),
        CivilianWorkOrder::Idle
        | CivilianWorkOrder::Sleep
        | CivilianWorkOrder::Later
        | CivilianWorkOrder::Done => (String::new(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::strategic_map::MapSelection;
    use crate::ui::{self, test_support};

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn affordable_land_purchase_can_be_declined_without_issuing_an_order() -> anyhow::Result<()> {
        use bevy::ecs::system::RunSystemOnce;

        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let tile = ProvinceId::all()
            .find_map(|p| parts.map.provinces[p].city_tile())
            .unwrap();
        parts.map[tile].edge_resources = [None, None];
        let id = CivilianUnitId::from_serialized(1);
        parts.civilian_units.clear();
        parts.civilian_units.insert(
            id,
            CivilianUnitState::new(
                nation,
                CivilianUnitKind::Developer,
                CivilianLocation::OnMap(tile),
                CivilianWorkOrder::Idle,
                nation,
                0,
                false,
            )
            .unwrap(),
        );
        let game = GameState::from_parts(parts);
        assert!(game.can_afford_developer_tile_purchase(id, tile));
        ui::insert_game_session_world(app.world_mut(), game.clone());
        super::super::register(&mut app);
        spawn_developer_purchase(&mut app.world_mut().commands(), id, tile);
        app.world_mut().flush();
        app.update();
        let world = app.world_mut();
        let (root, cancel) = world
            .run_system_once(
                |tree: RetailTree, root: Single<Entity, With<CivilianModal>>| {
                    (*root, tree.find(*root, fourcc!("cncl")))
                },
            )
            .unwrap();
        assert!(world.get::<InteractionDisabled>(cancel).is_none());
        assert!(world.get::<InheritedVisibility>(cancel).unwrap().get());
        world.trigger(Activate { entity: cancel });
        world.flush();
        assert!(world.get_entity(root).is_err());
        assert_eq!(world.resource::<GameSession>().game, game);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn report_keeps_an_order_until_cancellation_then_refunds_and_reselects_the_engineer()
    -> anyhow::Result<()> {
        use bevy::ecs::system::RunSystemOnce;

        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let major = MajorNationId::from_nation(nation).unwrap();
        let treasury = parts.nations.major(major).common.treasury;
        let tile = ProvinceId::all()
            .find_map(|p| parts.map.provinces[p].city_tile())
            .unwrap();
        let id = CivilianUnitId::from_serialized(1);
        let order = CivilianWorkOrder::BuildDepot {
            source: tile,
            turns: 3,
        };
        parts.civilian_units.clear();
        parts.civilian_units.insert(
            id,
            CivilianUnitState::new(
                nation,
                CivilianUnitKind::Engineer,
                CivilianLocation::OnMap(tile),
                order.clone(),
                nation,
                0,
                false,
            )
            .unwrap(),
        );
        ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        super::super::register(&mut app);
        for button in [fourcc!("okay"), fourcc!("canc")] {
            spawn_civilian_report(&mut app.world_mut().commands(), id);
            app.world_mut().flush();
            app.update();
            let world = app.world_mut();
            let (root, control) = world
                .run_system_once(
                    move |tree: RetailTree, root: Single<Entity, With<CivilianModal>>| {
                        (*root, tree.find(*root, button))
                    },
                )
                .unwrap();
            let cover = world.spawn(crate::ui::window::ModalWindow).id();
            world.trigger(Activate { entity: control });
            world.flush();
            assert!(world.get_entity(root).is_ok());
            let game = &world.resource::<GameSession>().game;
            assert_eq!(game.civilian_unit(id).unwrap().order(), &order);
            assert_eq!(game.nations().major(major).common.treasury, treasury);
            world.despawn(cover);
            world.trigger(Activate { entity: control });
            world.flush();
            assert!(world.get_entity(root).is_err());
            let game = &world.resource::<GameSession>().game;
            let unit = game.civilian_unit(id).unwrap();
            let money = game.nations().major(major).common.treasury;
            if button == fourcc!("okay") {
                assert_eq!(unit.order(), &order);
                assert_eq!(money, treasury);
            } else {
                assert_eq!(unit.order(), &CivilianWorkOrder::Idle);
                assert_eq!(money, treasury + 2_000);
                assert_eq!(
                    world.get::<MapSelection>(map_root).unwrap().0.civilian(),
                    Some(id)
                );
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn ledger_shows_local_work_and_only_selects_available_civilians() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let province = ProvinceId::all()
            .find(|&p| {
                parts.map.provinces[p].owner() == Some(nation)
                    && parts.map.provinces[p].city_tile().is_some()
            })
            .unwrap();
        let tile = parts.map.provinces[province].city_tile().unwrap();
        parts.map[tile].edge_resources = [Some(ResourceKind::Coal), Some(ResourceKind::Iron)];
        parts.map[tile].development.extractive = DevelopmentLevel::ZERO;
        let city = &parts.map.provinces[province].name;
        let host = parts.nations.display_name(nation).unwrap();
        let location = format!("{city}, {host}");
        parts.civilian_units.clear();
        let other = TileId::new(if tile.get() == 1 { 2 } else { 1 });
        for (index, kind, at, order) in [
            (1, CivilianUnitKind::Engineer, tile, CivilianWorkOrder::Idle),
            (
                2,
                CivilianUnitKind::Miner,
                tile,
                CivilianWorkOrder::DevelopResource {
                    source: tile,
                    turns: 2,
                },
            ),
            (3, CivilianUnitKind::Miner, other, CivilianWorkOrder::Idle),
            (
                4,
                CivilianUnitKind::Engineer,
                other,
                CivilianWorkOrder::Sleep,
            ),
        ] {
            parts.civilian_units.insert(
                CivilianUnitId::from_serialized(index),
                CivilianUnitState::new(
                    nation,
                    kind,
                    CivilianLocation::OnMap(at),
                    order,
                    nation,
                    0,
                    false,
                )
                .unwrap(),
            );
        }
        let game = GameState::from_parts(parts);
        let assets = app.world().resource::<crate::RetailAssetsResource>();
        let coal = assets.string(ResourceKind::Coal.name_string());
        let iron = assets.string(ResourceKind::Iron.name_string());
        let description = assets.fill_brackets(&assets.get_string(0x2724, 6), &[&coal, &iron]);
        let miner = CivilianUnitId::from_serialized(2);
        let engineer = CivilianUnitId::from_serialized(4);
        assert_eq!(game.civilian_chain_head_on_tile(tile), Some(miner));
        assert_eq!(game.civilian_chain_head_on_tile(other), Some(engineer));
        let report = civilian_report_text(assets, &game, miner);
        assert!(report.contains(&description));
        assert!(report.ends_with(&assets.fill_brackets(&assets.get_string(0x2724, 9), &["6"])));
        ui::insert_game_session_world(app.world_mut(), game);
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        super::super::register(&mut app);
        app.update();
        // A loaded tile stack is in reverse file order. Either row targets its head.
        for row_index in [0, 1, 2, 3] {
            spawn_civilian_roster(&mut app.world_mut().commands());
            app.world_mut().flush();
            app.update();
            let world = app.world_mut();
            let [root, panel, _] = roster_controls(world);
            assert!(world.get::<CivilianLedger>(root).is_some());
            let rows = world.get::<Children>(panel).unwrap();
            assert_eq!(rows.len(), 4);
            let row = rows[row_index];
            let children = world.get::<Children>(row).unwrap();
            assert!(
                children
                    .iter()
                    .any(|child| world.get::<ImageNode>(child).is_some())
            );
            if row_index == 1 {
                let labels: Vec<_> = children
                    .iter()
                    .filter_map(|child| world.get::<Text>(child).map(|t| t.0.as_str()))
                    .collect();
                assert_eq!(labels[1], location);
                assert_eq!(labels[2], description);
            }
            world.trigger(Activate { entity: row });
            world.flush();
            assert!(world.get_entity(root).is_err());
            let selection = world.get::<MapSelection>(map_root).unwrap().0;
            assert_eq!(selection.civilian(), (row_index >= 2).then_some(engineer));
        }
        Ok(())
    }
}
