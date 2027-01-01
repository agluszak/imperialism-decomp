use super::*;
use crate::ui::generated;
use crate::ui::retail::SceneParts;

type LedgerEntry<'a> = (
    Entity,
    &'a CycleOrder,
    &'a Owner,
    &'a CivilianLocation,
    &'a CivilianUnitKind,
    &'a CivilianWorkOrder,
    &'a Registered,
);

pub(super) fn bind_civilian_ledger(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3500>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    province_names: Query<&ProvinceName>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    civilians: Query<LedgerEntry<'static>>,
) {
    let scene = scenes.of(root);
    let mut roster = RosterBuilder::new(scene, CIVILIAN_LAYOUT);
    spawn_roster_title(&mut commands, scene.dlog, &assets, 0x2746, 0xa);
    let mut roster_units: Vec<_> = civilians
        .iter()
        .filter(|(_, _, owner, ..)| owner.0 == turn.active_nation)
        .collect();
    roster_units.sort_unstable_by_key(|&(unit, &cycle, ..)| (cycle, unit));
    for (_, _, _, place, &kind, order, registered) in roster_units {
        let Some(tile) = place.tile() else { continue };
        let row = roster.spawn_row_container(&mut commands);
        let mut location = map[tile]
            .province
            .map(|id| {
                province_names
                    .get(provinces[id])
                    .expect("province name")
                    .0
                    .clone()
            })
            .unwrap_or_default();
        if let Some(country) = map[tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .and_then(|owner| nations.nation(owner))
            .and_then(|id| names.get(id).ok())
        {
            location.push_str(", ");
            location.push_str(&country.0);
        }
        let (work, _) = work_description(&assets, kind, order, &map[tile], "");
        if let Some(picture) =
            super::super::units::civilian_ledger_picture(kind, order, registered.0)
        {
            commands.spawn((
                ChildOf(row),
                rect(0, 0, 64, 64),
                ImageNode::new(assets.keyed_picture(picture, 0x10)),
                Pickable::IGNORE,
            ));
        }
        // TMiniCivView::Draw places the three baselines at y=24, 38 and 52.
        for (top, line, color) in [
            (10, assets.string(kind.name_string()), 0),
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
        commands.entity(row).insert(Button).observe(
            move |_: On<DialogChoice>,
                  mut map: MapInteraction,
                  map_state: Res<MapMgr>,
                  mut commands: Commands| {
                map.center_on(tile, &map_state);
                commands.trigger(SelectCivilian {
                    from: map.selection.0,
                    tile,
                });
            },
        );
        bind_dialog_choice(&mut commands, row, root);
    }
    roster.bind(&mut commands, root, scene, &assets);
}

pub(super) fn civilian_selected(
    event: On<SelectionChanged>,
    mut commands: Commands,
    mut audio: RetailAudioAssets,
) {
    if event.selection.civilian().is_some() && event.marker.is_some() {
        audio.play(&mut commands, SoundId::new(0x2338));
    }
}

pub(super) fn bind_civilian_report(
    In((root, unit)): In<(Entity, Entity)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3012>,
    assets: RetailTextAssets,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    names: Query<&ProvinceName>,
    civilians: Query<(&CivilianUnitKind, &CivilianWorkOrder, &CivilianLocation)>,
) {
    let scene = scenes.of(root);
    for (entity, text, size) in [
        (scene.ttl0, assets.ui_string(0x2724, 12), 14),
        (scene.ttl1, assets.ui_string(0x2724, 13), 12),
        (scene.ttl2, assets.ui_string(0x2724, 14), 12),
    ] {
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(size, 1));
        commands.entity(entity).insert((
            Text::new(text),
            font,
            layout,
            height,
            TextColor(assets.palette_color(0x5c)),
        ));
    }
    let (&profession, order, location) = civilians
        .get(unit)
        .expect("civilian report retains its order");
    let tile = &map[location
        .tile()
        .expect("reported civilian is on the strategic map")];
    let city = tile
        .province
        .map(|id| names.get(provinces[id]).expect("province name").0.as_str())
        .unwrap_or_default();
    let info = scene.info;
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
        Text::new(civilian_report_text(&assets, profession, order, tile, city)),
        font,
        layout,
        height,
        TextColor(assets.palette_color(0x5c)),
        Pickable::IGNORE,
    ));
    let okay = scene.okay;
    let cancel = scene.canc;
    commands.entity(cancel).observe(
        move |_: On<DialogChoice>, selection: Single<&MapSelection>, mut commands: Commands| {
            commands.trigger(RecallCivilian {
                from: selection.0,
                unit,
            });
        },
    );
    bind_close_buttons(&mut commands, root, okay, Some(cancel));
}

fn civilian_report_text(
    assets: &crate::RetailAssetsResource,
    profession: CivilianUnitKind,
    order: &CivilianWorkOrder,
    tile: &TileState,
    city: &str,
) -> String {
    let kind = assets.string(profession.name_string());
    let mut report = assets.fill_brackets(&assets.get_string(0x2724, 0), &[&kind, city]);
    report.push('\n');
    let (line, turns) = work_description(assets, profession, order, tile, &kind);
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
    profession: CivilianUnitKind,
    order: &CivilianWorkOrder,
    tile: &TileState,
    initial_resource_text: &str,
) -> (String, Option<i16>) {
    match order {
        CivilianWorkOrder::Redeploy { .. } => (assets.get_string(0x2724, 8), None),
        CivilianWorkOrder::LayRail { turns, .. } => (assets.get_string(0x2724, 1), Some(*turns)),
        CivilianWorkOrder::BuildDepot { turns, .. } => (assets.get_string(0x2724, 2), Some(*turns)),
        CivilianWorkOrder::BuildPort { turns, .. } => (assets.get_string(0x2724, 3), Some(*turns)),
        CivilianWorkOrder::Prospect { turns, .. } => (assets.get_string(0x2724, 4), Some(*turns)),
        CivilianWorkOrder::DevelopResource { turns, .. } => {
            if profession == CivilianUnitKind::Miner && tile.development.extractive.get() == 0 {
                let names = tile.edge_resources.map(|kind| {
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
                let action = assets.string(profession.work_action_string());
                let template = assets.string(profession.work_report_template_string());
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
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        super::super::super::map_interaction::register(&mut app);
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let tile = ProvinceId::all()
            .find_map(|p| parts.map.provinces[p].city_tile)
            .unwrap();
        parts.map[tile].edge_resources = [None, None];
        let id = CivilianUnitId::from_serialized(1);
        parts.civilian_units.clear();
        parts.civilian_units.insert(
            id,
            CivilianUnitRecord::idle(
                nation,
                CivilianUnitKind::Developer,
                CivilianLocation::OnMap(tile),
            ),
        );
        let game = parts.with_loaded_stacks();
        assert!(test_support::can_afford_developer_tile_purchase(
            tile,
            nation,
            &game.clone().start()
        ));
        ui::insert_game_session_world(app.world_mut(), game.clone());
        let id = test_support::civilian(id, app.world_mut());
        spawn_developer_purchase(&mut app.world_mut().commands(), id, tile);
        app.world_mut().flush();
        app.update();
        let world = app.world_mut();
        let root = world
            .query_filtered::<Entity, With<ui::window::ModalWindow>>()
            .single(world)?;
        let cancel = test_support::scene::<generated::Linger2020>(world).cncl;
        assert!(world.get::<InteractionDisabled>(cancel).is_none());
        assert!(world.get::<InheritedVisibility>(cancel).unwrap().get());
        world.trigger(Activate { entity: cancel });
        world.flush();
        assert!(world.get_entity(root).is_err());
        assert_eq!(GameSnapshot::capture(world), game);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn report_keeps_an_order_until_cancellation_then_refunds_and_reselects_the_engineer()
    -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        super::super::super::map_interaction::register(&mut app);
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let major = MajorNationId::from_nation(nation).unwrap();
        let treasury = parts.nations.major(major).common.treasury.0;
        let tile = ProvinceId::all()
            .find_map(|p| parts.map.provinces[p].city_tile)
            .unwrap();
        let id = CivilianUnitId::from_serialized(1);
        let order = CivilianWorkOrder::BuildDepot {
            source: tile,
            turns: 3,
        };
        parts.civilian_units.clear();
        parts.civilian_units.insert(
            id,
            CivilianUnitRecord {
                order: order.clone(),
                ..CivilianUnitRecord::idle(
                    nation,
                    CivilianUnitKind::Engineer,
                    CivilianLocation::OnMap(tile),
                )
            },
        );
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        let id = test_support::civilian(id, app.world_mut());
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        for cancel_order in [false, true] {
            spawn_civilian_report(&mut app.world_mut().commands(), id);
            app.world_mut().flush();
            app.update();
            let world = app.world_mut();
            let root = world
                .query_filtered::<Entity, With<ui::window::ModalWindow>>()
                .single(world)?;
            let generated::Mapview3012 {
                okay, canc: cancel, ..
            } = test_support::scene(world);
            // Cancel also refunds the work. A covered or already answered
            // report must never apply that side effect.
            let first = if cancel_order { cancel } else { okay };
            let cover = world.spawn(ui::window::ModalWindow).id();
            for entity in [first, cancel] {
                world.trigger(Activate { entity });
            }
            world.flush();
            assert!(world.get_entity(root).is_ok());
            let money = |world: &World| world.nation::<Treasury>(major).0;
            assert_eq!(world.get::<CivilianWorkOrder>(id), Some(&order));
            assert_eq!(money(world), treasury);
            world.despawn(cover);
            world.commands().trigger(Activate { entity: first });
            world.commands().trigger(Activate { entity: cancel });
            world.flush();
            assert!(world.get_entity(root).is_err());
            let current = world.get::<CivilianWorkOrder>(id);
            if !cancel_order {
                assert_eq!(current, Some(&order));
                assert_eq!(money(world), treasury);
            } else {
                assert_eq!(current, Some(&CivilianWorkOrder::Idle));
                assert_eq!(money(world), treasury + 2_000);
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
        super::super::super::map_interaction::register(&mut app);
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let province = ProvinceId::all()
            .find(|&p| {
                parts.provinces[p].owner == Some(nation)
                    && parts.map.provinces[p].city_tile.is_some()
            })
            .unwrap();
        let tile = parts.map.provinces[province].city_tile.unwrap();
        parts.map[tile].edge_resources = [Some(ResourceKind::Coal), Some(ResourceKind::Iron)];
        parts.map[tile].development.extractive = DevelopmentLevel::ZERO;
        let city = &parts.provinces[province].name;
        let host = parts
            .nations
            .common(nation)
            .unwrap()
            .display_name
            .0
            .as_str();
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
                CivilianUnitRecord {
                    order,
                    ..CivilianUnitRecord::idle(nation, kind, CivilianLocation::OnMap(at))
                },
            );
        }
        let game = parts.with_loaded_stacks();
        let assets = app.world().resource::<crate::RetailAssetsResource>();
        let coal = assets.string(ResourceKind::Coal.name_string());
        let iron = assets.string(ResourceKind::Iron.name_string());
        let description = assets.fill_brackets(&assets.get_string(0x2724, 6), &[&coal, &iron]);
        let months = assets.fill_brackets(&assets.get_string(0x2724, 9), &["6"]);
        ui::insert_game_session_world(app.world_mut(), game);
        let world = app.world_mut();
        let miner = test_support::civilian(CivilianUnitId::from_serialized(2), world);
        let engineer = test_support::civilian(CivilianUnitId::from_serialized(4), world);
        assert_eq!(world.get::<StackDepth>(miner), Some(&StackDepth(0)));
        assert_eq!(world.get::<StackDepth>(engineer), Some(&StackDepth(0)));
        let report = civilian_report_text(
            world.resource(),
            *world.get(miner).unwrap(),
            world.get(miner).unwrap(),
            &world.resource::<MapMgr>()[tile],
            &world
                .get::<ProvinceName>(world.resource::<ProvinceEntities>()[province])
                .unwrap()
                .0,
        );
        assert!(report.contains(&description));
        assert!(report.ends_with(&months));
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        app.update();
        // A loaded tile stack is in reverse file order. Either row targets its head.
        for row_index in [0, 1, 2, 3] {
            spawn_civilian_roster(&mut app.world_mut().commands());
            app.world_mut().flush();
            app.update();
            let world = app.world_mut();
            let [root, panel, _] = roster_controls(world);
            assert!(world.get::<ui::window::ModalWindow>(root).is_some());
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
