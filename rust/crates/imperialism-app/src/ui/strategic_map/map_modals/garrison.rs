use super::*;
use crate::ui::{GamePreferences, hover_help::HoverHelpText};
use bevy::input_focus::AutoFocus;
use bevy::text::EditableText;
use bevy::ui::Pressed;
use bevy::ui_widgets::SelectAllOnFocus;

#[derive(Component)]
struct UnitLine {
    unit: MilitaryUnitId,
    portrait: Entity,
    portrait_bias: f32,
    name: Entity,
    order: Entity,
}

#[derive(Component)]
enum Prompt {
    Rename(MilitaryUnitId),
    ConfirmDismissal(ProvinceId),
    CannotUpgrade,
}

pub(super) fn register(app: &mut App) {
    app.add_systems(
        Update,
        (
            bind_prompt.run_if(any_match_filter::<Added<Prompt>>),
            project_units
                .after(bind_added_garrisons)
                .run_if(any_match_filter::<With<UnitLine>>),
        )
            .run_if(in_state(AppState::StrategicMap)),
    );
}

pub(super) fn bind_added_garrisons(
    mut commands: Commands,
    added: Query<(Entity, &GarrisonDialog), Added<GarrisonDialog>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    for (root, &GarrisonDialog(province)) in &added {
        let model = session.game.garrison_model(province);
        let mut roster = RosterBuilder::new(&tree, root, &assets, GARRISON_LAYOUT);
        for row in model.units {
            let parent = roster.spawn_row_container(&mut commands);
            bind_unit(&mut commands, parent, &mut assets, row);
        }
        roster.bind(&mut commands, root, &tree);
        for (tag, index) in [
            (fourcc!("okay"), 0x22),
            (fourcc!("lcor"), 0x0c),
            (fourcc!("rcor"), 0x0b),
        ] {
            commands
                .entity(tree.find(root, tag))
                .insert(HoverHelpText(assets.ui_string(0x2730, index)));
        }
        // The common roster close handler dismisses this window in either case.
        commands.entity(tree.find(root, fourcc!("okay"))).observe(
            move |_: On<Activate>,
                  mut commands: Commands,
                  mut session: ResMut<GameSession>,
                  prefs: Res<GamePreferences>| {
                if session.game.garrison_dismissals(province).next().is_none() {
                    return;
                }
                if prefs.turn_alerts_enabled() {
                    spawn_linger_dialog(
                        &mut commands,
                        Prompt::ConfirmDismissal(province),
                        AppState::StrategicMap,
                    );
                } else {
                    dismiss_units(&mut commands, &mut session.game, province);
                }
            },
        );
    }
}

fn dismiss_units(commands: &mut Commands, game: &mut GameState, province: ProvinceId) {
    // TGarrisonView::Close changes the minister portrait only when this specific
    // unit is actually dismissed in the capital, including with alerts disabled.
    let player = game.turn().active_nation;
    if game.nations().display_name(player) == Some("Frog")
        && game.capitol_province(player) == Some(province)
        && game
            .garrison_dismissals(province)
            .any(|unit| unit.name() == "Snidely")
    {
        commands.insert_resource(crate::ui::linger::AlternateInteriorMinister);
    }
    game.dismiss_garrison_units(province);
}

fn rect(x: i32, y: i32, width: i32, height: i32) -> Node {
    Node {
        position_type: PositionType::Absolute,
        left: px(x),
        top: px(y),
        width: px(width),
        height: px(height),
        ..default()
    }
}

// TArmyUnitLine::InstallViews creates the controls for each stationed unit.
fn bind_unit(
    commands: &mut Commands,
    parent: Entity,
    assets: &mut RetailUiAssets,
    row: GarrisonRow,
) {
    let unit = row.unit;
    let portrait = commands
        .spawn((
            ChildOf(parent),
            rect(0, 0, 63, 49),
            Button,
            ImageNode::new(assets.keyed_picture(PictureId::new(0xdb8), 0x10)),
            HoverHelpText(
                assets.get_string(0x2726, row.kind.tactical_category().into_usize() as u16),
            ),
        ))
        .id();
    if row.militia {
        commands.entity(portrait).insert(InteractionDisabled);
    } else {
        commands.entity(portrait).observe(
            move |_: On<Activate>,
                  keys: Res<ButtonInput<KeyCode>>,
                  mut session: ResMut<GameSession>| {
                let dismiss = keys.any_pressed([KeyCode::ControlLeft, KeyCode::ControlRight]);
                session.game.toggle_garrison_unit_ready(unit, dismiss);
            },
        );
    }
    let text = |style| {
        let (font, layout, height, _) = assets.text_style(style);
        (
            Text::default(),
            font,
            layout.with_no_wrap(),
            height,
            TextColor(Color::srgb_u8(0x4b, 0x47, 0x1c)),
        )
    };
    let name = commands
        .spawn((
            ChildOf(parent),
            rect(64, 0, 128, 24),
            Button,
            text(RetailTextStylePreset::built(12, -2)),
            HoverHelpText(assets.get_string(0x2746, 1)),
        ))
        .observe(move |_: On<Activate>, mut commands: Commands| {
            let (modal, _) = spawn_modal_window(&mut commands, generated::mapview_3508());
            commands
                .entity(modal)
                .insert((Prompt::Rename(unit), DespawnOnExit(AppState::StrategicMap)));
        })
        .id();
    let order = commands
        .spawn((
            ChildOf(parent),
            rect(64, 20, 167, 14),
            Pickable::IGNORE,
            text(RetailTextStylePreset::explicit(2, 0, 9, -2)),
        ))
        .id();
    commands.entity(parent).insert(UnitLine {
        unit,
        portrait,
        portrait_bias: 0.,
        name,
        order,
    });

    if let Some(cost) = row.upgrade {
        let arms = cost.arms.to_string();
        let cash = format_currency(i32::from(cost.cash));
        let hint = if cost.fuel == 0 {
            assets.fill_brackets(&assets.get_string(0x2746, 2), &[&arms, &cash])
        } else {
            assets.fill_brackets(
                &assets.get_string(0x2746, 6),
                &[&arms, &cost.fuel.to_string(), &cash],
            )
        };
        commands
            .spawn((
                ChildOf(parent),
                rect(196, 0, 19, 18),
                crate::ui::retail::RetailTag(fourcc!("upgr")),
                Button,
                HoverHelpText(hint),
                ImageNode {
                    image: assets.keyed_picture(PictureId::new(0xdae), 0x10),
                    rect: Some(Rect::new(0., 0., 19., 18.)),
                    ..default()
                },
            ))
            .observe(
                move |event: On<Activate>,
                      mut session: ResMut<GameSession>,
                      mut commands: Commands,
                      mut lines: Query<&mut UnitLine>| {
                    if session.game.upgrade_garrison_unit(unit) {
                        // TArmyUnitView resets the checked frame to +64 on upgrade.
                        // Subsequent checkbox transitions still move by frameWidth (63).
                        if session.game.military_unit(unit).unwrap().order().code()
                            == MilitaryOrderCode::Idle
                            && !row.militia
                        {
                            lines.get_mut(parent).unwrap().portrait_bias = 1.;
                        }
                        commands.entity(event.entity).despawn();
                    } else {
                        spawn_linger_dialog(
                            &mut commands,
                            Prompt::CannotUpgrade,
                            AppState::StrategicMap,
                        );
                    }
                },
            )
            .observe(
                |event: On<Add<Pressed>>, mut images: Query<&mut ImageNode>| {
                    if let Ok(mut image) = images.get_mut(event.entity) {
                        image.rect = Some(Rect::new(19., 0., 38., 18.));
                    }
                },
            )
            .observe(
                |event: On<Remove<Pressed>>, mut images: Query<&mut ImageNode>| {
                    if let Ok(mut image) = images.get_mut(event.entity) {
                        image.rect = Some(Rect::new(0., 0., 19., 18.));
                    }
                },
            );
    }

    // TArmyUnitView::Draw reads strength and experience from the shared overlay.
    let strip = assets.keyed_picture(PictureId::new(800), 0x10);
    let segments = (i32::from(row.strength) / 25 + 1).clamp(1, 20);
    let y = if segments < 5 {
        26
    } else if segments > 14 {
        10
    } else {
        18
    };
    let experience =
        i32::from(row.experience / 100) * 11 + i32::from(row.experience % 100 >= 50) * 5;
    for (x, top, width, height, source_y) in [
        (67, 38, segments * 4 - 1, 7, y),
        (148, 24, experience, 10, 0),
    ] {
        if width > 0 {
            commands.spawn((
                ChildOf(parent),
                rect(x, top, width, height),
                Pickable::IGNORE,
                ImageNode {
                    image: strip.clone(),
                    rect: Some(Rect::new(
                        0.,
                        source_y as f32,
                        width as f32,
                        (source_y + height) as f32,
                    )),
                    ..default()
                },
            ));
        }
    }
    commands.spawn((
        ChildOf(parent),
        Node {
            border: UiRect {
                top: px(0),
                ..UiRect::all(px(1))
            },
            ..rect(65, 33, 83, 7)
        },
        BorderColor::all(assets.palette_color(0x13)),
        Pickable::IGNORE,
    ));
}

fn project_units(
    session: Res<GameSession>,
    assets: Res<crate::RetailAssetsResource>,
    lines: Query<Ref<UnitLine>>,
    mut texts: Query<&mut Text>,
    mut icons: Query<(&mut ImageNode, Has<Pressed>)>,
) {
    for line in &lines {
        let Some(unit) = session.game.military_unit(line.unit) else {
            continue;
        };
        let (image, pressed) = icons.get_mut(line.portrait).expect("garrison portrait");
        let checked = unit.order().code() == MilitaryOrderCode::Idle
            && unit.unit_type().tactical_category() != ArmyUnitCategory::Garrison;
        let x = f32::from(unit.unit_type().retail()) * 128.
            + line.portrait_bias
            + if checked || pressed { 63. } else { 0. };
        image
            .map_unchanged(|node| &mut node.rect)
            .set_if_neq(Some(Rect::new(x, 0., x + 63., 48.)));
        if !line.is_added() && !session.is_changed() {
            continue;
        }
        let order = match unit.order().code() {
            MilitaryOrderCode::Dismiss => assets.get_string(0x2746, 7),
            code => assets.get_string(0x272c, code.get() as u16),
        };
        texts
            .get_mut(line.order)
            .unwrap()
            .set_if_neq(Text::new(order));
        texts
            .get_mut(line.name)
            .unwrap()
            .set_if_neq(Text::new(unit.name()));
    }
}

fn bind_prompt(
    mut commands: Commands,
    prompts: Query<(Entity, &Prompt), Added<Prompt>>,
    tree: RetailTree,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
) {
    for (root, prompt) in &prompts {
        match *prompt {
            Prompt::Rename(id) => {
                let Some(unit) = session.game.military_unit(id) else {
                    commands.entity(root).despawn();
                    continue;
                };
                let view = tree.view(root);
                let name = view.find(fourcc!("name"));
                let okay = view.find(fourcc!("okay"));
                let cancel = view.find(fourcc!("cncl"));
                commands.entity(view.find(fourcc!("titl"))).insert((
                    Text::new(assets.ui_string(0x2746, 1)),
                    TextColor(assets.palette_color(0x5c)),
                ));
                commands.entity(name).insert((
                    TextColor(assets.palette_color(0x5c)),
                    SelectAllOnFocus,
                    AutoFocus,
                    EditableText {
                        max_characters: Some(24),
                        allow_newlines: false,
                        ..EditableText::new(unit.name())
                    },
                ));
                commands.entity(okay).observe(
                    move |_: On<Activate>,
                          fields: Query<&EditableText>,
                          mut session: ResMut<GameSession>| {
                        session.game.rename_garrison_unit(
                            id,
                            &fields.get(name).expect("unit name").value().to_string(),
                        );
                    },
                );
                dismiss_on_activate(&mut commands, okay, root);
                dismiss_on_activate(&mut commands, cancel, root);
                bind_modal_keys(&mut commands, root, Some(okay), Some(cancel));
            }
            Prompt::ConfirmDismissal(province) => {
                let linger = bind_linger_dialog(&mut commands, root, &tree);
                let body = assets.ui_string(0x2746, 9);
                linger.set_body(&mut commands, &mut assets, body);
                commands
                    .entity(linger.okay)
                    .remove::<InteractionDisabled>()
                    .observe(
                        move |_: On<Activate>,
                              mut commands: Commands,
                              mut session: ResMut<GameSession>| {
                            dismiss_units(&mut commands, &mut session.game, province);
                        },
                    );
                commands
                    .entity(linger.cancel)
                    .remove::<InteractionDisabled>();
            }
            Prompt::CannotUpgrade => {
                let linger = bind_linger_dialog(&mut commands, root, &tree);
                let body = assets.get_string(0x2745, 3);
                linger.set_body(&mut commands, &mut assets, body);
                commands.entity(linger.okay).remove::<InteractionDisabled>();
                commands.entity(linger.cancel).insert(Visibility::Hidden);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, test_support};
    use bevy::ecs::system::RunSystemOnce;
    use imperialism_formats::FourCc;

    fn activate(app: &mut App, entity: Entity) {
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        app.update();
    }

    fn control<T: Component>(app: &mut App, tag: FourCc) -> Entity {
        let world = app.world_mut();
        let root = world
            .query_filtered::<Entity, With<T>>()
            .single(world)
            .unwrap();
        world
            .run_system_once(move |tree: RetailTree| tree.find(root, tag))
            .unwrap()
    }

    fn open_garrison(app: &mut App, province: ProvinceId) {
        spawn_garrison(&mut app.world_mut().commands(), province);
        app.world_mut().flush();
        app.update();
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn garrison_renames_marks_and_confirms_dismissal() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let province = ProvinceId::all()
            .find(|&p| parts.map.provinces[p].owner() == Some(nation))
            .unwrap();
        let next = parts.unit_ids.current() + 1;
        parts.unit_ids = UnitIdAllocator::from_retail(next);
        let major = MajorNationId::from_nation(nation).unwrap();
        parts.technology.military_unit_ability_active_by_nation[major]
            [MilitaryUnitKind::MechanizedInfantry] = true;
        let id = MilitaryUnitId::from_serialized(next);
        parts.military_units.insert(
            id,
            MilitaryUnitState::new(
                nation,
                MilitaryUnitKind::Scouts,
                Some(province),
                MilitaryOrder::idle([Some(province); 3], [Some(province); 3]),
                nation,
                0,
                true,
                "Scouts".to_string(),
                500,
                MilitaryEra::First,
                150,
                0,
            ),
        );
        ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.init_resource::<ButtonInput<KeyCode>>();
        super::super::register(&mut app);
        app.update();
        open_garrison(&mut app, province);
        let world = app.world_mut();
        let (row, line) = world
            .query::<(Entity, &UnitLine)>()
            .iter(world)
            .find(|(_, line)| line.unit == id)
            .unwrap();
        let (portrait, name, order) = (line.portrait, line.name, line.order);
        assert_eq!(world.get::<Text>(name).unwrap().0, "Scouts");
        let initial_icon = world.get::<ImageNode>(portrait).unwrap().rect;
        // The beginning-of-game city has no fuel for mechanized infantry.
        let upgrade = world
            .run_system_once(move |tree: RetailTree| tree.find(row, fourcc!("upgr")))
            .unwrap();
        activate(&mut app, upgrade);
        let close = control::<Prompt>(&mut app, fourcc!("okay"));
        activate(&mut app, close);
        assert!(app.world().get::<Button>(upgrade).is_some());
        assert_eq!(
            app.world()
                .resource::<GameSession>()
                .game
                .military_unit(id)
                .unwrap()
                .unit_type(),
            MilitaryUnitKind::Scouts
        );

        for (button, expected) in [(fourcc!("cncl"), "Scouts"), (fourcc!("okay"), "Veterans")] {
            activate(&mut app, name);
            let field = control::<Prompt>(&mut app, fourcc!("name"));
            let edit = app.world().get::<EditableText>(field).unwrap();
            assert_eq!(edit.value().to_string(), "Scouts");
            assert_eq!(edit.max_characters, Some(24));
            app.world_mut()
                .entity_mut(field)
                .insert(EditableText::new("Veterans"));
            let close = control::<Prompt>(&mut app, button);
            activate(&mut app, close);
            assert_eq!(app.world().get::<Text>(name).unwrap().0, expected);
        }
        activate(&mut app, portrait);
        let world = app.world();
        assert_eq!(
            world
                .resource::<GameSession>()
                .game
                .military_unit(id)
                .unwrap()
                .order()
                .code(),
            MilitaryOrderCode::Latr
        );
        assert_ne!(world.get::<ImageNode>(portrait).unwrap().rect, initial_icon);
        assert_eq!(
            world.get::<Text>(order).unwrap().0,
            world
                .resource::<crate::RetailAssetsResource>()
                .get_string(0x272c, 3)
        );
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .press(KeyCode::ControlLeft);
        activate(&mut app, portrait);
        assert!(
            app.world()
                .resource::<GameSession>()
                .game
                .garrison_dismissals(province)
                .next()
                .is_some()
        );
        for (button, keep) in [(fourcc!("cncl"), true), (fourcc!("okay"), false)] {
            let close = control::<GarrisonDialog>(&mut app, fourcc!("okay"));
            activate(&mut app, close);
            let confirm = control::<Prompt>(&mut app, button);
            activate(&mut app, confirm);
            assert_eq!(
                app.world()
                    .resource::<GameSession>()
                    .game
                    .military_unit(id)
                    .is_some(),
                keep
            );
            if keep {
                open_garrison(&mut app, province);
            }
        }
        Ok(())
    }
}
