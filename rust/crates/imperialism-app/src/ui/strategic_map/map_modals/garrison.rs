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
    Rename(NameTarget),
    ConfirmDismissal(ProvinceId),
    CannotUpgrade,
}

#[derive(Clone, Copy)]
pub(super) enum NameTarget {
    Unit(MilitaryUnitId),
    Ship(TaskForceId, ShipId),
}

pub(super) fn spawn_rename_prompt(commands: &mut Commands, target: NameTarget) {
    spawn_modal_window(
        commands,
        generated::mapview_3508(),
        Prompt::Rename(target),
        AppState::StrategicMap,
    );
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
        let mut roster = RosterBuilder::new(&tree, root, GARRISON_LAYOUT);
        for row in model.units {
            let parent = roster.spawn_row_container(&mut commands);
            bind_unit(&mut commands, root, parent, &mut assets, row);
        }
        roster.bind(&mut commands, root);
        // The common roster close handler dismisses this window in either case.
        commands.entity(tree.find(root, fourcc!("okay"))).observe(
            move |_: On<DialogChoice>,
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

// TArmyUnitLine::InstallViews creates the controls for each stationed unit.
fn bind_unit(
    commands: &mut Commands,
    root: Entity,
    parent: Entity,
    assets: &mut RetailUiAssets,
    row: GarrisonRow,
) {
    let unit = row.unit;
    let portrait = commands
        .spawn((
            ChildOf(parent),
            rect(0, 0, 63, 49),
            ImageNode::new(assets.keyed_picture(PictureId::new(0xdb8), 0x10)),
            HoverHelpText(
                assets.get_string(0x2726, row.kind.tactical_category().into_usize() as u16),
            ),
        ))
        .id();
    if row.militia {
        commands
            .entity(portrait)
            .insert((Button, InteractionDisabled));
    } else {
        bind_roster_action(
            commands,
            root,
            parent,
            portrait,
            move |_: On<ScreenAction>,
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
            text(RetailTextStylePreset::built(12, -2)),
            HoverHelpText(assets.get_string(0x2746, 1)),
        ))
        .id();
    bind_roster_action(
        commands,
        root,
        parent,
        name,
        move |_: On<ScreenAction>, mut commands: Commands| {
            spawn_rename_prompt(&mut commands, NameTarget::Unit(unit));
        },
    );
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
        spawn_upgrade(
            commands,
            root,
            parent,
            assets,
            unit,
            cost,
            ArmyBook::Garrison,
        );
    }

    // TArmyUnitView::Draw reads strength and experience from the shared overlay.
    spawn_strength_bar(
        commands,
        parent,
        assets,
        row.strength,
        500,
        StrengthBar::Garrison,
    );
    let experience =
        i32::from(row.experience / 100) * 11 + i32::from(row.experience % 100 >= 50) * 5;
    if experience > 0 {
        commands.spawn((
            ChildOf(parent),
            rect(148, 24, experience, 10),
            Pickable::IGNORE,
            ImageNode {
                image: assets.keyed_picture(PictureId::new(800), 0x10),
                rect: Some(Rect::new(0., 0., experience as f32, 10.)),
                ..default()
            },
        ));
    }
}

#[derive(Clone, Copy)]
pub(super) enum ArmyBook {
    Garrison,
    National,
}

// TMiniArmyLine and TArmyUnitLine use the same pricing, help, button and failure dialog.
pub(super) fn spawn_upgrade(
    commands: &mut Commands,
    root: Entity,
    parent: Entity,
    assets: &mut RetailUiAssets,
    unit: MilitaryUnitId,
    cost: GarrisonUpgrade,
    book: ArmyBook,
) {
    let x = match book {
        ArmyBook::Garrison => 196,
        ArmyBook::National => 115,
    };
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
    let upgrade = commands
        .spawn((
            ChildOf(parent),
            rect(x, 0, 19, 18),
            crate::ui::retail::RetailTag(fourcc!("upgr")),
            HoverHelpText(hint),
            ImageNode {
                image: assets.keyed_picture(PictureId::new(0xdae), 0x10),
                rect: Some(Rect::new(0., 0., 19., 18.)),
                ..default()
            },
        ))
        .id();
    bind_roster_action(
        commands,
        root,
        parent,
        upgrade,
        move |event: On<ScreenAction>,
              mut session: ResMut<GameSession>,
              mut commands: Commands,
              mut lines: Query<&mut UnitLine>| {
            let success = match book {
                ArmyBook::Garrison => session.game.upgrade_garrison_unit(unit),
                ArmyBook::National => session.game.upgrade_army_roster_unit(unit),
            };
            if success {
                // TArmyUnitView resets the checked frame to +64 on upgrade.
                // Subsequent checkbox transitions still move by frameWidth (63).
                if let Ok(mut line) = lines.get_mut(parent)
                    && let Some(upgraded) = session.game.military_unit(unit)
                    && upgraded.order().code == MilitaryOrderCode::Idle
                    && upgraded.unit_type().tactical_category() != ArmyUnitCategory::Garrison
                {
                    line.portrait_bias = 1.;
                }
                commands.entity(event.entity).despawn();
            } else {
                spawn_linger_dialog(&mut commands, Prompt::CannotUpgrade, AppState::StrategicMap);
            }
        },
    );
    commands
        .entity(upgrade)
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
        let checked = unit.order().code == MilitaryOrderCode::Idle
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
        let order = match unit.order().code {
            MilitaryOrderCode::Dismiss => assets.get_string(0x2746, 7),
            code => assets.get_string(0x272c, code as u16),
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
    assets: RetailTextAssets,
) {
    for (root, prompt) in &prompts {
        match *prompt {
            Prompt::Rename(target) => {
                let (title, limit, current) = match target {
                    NameTarget::Unit(id) => (
                        1,
                        24,
                        session.game.military_unit(id).map(|unit| unit.name()),
                    ),
                    NameTarget::Ship(_, ship) => (
                        5,
                        16,
                        session.game.ship(ship).map(|ship| ship.name.as_str()),
                    ),
                };
                let Some(current) = current else {
                    commands.entity(root).despawn();
                    continue;
                };
                let view = tree.view(root);
                let name = view.find(fourcc!("name"));
                let okay = view.find(fourcc!("okay"));
                let cancel = view.find(fourcc!("cncl"));
                commands.entity(view.find(fourcc!("titl"))).insert((
                    Text::new(assets.ui_string(0x2746, title)),
                    TextColor(assets.palette_color(0x5c)),
                ));
                commands.entity(name).insert((
                    TextColor(assets.palette_color(0x5c)),
                    SelectAllOnFocus,
                    AutoFocus,
                    EditableText {
                        max_characters: Some(limit),
                        allow_newlines: false,
                        ..EditableText::new(current)
                    },
                ));
                commands.entity(okay).observe(
                    move |_: On<DialogChoice>,
                          fields: Query<&EditableText>,
                          mut session: ResMut<GameSession>| {
                        let value = fields.get(name).expect("unit name").value().to_string();
                        match target {
                            NameTarget::Unit(id) => session.game.rename_garrison_unit(id, &value),
                            NameTarget::Ship(force, ship) => {
                                session.game.rename_task_force_ship(force, ship, &value)
                            }
                        }
                    },
                );
                bind_dialog_choice(&mut commands, okay, root);
                bind_dialog_choice(&mut commands, cancel, root);
                bind_modal_keys(&mut commands, root, Some(okay), Some(cancel));
            }
            Prompt::ConfirmDismissal(province) => {
                let linger = bind_linger_dialog(&mut commands, root, &tree);
                let body = assets.ui_string(0x2746, 9);
                linger.set_confirmation_body(&mut commands, &assets, body);
                commands.entity(linger.okay).observe(
                    move |_: On<DialogChoice>,
                          mut commands: Commands,
                          mut session: ResMut<GameSession>| {
                        dismiss_units(&mut commands, &mut session.game, province);
                    },
                );
            }
            Prompt::CannotUpgrade => {
                let linger = bind_linger_dialog(&mut commands, root, &tree);
                let body = assets.get_string(0x2745, 3);
                linger.set_notice_body(&mut commands, &assets, body);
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
                MilitaryOrder::at(MilitaryOrderCode::Idle, Some(province)),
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
        let cancel = control::<Prompt>(&mut app, fourcc!("cncl"));
        assert_eq!(
            app.world().get::<Visibility>(cancel),
            Some(&Visibility::Hidden)
        );
        assert!(app.world().get::<InteractionDisabled>(cancel).is_some());
        // The upgrade warning covers the garrison without hiding its rows.
        activate(&mut app, portrait);
        assert_eq!(
            app.world()
                .resource::<GameSession>()
                .game
                .military_unit(id)
                .unwrap()
                .order()
                .code,
            MilitaryOrderCode::Idle
        );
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
                .code,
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
            assert!(app.world().get::<InteractionDisabled>(confirm).is_none());
            assert!(
                app.world()
                    .get::<InheritedVisibility>(confirm)
                    .unwrap()
                    .get()
            );
            let cover = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
            activate(&mut app, confirm);
            assert!(app.world().get_entity(confirm).is_ok());
            assert!(
                app.world()
                    .resource::<GameSession>()
                    .game
                    .military_unit(id)
                    .is_some()
            );
            app.world_mut().despawn(cover);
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
