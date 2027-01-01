use super::*;
use crate::ui::retail::SceneParts;
use crate::ui::{GamePreferences, generated, hover_help::HoverHelpText};
use bevy::input_focus::AutoFocus;
use bevy::text::EditableText;
use bevy::ui_widgets::SelectAllOnFocus;

#[derive(Component)]
struct UnitLine {
    unit: Entity,
    portrait: Entity,
    portrait_bias: f32,
    name: Entity,
    order: Entity,
}

#[derive(Clone, Copy)]
pub(super) enum NameTarget {
    Unit(Entity),
    Ship { force: Entity, ship: Entity },
}

pub(super) fn bind_rename_button(
    commands: &mut Commands,
    root: Entity,
    row: Entity,
    button: Entity,
    target: NameTarget,
) {
    bind_roster_action(
        commands,
        root,
        row,
        button,
        move |_: On<ScreenAction>, mut commands: Commands| {
            open_dialog(
                &mut commands,
                AppState::StrategicMap,
                generated::mapview_3508(),
                bind_rename,
                |root| (root, target),
            );
        },
    );
}

pub(super) fn register(app: &mut App) {
    app.add_systems(
        Update,
        project_units.run_if(roster_changed::<UnitLine, _>(
            any_match_filter::<
                Or<(
                    Changed<MilitaryOrder>,
                    Changed<MilitaryUnitKind>,
                    Changed<UnitName>,
                )>,
            >,
        )),
    );
}

pub(super) fn bind_garrison(In((root, province)): In<(Entity, ProvinceId)>, world: &mut World) {
    let model = world
        .run_system_cached_with(garrison_model, province)
        .expect("a game is running");
    world
        .run_system_cached_with(show_garrison, (root, province, model))
        .expect("the garrison scene is bound");
}

fn show_garrison(
    In((root, province, model)): In<(Entity, ProvinceId, GarrisonModel)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3500>,
    mut assets: RetailUiAssets,
) {
    let scene = scenes.of(root);
    let mut roster = RosterBuilder::new(scene, GARRISON_LAYOUT);
    for row in model.units {
        let parent = roster.spawn_row_container(&mut commands);
        bind_unit(&mut commands, root, parent, &mut assets, row);
    }
    roster.bind(&mut commands, root, scene, &assets);
    commands.entity(scene.okay).observe(
        move |_: On<DialogChoice>,
              mut commands: Commands,
              turn: Res<TurnState>,
              provinces: Res<ProvinceEntities>,
              units: Query<(&Owner, &StationedIn, &MilitaryOrder, &UnitName)>,
              prefs: Res<GamePreferences>| {
            if garrison_dismissals(provinces[province], &turn, &units)
                .next()
                .is_none()
            {
                return;
            }
            if prefs.turn_alerts_enabled() {
                open_linger_dialog(
                    &mut commands,
                    AppState::StrategicMap,
                    bind_dismissal,
                    |root| (root, province),
                );
            } else {
                commands.run_system_cached_with(dismiss_units, province);
            }
        },
    );
}

fn dismiss_units(
    In(province): In<ProvinceId>,
    mut commands: Commands,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    homes: Query<&HomeTile>,
    units: Query<(&Owner, &StationedIn, &MilitaryOrder, &UnitName)>,
) {
    // TGarrisonView::Close changes the minister portrait only when this specific
    // unit is actually dismissed in the capital, including with alerts disabled.
    let player = turn.active_nation;
    if nations.get(player, &names).map(|name| name.0.as_str()) == Some("Frog")
        && capitol_province(player, &map, &nations, &homes) == Some(province)
        && garrison_dismissals(provinces[province], &turn, &units).any(|name| name == "Snidely")
    {
        commands.insert_resource(crate::ui::linger::AlternateInteriorMinister);
    }
    commands.trigger(DismissMarked {
        province: provinces[province],
    });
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
            move |press: On<ScreenAction>, mut commands: Commands| {
                commands.trigger(ToggleReady {
                    unit,
                    dismiss: press.ctrl,
                });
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
    bind_rename_button(commands, root, parent, name, NameTarget::Unit(unit));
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
    unit: Entity,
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
    let button = commands
        .spawn((
            ChildOf(parent),
            rect(x, 0, 19, 18),
            HoverHelpText(hint),
            ImageNode {
                image: assets.keyed_picture(PictureId::new(0xdae), 0x10),
                rect: Some(Rect::new(0., 0., 19., 18.)),
                ..default()
            },
        ))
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
        )
        .id();
    bind_roster_action(
        commands,
        root,
        parent,
        button,
        move |_: On<ScreenAction>, kinds: Query<&MilitaryUnitKind>, mut commands: Commands| {
            let Ok(&kind) = kinds.get(unit) else {
                return;
            };
            commands.trigger(UpgradeUnit { unit });
            commands.run_system_cached_with(show_upgrade, (unit, kind, parent, button));
        },
    );
}

/// An upgrade that the nation cannot pay for leaves the unit as it was.
fn show_upgrade(
    In((unit, previous, row, button)): In<(Entity, MilitaryUnitKind, Entity, Entity)>,
    units: Query<(&MilitaryUnitKind, &MilitaryOrder)>,
    mut lines: Query<&mut UnitLine>,
    mut commands: Commands,
    assets: Res<crate::RetailAssetsResource>,
) {
    let Ok((kind, order)) = units.get(unit) else {
        return;
    };
    if *kind == previous {
        spawn_text_notice(
            &mut commands,
            AppState::StrategicMap,
            None,
            assets.get_string(0x2745, 3),
        );
        return;
    }
    // TArmyUnitView resets the checked frame to +64 on upgrade.
    // Subsequent checkbox transitions still move by frameWidth (63).
    if let Ok(mut line) = lines.get_mut(row)
        && order.code == MilitaryOrderCode::Idle
        && kind.tactical_category() != ArmyUnitCategory::Garrison
    {
        line.portrait_bias = 1.;
    }
    commands.entity(button).despawn();
}

fn project_units(
    units: Query<(&MilitaryUnitKind, &MilitaryOrder, &UnitName)>,
    assets: Res<crate::RetailAssetsResource>,
    lines: Query<&UnitLine>,
    mut texts: Query<&mut Text>,
    mut icons: Query<(&mut ImageNode, Has<Pressed>)>,
) {
    for line in &lines {
        let Ok((kind, order, name)) = units.get(line.unit) else {
            continue;
        };
        let (image, pressed) = icons.get_mut(line.portrait).expect("garrison portrait");
        let checked = order.code == MilitaryOrderCode::Idle
            && kind.tactical_category() != ArmyUnitCategory::Garrison;
        let x = f32::from(kind.retail()) * 128.
            + line.portrait_bias
            + if checked || pressed { 63. } else { 0. };
        image
            .map_unchanged(|node| &mut node.rect)
            .set_if_neq(Some(Rect::new(x, 0., x + 63., 48.)));
        let order = match order.code {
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
            .set_if_neq(Text::new(&name.0));
    }
}

fn bind_rename(
    In((root, target)): In<(Entity, NameTarget)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3508>,
    names: Query<&UnitName>,
    assets: RetailTextAssets,
) {
    let scene = scenes.of(root);
    let (title, limit, named) = match target {
        NameTarget::Unit(unit) => (1, 24, unit),
        NameTarget::Ship { ship, .. } => (5, 16, ship),
    };
    let current = names.get(named).ok().map(|name| name.0.as_str());
    let Some(current) = current else {
        commands.entity(root).despawn();
        return;
    };
    let name = scene.name;
    let okay = scene.okay;
    let cancel = scene.cncl;
    commands.entity(scene.titl).insert((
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
        move |_: On<DialogChoice>, fields: Query<&EditableText>, mut commands: Commands| {
            let value = fields.get(name).expect("unit name").value().to_string();
            match target {
                NameTarget::Unit(unit) => commands.trigger(RenameUnit { unit, name: value }),
                NameTarget::Ship { force, ship } => {
                    commands.trigger(RenameShip {
                        ship,
                        force,
                        name: value,
                    });
                }
            }
        },
    );
    bind_close_buttons(&mut commands, root, okay, Some(cancel));
}

fn bind_dismissal(
    In((root, province)): In<(Entity, ProvinceId)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger2020>,
    assets: RetailTextAssets,
) {
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    let body = assets.ui_string(0x2746, 9);
    linger.set_confirmation_body(&mut commands, &assets, body);
    commands
        .entity(linger.okay)
        .observe(move |_: On<DialogChoice>, mut commands: Commands| {
            commands.run_system_cached_with(dismiss_units, province);
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, test_support};

    fn activate(app: &mut App, entity: Entity) {
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        app.update();
    }

    /// The prompt above the garrison.
    fn prompt(app: &mut App) -> generated::Linger2020 {
        test_support::scene(app.world_mut())
    }

    fn rename(app: &mut App) -> generated::Mapview3508 {
        test_support::scene(app.world_mut())
    }

    fn garrison_okay(app: &mut App) -> Entity {
        test_support::scene::<generated::Mapview3500>(app.world_mut()).okay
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
            .find(|&p| parts.provinces[p].owner == Some(nation))
            .unwrap();
        let next = parts.unit_ids.current() + 1;
        parts.unit_ids = UnitIdAllocator::from_retail(next);
        let major = MajorNationId::from_nation(nation).unwrap();
        parts.technology.military_unit_ability_active_by_nation[major]
            [MilitaryUnitKind::MechanizedInfantry] = true;
        let id = MilitaryUnitId::from_serialized(next);
        parts.military_units.insert(
            id,
            MilitaryUnitRecord {
                nation,
                unit_type: MilitaryUnitKind::Scouts,
                stationed_province: Some(province),
                order: MilitaryOrderRecord::at(MilitaryOrderCode::Idle, Some(province)),
                roster_id: 0,
                registered: true,
                name: "Scouts".to_string(),
                strength: 500,
                era: MilitaryEra::First,
                experience: 150,
                battle_flags: 0,
            },
        );
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.init_resource::<ButtonInput<KeyCode>>();
        super::super::register(&mut app);
        app.update();
        open_garrison(&mut app, province);
        let unit = test_support::military_unit(id, app.world_mut());
        let world = app.world_mut();
        let (row, line) = world
            .query::<(Entity, &UnitLine)>()
            .iter(world)
            .find(|(_, line)| line.unit == unit)
            .unwrap();
        let (portrait, name, order) = (line.portrait, line.name, line.order);
        assert_eq!(world.get::<Text>(name).unwrap().0, "Scouts");
        let initial_icon = world.get::<ImageNode>(portrait).unwrap().rect;
        // The beginning-of-game city has no fuel for mechanized infantry.
        let upgrade = super::super::row_control(world, row, super::super::UPGRADE_WIDTH);
        let root = world
            .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
            .single(world)?;
        for entity in [upgrade, upgrade, portrait] {
            world.trigger(Activate { entity });
        }
        world.flush();
        test_support::nested_modal(world, root);
        app.update();
        let cancel = prompt(&mut app).cncl;
        assert_eq!(
            app.world().get::<Visibility>(cancel),
            Some(&Visibility::Hidden)
        );
        assert!(app.world().get::<InteractionDisabled>(cancel).is_some());
        let close = prompt(&mut app).okay;
        // The failure notice temporarily owns input above the live garrison.
        activate(&mut app, portrait);
        assert_eq!(
            GameSnapshot::capture(app.world())
                .military_units
                .get(&id)
                .unwrap()
                .order
                .code,
            MilitaryOrderCode::Idle
        );
        assert_eq!(
            app.world().get::<ImageNode>(portrait).unwrap().rect,
            initial_icon
        );
        activate(&mut app, close);
        assert!(app.world().get::<Button>(upgrade).is_some());
        assert_eq!(
            GameSnapshot::capture(app.world())
                .military_units
                .get(&id)
                .unwrap()
                .unit_type,
            MilitaryUnitKind::Scouts
        );

        for (confirm, expected) in [(false, "Scouts"), (true, "Veterans")] {
            activate(&mut app, name);
            let scene = rename(&mut app);
            let field = scene.name;
            let edit = app.world().get::<EditableText>(field).unwrap();
            assert_eq!(edit.value().to_string(), "Scouts");
            assert_eq!(edit.max_characters, Some(24));
            app.world_mut()
                .entity_mut(field)
                .insert(EditableText::new("Veterans"));
            let close = if confirm { scene.okay } else { scene.cncl };
            activate(&mut app, close);
            assert_eq!(app.world().get::<Text>(name).unwrap().0, expected);
        }
        activate(&mut app, portrait);
        let world = app.world();
        assert_eq!(
            GameSnapshot::capture(world)
                .military_units
                .get(&id)
                .unwrap()
                .order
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
        // The press decides, even if Ctrl is released before it takes effect.
        app.world_mut().trigger(Activate { entity: portrait });
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .release(KeyCode::ControlLeft);
        app.world_mut().flush();
        app.update();
        assert!(
            GameSnapshot::capture(app.world())
                .military_units
                .get(&id)
                .is_some_and(|unit| unit.order.code == MilitaryOrderCode::Dismiss)
        );
        for keep in [true, false] {
            let close = garrison_okay(&mut app);
            activate(&mut app, close);
            let scene = prompt(&mut app);
            let confirm = if keep { scene.cncl } else { scene.okay };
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
                GameSnapshot::capture(app.world())
                    .military_units
                    .get(&id)
                    .is_some()
            );
            app.world_mut().despawn(cover);
            activate(&mut app, confirm);
            assert_eq!(
                GameSnapshot::capture(app.world())
                    .military_units
                    .get(&id)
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
