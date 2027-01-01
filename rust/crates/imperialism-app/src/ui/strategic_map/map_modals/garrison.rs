use super::*;
use crate::ui::retail::SceneParts;
use crate::ui::{GamePreferences, generated, hover_help::HoverHelpText};
use bevy::input_focus::AutoFocus;
use bevy::text::EditableText;
use bevy::ui_widgets::SelectAllOnFocus;

#[derive(Component)]
struct UnitLine {
    unit: MilitaryUnitId,
    portrait: Entity,
    portrait_bias: f32,
    name: Entity,
    order: Entity,
}

#[derive(Clone, Copy)]
pub(super) enum NameTarget {
    Unit(MilitaryUnitId),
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
            resource_exists_and_changed::<MilitaryUnits>,
        )),
    );
}

pub(super) fn bind_garrison(
    In((root, province)): In<(Entity, ProvinceId)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3500>,
    mut assets: RetailUiAssets,
    map: Res<MapMgr>,
    technology: Res<TechnologyState>,
    military_units: Res<MilitaryUnits>,
) {
    let scene = scenes.of(root);
    let model = garrison_model(province, &map, &technology, &military_units);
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
              map: Res<MapMgr>,
              nations: Res<Nations>,
              mut military_units: ResMut<MilitaryUnits>,
              mut missions: ResMut<Missions>,
              prefs: Res<GamePreferences>| {
            if garrison_dismissals(province, &turn, &military_units)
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
                dismiss_units(
                    &mut commands,
                    province,
                    &turn,
                    &map,
                    &nations,
                    &mut military_units,
                    &mut missions,
                );
            }
        },
    );
}

fn dismiss_units(
    commands: &mut Commands,
    province: ProvinceId,
    turn: &TurnState,
    map: &MapMgr,
    nations: &Nations,
    military_units: &mut MilitaryUnits,
    missions: &mut Missions,
) {
    // TGarrisonView::Close changes the minister portrait only when this specific
    // unit is actually dismissed in the capital, including with alerts disabled.
    let player = turn.active_nation;
    if nations.display_name(player) == Some("Frog")
        && capitol_province(player, map, nations) == Some(province)
        && garrison_dismissals(province, turn, military_units).any(|unit| unit.name() == "Snidely")
    {
        commands.insert_resource(crate::ui::linger::AlternateInteriorMinister);
    }
    dismiss_garrison_units(province, turn, military_units, missions);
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
            move |press: On<ScreenAction>,
                  turn: Res<TurnState>,
                  mut military_units: ResMut<MilitaryUnits>| {
                let _ = toggle_garrison_unit_ready(unit, press.ctrl, &turn, &mut military_units);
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
        move |_: On<ScreenAction>,
              turn: Res<TurnState>,
              map: Res<MapMgr>,
              technology: Res<TechnologyState>,
              mut nations: ResMut<Nations>,
              mut military_units: ResMut<MilitaryUnits>,
              mut commands: Commands,
              assets: Res<crate::RetailAssetsResource>,
              mut lines: Query<&mut UnitLine>| {
            let upgrade = match book {
                ArmyBook::Garrison => upgrade_garrison_unit(
                    unit,
                    &turn,
                    &technology,
                    &mut nations,
                    &mut military_units,
                ),
                ArmyBook::National => upgrade_army_roster_unit(
                    unit,
                    &turn,
                    &map,
                    &technology,
                    &mut nations,
                    &mut military_units,
                ),
            };
            if upgrade.is_ok() {
                // TArmyUnitView resets the checked frame to +64 on upgrade.
                // Subsequent checkbox transitions still move by frameWidth (63).
                if let Ok(mut line) = lines.get_mut(parent)
                    && let Some(upgraded) = military_units.get(&unit)
                    && upgraded.order().code == MilitaryOrderCode::Idle
                    && upgraded.unit_type().tactical_category() != ArmyUnitCategory::Garrison
                {
                    line.portrait_bias = 1.;
                }
                commands.entity(button).despawn();
            } else {
                spawn_text_notice(
                    &mut commands,
                    AppState::StrategicMap,
                    None,
                    assets.get_string(0x2745, 3),
                );
            }
        },
    );
}

fn project_units(
    military_units: Res<MilitaryUnits>,
    assets: Res<crate::RetailAssetsResource>,
    lines: Query<Ref<UnitLine>>,
    mut texts: Query<&mut Text>,
    mut icons: Query<(&mut ImageNode, Has<Pressed>)>,
) {
    for line in &lines {
        let Some(unit) = military_units.get(&line.unit) else {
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
        if !line.is_added() && !military_units.is_changed() {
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

fn bind_rename(
    In((root, target)): In<(Entity, NameTarget)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3508>,
    military_units: Res<MilitaryUnits>,
    names: Query<&UnitName>,
    assets: RetailTextAssets,
) {
    let scene = scenes.of(root);
    let (title, limit, current) = match target {
        NameTarget::Unit(id) => (1, 24, military_units.get(&id).map(|unit| unit.name())),
        NameTarget::Ship { ship, .. } => (5, 16, names.get(ship).ok().map(|name| name.0.as_str())),
    };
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
        move |_: On<DialogChoice>,
              fields: Query<&EditableText>,
              turn: Res<TurnState>,
              mut military_units: ResMut<MilitaryUnits>,
              mut commands: Commands| {
            let value = fields.get(name).expect("unit name").value().to_string();
            match target {
                NameTarget::Unit(id) => {
                    let _ = rename_garrison_unit(id, &value, &turn, &mut military_units);
                }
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
    commands.entity(linger.okay).observe(
        move |_: On<DialogChoice>,
              mut commands: Commands,
              turn: Res<TurnState>,
              map: Res<MapMgr>,
              nations: Res<Nations>,
              mut military_units: ResMut<MilitaryUnits>,
              mut missions: ResMut<Missions>| {
            dismiss_units(
                &mut commands,
                province,
                &turn,
                &map,
                &nations,
                &mut military_units,
                &mut missions,
            );
        },
    );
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
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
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
                .order()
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
                .unit_type(),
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
        // The press decides, even if Ctrl is released before it takes effect.
        app.world_mut().trigger(Activate { entity: portrait });
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .release(KeyCode::ControlLeft);
        app.world_mut().flush();
        app.update();
        assert!(
            imperialism_core::garrison_dismissals(
                province,
                &GameSnapshot::capture(app.world()).turn,
                &GameSnapshot::capture(app.world()).military_units
            )
            .next()
            .is_some()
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
