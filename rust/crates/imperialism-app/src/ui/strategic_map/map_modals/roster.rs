//! National army/navy books (TMiniArmyView, TMiniShipView) and a task force's TShipView.
use super::super::units::fleet_atlas_picture_id;
use super::*;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::retail::resources::SHIP_ROSTER_ATLAS;
use bevy::text::FontSource;
use imperialism_formats::resolve_retail_text_style;

#[derive(Component)]
struct ShipLine {
    force: TaskForceId,
    ship: ShipId,
    name: Entity,
    portrait: Entity,
}

pub(super) fn register(app: &mut App) {
    app.add_systems(Update, project_ships.run_if(roster_changed::<ShipLine>()));
}

pub(super) enum StrengthBar {
    Garrison,
    Army,
    Navy,
    TaskForce,
}

// The four unit views blit the same 20-segment overlay with different origins.
pub(super) fn spawn_strength_bar(
    commands: &mut Commands,
    parent: Entity,
    assets: &mut RetailUiAssets,
    strength: i16,
    maximum: i16,
    view: StrengthBar,
) {
    let (x, y, left, top, color) = match view {
        StrengthBar::Garrison => (67, 38, 65, 33, assets.palette_color(0x13)),
        StrengthBar::Army => (140, 4, 138, 6, assets.palette_color(0x13)),
        StrengthBar::Navy => (140, 4, 139, 6, assets.palette_color(0x13)),
        StrengthBar::TaskForce => (82, 30, 80, 32, Color::WHITE),
    };
    let segments = (i32::from(strength) * 20 / i32::from(maximum.max(1)) + 1).clamp(1, 20);
    let source_y = match segments {
        1..=4 => 26.,
        5..=14 => 18.,
        _ => 10.,
    };
    let width = segments * 4 - 1;
    commands.spawn((
        ChildOf(parent),
        rect(x, y, width, 7),
        Pickable::IGNORE,
        ImageNode {
            image: assets.keyed_picture(PictureId::new(800), 0x10),
            rect: Some(Rect::new(0., source_y, width as f32, source_y + 7.)),
            ..default()
        },
    ));
    commands.spawn((
        ChildOf(parent),
        Node {
            border: UiRect {
                top: px(0),
                ..UiRect::all(px(1))
            },
            ..rect(left, top, 83, 7)
        },
        BorderColor::all(color),
        Pickable::IGNORE,
    ));
}

fn widths<'a>(
    assets: &RetailTextAssets,
    fonts: &'a Assets<Font>,
    style: RetailTextStylePreset,
) -> impl Fn(char) -> f32 + 'a {
    let (font, _, _, _) = assets.text_style(style);
    let FontSource::Handle(handle) = font.font else {
        unreachable!("retail fonts are registered handles")
    };
    let bytes = &fonts.get(&handle).expect("registered roster font").data;
    resolve_retail_text_style(style)
        .unwrap()
        .glyph_widths(bytes.as_ref())
        .expect("valid roster font")
}

// Both mini views append three periods and measure the resulting name.
fn truncate(label: &str, max_width: f32, width: &impl Fn(char) -> f32) -> String {
    let mut used = 0.;
    let mut end = 0;
    let suffix = 3. * width('.');
    for (offset, ch) in label.char_indices() {
        used += width(ch);
        if used > max_width {
            return format!("{}...", &label[..end]);
        }
        if used + suffix <= max_width {
            end = offset + ch.len_utf8();
        }
    }
    label.to_owned()
}

fn label(assets: &RetailTextAssets, text: String, style: RetailTextStylePreset) -> impl Bundle {
    let (font, layout, height, _) = assets.text_style(style);
    (
        Text::new(text),
        font,
        layout.with_no_wrap(),
        height,
        TextColor(assets.palette_color(0x5c)),
    )
}

const ARMY_NAME: RetailTextStylePreset = RetailTextStylePreset::explicit(0, 0, 12, -2);
const SHIP_NAME: RetailTextStylePreset = RetailTextStylePreset::explicit(2, 0, 12, -2);

pub(super) fn bind_army_roster(
    In(root): In<Entity>,
    mut commands: Commands,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    fonts: Res<Assets<Font>>,
    session: Res<GameSession>,
) {
    let model = session.game.army_roster_model();
    let mut roster = RosterBuilder::new(&tree, root, MINI_ROSTER_LAYOUT);
    spawn_roster_title(
        &mut commands,
        tree.find(root, fourcc!("DLOG")),
        &assets,
        0x2746,
        0xb,
    );
    let width = widths(&assets, &fonts, ARMY_NAME);
    for row in model.units {
        let province = row.province;
        let parent = roster.spawn_row_container(&mut commands);
        commands.entity(parent).insert(Button).observe(
            move |_: On<DialogChoice>,
                  mut map: MapInteraction,
                  mut session: ResMut<GameSession>| {
                map.select_army(&mut session.game, province);
            },
        );
        bind_dialog_choice(&mut commands, parent, root);
        commands.spawn((
            ChildOf(parent),
            rect(10, 0, 100, 18),
            Pickable::IGNORE,
            label(&assets, truncate(&row.name, 100., &width), ARMY_NAME),
        ));
        spawn_strength_bar(
            &mut commands,
            parent,
            &mut assets,
            row.strength,
            500,
            StrengthBar::Army,
        );
        if let Some(cost) = row.upgrade {
            garrison::spawn_upgrade(
                &mut commands,
                root,
                parent,
                &mut assets,
                row.unit,
                cost,
                garrison::ArmyBook::National,
            );
        }
    }
    roster.bind(&mut commands, root, &tree, &assets);
}

pub(super) fn bind_navy_roster(
    In((root, kind)): In<(Entity, NavyRosterKind)>,
    mut commands: Commands,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    fonts: Res<Assets<Font>>,
    session: Res<GameSession>,
) {
    let game = &session.game;
    let layout = match kind {
        NavyRosterKind::Nation => MINI_ROSTER_LAYOUT,
        NavyRosterKind::TaskForce(_) => GARRISON_LAYOUT,
    };
    let mut roster = RosterBuilder::new(&tree, root, layout);
    if kind == NavyRosterKind::Nation {
        spawn_roster_title(
            &mut commands,
            tree.find(root, fourcc!("DLOG")),
            &assets,
            0x2746,
            0xc,
        );
    }
    let width = widths(&assets, &fonts, SHIP_NAME);
    for row in game.navy_roster_rows(kind) {
        let parent = roster.spawn_row_container(&mut commands);
        let max = ship_capabilities(row.ship_type).stock_capacity;
        let view = match kind {
            NavyRosterKind::Nation => {
                bind_mini_ship(&mut commands, root, parent, &mut assets, game, row, &width);
                StrengthBar::Navy
            }
            NavyRosterKind::TaskForce(force) => {
                bind_ship(&mut commands, root, parent, &mut assets, force, row);
                StrengthBar::TaskForce
            }
        };
        spawn_strength_bar(&mut commands, parent, &mut assets, row.strength, max, view);
    }
    roster.bind(&mut commands, root, &tree, &assets);
}

fn bind_mini_ship(
    commands: &mut Commands,
    root: Entity,
    parent: Entity,
    assets: &mut RetailUiAssets,
    game: &GameState,
    row: NavyRosterRow<'_>,
    width: &impl Fn(char) -> f32,
) {
    let ship = row.ship;
    commands.entity(parent).insert(Button).observe(
        move |_: On<DialogChoice>, mut map: MapInteraction, mut session: ResMut<GameSession>| {
            let game = &mut session.game;
            // The order badge is a snapshot. A ship can leave its force while
            // this book is open, so resolve its current orders on activation.
            match game.select_navy_roster_ship(map.selection.navy(), ship) {
                Some(NavyRosterTarget::Focus(focus)) => map.select_navy(game, focus),
                Some(NavyRosterTarget::Order(marker)) => {
                    map.select(game, StrategicSelection::None);
                    if let Some(tile) = marker {
                        map.center_on(game, tile);
                    }
                }
                None => {}
            }
        },
    );
    bind_dialog_choice(commands, parent, root);
    let name = format!(
        "{}{}",
        navy_roster_type_label(assets, row.ship_type),
        row.name
    );
    commands.spawn((
        ChildOf(parent),
        rect(10, 0, 90, 18),
        Pickable::IGNORE,
        label(assets, truncate(&name, 90., width), SHIP_NAME),
    ));
    let badge = match row.order {
        TaskForceOrder::Sail => Some(4),
        TaskForceOrder::Patrol | TaskForceOrder::Transit => Some(5),
        TaskForceOrder::Marines => Some(6),
        TaskForceOrder::Blockade => Some(2),
        TaskForceOrder::Escort => Some(3),
        _ => None,
    };
    let admiral = row.admiral.map(|_| 7 + game.turn().active_nation.get());
    for (left, row) in [(100, admiral), (120, badge)] {
        if let Some(row) = row {
            let y = f32::from(row) * 16.;
            commands.spawn((
                ChildOf(parent),
                rect(left, 0, 16, 16),
                Pickable::IGNORE,
                ImageNode {
                    image: assets.keyed_picture(fleet_atlas_picture_id(game), 0x10),
                    rect: Some(Rect::new(0., y, 16., y + 16.)),
                    ..default()
                },
            ));
        }
    }
}

fn bind_ship(
    commands: &mut Commands,
    root: Entity,
    parent: Entity,
    assets: &mut RetailUiAssets,
    force: TaskForceId,
    row: NavyRosterRow<'_>,
) {
    let ship = row.ship;
    let portrait = commands
        .spawn((
            ChildOf(parent),
            rect(0, 0, 80, 45),
            ImageNode::new(assets.keyed_picture(SHIP_ROSTER_ATLAS, 0x10)),
        ))
        .id();
    bind_roster_action(
        commands,
        root,
        parent,
        portrait,
        move |_: On<ScreenAction>, mut session: ResMut<GameSession>| {
            session.game.toggle_task_force_ship(force, ship);
        },
    );
    if let Some(admiral) = row.admiral {
        commands.spawn((
            ChildOf(parent),
            rect(80, 0, 149, 12),
            Pickable::IGNORE,
            label(
                assets,
                format!("Adm. {admiral}"),
                RetailTextStylePreset::explicit(0, 0, 9, -2),
            ),
        ));
    }
    let name = commands
        .spawn((
            ChildOf(parent),
            rect(80, 12, 149, 16),
            Pickable::IGNORE,
            label(assets, String::new(), SHIP_NAME),
        ))
        .id();
    // TShipLine::InstallViews places the click zone partly over the portrait.
    let rename = commands
        .spawn((
            ChildOf(parent),
            rect(64, 0, 128, 24),
            crate::ui::retail::RetailTag(fourcc!("name")),
            HoverHelpText(assets.get_string(0x2746, 4)),
        ))
        .id();
    garrison::bind_rename_button(
        commands,
        root,
        parent,
        rename,
        garrison::NameTarget::Ship(force, ship),
    );
    commands.entity(parent).insert(ShipLine {
        force,
        ship,
        portrait,
        name,
    });
}

fn project_ships(
    session: Res<GameSession>,
    assets: Res<crate::RetailAssetsResource>,
    lines: Query<Ref<ShipLine>>,
    mut texts: Query<&mut Text>,
    mut icons: Query<(&mut ImageNode, Has<Pressed>)>,
) {
    for line in &lines {
        let Some(ship) = session.game.ship(line.ship) else {
            continue;
        };
        let selected = session
            .game
            .task_force(line.force)
            .and_then(|force| force.ship_selected(line.ship))
            .unwrap_or(false);
        let (image, pressed) = icons.get_mut(line.portrait).expect("ship portrait");
        let x = f32::from(ship.ship_type.roster_ship_offset(selected || pressed));
        image
            .map_unchanged(|node| &mut node.rect)
            .set_if_neq(Some(Rect::new(x, 0., x + 80., 44.)));
        if line.is_added() || session.is_changed() {
            let kind = navy_roster_type_label(&assets, ship.ship_type);
            texts
                .get_mut(line.name)
                .expect("ship name")
                .set_if_neq(Text::new(format!("{kind}{}", ship.name)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::retail::RetailScene;
    use crate::ui::strategic_map::MapSelection;
    use crate::ui::{insert_game_session_world, test_support};
    use bevy::ecs::system::RunSystemOnce;
    use bevy::text::EditableText;

    fn activate(app: &mut App, entity: Entity) {
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        app.update();
    }

    #[test]
    fn roster_ellipsis_reserves_all_periods_and_preserves_whole_characters() {
        let width = |ch| if ch == '.' { 1. } else { 5. };
        assert_eq!(truncate("Étoile", 30., &width), "Étoile");
        assert_eq!(truncate("Étoile", 28., &width), "Étoil...");
        assert_eq!(truncate("Étoile", 27., &width), "Étoi...");
    }

    fn fleet() -> (GameStateParts, TaskForceId, ShipId) {
        let mut parts = test_support::beginning_of_game_parts();
        let force = parts.object_ids.task_force();
        let location = OceanZoneId::new(0);
        let nation = parts.turn.active_nation;
        let mut members = indexmap::IndexMap::new();
        for index in 0..=12 {
            let id = parts.object_ids.ship();
            parts.ships.insert(
                id,
                ShipState {
                    ship_type: ShipType::Frigate,
                    location,
                    aggression: NavalAggression::Balanced,
                    nation,
                    name: format!("Ship {index}"),
                    strength: 900,
                    experience: 0,
                    selection: ShipSelection::Available,
                },
            );
            members.insert(id, false);
        }
        let ship = *members.last().unwrap().0;
        parts.task_forces.insert(
            force,
            TaskForceState::from_parts(
                NavalAggression::Balanced,
                TaskForceOrder::None,
                TaskForceTarget::None,
                location,
                nation,
                false,
                None,
                members,
            ),
        );
        (parts, force, ship)
    }

    fn open_national_book_at(app: &mut App, ship: ShipId) -> Entity {
        let index = app
            .world()
            .resource::<GameSession>()
            .game
            .navy_roster_rows(NavyRosterKind::Nation)
            .iter()
            .position(|row| row.ship == ship)
            .unwrap();
        spawn_navy_roster(&mut app.world_mut().commands(), NavyRosterKind::Nation);
        app.world_mut().flush();
        app.update();
        let world = app.world_mut();
        let [_, panel, _] = roster_controls(world);
        world.get::<Children>(panel).unwrap()[index]
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn national_roster_resolves_ship_membership_when_activated() -> anyhow::Result<()> {
        let (parts, force, ship) = fleet();
        let game = GameState::from_parts(parts);
        let zone = game.ship(ship).unwrap().location;
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), game);
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        for cancel_before_activation in [false, true] {
            let entity = open_national_book_at(&mut app, ship);
            if cancel_before_activation {
                app.world_mut()
                    .resource_mut::<GameSession>()
                    .game
                    .cancel_task_force(force);
            }
            activate(&mut app, entity);
            let selection = app.world().get::<MapSelection>(map_root).unwrap().0;
            let selected = selection.navy_force().expect("ship assembled for orders");
            let game = &app.world().resource::<GameSession>().game;
            assert_eq!(selected != force, cancel_before_activation);
            let fleet = game.task_force(selected).expect("live fleet");
            assert_eq!(fleet.location, zone);
            assert!(fleet.ships().any(|(id, _)| id == ship));
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn national_navy_book_shows_orders_and_visits_the_patrol_marker() -> anyhow::Result<()> {
        let (mut parts, force, ship) = fleet();
        let marker = TileId::new(2000);
        let patrol = parts.task_forces.get_mut(&force).unwrap();
        patrol.order = TaskForceOrder::Patrol;
        patrol.order_marker = Some(marker);
        let nation = parts.turn.active_nation;
        parts.admirals.insert(
            parts.object_ids.admiral(),
            AdmiralState {
                nation,
                name: "Nelson".into(),
                experience: 150,
                ship: Some(ship),
            },
        );
        let loose = parts.object_ids.ship();
        let mut frigate = parts.ships[&ship].clone();
        frigate.name = "Loose ship".into();
        parts.ships.insert(loose, frigate);
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let game = GameState::from_parts(parts);
        let queued = game.task_force(force).unwrap().clone();
        insert_game_session_world(app.world_mut(), game);
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        super::super::register(&mut app);
        app.update();

        // Selecting another ship in the same zone must leave the patrol intact.
        let row = open_national_book_at(&mut app, loose);
        activate(&mut app, row);
        let selection = app.world().get::<MapSelection>(map_root).unwrap();
        let editable = selection.navy_force().expect("loose ship selected");
        let game = &app.world().resource::<GameSession>().game;
        assert_ne!(editable, force);
        assert_eq!(
            game.task_force(editable).unwrap().ship_selected(loose),
            Some(true)
        );
        assert_eq!(game.task_force(force), Some(&queued));

        let row = open_national_book_at(&mut app, ship);
        let world = app.world_mut();
        let badges = world
            .query::<(&ChildOf, &ImageNode)>()
            .iter(world)
            .filter(|(parent, _)| parent.parent() == row)
            .filter_map(|(_, image)| image.rect)
            .filter(|rect| rect.width() == 16.)
            .map(|rect| rect.min.y)
            .collect::<Vec<_>>();
        assert!(badges.contains(&(16. * f32::from(nation.get() + 7))));
        assert!(badges.contains(&(16. * 5.)));
        activate(&mut app, row);
        let selection = app.world().get::<MapSelection>(map_root).unwrap();
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(selection.0, StrategicSelection::None);
        assert_eq!(
            app.world()
                .resource::<crate::ui::StrategicView>()
                .detailed_origin(game),
            game.map().viewport_origin_centered_on(marker)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn navy_roster_toggles_the_live_ship_without_resetting_the_second_page() -> anyhow::Result<()> {
        let (parts, force, ship) = fleet();
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        super::super::register(&mut app);
        app.update();
        spawn_navy_roster(
            &mut app.world_mut().commands(),
            NavyRosterKind::TaskForce(force),
        );
        app.world_mut().flush();
        app.update();
        let [root, panel, next] = roster_controls(app.world_mut());
        let rows = app.world().get::<Children>(panel).unwrap();
        let first = rows[0];
        let row = *rows.last().unwrap();
        assert_eq!(
            app.world().get::<Visibility>(rows[11]),
            Some(&Visibility::Inherited)
        );
        assert_eq!(
            app.world().get::<Visibility>(rows[12]),
            Some(&Visibility::Hidden)
        );
        let line = app.world().get::<ShipLine>(row).unwrap();
        let (portrait, name) = (line.portrait, line.name);
        // Direct activation, like a keyboard shortcut, bypasses pointer picking.
        activate(&mut app, portrait);
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(
            game.task_force(force).unwrap().ship_selected(ship),
            Some(false)
        );
        // The previous page's button is still visible until propagation.
        let world = app.world_mut();
        let stale_edit = world
            .run_system_once(move |tree: RetailTree| tree.find(first, fourcc!("name")))
            .unwrap();
        world.trigger(Activate { entity: next });
        world.trigger(Activate { entity: stale_edit });
        world.flush();
        assert_eq!(
            world
                .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
                .single(world)?,
            root
        );
        app.update();

        let cover = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
        activate(&mut app, portrait);
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(
            game.task_force(force).unwrap().ship_selected(ship),
            Some(false)
        );
        app.world_mut().despawn(cover);

        // A press and release change only the portrait, even with no game writes.
        let game_tick = app.world().resource_ref::<GameSession>().last_changed();
        let portrait_frame = |app: &App| {
            let image = app.world().entity(portrait).get_ref::<ImageNode>().unwrap();
            (image.rect.unwrap().min.x, image.last_changed())
        };
        app.world_mut().entity_mut(portrait).insert(Pressed);
        app.update();
        let held = portrait_frame(&app);
        assert_eq!(held.0, 80.);
        app.update();
        assert_eq!(portrait_frame(&app), held);
        app.world_mut().entity_mut(portrait).remove::<Pressed>();
        app.update();
        assert_eq!(portrait_frame(&app).0, 0.);
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            game_tick
        );

        // Selection may have changed since the observer was bound.
        app.world_mut()
            .resource_mut::<GameSession>()
            .game
            .set_task_force_ship_selected(force, ship, true);
        for expected in [false, true, false] {
            activate(&mut app, portrait);
            assert_eq!(
                app.world()
                    .get::<crate::ui::widgets::PageIndex>(root)
                    .unwrap()
                    .0,
                1
            );
            assert_eq!(
                *app.world().get::<Children>(panel).unwrap().last().unwrap(),
                row
            );
            assert_eq!(
                app.world().get::<Visibility>(row),
                Some(&Visibility::Inherited)
            );
            assert_eq!(
                app.world()
                    .get::<ImageNode>(portrait)
                    .unwrap()
                    .rect
                    .unwrap()
                    .min
                    .x,
                if expected { 80. } else { 0. }
            );
            let game = &app.world().resource::<GameSession>().game;
            assert_eq!(
                game.task_force(force).unwrap().ships().last(),
                Some((ship, expected))
            );
        }

        let edit_button = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(row, fourcc!("name")))
            .unwrap();
        for (tag, expected) in [(fourcc!("cncl"), "Ship 12"), (fourcc!("okay"), "L’Étoile")] {
            app.world_mut().trigger(Activate {
                entity: edit_button,
            });
            activate(&mut app, edit_button);
            let world = app.world_mut();
            let dialog = test_support::nested_modal(world, root);
            let scene = world.get::<Children>(dialog).unwrap()[0];
            assert_eq!(
                world.get::<RetailScene>(scene).unwrap().0,
                "MapView.rsrc:3508"
            );
            let (field, close) = world
                .run_system_once(move |tree: RetailTree| {
                    (tree.find(dialog, fourcc!("name")), tree.find(dialog, tag))
                })
                .unwrap();
            let edit = world.get::<EditableText>(field).unwrap();
            assert_eq!(edit.value().to_string(), "Ship 12");
            assert_eq!(edit.max_characters, Some(16));
            world
                .entity_mut(field)
                .insert(EditableText::new("L’Étoile"));
            activate(&mut app, close);
            assert!(app.world().get::<Text>(name).unwrap().0.ends_with(expected));
            let game = &app.world().resource::<GameSession>().game;
            assert_eq!(game.ship(ship).unwrap().name, expected);
            assert_eq!(
                game.task_force(force).unwrap().ships().last(),
                Some((ship, false))
            );
            assert_eq!(
                app.world()
                    .get::<crate::ui::widgets::PageIndex>(root)
                    .unwrap()
                    .0,
                1
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn army_book_places_upgrades_on_their_own_controls_and_holds_34_entries() -> anyhow::Result<()>
    {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let major = MajorNationId::from_nation(nation).unwrap();
        let province = ProvinceId::all()
            .find(|&p| parts.map.provinces[p].owner() == Some(nation))
            .unwrap();
        parts.military_units.clear();
        let next = parts.unit_ids.current();
        for index in 1..=35 {
            parts.military_units.insert(
                MilitaryUnitId::from_serialized(next + index),
                MilitaryUnitState::new(
                    nation,
                    MilitaryUnitKind::Scouts,
                    Some(province),
                    MilitaryOrder::at(MilitaryOrderCode::Idle, Some(province)),
                    nation,
                    0,
                    true,
                    format!("Scouts {index}"),
                    500,
                    MilitaryEra::First,
                    0,
                    0,
                ),
            );
        }
        parts.unit_ids = UnitIdAllocator::from_retail(next + 35);
        parts.technology.military_unit_ability_active_by_nation[major]
            [MilitaryUnitKind::MechanizedInfantry] = true;
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        super::super::register(&mut app);
        app.update();
        spawn_army_roster(&mut app.world_mut().commands());
        app.world_mut().flush();
        app.update();
        let world = app.world_mut();
        let [root, panel, next] = roster_controls(world);
        let rows = world.get::<Children>(panel).unwrap();
        assert_eq!(
            world.get::<Visibility>(rows[33]),
            Some(&Visibility::Inherited)
        );
        let last = rows[34];
        assert_eq!(world.get::<Visibility>(last), Some(&Visibility::Hidden));
        let first = rows[0];
        let stale = world
            .run_system_once(move |tree: RetailTree| tree.find(first, fourcc!("upgr")))
            .unwrap();
        world.trigger(Activate { entity: next });
        world.flush();
        assert_eq!(world.get::<Visibility>(first), Some(&Visibility::Hidden));
        // Child visibility has not propagated yet. An old activation must
        // neither upgrade a hidden unit nor open the insufficient fuel prompt.
        assert!(world.get::<InheritedVisibility>(stale).unwrap().get());
        world.trigger(Activate { entity: stale });
        world.flush();
        assert!(
            !world
                .query::<&RetailScene>()
                .iter(world)
                .any(|scene| scene.0.ends_with(":2020"))
        );
        app.update();
        let upgrade = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(last, fourcc!("upgr")))
            .unwrap();
        activate(&mut app, upgrade);
        // Insufficient fuel leaves the offer available and the roster open on the same page.
        assert_eq!(
            app.world()
                .get::<crate::ui::widgets::PageIndex>(root)
                .unwrap()
                .0,
            1
        );
        assert!(app.world().get::<Button>(upgrade).is_some());
        let world = app.world_mut();
        assert!(
            world
                .query::<&RetailScene>()
                .iter(world)
                .any(|scene| scene.0.ends_with(":2020"))
        );
        Ok(())
    }
}
