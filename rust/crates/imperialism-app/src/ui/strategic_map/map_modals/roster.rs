//! National army/navy books (TMiniArmyView, TMiniShipView) and a task force's TShipView.
use super::super::units::fleet_atlas_picture_id;
use super::*;
use crate::ui::generated;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::retail::SceneParts;
use crate::ui::retail::resources::SHIP_ROSTER_ATLAS;
use crate::ui::strategic_map::map_interaction::{order_from_map, show_next_centered};
use bevy::text::FontSource;
use imperialism_formats::resolve_retail_text_style;

#[derive(Component)]
struct ShipLine {
    force: Entity,
    ship: Entity,
    name: Entity,
    portrait: Entity,
}

pub(super) fn register(app: &mut App) {
    app.add_systems(
        Update,
        project_ships.run_if(roster_changed::<ShipLine, _>(
            any_match_filter::<Or<(Changed<UnitName>, Changed<JoinsOrder>, Changed<MemberOf>)>>
                .or_eager(any_component_removed::<MemberOf>),
        )),
    );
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

pub(super) fn bind_army_roster(In(root): In<Entity>, world: &mut World) {
    let model = world
        .run_system_cached(army_roster_model)
        .expect("a game is running");
    world
        .run_system_cached_with(show_army_roster, (root, model))
        .expect("the roster scene is bound");
}

fn show_army_roster(
    In((root, model)): In<(Entity, ArmyRosterModel)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3500>,
    mut assets: RetailUiAssets,
    fonts: Res<Assets<Font>>,
) {
    let scene = scenes.of(root);
    let mut roster = RosterBuilder::new(scene, MINI_ROSTER_LAYOUT);
    spawn_roster_title(&mut commands, scene.dlog, &assets, 0x2746, 0xb);
    let width = widths(&assets, &fonts, ARMY_NAME);
    for row in model.units {
        let province = row.province;
        let parent = roster.spawn_row_container(&mut commands);
        commands.entity(parent).insert(Button).observe(
            move |_: On<DialogChoice>, mut commands: Commands| {
                order_from_map(
                    &mut commands,
                    move |from, world| {
                        Some(imperialism_simulation::select_army(from, province, world))
                    },
                    show_next_centered,
                );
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
    roster.bind(&mut commands, root, scene, &assets);
}

pub(super) fn bind_navy_roster(In((root, kind)): In<(Entity, NavyRosterKind)>, world: &mut World) {
    let rows = world
        .run_system_cached_with(navy_roster_rows, kind)
        .expect("a game is running");
    world
        .run_system_cached_with(show_navy_roster, (root, kind, rows))
        .expect("the roster scene is bound");
}

fn show_navy_roster(
    In((root, kind, rows)): In<(Entity, NavyRosterKind, Vec<NavyRosterRow>)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3500>,
    mut assets: RetailUiAssets,
    fonts: Res<Assets<Font>>,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
) {
    let scene = scenes.of(root);

    let layout = match kind {
        NavyRosterKind::Nation => MINI_ROSTER_LAYOUT,
        NavyRosterKind::TaskForce(_) => GARRISON_LAYOUT,
    };
    let mut roster = RosterBuilder::new(scene, layout);
    if kind == NavyRosterKind::Nation {
        spawn_roster_title(&mut commands, scene.dlog, &assets, 0x2746, 0xc);
    }
    let width = widths(&assets, &fonts, SHIP_NAME);
    for row in rows {
        let parent = roster.spawn_row_container(&mut commands);
        let max = ship_capabilities(row.ship_type).stock_capacity;
        let strength = row.strength;
        let view = match kind {
            NavyRosterKind::Nation => {
                bind_mini_ship(
                    &mut commands,
                    root,
                    parent,
                    &mut assets,
                    row,
                    &width,
                    &turn,
                    &technology,
                );
                StrengthBar::Navy
            }
            NavyRosterKind::TaskForce(force) => {
                bind_ship(&mut commands, root, parent, &mut assets, force, row);
                StrengthBar::TaskForce
            }
        };
        spawn_strength_bar(&mut commands, parent, &mut assets, strength, max, view);
    }
    roster.bind(&mut commands, root, scene, &assets);
}

fn show_roster_ship(
    In((next, marker)): In<(StrategicSelection, Option<TileId>)>,
    mut map: MapInteraction,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    civilians: Query<&CivilianLocation>,
    zones: Query<&SeaZone, With<TaskForceId>>,
) {
    if next == StrategicSelection::None {
        map.show(next, &map_state);
        if let Some(tile) = marker {
            map.center_on(tile, &map_state);
        }
    } else {
        map.show_centered(
            next, &turn, &map_state, &ocean, &nations, &homes, &civilians, &zones,
        );
    }
}

fn bind_mini_ship(
    commands: &mut Commands,
    root: Entity,
    parent: Entity,
    assets: &mut RetailUiAssets,
    row: NavyRosterRow,
    width: &impl Fn(char) -> f32,
    turn: &TurnState,
    technology: &TechnologyState,
) {
    let ship = row.ship;
    commands.entity(parent).insert(Button).observe(
        move |_: On<DialogChoice>, mut commands: Commands| {
            // The order badge is a snapshot. A ship can leave its force while
            // this book is open, so resolve its current orders on activation.
            order_from_map(
                &mut commands,
                move |from, world| {
                    imperialism_simulation::select_roster_ship(from, ship, world).ok()
                },
                show_roster_ship,
            );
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
    let admiral = row.admiral.map(|_| 7 + turn.active_nation.get());
    for (left, row) in [(100, admiral), (120, badge)] {
        if let Some(row) = row {
            let y = f32::from(row) * 16.;
            commands.spawn((
                ChildOf(parent),
                rect(left, 0, 16, 16),
                Pickable::IGNORE,
                ImageNode {
                    image: assets.keyed_picture(fleet_atlas_picture_id(turn, technology), 0x10),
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
    force: Entity,
    row: NavyRosterRow,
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
        move |_: On<ScreenAction>, mut commands: Commands| {
            commands.trigger(ToggleShip { ship, force });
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
            HoverHelpText(assets.get_string(0x2746, 4)),
        ))
        .id();
    garrison::bind_rename_button(
        commands,
        root,
        parent,
        rename,
        garrison::NameTarget::Ship { force, ship },
    );
    commands.entity(parent).insert(ShipLine {
        force,
        ship,
        portrait,
        name,
    });
}

fn project_ships(
    ships: Query<(&ShipType, &UnitName, &JoinsOrder, Option<&MemberOf>)>,
    assets: Res<crate::RetailAssetsResource>,
    lines: Query<&ShipLine>,
    mut texts: Query<&mut Text>,
    mut icons: Query<(&mut ImageNode, Has<Pressed>)>,
) {
    for line in &lines {
        let Ok((&ship_type, name, joins, member)) = ships.get(line.ship) else {
            continue;
        };
        let selected = joins.0 && member.is_some_and(|member| member.get() == line.force);
        let (image, pressed) = icons.get_mut(line.portrait).expect("ship portrait");
        let x = f32::from(ship_type.roster_ship_offset(selected || pressed));
        image
            .map_unchanged(|node| &mut node.rect)
            .set_if_neq(Some(Rect::new(x, 0., x + 80., 44.)));
        let kind = navy_roster_type_label(&assets, ship_type);
        texts
            .get_mut(line.name)
            .expect("ship name")
            .set_if_neq(Text::new(format!("{kind}{}", name.0)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::strategic_map::MapSelection;
    use crate::ui::{insert_game_session_world, test_support};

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

    fn fleet() -> (GameSnapshot, TaskForceId, ShipId) {
        let mut parts = test_support::beginning_of_game_parts();
        let force = parts.object_ids.task_force();
        let location = OceanZoneId::new(0);
        let nation = parts.turn.active_nation;
        let mut members = indexmap::IndexMap::new();
        for index in 0..=12 {
            let id = parts.object_ids.ship();
            parts.navy.insert_ship(
                id,
                ShipRecord {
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
        parts
            .navy
            .insert_task_force(
                force,
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    TaskForceOrder::None,
                    TaskForceTarget::None,
                    location,
                    nation,
                    false,
                    None,
                    members,
                ),
            )
            .unwrap();
        (parts, force, ship)
    }

    fn open_national_book_at(app: &mut App, ship: ShipId) -> Entity {
        let ship = test_support::ship(ship, app.world());
        let index = app
            .world_mut()
            .run_system_cached_with(navy_roster_rows, NavyRosterKind::Nation)
            .unwrap()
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
        let game = parts.with_loaded_stacks();
        let zone = game.navy[ship].location;
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), game);
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        for cancel_before_activation in [false, true] {
            let entity = open_national_book_at(&mut app, ship);
            if cancel_before_activation {
                let force = test_support::task_force(force, app.world());
                cancel_task_force(force, app.world_mut());
            }
            activate(&mut app, entity);
            let selection = app.world().get::<MapSelection>(map_root).unwrap().0;
            let selected = selection.navy_force().expect("ship assembled for orders");
            let selected = *app.world().get::<TaskForceId>(selected).unwrap();
            let game = GameSnapshot::capture(app.world());
            assert_eq!(selected != force, cancel_before_activation);
            let fleet = &game.navy[selected];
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
        let admirals = parts.navy.admirals().map(|(id, a)| (id, a.clone()));
        let ships = parts.navy.ships().map(|(id, ship)| (id, ship.clone()));
        let mut patrol = parts.navy[force].clone();
        patrol.order = TaskForceOrder::Patrol;
        patrol.order_marker = Some(marker);
        parts.navy = NavyRecord::from_parts(ships, admirals, [(force, patrol)]).unwrap();
        let nation = parts.turn.active_nation;
        parts
            .navy
            .insert_admiral(
                parts.object_ids.admiral(),
                AdmiralRecord {
                    nation,
                    name: "Nelson".into(),
                    experience: 150,
                    ship: Some(ship),
                },
            )
            .unwrap();
        let loose = parts.object_ids.ship();
        let mut frigate = parts.navy[ship].clone();
        frigate.name = "Loose ship".into();
        parts.navy.insert_ship(loose, frigate);
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let game = parts.with_loaded_stacks();
        let queued = game.navy[force].clone();
        insert_game_session_world(app.world_mut(), game);
        let map_root = app.world_mut().spawn(MapSelection::default()).id();
        super::super::register(&mut app);
        app.update();

        // Selecting another ship in the same zone must leave the patrol intact.
        let row = open_national_book_at(&mut app, loose);
        activate(&mut app, row);
        let selection = app.world().get::<MapSelection>(map_root).unwrap();
        let editable = selection.navy_force().expect("loose ship selected");
        let editable = *app.world().get::<TaskForceId>(editable).unwrap();
        let game = GameSnapshot::capture(app.world());
        assert_ne!(editable, force);
        assert_eq!(game.navy[editable].ship_selected(loose), Some(true));
        assert_eq!(game.navy[force], queued);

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
        let game = GameSnapshot::capture(app.world());
        assert_eq!(selection.0, StrategicSelection::None);
        assert_eq!(
            app.world()
                .resource::<crate::ui::StrategicView>()
                .detailed_origin(&game.map),
            game.map.viewport_origin_centered_on(marker)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn navy_roster_toggles_the_live_ship_without_resetting_the_second_page() -> anyhow::Result<()> {
        let (parts, force, ship) = fleet();
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        super::super::register(&mut app);
        app.update();
        let force_entity = test_support::task_force(force, app.world());
        spawn_navy_roster(
            &mut app.world_mut().commands(),
            NavyRosterKind::TaskForce(force_entity),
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
        let game = GameSnapshot::capture(app.world());
        assert_eq!(game.navy[force].ship_selected(ship), Some(false));
        // The previous page's button is still visible until propagation.
        let world = app.world_mut();
        let stale_edit = row_control(world, first, RENAME_WIDTH);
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
        let game = GameSnapshot::capture(app.world());
        assert_eq!(game.navy[force].ship_selected(ship), Some(false));
        app.world_mut().despawn(cover);

        // A press and release change only the portrait, even with no game writes.
        let game_tick = test_support::game_ticks(app.world_mut());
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
        assert_eq!(test_support::game_ticks(app.world_mut()), game_tick);

        // Selection may have changed since the observer was bound.
        let ship_entity = test_support::ship(ship, app.world());
        app.world_mut().trigger(ToggleShip {
            ship: ship_entity,
            force: force_entity,
        });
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
            let game = GameSnapshot::capture(app.world());
            assert_eq!(game.navy[force].ships().last(), Some((ship, expected)));
        }

        let edit_button = row_control(app.world(), row, RENAME_WIDTH);
        for (confirm, expected) in [(false, "Ship 12"), (true, "L’Étoile")] {
            app.world_mut().trigger(Activate {
                entity: edit_button,
            });
            activate(&mut app, edit_button);
            let world = app.world_mut();
            let dialog = test_support::nested_modal(world, root);
            let scene = test_support::scene_in::<generated::Mapview3508>(world, dialog);
            let field = scene.name;
            let close = if confirm { scene.okay } else { scene.cncl };
            let edit = world.get::<EditableText>(field).unwrap();
            assert_eq!(edit.value().to_string(), "Ship 12");
            assert_eq!(edit.max_characters, Some(16));
            world
                .entity_mut(field)
                .insert(EditableText::new("L’Étoile"));
            activate(&mut app, close);
            assert!(app.world().get::<Text>(name).unwrap().0.ends_with(expected));
            let game = GameSnapshot::capture(app.world());
            assert_eq!(game.navy[ship].name, expected);
            assert_eq!(game.navy[force].ships().last(), Some((ship, false)));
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
            .find(|&p| parts.provinces[p].owner == Some(nation))
            .unwrap();
        parts.military_units.clear();
        let next = parts.unit_ids.current();
        for index in 1..=35 {
            parts.military_units.insert(
                MilitaryUnitId::from_serialized(next + index),
                MilitaryUnitRecord {
                    nation,
                    unit_type: MilitaryUnitKind::Scouts,
                    stationed_province: Some(province),
                    order: MilitaryOrderRecord::at(MilitaryOrderCode::Idle, Some(province)),
                    roster_id: 0,
                    registered: true,
                    name: format!("Scouts {index}"),
                    strength: 500,
                    era: MilitaryEra::First,
                    experience: 0,
                    battle_flags: 0,
                },
            );
        }
        parts.unit_ids = UnitIdAllocator::from_retail(next + 35);
        parts.technology.military_unit_ability_active_by_nation[major]
            [MilitaryUnitKind::MechanizedInfantry] = true;
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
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
        let stale = row_control(world, first, UPGRADE_WIDTH);
        world.trigger(Activate { entity: next });
        world.flush();
        assert_eq!(world.get::<Visibility>(first), Some(&Visibility::Hidden));
        // Child visibility has not propagated yet. An old activation must
        // neither upgrade a hidden unit nor open the insufficient fuel prompt.
        assert!(world.get::<InheritedVisibility>(stale).unwrap().get());
        world.trigger(Activate { entity: stale });
        world.flush();
        assert!(
            world
                .query::<&generated::Linger2020>()
                .iter(world)
                .next()
                .is_none()
        );
        app.update();
        let upgrade = row_control(app.world(), last, UPGRADE_WIDTH);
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
                .query::<&generated::Linger2020>()
                .iter(world)
                .next()
                .is_some()
        );
        Ok(())
    }
}
