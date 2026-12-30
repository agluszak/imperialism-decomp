use super::*;

#[derive(Component)]
pub(in crate::ui::city) struct CityBuildingDialog {
    pub(in crate::ui::city) slot: CityFacilitySlot,
}

#[derive(EntityEvent)]
struct OpenBuilding {
    entity: Entity,
    slot: CityFacilitySlot,
}

pub(super) fn bind_canvas_input(commands: &mut Commands, canvas: Entity) {
    use crate::ui::session::screen_control_accepts_input;

    commands
        .entity(canvas)
        .observe(on_city_canvas_click.run_if(screen_control_accepts_input(canvas)))
        .observe(open_building.run_if(screen_control_accepts_input(canvas)));
}

fn on_city_canvas_click(
    click: On<PointerClick>,
    canvases: Query<&CityCanvas>,
    mut commands: Commands,
) {
    if click.original_event_target() != click.entity {
        return;
    }
    let canvas = canvases.get(click.entity).expect("bound city canvas");
    if let Some(position) = click.hit.position
        && let Some(slot) = canvas.building_at(position.truncate())
    {
        // Capture the hit now. An earlier click can open this building or
        // a construction modal before the queued request runs.
        commands.trigger(OpenBuilding {
            entity: click.entity,
            slot,
        });
    }
}

fn open_building(
    request: On<OpenBuilding>,
    dialogs: Query<&CityBuildingDialog>,
    mut audio: crate::media::RetailAudioAssets,
    mut session: ResMut<GameSession>,
    mut commands: Commands,
) {
    let slot = request.slot;
    let nation = session.active_major_nation();
    if dialogs.iter().any(|dialog| dialog.slot == slot) {
        return;
    }
    match city_building_click(&session.game, nation, slot) {
        Some(CityBuildingClick::Construction) => {
            open_city_construction_dialog(&mut commands, &mut session, slot);
        }
        Some(CityBuildingClick::Production) => {
            // TCityProductionView::DoMouseCommand, g_cityBuildingSoundCueOffsets
            const BUILDING_SOUND_OFFSETS: [u16; CityFacilitySlot::COUNT] =
                [2, 3, 4, 5, 0, 1, 6, 10, 11, 12, 13, 7, 8, 9, 14, 35];
            let sound = SoundId::new(3000 + BUILDING_SOUND_OFFSETS[usize::from(slot.retail())]);
            audio.play(&mut commands, sound);
            open_city_dialog(&mut commands, slot);
        }
        None => {}
    }
}

pub(in crate::ui::city) fn open_city_dialog(
    commands: &mut Commands,
    slot: CityFacilitySlot,
) -> Entity {
    let root = spawn_city_dialog(commands, slot);
    commands
        .entity(root)
        .insert((CityBuildingDialog { slot }, DespawnOnExit(AppState::City)));
    root
}

pub(in crate::ui::city) fn bind_city_dialogs(
    mut commands: Commands,
    dialogs: Query<(Entity, &CityBuildingDialog), Added<CityBuildingDialog>>,
    captioned_parts: Query<&CaptionedWindowParts>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    for (root, dialog) in &dialogs {
        if let Ok(parts) = captioned_parts.get(root) {
            bind_captioned_close(&mut commands, parts, root);
        }
        let slot = dialog.slot;
        // The three recruitment windows have their own headers. The
        // warehouse's title is already in its recovered scene.
        match slot {
            CityFacilitySlot::Armory => {
                bind_armory(&mut commands, &mut assets, root, &tree, &session.game)
            }
            CityFacilitySlot::University => {
                bind_university(&mut commands, &mut assets, root, &tree, &session.game)
            }
            CityFacilitySlot::Shipyard => {
                bind_shipyard(&mut commands, &mut assets, root, &tree, &session.game)
            }
            CityFacilitySlot::Warehouse => {
                bind_warehouse(&mut commands, &mut assets, root, &tree, &session.game)
            }
            _ => {
                commands
                    .entity(tree.find(root, fourcc!("name")))
                    .insert(Text::new(assets.string(slot.name_string())));
                bind_production_help(&mut commands, &assets, root, &tree, slot);
                match slot {
                    CityFacilitySlot::TradeSchool => {
                        bind_training(&mut commands, root, &tree, &assets, &session)
                    }
                    CityFacilitySlot::FoodProcessing => {
                        bind_food(&mut commands, root, &tree, &assets, &session)
                    }
                    CityFacilitySlot::PowerPlant => {
                        bind_power(&mut commands, root, &tree, &assets, &session)
                    }
                    CityFacilitySlot::Transport => {
                        bind_transport(&mut commands, root, &tree, &assets, &session)
                    }
                    CityFacilitySlot::RegionalPopulation => {
                        bind_population(&mut commands, root, &tree, &assets, &session)
                    }
                    _ => bind_industry(
                        &mut commands,
                        root,
                        &tree,
                        &assets,
                        &session,
                        ExpandableFacility::try_from_slot(slot).expect("industrial facility"),
                    ),
                }
            }
        }
    }
}

pub(in crate::ui::city) fn restore_city_dialogs(
    session: Res<GameSession>,
    mut windows: ResMut<CityWindows>,
    mut commands: Commands,
) {
    let nation = session.active_major_nation();
    // Live window nodes own the positions until OnExit snapshots them again.
    for (slot, saved) in &mut windows.0[nation] {
        let Some(position) = saved.take() else {
            continue;
        };
        let root = open_city_dialog(&mut commands, slot);
        let point = IVec2::new(i32::from(position.left), i32::from(position.top));
        commands
            .entity(root)
            .entry::<Node>()
            .and_modify(move |mut node| {
                set_window_position(&mut node, point);
            });
    }
}

pub(in crate::ui::city) fn leave_city_screen(
    session: Res<GameSession>,
    mut windows: ResMut<CityWindows>,
    dialogs: Query<(&CityBuildingDialog, &Node), With<CaptionedWindow>>,
) {
    let nation = session.active_major_nation();
    let mut positions = ProductionTable::default();
    for (dialog, node) in &dialogs {
        let position = window_position(node);
        positions[dialog.slot] = Some(CityWindowPosition {
            left: i16::try_from(position.x).expect("window x"),
            top: i16::try_from(position.y).expect("window y"),
        });
    }
    windows.0[nation] = positions;
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn live_window_owns_its_position_until_city_exit() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};
    let mut app = test_support::retail_app(AppState::City)?;
    insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
    let nation = app.world().resource::<GameSession>().active_major_nation();
    let slot = CityFacilitySlot::LumberMill;
    app.world_mut().resource_mut::<CityWindows>().0[nation][slot] =
        Some(CityWindowPosition { left: 31, top: 47 });
    app.add_plugins(CityPlugin);
    app.update();
    let mut dialogs = app
        .world_mut()
        .query_filtered::<Entity, With<CityBuildingDialog>>();
    let first = dialogs.single(app.world())?;
    assert_eq!(
        window_position(app.world().get::<Node>(first).unwrap()),
        IVec2::new(31, 47)
    );
    assert_eq!(app.world().resource::<CityWindows>().0[nation][slot], None);

    let moved = IVec2::new(55, 67);
    set_window_position(&mut app.world_mut().get_mut::<Node>(first).unwrap(), moved);
    let change_screen = |app: &mut App, screen| {
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(screen);
        app.update();
    };
    change_screen(&mut app, AppState::StrategicMap);
    assert_eq!(
        app.world().resource::<CityWindows>().0[nation][slot],
        Some(CityWindowPosition { left: 55, top: 67 })
    );
    change_screen(&mut app, AppState::City);
    let second = dialogs.single(app.world())?;
    assert_ne!(second, first);
    assert_eq!(
        window_position(app.world().get::<Node>(second).unwrap()),
        moved
    );
    app.world_mut().despawn(second);
    change_screen(&mut app, AppState::StrategicMap);
    assert_eq!(app.world().resource::<CityWindows>().0[nation][slot], None);
    Ok(())
}
