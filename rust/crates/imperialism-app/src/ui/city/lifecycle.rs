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
    use crate::ui::input::screen_control_accepts_input;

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
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    holdings: Query<&Holdings>,
    production: Query<&Production>,
    pending_actions: Query<&PendingActions>,
    mut commands: Commands,
) {
    let slot = request.slot;
    let nation = turn.active_major_nation();
    if dialogs.iter().any(|dialog| dialog.slot == slot) {
        return;
    }
    match city_building_click(
        nation,
        slot,
        &technology,
        &nations,
        &holdings,
        &production,
        &pending_actions,
    ) {
        Some(CityBuildingClick::Construction) => {
            open_city_construction_dialog(&mut commands, slot);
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
    let mut dialog = CityDialogSpawner { commands, slot };
    match slot {
        CityFacilitySlot::TextileMill => dialog.open(
            generated::citydlog_9200(),
            bind_industry::<generated::Citydlog9200>,
        ),
        CityFacilitySlot::ClothingFactory => dialog.open(
            generated::citydlog_9201(),
            bind_industry::<generated::Citydlog9201>,
        ),
        CityFacilitySlot::SteelMill => dialog.open(
            generated::citydlog_9202(),
            bind_industry::<generated::Citydlog9202>,
        ),
        CityFacilitySlot::Metalworks => dialog.open(
            generated::citydlog_9203(),
            bind_industry::<generated::Citydlog9203>,
        ),
        CityFacilitySlot::LumberMill => dialog.open(
            generated::citydlog_9204(),
            bind_industry::<generated::Citydlog9204>,
        ),
        CityFacilitySlot::FurnitureFactory => dialog.open(
            generated::citydlog_9205(),
            bind_industry::<generated::Citydlog9205>,
        ),
        CityFacilitySlot::OilRefinery => dialog.open(
            generated::citydlog_9206(),
            bind_industry::<generated::Citydlog9206>,
        ),
        CityFacilitySlot::Shipyard => dialog.open(generated::shipyard_9207(), bind_shipyard),
        CityFacilitySlot::Armory => dialog.open(generated::armory_9208(), bind_armory),
        CityFacilitySlot::TradeSchool => dialog.open(generated::citydlog_9209(), bind_training),
        CityFacilitySlot::University => dialog.open(generated::univ_9210(), bind_university),
        CityFacilitySlot::PowerPlant => dialog.open(generated::citydlog_9211(), bind_power),
        CityFacilitySlot::FoodProcessing => dialog.open(generated::citydlog_9212(), bind_food),
        CityFacilitySlot::Warehouse => dialog.open(generated::citydlog_9213(), bind_warehouse),
        CityFacilitySlot::Transport => dialog.open(generated::citydlog_9214(), bind_transport),
        CityFacilitySlot::RegionalPopulation => {
            dialog.open(generated::citydlog_9215(), bind_population)
        }
    }
}

struct CityDialogSpawner<'a, 'w, 's> {
    commands: &'a mut Commands<'w, 's>,
    slot: CityFacilitySlot,
}

impl CityDialogSpawner<'_, '_, '_> {
    /// Pairs a dialog scene with the system that binds its controls.
    fn open<M>(
        &mut self,
        scene: impl Scene,
        bind: impl IntoSystem<In<Entity>, (), M> + Send + 'static,
    ) -> Entity
    where
        M: 'static,
    {
        let root = self.commands.spawn_scene(scene).id();
        self.commands.entity(root).insert((
            CityBuildingDialog { slot: self.slot },
            DespawnOnExit(AppState::City),
        ));
        self.commands
            .run_system_cached_with(bind_city_dialog_caption, root);
        self.commands.run_system_cached_with(bind, root);
        root
    }
}

/// The recruitment windows have their own headers instead of a caption.
fn bind_city_dialog_caption(
    In(root): In<Entity>,
    mut commands: Commands,
    captions: Query<&CaptionedWindowParts>,
) {
    if let Ok(parts) = captions.get(root) {
        bind_captioned_close(&mut commands, parts, root);
    }
}

pub(in crate::ui::city) fn restore_city_dialogs(
    turn: Res<TurnState>,
    mut windows: ResMut<CityWindows>,
    mut commands: Commands,
) {
    let nation = turn.active_major_nation();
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
    turn: Res<TurnState>,
    mut windows: ResMut<CityWindows>,
    dialogs: Query<(&CityBuildingDialog, &Node), With<CaptionedWindow>>,
) {
    let nation = turn.active_major_nation();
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
    let nation = GameSnapshot::capture(app.world())
        .turn
        .active_major_nation();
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
