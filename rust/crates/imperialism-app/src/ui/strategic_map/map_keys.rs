//! Confirmed `TWorldView::DoKeyEvent` bindings for the strategic map.

use super::MapInteraction;
use super::map_modals::{spawn_army_roster, spawn_civilian_roster, spawn_navy_roster};
use super::map_search::MapSearch;
use crate::AppState;
use crate::ui::input::screen_accepts_input;
use crate::ui::strategic_map::map_interaction::{order_from_map, show_next, show_next_cycle};
use bevy::input::{
    ButtonState,
    keyboard::{Key, KeyboardInput},
};
use bevy::input_focus::FocusedInput;
use bevy::prelude::*;
use bevy::window::PrimaryWindow;
use imperialism_model::{
    CivilianLocation, HomeTile, MapMgr, NationEntities, Ocean, SeaZone, TaskForceId, TileId,
    TurnState,
};
use imperialism_simulation::NavyRosterKind;

pub(super) fn register(app: &mut App) {
    app.add_observer(
        map_hotkeys.run_if(in_state(AppState::StrategicMap).and_then(screen_accepts_input())),
    );
    app.add_observer(apply_shortcut.run_if(screen_accepts_input()));
}

/// Run shortcuts in the same order as tile presses. An earlier press can
/// open a report before a shortcut changes the selection or the camera.
#[derive(Event)]
pub(super) enum MapShortcut {
    Search(MapSearch),
    CivilianRoster,
    ArmyRoster,
    NavyRoster,
    WakeArmies,
    WakeCivilians,
    CenterSelection,
    CenterHome,
    CenterTile(TileId),
    FreeShips,
    ToggleZoom,
}

fn map_hotkeys(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    mut commands: Commands,
) {
    if !windows.contains(input.focused_entity)
        || input.input.state != ButtonState::Pressed
        || input.input.repeat
    {
        return;
    }
    let Key::Character(key) = &input.input.logical_key else {
        return;
    };
    let shortcut = match key.as_str() {
        "p" | "P" => MapShortcut::Search(MapSearch::Province),
        "o" | "O" => MapShortcut::Search(MapSearch::SeaZone),
        "n" | "N" => MapShortcut::WakeArmies,
        "w" | "W" => MapShortcut::WakeCivilians,
        "c" | "C" => MapShortcut::CenterSelection,
        "x" | "X" => MapShortcut::CenterHome,
        "a" | "A" => MapShortcut::FreeShips,
        "z" | "Z" => MapShortcut::ToggleZoom,
        // The second switch in TWorldView::DoKeyEvent only accepts lower case.
        "t" => MapShortcut::CivilianRoster,
        "u" => MapShortcut::ArmyRoster,
        "v" => MapShortcut::NavyRoster,
        _ => return,
    };
    commands.trigger(shortcut);
}

fn apply_shortcut(
    shortcut: On<MapShortcut>,
    mut commands: Commands,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    civilians: Query<&CivilianLocation>,
    zones: Query<&SeaZone, With<TaskForceId>>,
    mut map: MapInteraction,
) {
    match *shortcut {
        MapShortcut::Search(search) => search.open(&mut commands),
        MapShortcut::CivilianRoster => spawn_civilian_roster(&mut commands),
        MapShortcut::ArmyRoster => spawn_army_roster(&mut commands),
        MapShortcut::NavyRoster => spawn_navy_roster(&mut commands, NavyRosterKind::Nation),
        MapShortcut::WakeArmies => {
            order_from_map(
                &mut commands,
                imperialism_simulation::wake_armies,
                show_next_cycle,
            );
        }
        MapShortcut::WakeCivilians => {
            order_from_map(
                &mut commands,
                imperialism_simulation::wake_civilians,
                show_next_cycle,
            );
        }
        MapShortcut::CenterTile(tile) => map.center_on(tile, &map_state),
        MapShortcut::CenterSelection => map.center_selection(
            &turn, &map_state, &ocean, &nations, &homes, &civilians, &zones,
        ),
        MapShortcut::CenterHome => {
            if let Some(tile) = map_state.representative_tile_index_for_nation(
                turn.active_nation,
                nations
                    .get(turn.active_nation, &homes)
                    .and_then(|home| home.0),
                false,
            ) {
                map.center_on(tile, &map_state);
            }
        }
        MapShortcut::FreeShips => {
            order_from_map(
                &mut commands,
                |from, world| Some(imperialism_simulation::free_player_ships(from, world)),
                show_next,
            );
        }
        MapShortcut::ToggleZoom => map.view.toggle_zoom(&map_state),
    }
}

#[cfg(test)]
mod tests {
    use super::super::MapSelection;
    use super::*;
    use crate::RetailAssetsResource;
    use crate::ui::test_support::key_event;
    use crate::ui::{self, test_support, window::ModalWindow};
    use imperialism_simulation::StrategicSelection;

    fn press(app: &mut App, window: Entity, key_code: KeyCode, letter: &str) {
        app.world_mut().trigger(key_event(window, key_code, letter));
        app.update();
    }

    fn hotkey_app() -> anyhow::Result<(App, Entity)> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.world_mut().spawn(MapSelection::default());
        register(&mut app);
        super::super::map_modals::register(&mut app);
        let window = app
            .world_mut()
            .spawn((PrimaryWindow, Window::default()))
            .id();
        app.update();
        Ok((app, window))
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn search_blocks_queued_rosters_and_repeated_confirmation() -> anyhow::Result<()> {
        use bevy::text::EditableText;
        use bevy::ui_widgets::Activate;

        let (mut app, window) = hotkey_app()?;
        let world = app.world_mut();
        world.trigger(key_event(window, KeyCode::KeyP, "p"));
        world.trigger(key_event(window, KeyCode::KeyO, "o"));
        world.trigger(key_event(window, KeyCode::KeyT, "t"));
        world.trigger(key_event(window, KeyCode::KeyU, "u"));
        world.trigger(key_event(window, KeyCode::KeyV, "v"));
        world.flush();
        let mut dialogs = world.query_filtered::<Entity, With<ModalWindow>>();
        let root = dialogs.single(world)?;
        let crate::ui::generated::Linger954 {
            inst: prompt,
            plan: field,
            okay,
            ..
        } = test_support::scene(world);
        let assets = world.resource::<RetailAssetsResource>();
        let name = "Missing city";
        let miss = assets.fill_brackets(&assets.get_string(0x2758, 0xd), &[name]);
        assert_eq!(
            world.get::<Text>(prompt).unwrap().0,
            assets.get_string(0x2758, 0xb)
        );
        world.entity_mut(field).insert(EditableText::new(name));
        app.update();

        let world = app.world_mut();
        for _ in 0..2 {
            world.trigger(Activate { entity: okay });
        }
        world.flush();
        assert!(world.get_entity(root).is_err());
        let notice = dialogs.single(world)?;
        assert!(
            world
                .query::<&Text>()
                .iter(world)
                .any(|line| line.0 == miss)
        );
        let okay = test_support::scene_in::<crate::ui::generated::Linger2020>(world, notice).okay;
        app.update();
        app.world_mut().trigger(Activate { entity: okay });
        app.world_mut().flush();
        assert!(dialogs.iter(app.world()).next().is_none());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn zoom_and_center_only_change_the_camera_on_the_generated_map() -> anyhow::Result<()> {
        use super::super::{StrategicView, map_interaction::OceanViewport, tests::two_engineers};
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let (game, engineer, tile, _) = two_engineers();
        let mut centered = OceanViewport::default();
        centered.center_on(tile, &game.map.geometry());
        ui::insert_game_session_world(app.world_mut(), game);
        let engineer = test_support::civilian(engineer, app.world_mut());
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(super::super::StrategicMapPlugin);
        let window = app
            .world_mut()
            .spawn((PrimaryWindow, Window::default()))
            .id();
        app.update();
        let root = super::super::tests::map_root(&mut app);
        let selected = StrategicSelection::Civilian(Some(engineer));
        app.world_mut().get_mut::<MapSelection>(root).unwrap().0 = selected;
        let selection_tick = app
            .world()
            .entity(root)
            .get_ref::<MapSelection>()
            .unwrap()
            .last_changed();
        let initial_tick = test_support::game_ticks(app.world_mut());
        let camera = |app: &mut App| {
            assert_eq!(test_support::game_ticks(app.world_mut()), initial_tick);
            let selection = app.world().entity(root).get_ref::<MapSelection>().unwrap();
            assert_eq!(selection.0, selected);
            assert_eq!(selection.last_changed(), selection_tick);
            *app.world().resource::<StrategicView>()
        };

        press(&mut app, window, KeyCode::KeyZ, "z");
        assert!(camera(&mut app).is_overview());
        // Move off the engineer so ignoring the center key would fail the test.
        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Overview(OceanViewport {
            origin: IVec2::new(40, 20),
        });
        press(&mut app, window, KeyCode::KeyC, "c");
        assert_eq!(camera(&mut app), StrategicView::Overview(centered));
        press(&mut app, window, KeyCode::KeyZ, "Z");
        assert!(!camera(&mut app).is_overview());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn roster_keys_respect_letter_case_and_modal_focus() -> anyhow::Result<()> {
        let (mut app, window) = hotkey_app()?;
        let mut dialogs = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>();
        for (code, letter, title_index) in [
            (KeyCode::KeyT, "t", 11),
            (KeyCode::KeyU, "u", 12),
            (KeyCode::KeyV, "v", 13),
        ] {
            press(&mut app, window, code, &letter.to_uppercase());
            assert!(dialogs.iter(app.world()).next().is_none());
            // The first roster wins even before its barrier is in the world.
            let world = app.world_mut();
            world.trigger(key_event(window, code, letter));
            world.trigger(key_event(window, code, letter));
            world.trigger(key_event(window, KeyCode::KeyP, "p"));
            app.update();
            let root = dialogs.single(app.world())?;
            let title = app
                .world()
                .resource::<RetailAssetsResource>()
                .ui_string(0x2746, title_index);
            assert!(
                app.world_mut()
                    .query::<&Text>()
                    .iter(app.world())
                    .any(|text| text.0 == title)
            );
            press(&mut app, window, KeyCode::KeyP, "p");
            assert_eq!(dialogs.single(app.world())?, root);
            app.world_mut().despawn(root);
            app.update();
        }
        Ok(())
    }
}
