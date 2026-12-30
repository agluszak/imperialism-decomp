//! Confirmed `TWorldView::DoKeyEvent` bindings for the strategic map.

use super::MapInteraction;
use super::map_modals::{spawn_army_roster, spawn_civilian_roster, spawn_navy_roster};
use super::map_search::MapSearch;
use crate::AppState;
use crate::ui::GameSession;
use crate::ui::session::screen_accepts_input;
use bevy::input::{
    ButtonState,
    keyboard::{Key, KeyboardInput},
};
use bevy::input_focus::FocusedInput;
use bevy::prelude::*;
use bevy::window::PrimaryWindow;
use imperialism_core::{NavyFocus, NavyRosterKind, StrategicSelection};

pub(super) fn register(app: &mut App) {
    super::map_search::register(app);
    app.add_observer(
        map_hotkeys.run_if(in_state(AppState::StrategicMap).and_then(screen_accepts_input())),
    );
}

fn map_hotkeys(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    mut commands: Commands,
    mut session: ResMut<GameSession>,
    mut map: MapInteraction,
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
    let nation = session.game.turn().active_nation;
    match key.as_str() {
        "p" | "P" => MapSearch::Province.open(&mut commands),
        "o" | "O" => MapSearch::SeaZone.open(&mut commands),
        "n" | "N" => {
            session.game.clear_nation_army_action_modes(nation);
            if !map.selection.has_target() {
                map.cycle_selection(&mut session.game, &mut commands);
            }
        }
        "w" | "W" => {
            session.game.clear_nation_civilian_action_modes(nation);
            if !map.selection.has_target() {
                map.cycle_selection(&mut session.game, &mut commands);
            }
        }
        "c" | "C" => map.center_selection(&session.game),
        "x" | "X" => {
            if let Some(tile) = session.game.representative_tile_for_nation(nation) {
                map.center_on(&session.game, tile);
            }
        }
        "a" | "A" => {
            if let Some(focus @ NavyFocus::Force(_)) = map.selection.navy() {
                let zone = focus.zone(&session.game);
                map.selection.0 = StrategicSelection::Navy(zone.map(NavyFocus::Zone));
            }
            session.game.free_ships_of(nation);
        }
        "z" | "Z" => map.view.toggle_zoom(&session.game),
        // The second switch in TWorldView::DoKeyEvent only accepts lower case.
        "t" => spawn_civilian_roster(&mut commands),
        "u" => spawn_army_roster(&mut commands),
        "v" => spawn_navy_roster(&mut commands, NavyRosterKind::Nation),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::super::MapSelection;
    use super::*;
    use crate::RetailAssetsResource;
    use crate::ui::{self, test_support, window::ModalWindow};

    fn press(app: &mut App, window: Entity, key_code: KeyCode, letter: &str) {
        let input = KeyboardInput {
            key_code,
            logical_key: Key::Character(letter.into()),
            state: ButtonState::Pressed,
            text: Some(letter.into()),
            repeat: false,
            window,
        };
        app.world_mut()
            .trigger(FocusedInput::new(window, input, window));
        app.update();
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn zoom_and_center_only_change_the_camera_on_the_generated_map() -> anyhow::Result<()> {
        use super::super::{StrategicView, map_interaction::OceanViewport, tests::two_engineers};
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let (game, engineer, tile, _) = two_engineers();
        let mut centered = OceanViewport::default();
        centered.center_on(tile, &game.map().geometry());
        ui::insert_game_session_world(app.world_mut(), game);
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
        let initial_tick = app.world().resource_ref::<GameSession>().last_changed();
        let camera = |app: &App| {
            assert_eq!(
                app.world().resource_ref::<GameSession>().last_changed(),
                initial_tick
            );
            let selection = app.world().entity(root).get_ref::<MapSelection>().unwrap();
            assert_eq!(selection.0, selected);
            assert_eq!(selection.last_changed(), selection_tick);
            *app.world().resource::<StrategicView>()
        };

        press(&mut app, window, KeyCode::KeyZ, "z");
        assert!(camera(&app).is_overview());
        // Move off the engineer so ignoring the center key would fail the test.
        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Overview(OceanViewport {
            origin: IVec2::new(40, 20),
        });
        press(&mut app, window, KeyCode::KeyC, "c");
        assert_eq!(camera(&app), StrategicView::Overview(centered));
        press(&mut app, window, KeyCode::KeyZ, "Z");
        assert!(!camera(&app).is_overview());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn roster_keys_respect_letter_case_and_modal_focus() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.world_mut().spawn(MapSelection::default());
        register(&mut app);
        super::super::map_modals::register(&mut app);
        let window = app.world_mut().spawn(PrimaryWindow).id();
        app.update();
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
            press(&mut app, window, code, letter);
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
