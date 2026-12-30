//! Strategic-map flag menu and its nested New Game and Quit prompts.

use crate::AppState;
use crate::ui::generated;
use crate::ui::linger::{bind_linger_dialog, spawn_linger_dialog};
use crate::ui::retail::{RetailTextAssets, RetailTree};
use crate::ui::session::{ScreenAction, bind_screen_action, remove_game_session};
use crate::ui::window::{DialogChoice, bind_modal_keys, bind_window_action, spawn_modal_window};
use bevy::app::AppExit;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::{RetailTextStylePreset, fourcc};

#[derive(Clone, Copy)]
enum Action {
    Open(AppState),
    Confirm(Prompt),
    Cancel,
}

#[derive(Clone, Copy)]
enum Prompt {
    NewGame,
    Quit,
}

pub(super) fn bind_open_control(commands: &mut Commands, flag: Entity) {
    commands.entity(flag).remove::<InteractionDisabled>();
    bind_screen_action(commands, flag, open_flag_menu);
}

fn open_flag_menu(_: On<ScreenAction>, mut commands: Commands) {
    let root = spawn_modal_window(
        &mut commands,
        generated::linger_4140(),
        AppState::StrategicMap,
    );
    commands.run_system_cached_with(bind_flag_menu, root);
}

fn bind_flag_menu(
    In(root): In<Entity>,
    mut commands: Commands,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    let rows = [
        (fourcc!("txt0"), None),
        (
            fourcc!("txt1"),
            Some((fourcc!("save"), Action::Open(AppState::SaveGame))),
        ),
        (
            fourcc!("txt2"),
            Some((fourcc!("load"), Action::Open(AppState::LoadGame))),
        ),
        (
            fourcc!("txt3"),
            Some((fourcc!("newg"), Action::Confirm(Prompt::NewGame))),
        ),
        (
            fourcc!("txt4"),
            Some((fourcc!("pref"), Action::Open(AppState::Preferences))),
        ),
        (
            fourcc!("txt5"),
            Some((fourcc!("cred"), Action::Open(AppState::Credits))),
        ),
        (
            fourcc!("txt6"),
            Some((fourcc!("quit"), Action::Confirm(Prompt::Quit))),
        ),
        (fourcc!("txt7"), Some((fourcc!("cncl"), Action::Cancel))),
    ];
    for (index, (label_tag, control)) in rows.into_iter().enumerate() {
        let entity = tree.find(root, label_tag);
        let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::explicit(
            1,
            0,
            if index == 0 { 12 } else { 14 },
            if index > 1 { -2 } else { 1 },
        ));
        let (text_palette, shadow_palette) = if index == 0 {
            (0x5c, 0x28)
        } else {
            (0x28, 0xd2)
        };
        let caption = assets.get_string(0x2743, index as u16);
        commands.entity(entity).insert((
            Text::new(caption.clone()),
            Label,
            font,
            layout,
            line_height,
            TextColor(assets.palette_color(text_palette)),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(shadow_palette),
            },
        ));
        let Some((control_tag, action)) = control else {
            continue;
        };
        let control_entity = tree.find(root, control_tag);
        commands
            .entity(control_entity)
            .insert(AccessibleLabel::new(caption))
            .remove::<InteractionDisabled>();
        bind_window_action(
            &mut commands,
            root,
            control_entity,
            move |_: On<ScreenAction>,
                  mut next: ResMut<NextState<AppState>>,
                  mut commands: Commands| {
                match action {
                    Action::Open(screen) => next.set(screen),
                    Action::Confirm(prompt) => {
                        let dialog = spawn_linger_dialog(&mut commands, AppState::StrategicMap);
                        commands.run_system_cached_with(bind_prompt, (dialog, prompt));
                    }
                    Action::Cancel => commands.entity(root).try_despawn(),
                }
            },
        );
        if matches!(action, Action::Cancel) {
            bind_modal_keys(&mut commands, root, None, Some(control_entity));
        }
    }
}

fn bind_prompt(
    In((root, prompt)): In<(Entity, Prompt)>,
    mut commands: Commands,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    // `TViewMgr::DispatchGameStateEventIfLocalizedPromptAccepted` for single-player.
    let index = match prompt {
        Prompt::NewGame => 0x2b,
        Prompt::Quit => 0x2a,
    };
    let body = assets.ui_string(0x2737, index);
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    linger.set_confirmation_body(&mut commands, &assets, body);
    let accept = move |_: On<DialogChoice>,
                       mut commands: Commands,
                       mut next: ResMut<NextState<AppState>>,
                       mut exit: MessageWriter<AppExit>| {
        match prompt {
            Prompt::NewGame => {
                remove_game_session(&mut commands);
                next.set(AppState::MainMenu);
            }
            Prompt::Quit => {
                exit.write(AppExit::Success);
            }
        }
    };
    commands.entity(linger.okay).observe(accept);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::window::ModalWindow;
    use crate::ui::{LoadSavePlugin, SaveDirectory, insert_game_session_world, test_support};
    use bevy::ecs::system::RunSystemOnce;
    use bevy::ui_widgets::Activate;

    fn open_menu() -> anyhow::Result<(App, Entity)> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.add_plugins(LoadSavePlugin);
        let flag = app.world_mut().spawn(Node::default()).id();
        bind_open_control(&mut app.world_mut().commands(), flag);
        app.update();
        for _ in 0..2 {
            app.world_mut()
                .commands()
                .trigger(Activate { entity: flag });
        }
        app.world_mut().flush();
        app.update();
        let root = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>()
            .single(app.world())?;
        Ok((app, root))
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn inactive_menu_button_cannot_open_a_prompt() -> anyhow::Result<()> {
        let (mut app, root) = open_menu()?;
        let world = app.world_mut();
        let entity = world
            .run_system_once(move |tree: RetailTree| tree.find(root, fourcc!("newg")))
            .unwrap();
        let mut modals = world.query_filtered::<Entity, With<ModalWindow>>();
        world.entity_mut(entity).insert(InteractionDisabled);
        world.trigger(Activate { entity });
        world.flush();
        assert_eq!(modals.single(world)?, root);
        world
            .entity_mut(entity)
            .remove::<InteractionDisabled>()
            .insert(Visibility::Hidden);
        world.trigger(Activate { entity });
        world.flush();
        assert_eq!(modals.single(world)?, root);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_flag_activations_open_one_menu_and_keep_the_first_choice() -> anyhow::Result<()> {
        let (mut app, root) = open_menu()?;
        let directory = tempfile::tempdir()?;
        app.insert_resource(SaveDirectory(directory.path().to_owned()));
        for tag in [fourcc!("save"), fourcc!("load")] {
            let entity = app
                .world_mut()
                .run_system_once(move |tree: RetailTree| tree.find(root, tag))
                .unwrap();
            app.world_mut().commands().trigger(Activate { entity });
        }
        app.world_mut().flush();
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::SaveGame
        );
        assert!(app.world().get_entity(root).is_err());
        let cancel = app
            .world_mut()
            .query::<(Entity, &crate::ui::retail::RetailTag)>()
            .iter(app.world())
            .find(|(_, tag)| tag.0 == fourcc!("cncl"))
            .unwrap()
            .0;
        app.world_mut().trigger(Activate { entity: cancel });
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn nested_confirmation_blocks_cancel_and_only_acceptance_ends_the_game() -> anyhow::Result<()> {
        let (mut app, root) = open_menu()?;
        let [new_game, cancel] = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| {
                [fourcc!("newg"), fourcc!("cncl")].map(|tag| tree.find(root, tag))
            })
            .unwrap();
        app.world_mut().trigger(Activate { entity: new_game });
        app.update();
        let prompt = test_support::nested_modal(app.world_mut(), root);
        let dismiss = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(prompt, fourcc!("cncl")))
            .unwrap();
        app.world_mut().trigger(Activate { entity: dismiss });
        app.update();
        assert!(app.world().get_entity(prompt).is_err());
        assert!(app.world().contains_resource::<crate::ui::GameSession>());

        for entity in [new_game, cancel, new_game] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert!(app.world().get_entity(root).is_ok());
        assert!(app.world().contains_resource::<crate::ui::GameSession>());
        let prompt = test_support::nested_modal(app.world_mut(), root);
        let entity = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(prompt, fourcc!("okay")))
            .unwrap();
        let cover = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
        app.world_mut().trigger(Activate { entity });
        app.update();
        assert!(app.world().get_entity(prompt).is_ok());
        assert!(app.world().contains_resource::<crate::ui::GameSession>());
        app.world_mut().despawn(cover);
        app.world_mut().trigger(Activate { entity });
        app.update();
        assert!(!app.world().contains_resource::<crate::ui::GameSession>());
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::MainMenu
        );
        assert!(app.world().get_entity(root).is_err());
        assert!(app.world().get_entity(prompt).is_err());
        Ok(())
    }
}
