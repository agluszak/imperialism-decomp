//! Strategic-map flag menu and its nested New Game and Quit prompts.

use crate::AppState;
use crate::ui::generated;
use crate::ui::input::{ScreenAction, bind_screen_action};
use crate::ui::linger::{bind_linger_dialog, open_linger_dialog};
use crate::ui::retail::{RetailTextAssets, SceneParts};
use crate::ui::session::remove_game_session;
use crate::ui::window::{DialogChoice, bind_modal_keys, bind_window_action, open_dialog};
use bevy::app::AppExit;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::RetailTextStylePreset;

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
    open_dialog(
        &mut commands,
        AppState::StrategicMap,
        generated::linger_4140(),
        bind_flag_menu,
        |root| root,
    );
}

fn bind_flag_menu(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger4140>,
    assets: RetailTextAssets,
) {
    let scene = scenes.of(root);
    let rows = [
        (scene.txt0, None),
        (
            scene.txt1,
            Some((scene.save, Action::Open(AppState::SaveGame))),
        ),
        (
            scene.txt2,
            Some((scene.load, Action::Open(AppState::LoadGame))),
        ),
        (
            scene.txt3,
            Some((scene.newg, Action::Confirm(Prompt::NewGame))),
        ),
        (
            scene.txt4,
            Some((scene.pref, Action::Open(AppState::Preferences))),
        ),
        (
            scene.txt5,
            Some((scene.cred, Action::Open(AppState::Credits))),
        ),
        (
            scene.txt6,
            Some((scene.quit, Action::Confirm(Prompt::Quit))),
        ),
        (scene.txt7, Some((scene.cncl, Action::Cancel))),
    ];
    for (index, (entity, control)) in rows.into_iter().enumerate() {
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
        let Some((control_entity, action)) = control else {
            continue;
        };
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
                        open_linger_dialog(
                            &mut commands,
                            AppState::StrategicMap,
                            bind_prompt,
                            |root| (root, prompt),
                        );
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
    scenes: SceneParts<generated::Linger2020>,
    assets: RetailTextAssets,
) {
    // `TViewMgr::DispatchGameStateEventIfLocalizedPromptAccepted` for single-player.
    let index = match prompt {
        Prompt::NewGame => 0x2b,
        Prompt::Quit => 0x2a,
    };
    let body = assets.ui_string(0x2737, index);
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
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
        let entity = test_support::scene::<generated::Linger4140>(world).newg;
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
        let menu = test_support::scene::<generated::Linger4140>(app.world_mut());
        for entity in [menu.save, menu.load] {
            app.world_mut().commands().trigger(Activate { entity });
        }
        app.world_mut().flush();
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::SaveGame
        );
        assert!(app.world().get_entity(root).is_err());
        let cancel = test_support::scene::<generated::Linger1502>(app.world_mut()).cncl;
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
        let menu = test_support::scene::<generated::Linger4140>(app.world_mut());
        let (new_game, cancel) = (menu.newg, menu.cncl);
        app.world_mut().trigger(Activate { entity: new_game });
        app.update();
        let prompt = test_support::nested_modal(app.world_mut(), root);
        let dismiss = test_support::scene_in::<generated::Linger2020>(app.world_mut(), prompt).cncl;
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
        let entity = test_support::scene_in::<generated::Linger2020>(app.world_mut(), prompt).okay;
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
