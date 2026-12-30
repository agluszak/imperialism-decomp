use crate::AppState;
use crate::ui::generated;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::retail::RetailTree;
use crate::ui::session::{ScreenAction, bind_screen_action};
use bevy::app::AppExit;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::fourcc;

#[derive(Component)]
struct MainMenuRoot;

pub(crate) struct MainMenuPlugin;

impl Plugin for MainMenuPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::MainMenu),
            (enter_main_menu, bind_main_menu).chain(),
        );
    }
}

fn enter_main_menu(mut commands: Commands) {
    commands
        .spawn_scene(generated::startup_1500())
        .insert((MainMenuRoot, DespawnOnExit(AppState::MainMenu)));
}

fn bind_main_menu(
    mut commands: Commands,
    root: Single<Entity, Added<MainMenuRoot>>,
    tree: RetailTree,
    assets: Res<crate::RetailAssetsResource>,
) {
    let view = tree.view(*root);
    for (tag, destination, group, index) in [
        (fourcc!("rand"), AppState::RandomSetup, 0x2737, 0),
        (fourcc!("load"), AppState::LoadGame, 0x2737, 1),
        (fourcc!("high"), AppState::HighScore, 0x2737, 3),
        (fourcc!("scen"), AppState::ScenarioSetup, 0x2737, 4),
        (fourcc!("pref"), AppState::Preferences, 0x2743, 8),
    ] {
        let choose = move |_: On<ScreenAction>, mut next: ResMut<NextState<AppState>>| {
            next.set(destination);
        };
        let button = view.find(tag);
        commands
            .entity(button)
            .insert(HoverHelpText(assets.get_string(group, index)))
            .remove::<InteractionDisabled>();
        bind_screen_action(&mut commands, button, choose);
    }
    commands
        .entity(view.find(fourcc!("main")))
        .insert(HoverHelpText(String::new()));
    commands
        .entity(view.find(fourcc!("mult")))
        .insert(HoverHelpText(assets.get_string(0x2737, 2)));
    let exit = view.find(fourcc!("quit"));
    commands
        .entity(exit)
        .insert(HoverHelpText(assets.get_string(0x2737, 9)))
        .remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, exit, quit);
}

fn quit(_: On<ScreenAction>, mut exit: MessageWriter<AppExit>) {
    exit.write(AppExit::Success);
}
