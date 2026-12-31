use crate::AppState;
use crate::ui::generated;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::session::{ScreenAction, bind_screen_action};
use bevy::app::AppExit;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;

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
        .insert(DespawnOnExit(AppState::MainMenu));
}

fn bind_main_menu(
    mut commands: Commands,
    scene: Single<&generated::Startup1500, Added<generated::Startup1500>>,
    assets: Res<crate::RetailAssetsResource>,
) {
    for (button, destination, group, index) in [
        (scene.rand, AppState::RandomSetup, 0x2737, 0),
        (scene.load, AppState::LoadGame, 0x2737, 1),
        (scene.high, AppState::HighScore, 0x2737, 3),
        (scene.scen, AppState::ScenarioSetup, 0x2737, 4),
        (scene.pref, AppState::Preferences, 0x2743, 8),
    ] {
        let choose = move |_: On<ScreenAction>, mut next: ResMut<NextState<AppState>>| {
            next.set(destination);
        };
        commands
            .entity(button)
            .insert(HoverHelpText(assets.get_string(group, index)))
            .remove::<InteractionDisabled>();
        bind_screen_action(&mut commands, button, choose);
    }
    commands
        .entity(scene.main)
        .insert(HoverHelpText(String::new()));
    commands
        .entity(scene.mult)
        .insert(HoverHelpText(assets.get_string(0x2737, 2)));
    let exit = scene.quit;
    commands
        .entity(exit)
        .insert(HoverHelpText(assets.get_string(0x2737, 9)))
        .remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, exit, quit);
}

fn quit(_: On<ScreenAction>, mut exit: MessageWriter<AppExit>) {
    exit.write(AppExit::Success);
}
