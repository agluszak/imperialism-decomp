use crate::AppState;
use crate::ui::generated;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::retail::RetailTree;
use crate::ui::session::screen_accepts_input;
use bevy::app::AppExit;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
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
        let choose = move |_: On<Activate>, mut next: ResMut<NextState<AppState>>| {
            next.set(destination);
        };
        commands
            .entity(view.find(tag))
            .insert(HoverHelpText(assets.get_string(group, index)))
            .remove::<InteractionDisabled>()
            .observe(choose.run_if(screen_accepts_input()));
    }
    commands
        .entity(view.find(fourcc!("main")))
        .insert(HoverHelpText(String::new()));
    commands
        .entity(view.find(fourcc!("mult")))
        .insert(HoverHelpText(assets.get_string(0x2737, 2)));
    commands
        .entity(view.find(fourcc!("quit")))
        .insert(HoverHelpText(assets.get_string(0x2737, 9)))
        .remove::<InteractionDisabled>()
        .observe(quit.run_if(screen_accepts_input()));
}

fn quit(_: On<Activate>, mut exit: MessageWriter<AppExit>) {
    exit.write(AppExit::Success);
}
