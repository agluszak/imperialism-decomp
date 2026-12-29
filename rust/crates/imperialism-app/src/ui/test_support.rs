use imperialism_core::{GameState, GameStateParts, TileId};
use imperialism_formats::{LegacyGameStateContext, LegacySaveV62};

pub const BEGINNING_OF_GAME: &[u8] =
    include_bytes!("../../../../../fixtures/retail/beginning_of_game.imp");

pub fn beginning_context() -> LegacyGameStateContext {
    LegacyGameStateContext {
        crt_rand_state: 1,
        map_generation_lcg: 0,
        zone_status_lcg: 0,
    }
}

pub fn beginning_of_game() -> GameState {
    beginning_of_game_with(beginning_context())
}

pub fn beginning_map_view_origin() -> TileId {
    LegacySaveV62::parse(BEGINNING_OF_GAME)
        .unwrap()
        .map_view_origin()
}

pub fn beginning_of_game_parts() -> GameStateParts {
    beginning_of_game_parts_with(beginning_context())
}

pub fn beginning_of_game_with(context: LegacyGameStateContext) -> GameState {
    LegacySaveV62::parse(BEGINNING_OF_GAME)
        .unwrap()
        .game_state(context)
        .unwrap()
}

pub fn beginning_of_game_parts_with(context: LegacyGameStateContext) -> GameStateParts {
    LegacySaveV62::parse(BEGINNING_OF_GAME)
        .unwrap()
        .game_state_parts(context)
        .unwrap()
}

/// Zone-status LCG used by strategic-map presentation tests.
pub fn strategic_map_beginning_context() -> LegacyGameStateContext {
    LegacyGameStateContext {
        crt_rand_state: 1,
        map_generation_lcg: 0,
        zone_status_lcg: 3_916_827_792,
    }
}

fn headless_app() -> bevy::prelude::App {
    use bevy::prelude::*;
    let mut app = App::new();
    app.add_plugins((
        MinimalPlugins,
        bevy::state::app::StatesPlugin,
        AssetPlugin::default(),
        bevy::scene::ScenePlugin,
    ))
    .init_resource::<Assets<Image>>()
    .init_resource::<Assets<AudioSource>>();
    app
}

/// Same plugins, assets and initial state as a cold launch, without a renderer.
pub(super) fn game_app(save_dir: std::path::PathBuf) -> anyhow::Result<bevy::prelude::App> {
    use bevy::prelude::*;
    let assets = imperialism_formats::RetailAssets::open(std::env::var("IMPERIALISM_RETAIL_DIR")?)?;
    let mut app = headless_app();
    app.init_resource::<Assets<Font>>()
        .init_resource::<ButtonInput<KeyCode>>()
        .init_resource::<ButtonInput<MouseButton>>()
        .init_resource::<bevy::input_focus::InputFocus>()
        .init_resource::<bevy::input_focus::InputFocusVisible>();
    app.world_mut()
        .spawn((Window::default(), bevy::window::PrimaryWindow));
    crate::configure_game(&mut app, assets, None, save_dir)?;
    Ok(app)
}

/// Test the generated scenes with the installed resources and no renderer.
pub fn retail_app(initial: crate::AppState) -> anyhow::Result<bevy::prelude::App> {
    use crate::{RetailAssetsResource, RetailFonts, ui};
    use bevy::prelude::*;
    let assets = imperialism_formats::RetailAssets::open(std::env::var("IMPERIALISM_RETAIL_DIR")?)?;
    let mut fonts = Assets::default();
    let retail_fonts = RetailFonts::load(&assets, &mut fonts)?;
    let mut app = headless_app();
    app.insert_state(initial)
        .insert_resource(ui::GameCatalog(assets.game_data()?))
        .insert_resource(RetailAssetsResource::new(assets))
        .insert_resource(fonts)
        .insert_resource(retail_fonts)
        .init_resource::<ui::GamePreferences>()
        .init_resource::<ui::cursor::RequestedCursor>()
        .add_plugins((
            ui::UiWindowPlugin,
            ui::RetailUiPlugin,
            crate::media::ImperialismMediaPlugin,
        ));
    Ok(app)
}
