use crate::RetailAssetsResource;
use bevy::asset::RenderAssetUsages;
use bevy::image::{CompressedImageFormats, ImageSampler, ImageType};
use bevy::prelude::*;
use bevy::ui::UiSystems;
use bevy::ui::widget::NodeImageMode;
use bevy::window::{
    Monitor, MonitorSelection, PrimaryMonitor, PrimaryWindow, VideoModeSelection, WindowMode,
};

const RETAIL_WIDTH: f32 = 640.0;
const RETAIL_HEIGHT: f32 = 480.0;

pub(crate) struct RetailViewportPlugin;

impl Plugin for RetailViewportPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(Startup, (maximize_window, spawn_chrome_backdrop))
            .add_systems(Update, apply_game_resolution)
            .add_systems(PostUpdate, center_retail_views.before(UiSystems::Prepare));
    }
}

fn apply_game_resolution(
    prefs: Res<super::GamePreferences>,
    primary: Single<&Monitor, With<PrimaryMonitor>>,
    mut window: Single<&mut Window, With<PrimaryWindow>>,
    mut applied: Local<Option<bool>>,
) {
    if *applied == Some(prefs.auto_resolution) {
        return;
    }
    *applied = Some(prefs.auto_resolution);
    if prefs.auto_resolution {
        if let Some(mode) = primary
            .video_modes
            .iter()
            .find(|mode| mode.physical_size == UVec2::new(640, 480) && mode.bit_depth >= 8)
        {
            window.mode = WindowMode::Fullscreen(
                MonitorSelection::Primary,
                VideoModeSelection::Specific(*mode),
            );
        }
    } else {
        window.mode = WindowMode::Windowed;
        window.set_maximized(true);
    }
}

fn maximize_window(mut window: Single<&mut Window, With<PrimaryWindow>>) {
    window.set_maximized(true);
}

fn spawn_chrome_backdrop(
    mut commands: Commands,
    retail: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
) {
    let bytes = retail
        .assets()
        .chrome_backdrop()
        .expect("retail host-frame backdrop must decode");
    let image = Image::from_buffer(
        &bytes,
        ImageType::Format(ImageFormat::Bmp),
        CompressedImageFormats::NONE,
        true,
        ImageSampler::nearest(),
        RenderAssetUsages::default(),
    )
    .expect("retail host-frame backdrop must be a BMP");
    let handle = images.add(image);
    commands.spawn((
        Name::new("Retail host-frame backdrop"),
        Node {
            position_type: PositionType::Absolute,
            width: Val::Percent(100.0),
            height: Val::Percent(100.0),
            ..default()
        },
        ImageNode::new(handle).with_mode(NodeImageMode::Tiled {
            tile_x: true,
            tile_y: true,
            stretch_value: 1.0,
        }),
        GlobalZIndex(-100),
        Pickable::IGNORE,
    ));
}

fn center_retail_views(
    window: Single<&Window, With<PrimaryWindow>>,
    mut roots: Query<&mut Node, Without<ChildOf>>,
) {
    let left = px(((window.resolution.width() - RETAIL_WIDTH) / 2.0).max(0.0));
    let top = px(((window.resolution.height() - RETAIL_HEIGHT) / 2.0).max(0.0));
    for mut node in &mut roots {
        if node.position_type == PositionType::Absolute
            && node.width == Val::Px(RETAIL_WIDTH)
            && node.height == Val::Px(RETAIL_HEIGHT)
            && (node.left != left || node.top != top)
        {
            node.left = left;
            node.top = top;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::window::ModalWindow;

    #[test]
    fn center_new_roots_and_resize_without_invalidating_idle_layout() {
        let mut app = App::new();
        app.add_systems(PostUpdate, center_retail_views);
        let mut window = Window::default();
        window.resolution.set(800.0, 600.0);
        let primary = app.world_mut().spawn((window, PrimaryWindow)).id();
        let root = app.world_mut().spawn(ModalWindow).id();
        let child = app.world_mut().spawn((ModalWindow, ChildOf(root))).id();
        let position = |app: &App, entity| {
            let node = app.world().get::<Node>(entity).unwrap();
            (node.left, node.top)
        };
        app.update();
        assert_eq!(position(&app, root), (px(80), px(60)));
        assert_eq!(position(&app, child), (px(0), px(0)));
        let tick = app
            .world()
            .entity(root)
            .get_ref::<Node>()
            .unwrap()
            .last_changed();
        let modal = app.world_mut().spawn(ModalWindow).id();
        app.update();
        assert_eq!(position(&app, modal), (px(80), px(60)));
        assert_eq!(
            app.world()
                .entity(root)
                .get_ref::<Node>()
                .unwrap()
                .last_changed(),
            tick
        );

        app.world_mut()
            .get_mut::<Window>(primary)
            .unwrap()
            .resolution
            .set(600.0, 720.0);
        app.update();
        for entity in [root, modal] {
            assert_eq!(position(&app, entity), (px(0), px(120)));
        }
    }
}
