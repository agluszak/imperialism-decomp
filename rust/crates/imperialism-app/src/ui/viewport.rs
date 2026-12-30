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
        app.add_systems(Startup, spawn_chrome_backdrop)
            .add_systems(Update, apply_game_resolution)
            .add_systems(PostUpdate, center_retail_views.before(UiSystems::Prepare));
    }
}

fn apply_game_resolution(
    prefs: Res<super::GamePreferences>,
    monitors: Query<(Ref<Monitor>, Ref<PrimaryMonitor>)>,
    primary: Single<(&mut Window, Ref<PrimaryWindow>)>,
) {
    let (mut window, marker) = primary.into_inner();
    let new_window = window.is_added() || marker.is_added();
    // Both primary markers can move independently of the preference.
    let mode = if prefs.auto_resolution
        && let Ok((monitor, marker)) = monitors.single()
    {
        if !new_window && !prefs.is_changed() && !monitor.is_changed() && !marker.is_added() {
            return;
        }
        monitor
            .video_modes
            .iter()
            .find(|mode| mode.physical_size == UVec2::new(640, 480) && mode.bit_depth >= 8)
            .map_or(WindowMode::Windowed, |mode| {
                WindowMode::Fullscreen(
                    MonitorSelection::Primary,
                    VideoModeSelection::Specific(*mode),
                )
            })
    } else {
        WindowMode::Windowed
    };
    if new_window || window.mode != mode {
        window.mode = mode;
        if mode == WindowMode::Windowed {
            window.set_maximized(true);
        }
    }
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
    use bevy::window::VideoMode;

    #[test]
    fn auto_resolution_follows_the_primary_monitor_and_window() {
        let mut app = App::new();
        app.init_resource::<crate::ui::GamePreferences>()
            .add_systems(Update, apply_game_resolution);
        let window = app
            .world_mut()
            .spawn((Window::default(), PrimaryWindow))
            .id();
        let mut windows = app
            .world_mut()
            .query_filtered::<&Window, With<PrimaryWindow>>();
        let mut current_mode = |app: &mut App| {
            app.update();
            windows.single(app.world()).unwrap().mode
        };
        let mode = VideoMode {
            physical_size: UVec2::new(640, 480),
            bit_depth: 32,
            refresh_rate_millihertz: 60_000,
        };
        let fullscreen = WindowMode::Fullscreen(
            MonitorSelection::Primary,
            VideoModeSelection::Specific(mode),
        );
        let display = Monitor {
            name: None,
            physical_height: 1080,
            physical_width: 1920,
            physical_position: IVec2::ZERO,
            refresh_rate_millihertz: None,
            scale_factor: 1.0,
            video_modes: Vec::new(),
        };
        let first = app
            .world_mut()
            .spawn((display.clone(), PrimaryMonitor))
            .id();
        let second = app
            .world_mut()
            .spawn(Monitor {
                video_modes: vec![mode],
                ..display
            })
            .id();
        assert_eq!(current_mode(&mut app), WindowMode::Windowed);

        app.world_mut().entity_mut(first).remove::<PrimaryMonitor>();
        app.world_mut().entity_mut(second).insert(PrimaryMonitor);
        assert_eq!(current_mode(&mut app), fullscreen);

        app.world_mut().despawn(window);
        let window = app
            .world_mut()
            .spawn((Window::default(), PrimaryWindow))
            .id();
        assert_eq!(current_mode(&mut app), fullscreen);

        app.world_mut()
            .resource_mut::<crate::ui::GamePreferences>()
            .auto_resolution = false;
        assert_eq!(current_mode(&mut app), WindowMode::Windowed);
        app.world_mut()
            .resource_mut::<crate::ui::GamePreferences>()
            .auto_resolution = true;
        assert_eq!(current_mode(&mut app), fullscreen);

        app.world_mut()
            .get_mut::<Monitor>(second)
            .unwrap()
            .video_modes
            .clear();
        assert_eq!(current_mode(&mut app), WindowMode::Windowed);
        let changed = |app: &App| {
            app.world()
                .entity(window)
                .get_ref::<Window>()
                .unwrap()
                .last_changed()
        };
        let last = changed(&app);
        app.update();
        assert_eq!(changed(&app), last);
    }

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
