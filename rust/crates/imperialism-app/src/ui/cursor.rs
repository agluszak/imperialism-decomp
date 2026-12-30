use crate::RetailAssetsResource;
use crate::ui::window::ModalWindow;
use bevy::asset::RenderAssetUsages;
use bevy::image::ImageSampler;
use bevy::prelude::*;
use bevy::render::render_resource::{Extent3d, TextureDimension, TextureFormat};
use bevy::window::{CursorIcon, CustomCursor, CustomCursorImage, PrimaryWindow, SystemCursorIcon};
use imperialism_formats::{RetailAssets, RetailCursor};

/// `TViewMgr::turnEventCursors`, indexed as `resource_id - 1000`.
#[derive(Resource)]
struct TurnEventCursors([CursorIcon; RetailAssets::TURN_EVENT_CURSOR_COUNT]);

/// Windows `SetCursor` request owned by the active view.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Component)]
pub(crate) enum RequestedCursor {
    #[default]
    Arrow,
    TurnEvent(u16),
}

pub(crate) struct CursorPlugin;

impl Plugin for CursorPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(Startup, load_turn_event_cursors)
            .add_systems(PostUpdate, apply_requested_cursor);
    }
}

fn load_turn_event_cursors(
    mut commands: Commands,
    assets: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
) {
    let decoded = assets
        .assets()
        .turn_event_cursors()
        .expect("retail turn-event cursors ~C1000..=~C1053");
    commands.insert_resource(TurnEventCursors(std::array::from_fn(|index| {
        cursor_icon(&mut images, &decoded[index])
    })));
}

fn cursor_icon(images: &mut Assets<Image>, cursor: &RetailCursor) -> CursorIcon {
    let mut image = Image::new(
        Extent3d {
            width: cursor.width,
            height: cursor.height,
            depth_or_array_layers: 1,
        },
        TextureDimension::D2,
        cursor.rgba.clone(),
        TextureFormat::Rgba8UnormSrgb,
        RenderAssetUsages::MAIN_WORLD | RenderAssetUsages::RENDER_WORLD,
    );
    image.sampler = ImageSampler::nearest();
    CursorIcon::Custom(CustomCursor::Image(CustomCursorImage {
        handle: images.add(image),
        hotspot: (cursor.hotspot_x, cursor.hotspot_y),
        ..default()
    }))
}

/// A modal only masks the underlying request. Closing it restores the
/// cursor even if neither the pointer nor the game changed.
fn apply_requested_cursor(
    mut commands: Commands,
    requested: Option<Single<&RequestedCursor>>,
    modals: Query<(), With<ModalWindow>>,
    cursors: Res<TurnEventCursors>,
    window: Single<(Entity, Option<&CursorIcon>), With<PrimaryWindow>>,
) {
    let (entity, current) = *window;
    let icon = match requested.as_deref() {
        Some(RequestedCursor::TurnEvent(resource_id)) if modals.is_empty() => {
            let index = usize::from(
                resource_id
                    .checked_sub(RetailAssets::TURN_EVENT_CURSOR_BASE)
                    .expect("turn-event cursor ids are 1000..=1053"),
            );
            &cursors.0[index]
        }
        _ => &CursorIcon::System(SystemCursorIcon::Default),
    };
    if current != Some(icon) {
        commands.entity(entity).insert(icon.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_modals_mask_the_screen_cursor_until_the_last_one_closes() {
        let mut app = App::new();
        let event = CursorIcon::System(SystemCursorIcon::Crosshair);
        let arrow = CursorIcon::System(SystemCursorIcon::Default);
        app.insert_resource(TurnEventCursors(std::array::from_fn(|_| event.clone())))
            .add_systems(PostUpdate, apply_requested_cursor);
        let window = app
            .world_mut()
            .spawn((PrimaryWindow, Window::default()))
            .id();
        let screen = app.world_mut().spawn(RequestedCursor::TurnEvent(1011)).id();
        let check = |app: &mut App, expected: &CursorIcon| {
            app.update();
            let icon = app.world().entity(window).get_ref::<CursorIcon>().unwrap();
            assert_eq!(&*icon, expected);
            icon.last_changed()
        };
        let initial = check(&mut app, &event);
        assert_eq!(check(&mut app, &event), initial);
        let menu = app.world_mut().spawn(ModalWindow).id();
        let masked = check(&mut app, &arrow);
        let prompt = app.world_mut().spawn(ModalWindow).id();
        assert_eq!(check(&mut app, &arrow), masked);
        app.world_mut().despawn(prompt);
        assert_eq!(check(&mut app, &arrow), masked);
        app.world_mut().despawn(menu);
        check(&mut app, &event);
        app.world_mut().despawn(screen);
        check(&mut app, &arrow);
    }
}
