use super::RetailUiAssets;
use super::random_setup::RandomSetupPreview;
use super::retail::RetailTree;
use super::session::screen_accepts_input;
use crate::AppState;
use bevy::math::Rect;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use imperialism_formats::{PictureId, fourcc};

const FIRST_MAJOR_NATION_COAT_PICTURE: PictureId = PictureId::new(0x11c6);
const FLAG_ATLAS_PICTURE: PictureId = PictureId::new(8699);
const FLAG_WIDTH: f32 = 32.0;
const FLAG_HEIGHT: f32 = 24.0;
const OFF_MAP_PALETTE: u8 = 0x10;

#[derive(Component)]
struct RandomSetupMapView {
    map: Entity,
    coat: Entity,
    flag: Entity,
}

pub(crate) struct MapPreviewPlugin;

impl Plugin for MapPreviewPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            Update,
            render_map_preview
                .run_if(in_state(AppState::RandomSetup).and_then(preview_needs_drawing)),
        );
    }
}

fn preview_needs_drawing(
    preview: Res<RandomSetupPreview>,
    new_views: Query<(), Added<RandomSetupMapView>>,
) -> bool {
    // Canceling capital selection restores the same draft on a new screen.
    preview.is_changed() || !new_views.is_empty()
}

pub(super) fn bind_random_setup_map(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
) {
    let map = tree.find(root, fourcc!("map "));
    let flag = tree.find(root, fourcc!("flag"));
    let coat = tree.find(root, fourcc!("coat"));
    commands
        .entity(map)
        .insert(ImageNode::default())
        .observe(on_map_preview_click.run_if(screen_accepts_input()));
    let atlas = assets.keyed_picture(FLAG_ATLAS_PICTURE, OFF_MAP_PALETTE);
    commands.entity(flag).insert(ImageNode::new(atlas));
    commands
        .entity(root)
        .insert(RandomSetupMapView { map, coat, flag });
}

fn render_map_preview(
    preview: Res<RandomSetupPreview>,
    view: Single<Ref<RandomSetupMapView>>,
    mut pictures: RetailUiAssets,
    mut nodes: Query<&mut ImageNode>,
) {
    let image = preview.surface.to_image(pictures.default_dib_palette());
    let mut map = nodes.get_mut(view.map).expect("bound random map");
    if view.is_added() {
        map.image = pictures.add_image(image);
    } else {
        pictures.replace_image(&map.image, image);
    }

    let left = f32::from(preview.nation.get()) * FLAG_WIDTH;
    let rect = Some(Rect::new(left, 0.0, left + FLAG_WIDTH, FLAG_HEIGHT));
    let mut flag = nodes.get_mut(view.flag).expect("bound nation flag");
    if flag.rect != rect {
        flag.rect = rect;
        let picture = FIRST_MAJOR_NATION_COAT_PICTURE.offset(i16::from(preview.nation.get()));
        nodes.get_mut(view.coat).expect("bound coat of arms").image = pictures.picture(picture);
    }
}

fn on_map_preview_click(
    click: On<PointerClick>,
    cursors: Query<&RelativeCursorPosition>,
    mut preview: ResMut<RandomSetupPreview>,
) {
    let cursor = cursors.get(click.entity).expect("bound random map cursor");
    if let Some(position) = cursor.normalized.filter(|_| cursor.cursor_over())
        && let Some(nation) = preview.surface.major_nation_at(position)
        && nation != preview.nation
    {
        preview.nation = nation;
        preview.surface.enhance(nation.nation());
    }
}
