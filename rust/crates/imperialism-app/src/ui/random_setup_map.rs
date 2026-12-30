use super::RetailUiAssets;
use super::random_setup::RandomSetupPreview;
use super::retail::RetailTree;
use super::session::{screen_accepts_input, screen_control_accepts_input};
use crate::AppState;
use bevy::math::Rect;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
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

#[derive(EntityEvent)]
struct SelectMapNation {
    entity: Entity,
    position: Vec2,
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
        .observe(on_map_preview_click.run_if(screen_accepts_input()))
        .observe(select_map_nation.run_if(screen_control_accepts_input(map)));
    let atlas = assets.keyed_picture(FLAG_ATLAS_PICTURE, OFF_MAP_PALETTE);
    commands.entity(flag).insert(ImageNode::new(atlas));
    commands
        .entity(root)
        .insert(RandomSetupMapView { map, coat, flag });
}

fn render_map_preview(
    preview: Res<RandomSetupPreview>,
    view: Single<&RandomSetupMapView>,
    mut pictures: RetailUiAssets,
    mut nodes: Query<&mut ImageNode>,
) {
    let map = nodes.get_mut(view.map).expect("bound random map");
    preview.map.draw(map, &mut pictures);
    let nation = preview.map.nation();
    let left = f32::from(nation.get()) * FLAG_WIDTH;
    let rect = Some(Rect::new(left, 0.0, left + FLAG_WIDTH, FLAG_HEIGHT));
    let mut flag = nodes.get_mut(view.flag).expect("bound nation flag");
    if flag.rect != rect {
        flag.rect = rect;
        let picture = FIRST_MAJOR_NATION_COAT_PICTURE.offset(i16::from(nation.get()));
        nodes.get_mut(view.coat).expect("bound coat of arms").image = pictures.picture(picture);
    }
}

fn on_map_preview_click(click: On<PointerClick>, mut commands: Commands) {
    if click.original_event_target() == click.entity
        && let Some(hit) = click.hit.position
    {
        // Use the event coordinates against the surface left by earlier globe actions.
        commands.trigger(SelectMapNation {
            entity: click.entity,
            position: hit.truncate(),
        });
    }
}

fn select_map_nation(click: On<SelectMapNation>, mut preview: ResMut<RandomSetupPreview>) {
    if let Some(nation) = preview.map.choice_at(click.position) {
        preview.map.select(nation);
    }
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn map_click_uses_original_position_on_replaced_surface() -> anyhow::Result<()> {
    use crate::ui::satellite_preview::SetupMap;
    use imperialism_core::{MajorNationId, TileOwnerTag};

    let mut app = crate::ui::test_support::retail_app(AppState::RandomSetup)?;
    let names = app
        .world()
        .resource::<crate::RetailAssetsResource>()
        .assets()
        .random_game_names()?;
    app.insert_resource(crate::RandomGameNamesResource(names))
        .add_plugins(super::random_setup::RandomSetupPlugin);
    app.update();
    let world = app.world_mut();
    let map = world.query::<&RandomSetupMapView>().single(world)?.map;
    let preview = world.resource::<RandomSetupPreview>();
    let original_hit = preview.map.choice_at(Vec2::ZERO);
    let selected = preview.map.nation();
    let next = MajorNationId::all()
        .find(|&nation| nation != selected && Some(nation) != original_hit)
        .unwrap();
    // The cursor can leave the canvas before a queued click is handled.
    world
        .entity_mut(map)
        .remove::<bevy::ui::RelativeCursorPosition>();
    world.commands().queue(move |world: &mut World| {
        world.resource_mut::<RandomSetupPreview>().map =
            SetupMap::new(|_| Some(TileOwnerTag::from_nation(next.nation())), selected);
    });
    world.trigger(crate::ui::test_support::primary_click(map, Vec2::ZERO));
    world.flush();
    assert_eq!(world.resource::<RandomSetupPreview>().map.nation(), next);
    Ok(())
}
