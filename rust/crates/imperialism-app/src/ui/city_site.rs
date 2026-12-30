use crate::ui::RetailUiAssets;
use crate::ui::generated;
use crate::ui::hover_help::bind_hover_help_texts;
use crate::ui::linger::{bind_linger_dialog, spawn_linger_dialog};
use crate::ui::query_floater::bind_query_floater_control;
use crate::ui::retail::raster::IndexedRasterExt;
use crate::ui::retail::{RetailTextAssets, RetailTree};
use crate::ui::session::{TurnResponse, screen_accepts_input};
use crate::ui::strategic_map::{
    MapHover, StrategicBaseTerrainCanvas, bind_map_layers, draw_city_site_selection,
    empty_selection, project_map_layers, strategic_base_terrain_tile_at_cursor,
};
use crate::ui::widgets::ResourceDialog;
use crate::ui::window::{dismiss_on_activate, no_modal, spawn_modal_window};
use crate::ui::{GameSession, StrategicMapSession};
use crate::{AppState, RetailAssetsResource};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use bevy::ui_widgets::Activate;
use imperialism_core::*;
use imperialism_formats::{
    PictureId, RetailTextStylePreset, StringGroup, StringResourceId, fourcc,
};

const PLACE_CITY_STRING_GROUP: u16 = 0x273f;
const BAD_CITY_SITE_STRINGS: StringGroup = StringGroup::new(0x273b);
const MINISTER_STRING_GROUP: u16 = 0x2749;
const CITY_SITE_INTRO_GOLD_PICTURE: PictureId = PictureId::new(0x24d1);
const COAT_PICTURE_BASE: PictureId = PictureId::new(9500);

fn city_site_error_string(
    error: CitySiteError,
    state: &GameState,
    tile: TileId,
) -> StringResourceId {
    let offset = match error {
        CitySiteError::NotOwned => {
            if state.map()[tile].terrain == TerrainKind::Water {
                3
            } else {
                0
            }
        }
        CitySiteError::UnsupportedTerrain | CitySiteError::InvalidHomeSite => {
            if supports_city_site_terrain(state.map()[tile].terrain)
                && state.can_build_port_at_tile(tile)
            {
                2
            } else {
                1
            }
        }
    };
    BAD_CITY_SITE_STRINGS.offset(offset)
}

fn city_site_coat_picture(nation: MajorNationId) -> PictureId {
    COAT_PICTURE_BASE.offset(i16::from(nation.get()))
}

#[derive(Component)]
struct NewCityDialogRoot(CapitalSite);

#[derive(Component, Default)]
struct CitySiteHover(Option<TileId>);

#[derive(Component)]
struct CitySiteRoot;

#[derive(Component)]
struct CitySiteIntro;

#[derive(Component)]
struct CitySiteNotice(String);

pub(crate) struct CitySitePlugin;

impl Plugin for CitySitePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::CitySite),
            (enter_city_site, bind_city_site, bind_site_overlay).chain(),
        )
        .add_systems(
            Update,
            (
                bind_city_site_intro.run_if(any_match_filter::<Added<CitySiteIntro>>),
                bind_new_city_dialog.run_if(any_match_filter::<Added<NewCityDialogRoot>>),
                bind_city_site_notice.run_if(any_match_filter::<Added<CitySiteNotice>>),
                sync_city_site_hover.run_if(no_modal),
                project_map_layers(),
            )
                .run_if(in_state(AppState::CitySite)),
        );
    }
}

fn enter_city_site(mut commands: Commands) {
    let root = commands.spawn_scene(generated::startup_952()).id();
    commands
        .entity(root)
        .insert((CitySiteRoot, DespawnOnExit(AppState::CitySite)));
}

fn bind_city_site(
    mut commands: Commands,
    root: Single<Entity, Added<CitySiteRoot>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
) {
    let root = *root;
    bind_city_site_controls(&mut commands, root, &tree, &assets);
    let map_entity = bind_map_layers(&mut commands, root, &tree, &mut assets, &session, &map);
    commands
        .entity(map_entity)
        .insert(CitySiteHover::default())
        .observe(on_city_site_map_click.run_if(screen_accepts_input()));
    spawn_linger_dialog(&mut commands, CitySiteIntro, AppState::CitySite);
}

fn bind_city_site_controls(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailAssetsResource,
) {
    bind_query_floater_control(commands, root, tree);
    commands
        .entity(tree.find(root, fourcc!("canc")))
        .observe(cancel_city_site.run_if(screen_accepts_input()));
    // HoverHelpBar + recovered curs style come from codegen / Windows deltas.
    bind_hover_help_texts(
        commands,
        root,
        tree,
        [
            (fourcc!("main"), String::new()),
            (fourcc!("DLOG"), String::new()),
            (
                fourcc!("canc"),
                assets.ui_string(PLACE_CITY_STRING_GROUP, 9),
            ),
            (fourcc!("quer"), assets.ui_string(0x2730, 3)),
        ],
    );
}

fn cancel_city_site(_: On<Activate>, mut next: ResMut<NextState<AppState>>) {
    next.set(AppState::RandomSetup);
}

fn bind_city_site_intro(
    mut commands: Commands,
    root: Single<Entity, Added<CitySiteIntro>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let root = *root;
    let nation = session.active_major_nation();
    let minister = assets.get_string(MINISTER_STRING_GROUP, 2);
    let mut title =
        assets.fill_brackets(&assets.get_string(MINISTER_STRING_GROUP, 4), &[&minister]);
    title.push_str("\n\n");
    title.push_str(&assets.get_string(PLACE_CITY_STRING_GROUP, 3));
    let body = assets.get_string(PLACE_CITY_STRING_GROUP, 4);
    stuff_minister_dialog(
        &mut commands,
        root,
        &tree,
        &mut assets,
        &title,
        &body,
        Some(CITY_SITE_INTRO_GOLD_PICTURE),
        nation,
    );
}

fn bind_site_overlay(mut overlay: Single<(&mut ZIndex, &mut Visibility), With<MapHover>>) {
    // Retail paints the site outline over terrain and under the unit sprites.
    *overlay.0 = ZIndex(-1);
    *overlay.1 = Visibility::Hidden;
}

fn sync_city_site_hover(
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    retail_assets: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    canvas: Single<(Ref<RelativeCursorPosition>, &mut CitySiteHover)>,
    overlay: Single<(&ImageNode, &mut Visibility), With<MapHover>>,
) {
    let (cursor, mut hover) = canvas.into_inner();
    let projection_changed = hover.is_added() || session.is_changed() || map.is_changed();
    if !projection_changed && !cursor.is_changed() {
        return;
    }
    let (outline, mut visibility) = overlay.into_inner();
    let nation = session.active_major_nation();
    let origin = map.view.detailed_origin(&session.game);
    let highlighted = strategic_base_terrain_tile_at_cursor(&session.game, origin, &cursor)
        .filter(|&tile| highlights_city_site_candidate(&session.game, nation, tile));
    if hover.0 == highlighted && !projection_changed {
        return;
    }
    hover.0 = highlighted;
    let Some(tile) = highlighted else {
        visibility.set_if_neq(Visibility::Hidden);
        return;
    };

    let mut surface = empty_selection();
    draw_city_site_selection(&session.game, origin, nation, tile, &mut surface);
    *images.get_mut(&outline.image).expect("bound city outline") =
        surface.to_keyed_image(retail_assets.default_dib_palette(), 0);
    visibility.set_if_neq(Visibility::Inherited);
}

fn highlights_city_site_candidate(state: &GameState, nation: MajorNationId, tile: TileId) -> bool {
    let tile_state = state.map()[tile];
    tile_state.owner_nation == Some(TileOwnerTag::from_nation(nation.nation()))
        && !matches!(
            tile_state.terrain,
            TerrainKind::Hills | TerrainKind::Mountain | TerrainKind::Swamp
        )
        && is_valid_secondary_nation_home_tile_candidate(state.map(), tile)
}

fn on_city_site_map_click(
    click: On<PointerClick>,
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    maps: Query<&RelativeCursorPosition, With<StrategicBaseTerrainCanvas>>,
    mut commands: Commands,
    assets: Res<RetailAssetsResource>,
) {
    let cursor = maps
        .get(click.entity)
        .expect("city-site map click is bound on the strategic canvas");
    let origin = map.view.detailed_origin(&session.game);
    let Some(tile) = strategic_base_terrain_tile_at_cursor(&session.game, origin, cursor) else {
        return;
    };
    let nation = session.active_major_nation();
    match validate_capital_site_selection(&session.game, nation, tile) {
        Ok(site) => open_new_city_dialog(&mut commands, site),
        Err(error) => {
            let body = assets.string(city_site_error_string(error, &session.game, tile));
            open_city_site_notice(&mut commands, body);
        }
    }
}

fn open_new_city_dialog(commands: &mut Commands, site: CapitalSite) {
    let (modal, _window) = spawn_modal_window(commands, generated::startup_953());
    commands
        .entity(modal)
        .insert((NewCityDialogRoot(site), DespawnOnExit(AppState::CitySite)));
}

fn open_city_site_notice(commands: &mut Commands, body: String) {
    spawn_linger_dialog(commands, CitySiteNotice(body), AppState::CitySite);
}

fn bind_new_city_dialog(
    mut commands: Commands,
    dialog: Single<(Entity, &NewCityDialogRoot), Added<NewCityDialogRoot>>,
    tree: RetailTree,
    mut nodes: Query<(&mut Node, Option<&mut ImageNode>)>,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    let (root, dialog) = dialog.into_inner();
    let report = capital_site_report(&session.game, dialog.0);
    let [okay, cancel] =
        ResourceDialog::CityGrid.bind(&mut commands, &tree, root, &mut nodes, report.yields);
    commands.entity(okay).observe(on_new_city_activate);
    for button in [okay, cancel] {
        commands
            .entity(button)
            .remove::<bevy::ui::InteractionDisabled>();
        dismiss_on_activate(&mut commands, button, root);
    }

    let title = assets.get_string(PLACE_CITY_STRING_GROUP, 7);
    let color = TextColor(assets.palette_color(0x5c));
    commands
        .entity(tree.find(root, fourcc!("titl")))
        .insert((Text::new(retail_lines(&title)), color));
    let summary = assets.fill_brackets(
        &assets.get_string(PLACE_CITY_STRING_GROUP, 5),
        &[
            &report.sustainable_population.to_string(),
            &report.total_food.to_string(),
        ],
    );
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(1, 0, 12, 1));
    commands.entity(tree.find(root, fourcc!("sust"))).insert((
        Text::new(retail_lines(&summary)),
        font,
        layout,
        line_height,
        color,
    ));
}

fn bind_city_site_notice(
    mut commands: Commands,
    notice: Single<(Entity, &CitySiteNotice), Added<CitySiteNotice>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let (root, notice) = notice.into_inner();
    let nation = session.active_major_nation();
    stuff_minister_dialog(
        &mut commands,
        root,
        &tree,
        &mut assets,
        "",
        &notice.0,
        None,
        nation,
    );
}

fn on_new_city_activate(
    _activate: On<Activate>,
    dialog: Single<&NewCityDialogRoot>,
    turn: TurnResponse,
) {
    turn.answer(|game| confirm_capital_site(game, dialog.0));
}

#[allow(clippy::too_many_arguments)]
fn stuff_minister_dialog(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
    title: &str,
    body: &str,
    gold_picture: Option<PictureId>,
    nation: MajorNationId,
) {
    let linger = bind_linger_dialog(commands, root, tree);
    if let Some(picture) = gold_picture {
        let gold = assets.picture(picture);
        commands.entity(linger.dialog).insert(ImageNode::new(gold));
    }
    commands.entity(linger.coat).insert(ImageNode::new(
        assets.picture(city_site_coat_picture(nation)),
    ));
    linger.set_notice(commands, assets, retail_lines(title), retail_lines(body));
}

fn retail_lines(text: &str) -> String {
    text.replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn city_hover_paints_the_bound_outline_and_leaves_terrain_intact() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::CitySite)?;
        let game = test_support::beginning_of_game();
        let nation = MajorNationId::from_nation(game.turn().active_nation).unwrap();
        let origin = TileId::all()
            .find(|&tile| highlights_city_site_candidate(&game, nation, tile))
            .expect("fixture contains a valid coastal site");
        crate::ui::insert_game_session_world(app.world_mut(), game);
        app.insert_resource(StrategicMapSession::from_origin(origin))
            .add_plugins(CitySitePlugin);
        app.update();
        let intro = app
            .world_mut()
            .query_filtered::<Entity, With<CitySiteIntro>>()
            .single(app.world())?;
        let initial_draw = app.world().resource_ref::<Assets<Image>>().last_changed();
        app.world_mut().despawn(intro);
        app.update();
        assert_eq!(
            app.world().resource_ref::<Assets<Image>>().last_changed(),
            initial_draw,
            "dismissing the intro must not repaint the terrain"
        );

        let canvas = app
            .world_mut()
            .query_filtered::<Entity, With<CitySiteHover>>()
            .single(app.world())?;
        let overlay = app
            .world_mut()
            .query_filtered::<Entity, With<MapHover>>()
            .single(app.world())?;
        let pixels = |world: &World, entity: Entity| {
            let node = world.get::<ImageNode>(entity).unwrap();
            world
                .resource::<Assets<Image>>()
                .get(&node.image)
                .unwrap()
                .data
                .clone()
                .unwrap()
        };
        let terrain = pixels(app.world(), canvas);
        assert_eq!(
            app.world().get::<Visibility>(overlay),
            Some(&Visibility::Hidden)
        );

        // This position is in the origin tile on both even and staggered rows.
        *app.world_mut()
            .get_mut::<RelativeCursorPosition>(canvas)
            .unwrap() = RelativeCursorPosition {
            cursor_over: true,
            normalized: Some(Vec2::new(-0.41, -0.43)),
        };
        app.update();
        assert_eq!(
            app.world().get::<CitySiteHover>(canvas).unwrap().0,
            Some(origin)
        );
        assert_eq!(
            app.world().get::<Visibility>(overlay),
            Some(&Visibility::Inherited)
        );
        assert!(
            pixels(app.world(), overlay)
                .chunks_exact(4)
                .any(|pixel| pixel[3] != 0)
        );
        assert_eq!(pixels(app.world(), canvas), terrain);

        let last_draw = app.world().resource_ref::<Assets<Image>>().last_changed();
        app.world_mut()
            .get_mut::<RelativeCursorPosition>(canvas)
            .unwrap()
            .cursor_over = false;
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(overlay),
            Some(&Visibility::Hidden)
        );
        assert_eq!(
            app.world().resource_ref::<Assets<Image>>().last_changed(),
            last_draw
        );
        Ok(())
    }
}
