use crate::ui::RetailUiAssets;
use crate::ui::generated;
use crate::ui::hover_help::bind_hover_help_texts;
use crate::ui::input::{ScreenAction, bind_screen_action, screen_accepts_input};
use crate::ui::linger::{Minister, bind_linger_dialog, open_linger_dialog};
use crate::ui::query_floater::bind_query_floater_control;
use crate::ui::retail::{RetailTextAssets, SceneParts};
use crate::ui::session::TurnResponse;
use crate::ui::strategic_map::{
    MapHover, SelectMapTile, StrategicBaseTerrainCanvas, bind_map_layers, project_map_layers,
    sync_strategic_selection,
};
use crate::ui::widgets::ResourceDialog;
use crate::ui::widgets::ResourceDialogControls;
use crate::ui::window::{DialogChoice, no_modal, open_dialog};
use crate::ui::{GameSession, StrategicView};
use crate::{AppState, RetailAssetsResource};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use imperialism_core::*;
use imperialism_formats::{PictureId, RetailTextStylePreset, StringGroup, StringResourceId};

const PLACE_CITY_STRING_GROUP: u16 = 0x273f;
const BAD_CITY_SITE_STRINGS: StringGroup = StringGroup::new(0x273b);
const MINISTER_STRING_GROUP: u16 = 0x2749;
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

enum CitySiteMessage {
    Intro,
    InvalidSite(StringResourceId),
}

pub(crate) struct CitySitePlugin;

impl Plugin for CitySitePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::CitySite),
            (enter_city_site, bind_city_site).chain(),
        )
        .add_systems(
            Update,
            (
                (
                    sync_city_site_hover.run_if(no_modal),
                    sync_strategic_selection,
                )
                    .chain(),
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
        .insert(DespawnOnExit(AppState::CitySite));
}

fn bind_city_site(
    mut commands: Commands,
    scene: Single<&generated::Startup952, Added<generated::Startup952>>,
    assets: Res<RetailAssetsResource>,
) {
    bind_city_site_controls(&mut commands, *scene, &assets);
    bind_map_layers(&mut commands, scene.dlog, scene.tool, ZIndex(-1));
    commands
        .entity(scene.dlog)
        .observe(on_city_site_map_click.run_if(screen_accepts_input()))
        .observe(select_city_site.run_if(screen_accepts_input()));
    CitySiteMessage::Intro.show(&mut commands);
}

fn bind_city_site_controls(
    commands: &mut Commands,
    scene: &generated::Startup952,
    assets: &RetailAssetsResource,
) {
    bind_query_floater_control(commands, scene.quer);
    bind_screen_action(commands, scene.canc, cancel_city_site);
    // HoverHelpBar + recovered curs style come from codegen / Windows deltas.
    bind_hover_help_texts(
        commands,
        [
            (scene.main, String::new()),
            (scene.dlog, String::new()),
            (scene.canc, assets.ui_string(PLACE_CITY_STRING_GROUP, 9)),
            (scene.quer, assets.ui_string(0x2730, 3)),
        ],
    );
}

fn cancel_city_site(_: On<ScreenAction>, mut next: ResMut<NextState<AppState>>) {
    next.set(AppState::RandomSetup);
}

impl CitySiteMessage {
    fn show(self, commands: &mut Commands) {
        open_linger_dialog(
            commands,
            AppState::CitySite,
            bind_city_site_message,
            |root| (root, self),
        );
    }
}

fn bind_city_site_message(
    In((root, message)): In<(Entity, CitySiteMessage)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger2020>,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    let coat = COAT_PICTURE_BASE.offset(i16::from(session.active_major_nation().get()));
    commands
        .entity(linger.coat)
        .insert(ImageNode::new(assets.picture(coat)));
    let (title, body) = match message {
        CitySiteMessage::Intro => {
            let portrait = Minister::Interior.picture(&assets);
            commands
                .entity(linger.dialog)
                .insert(ImageNode::new(assets.picture(portrait)));
            let minister = assets.get_string(MINISTER_STRING_GROUP, 2);
            let mut title =
                assets.fill_brackets(&assets.get_string(MINISTER_STRING_GROUP, 4), &[&minister]);
            title.push_str("\n\n");
            title.push_str(&assets.get_string(PLACE_CITY_STRING_GROUP, 3));
            (title, assets.get_string(PLACE_CITY_STRING_GROUP, 4))
        }
        CitySiteMessage::InvalidSite(id) => (String::new(), assets.string(id)),
    };
    linger.set_notice(
        &mut commands,
        &assets,
        retail_lines(&title),
        retail_lines(&body),
    );
}

fn sync_city_site_hover(
    session: Res<GameSession>,
    map: Res<StrategicView>,
    cursor: Single<Ref<RelativeCursorPosition>, With<StrategicBaseTerrainCanvas>>,
    mut hover: Single<&mut MapHover>,
) {
    if !session.is_changed() && !map.is_changed() && !cursor.is_changed() && !hover.is_added() {
        return;
    }
    let nation = session.active_major_nation();
    let highlighted = cursor
        .normalized
        .filter(|_| cursor.cursor_over())
        .and_then(|pos| map.tile_at(session.game(), pos))
        .filter(|&tile| highlights_city_site_candidate(session.game(), nation, tile));
    hover.set_if_neq(MapHover::city_site(session.game(), nation, highlighted));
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
    map: Res<StrategicView>,
    mut commands: Commands,
) {
    if click.original_event_target() != click.entity {
        return;
    }
    let Some(tile) = click
        .hit
        .position
        .and_then(|hit| map.tile_at(session.game(), hit.truncate()))
    else {
        return;
    };
    commands.trigger(SelectMapTile {
        entity: click.entity,
        tile,
    });
}

fn select_city_site(
    selection: On<SelectMapTile>,
    session: Res<GameSession>,
    mut commands: Commands,
) {
    let tile = selection.tile;
    let nation = session.active_major_nation();
    match validate_capital_site_selection(session.game(), nation, tile) {
        Ok(site) => {
            open_dialog(
                &mut commands,
                AppState::CitySite,
                generated::startup_953(),
                bind_new_city_dialog,
                |root| (root, site),
            );
        }
        Err(error) => {
            let id = city_site_error_string(error, session.game(), tile);
            CitySiteMessage::InvalidSite(id).show(&mut commands);
        }
    }
}

fn bind_new_city_dialog(
    In((root, site)): In<(Entity, CapitalSite)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Startup953>,
    mut nodes: Query<(&mut Node, Option<&mut ImageNode>)>,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    let scene = scenes.of(root);
    let report = capital_site_report(session.game(), site);
    let [okay, cancel] = ResourceDialog::CityGrid.bind(
        &mut commands,
        root,
        ResourceDialogControls {
            window: scene.wind,
            dialog: scene.dlog,
            buttons: [scene.okay, scene.cncl],
        },
        &mut nodes,
        report.yields,
    );
    for button in [okay, cancel] {
        commands
            .entity(button)
            .remove::<bevy::ui::InteractionDisabled>();
    }
    commands
        .entity(okay)
        .observe(move |_: On<DialogChoice>, turn: TurnResponse| {
            turn.answer(|game| confirm_capital_site(game, site));
        });

    let title = assets.get_string(PLACE_CITY_STRING_GROUP, 7);
    let color = TextColor(assets.palette_color(0x5c));
    commands
        .entity(scene.titl)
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
    commands.entity(scene.sust).insert((
        Text::new(retail_lines(&summary)),
        font,
        layout,
        line_height,
        color,
    ));
}

fn retail_lines(text: &str) -> String {
    text.replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{test_support, window::ModalWindow};
    use bevy::ui_widgets::Activate;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn city_site_accepts_only_the_first_map_pick_and_dialog_choice() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::CitySite)?;
        let game = test_support::beginning_of_game();
        let nation = MajorNationId::from_nation(game.turn().active_nation).unwrap();
        let site = TileId::all()
            .find_map(|tile| validate_capital_site_selection(&game, nation, tile).ok())
            .expect("fixture has a valid coastal site");
        let report = capital_site_report(&game, site);
        let water = TileId::all()
            .find(|&tile| {
                game.map()[tile].terrain == TerrainKind::Water
                    && game.map()[tile].owner_nation
                        != Some(TileOwnerTag::from_nation(nation.nation()))
            })
            .expect("fixture has water outside the player's territory");
        crate::ui::insert_game_session_world(app.world_mut(), game);
        app.insert_resource(StrategicView::Detailed {
            origin: site.tile(),
        })
        .add_plugins(CitySitePlugin);
        app.update();
        let world = app.world_mut();
        let mut modals = world.query_filtered::<Entity, With<ModalWindow>>();
        let intro = modals.single(world)?;
        let body = test_support::linger_body(world, intro);
        assert_eq!(
            world.get::<Text>(body).unwrap().0,
            retail_lines(
                &world
                    .resource::<RetailAssetsResource>()
                    .get_string(PLACE_CITY_STRING_GROUP, 4)
            )
        );
        world.despawn(intro);
        let canvas = world
            .query_filtered::<Entity, With<StrategicBaseTerrainCanvas>>()
            .single(world)?;
        let pick = |world: &mut World, origin| {
            *world.resource_mut::<StrategicView>() = StrategicView::Detailed { origin };
            world.trigger(test_support::primary_click(canvas, Vec2::new(-0.41, -0.43)));
        };
        // Moving the map before commands flush cannot redirect the first click.
        pick(world, site.tile());
        pick(world, water);
        world.flush();
        let _root = modals.single(world)?;
        let generated::Startup953 {
            sust: summary,
            cncl: cancel,
            okay,
            ..
        } = test_support::scene(world);
        let assets = world.resource::<RetailAssetsResource>();
        let expected = assets.fill_brackets(
            &assets.get_string(PLACE_CITY_STRING_GROUP, 5),
            &[
                &report.sustainable_population.to_string(),
                &report.total_food.to_string(),
            ],
        );
        assert_eq!(
            world.get::<Text>(summary).unwrap().0,
            retail_lines(&expected)
        );
        app.update();
        let world = app.world_mut();
        let before = world.resource_ref::<GameSession>().last_changed();
        for entity in [cancel, okay] {
            world.trigger(Activate { entity });
        }
        world.flush();
        assert!(modals.iter(world).next().is_none());
        assert_eq!(world.resource_ref::<GameSession>().last_changed(), before);
        assert!(matches!(
            world.resource::<NextState<AppState>>(),
            NextState::Unchanged
        ));
        pick(world, water);
        pick(world, site.tile());
        world.flush();
        let error = modals.single(world)?;
        let body = test_support::linger_body(world, error);
        assert_eq!(
            world.get::<Text>(body).unwrap().0,
            retail_lines(
                &world
                    .resource::<RetailAssetsResource>()
                    .string(BAD_CITY_SITE_STRINGS.offset(3))
            )
        );
        Ok(())
    }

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
        app.insert_resource(StrategicView::Detailed { origin })
            .add_plugins(CitySitePlugin);
        app.update();
        let intro = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>()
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
            .query_filtered::<Entity, With<StrategicBaseTerrainCanvas>>()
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
        let game = app.world().resource::<GameSession>().game();
        assert!(
            app.world().get::<MapHover>(overlay).unwrap()
                == &MapHover::city_site(game, nation, Some(origin))
        );
        assert_eq!(
            app.world().get::<Visibility>(overlay),
            Some(&Visibility::Inherited)
        );
        let overlay_pixels = pixels(app.world(), overlay);
        let (rgba, _) = overlay_pixels.as_chunks::<4>();
        assert!(rgba.iter().any(|pixel| pixel[3] != 0));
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
