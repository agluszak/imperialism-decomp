//! The generated map has three overlapping command pages. Bind all three once
//! and project only the page for the current selection.

use super::army_toolbar::{ArmyToolbarView, bind_army_toolbar, sync_army_toolbar};
use super::civilian_toolbar::{CivilianToolbarView, bind_civilian_toolbar, sync_civilian_toolbar};
use super::navy_toolbar::{NavyToolbarView, bind_navy_toolbar, sync_navy_toolbar};
use super::{MapSelection, armies_changed, civilians_changed};
use crate::ui::generated;
use crate::ui::retail::RetailUiAssets;
use crate::ui::widgets::{NumberedArrowParts, PlacardParts};
use bevy::ecs::{
    schedule::ScheduleConfigs,
    system::{ScheduleSystem, SystemParam},
};
use bevy::prelude::*;
use imperialism_formats::PictureId;
use imperialism_model::{
    DiplomacyState, FleetMembers, Fortification, Holdings, JoinsOrder, MapMgr, NavalAggression,
    TechnologyState, TownState, TurnState,
};
use imperialism_simulation::StrategicSelection;

pub(super) fn bind_toolbars(
    commands: &mut Commands,
    root: Entity,
    scene: &generated::Mapview2013,
    assets: &mut RetailUiAssets,
    parts: &UnitRowParts,
) {
    let civilian = bind_civilian_toolbar(commands, assets, &scene.uciv);
    let army = bind_army_toolbar(commands, &scene.uarm, parts);
    let navy = bind_navy_toolbar(commands, &scene.unav, parts);
    commands.entity(root).insert((civilian, army, navy));
}

pub(super) fn sync_toolbars() -> ScheduleConfigs<ScheduleSystem> {
    (
        show_selected_page.run_if(any_match_filter::<Changed<MapSelection>>),
        sync_civilian_toolbar.run_if(
            resource_exists_and_changed::<MapMgr>
                .or_eager(resource_exists_and_changed::<DiplomacyState>)
                .or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Holdings>,
                            Changed<Fortification>,
                            Changed<TownState>,
                        )>,
                    >,
                )
                .or_eager(civilians_changed())
                .or_eager(any_match_filter::<Changed<MapSelection>>)
                .or_eager(resource_exists_and_changed::<TechnologyState>)
                .or_eager(resource_exists_and_changed::<TurnState>),
        ),
        sync_army_toolbar.run_if(
            armies_changed()
                .or_eager(any_match_filter::<Changed<MapSelection>>)
                .or_eager(resource_exists_and_changed::<TechnologyState>)
                .or_eager(resource_exists_and_changed::<TurnState>),
        ),
        sync_navy_toolbar.run_if(
            any_match_filter::<
                Or<(
                    Changed<FleetMembers>,
                    Changed<JoinsOrder>,
                    Changed<NavalAggression>,
                    Changed<MapSelection>,
                )>,
            >
                .or_eager(resource_exists_and_changed::<TechnologyState>)
                .or_eager(resource_exists_and_changed::<TurnState>),
        ),
    )
        .into_configs()
}

fn show_selected_page(
    toolbar: Single<(
        &MapSelection,
        &CivilianToolbarView,
        &ArmyToolbarView,
        &NavyToolbarView,
    )>,
    mut pages: Query<&mut Node>,
) {
    let (selection, civilian, army, navy) = toolbar.into_inner();
    let active = match selection.0 {
        StrategicSelection::Civilian(_) => Some(civilian.page),
        StrategicSelection::Army(_) => Some(army.page),
        StrategicSelection::Navy(_) => Some(navy.page),
        StrategicSelection::None => None,
    };
    for page in [civilian.page, army.page, navy.page] {
        let mut node = pages.get_mut(page).expect("bound command page");
        // Retail locates the active page at x=0, preserving its generated y.
        let display = if active == Some(page) {
            Display::Flex
        } else {
            Display::None
        };
        if node.left != px(0) || node.display != display {
            node.left = px(0);
            node.display = display;
        }
    }
}

#[derive(SystemParam)]
pub(super) struct UnitRowParts<'w, 's> {
    placards: Query<'w, 's, &'static PlacardParts>,
    arrows: Query<'w, 's, &'static NumberedArrowParts>,
}

pub(super) struct UnitRow {
    pub(super) placard: Entity,
    pub(super) total: Entity,
    arrow: Entity,
    count: Entity,
}

impl UnitRowParts<'_, '_> {
    pub(super) fn bind(&self, placard: Entity, arrow: Entity) -> (UnitRow, [Entity; 2]) {
        let total = self.placards.get(placard).expect("unit placard parts").text;
        let &NumberedArrowParts {
            upper,
            lower,
            count,
        } = self.arrows.get(arrow).expect("unit arrow parts");
        (
            UnitRow {
                placard,
                total,
                arrow,
                count,
            },
            [upper, lower],
        )
    }
}

#[derive(SystemParam)]
pub(super) struct ToolbarWidgets<'w, 's> {
    pub(super) assets: RetailUiAssets<'w>,
    images: Query<'w, 's, &'static mut ImageNode>,
    texts: Query<'w, 's, &'static mut Text>,
    visibility: Query<'w, 's, &'static mut Visibility>,
}

impl ToolbarWidgets<'_, '_> {
    pub(super) fn set_picture(&mut self, entity: Entity, picture: PictureId) {
        let image = self.assets.picture(picture);
        let mut node = self.images.get_mut(entity).expect("toolbar image");
        if node.image != image {
            node.image = image;
        }
    }

    pub(super) fn set_visible(&mut self, entity: Entity, visible: bool) {
        self.visibility
            .get_mut(entity)
            .expect("toolbar control")
            .set_if_neq(if visible {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            });
    }

    pub(super) fn set_count(&mut self, entity: Entity, count: Option<i32>) {
        let caption = count.map(|n| n.to_string()).unwrap_or_default();
        self.texts
            .get_mut(entity)
            .expect("toolbar caption")
            .set_if_neq(Text::new(caption));
    }

    pub(super) fn set_arrow(&mut self, row: &UnitRow, count: Option<i32>) {
        self.set_visible(row.arrow, count.is_some());
        self.set_count(row.count, count);
    }
}

#[cfg(test)]
mod tests {
    use super::super::{MapEdges, StrategicMapPlugin};
    use super::*;
    use crate::AppState;
    use crate::ui::{insert_game_session_world, test_support};
    use bevy::ecs::system::RunSystemOnce;
    use bevy::window::PrimaryWindow;
    use imperialism_model::{GameSnapshot, MapMgr};

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn toolbar_actions_require_a_live_selection_and_an_open_input_window() -> anyhow::Result<()> {
        use super::super::StrategicView;
        use bevy::ui_widgets::Activate;
        use imperialism_model::TurnAlert;

        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(StrategicMapPlugin);
        app.update();
        let root = super::super::tests::map_root(&mut app);
        let scene = test_support::scene::<generated::Mapview2013>(app.world_mut());
        let (next_fleet, done, zoom) = (scene.unav.next, scene.uciv.done, scene.zmot);
        let world = app.world_mut();
        let camera = *world.resource::<StrategicView>();
        let selection = world.get::<MapSelection>(root).unwrap().0;
        assert!(selection.civilian().is_some());
        let before = GameSnapshot::capture(world);

        // A hidden navy button cannot cycle the civilian, even on direct activation.
        world.trigger(Activate { entity: next_fleet });
        world.flush();
        assert!(GameSnapshot::capture(world) == before);

        // A queued alert owns input before its dialog appears.
        crate::ui::turn_messages::queue_alerts(&mut world.commands(), vec![TurnAlert::Starvation]);
        world.flush();
        for entity in [done, zoom] {
            world.trigger(Activate { entity });
            world.flush();
        }
        assert!(GameSnapshot::capture(world) == before);
        assert_eq!(world.get::<MapSelection>(root).unwrap().0, selection);
        assert_eq!(*world.resource::<StrategicView>(), camera);

        world
            .resource_mut::<NextState<AppState>>()
            .set(AppState::Trade);
        app.update();
        let world = app.world_mut();
        assert!(world.get_entity(root).is_err());
        assert_eq!(world.query::<&MapSelection>().iter(world).count(), 0);
        assert_eq!(*world.resource::<StrategicView>(), camera);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn map_pages_follow_selection_and_keep_the_legend_during_camera_motion() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let game = test_support::beginning_of_game();
        let province = game
            .military_units
            .entries()
            .find_map(|(_, unit)| unit.stationed_province)
            .unwrap();
        insert_game_session_world(app.world_mut(), game);
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(StrategicMapPlugin);
        app.world_mut().spawn((PrimaryWindow, Window::default()));
        app.update();

        let root = super::super::tests::map_root(&mut app);
        let scene = test_support::scene::<generated::Mapview2013>(app.world_mut());
        let pages = [scene.uciv.node, scene.uarm.node, scene.unav.node];
        let legend = scene.uciv.back;
        let [civilian, army, navy] = pages;
        let check_pages = |app: &App, active| {
            for (page, y) in pages.into_iter().zip([143, 146, 144]) {
                let node = app.world().get::<Node>(page).unwrap();
                assert_eq!(node.top, px(y));
                if Some(page) == active {
                    assert_eq!(node.left, px(0));
                    assert_eq!(node.display, Display::Flex);
                } else {
                    assert_eq!(node.display, Display::None);
                }
            }
        };
        check_pages(&app, Some(civilian));
        let items = |app: &App| app.world().get::<Children>(legend).unwrap().to_vec();
        let initial_items = items(&app);
        assert!(!initial_items.is_empty());
        test_support::touch_game(app.world_mut());
        app.update();
        assert_eq!(
            items(&app),
            initial_items,
            "unchanged legend must preserve its entities"
        );
        for zoom in [false, true] {
            app.world_mut()
                .run_system_once(
                    move |mut map: ResMut<super::super::StrategicView>, map_state: Res<MapMgr>| {
                        if zoom {
                            map.toggle_zoom(&map_state);
                        } else {
                            map.scroll(MapEdges::RIGHT, &map_state);
                        }
                    },
                )
                .unwrap();
            app.update();
            assert_eq!(items(&app), initial_items);
        }
        for (selection, active) in [
            (StrategicSelection::Army(province), Some(army)),
            (StrategicSelection::Navy(None), Some(navy)),
            (StrategicSelection::None, None),
            (StrategicSelection::Civilian(None), Some(civilian)),
        ] {
            app.world_mut().get_mut::<MapSelection>(root).unwrap().0 = selection;
            app.update();
            check_pages(&app, active);
        }
        assert!(app.world().get::<Children>(legend).is_none());
        Ok(())
    }
}
