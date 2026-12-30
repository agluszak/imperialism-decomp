//! The generated map has three overlapping command pages. Bind all three once
//! and project only the page for the current selection.

use super::army_toolbar::{ArmyToolbarView, bind_army_toolbar};
use super::civilian_toolbar::{CivilianToolbarView, bind_civilian_toolbar};
use super::navy_toolbar::{NavyToolbarView, bind_navy_toolbar};
use super::{StrategicMapSession, StrategicSelection};
use crate::ui::GameSession;
use crate::ui::retail::{RetailTree, RetailUiAssets};
use crate::ui::widgets::{NumberedArrowParts, PlacardParts};
use bevy::ecs::system::SystemParam;
use bevy::prelude::*;
use imperialism_formats::PictureId;

#[derive(Component)]
pub(super) struct MapToolbars {
    civilian: CivilianToolbarView,
    army: ArmyToolbarView,
    navy: NavyToolbarView,
}

pub(super) fn bind_toolbars(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
    parts: &UnitRowParts,
) {
    let civilian = bind_civilian_toolbar(commands, assets, root, tree);
    let army = bind_army_toolbar(commands, root, tree, parts);
    let navy = bind_navy_toolbar(commands, root, tree, parts);
    commands.entity(root).insert(MapToolbars {
        civilian,
        army,
        navy,
    });
}

pub(super) fn sync_toolbars(
    mut commands: Commands,
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    views: Single<&mut MapToolbars>,
    mut last_selection: Local<Option<StrategicSelection>>,
    mut pages: Query<&mut Node>,
    mut widgets: ToolbarWidgets,
) {
    // The camera is also part of StrategicMapSession. Panning and zooming
    // do not affect unit counts or the civilian legend.
    let mut views = views.into_inner();
    let previous = last_selection.replace(map.selection);
    if previous == Some(map.selection) && !session.is_changed() && !views.is_added() {
        return;
    }
    let active = match map.selection {
        StrategicSelection::Civilian(unit) => {
            views
                .civilian
                .render(&mut commands, &mut widgets, &session.game, unit);
            Some(views.civilian.page)
        }
        StrategicSelection::Army(Some(province)) => {
            views.army.render(&mut widgets, &session, province);
            Some(views.army.page)
        }
        StrategicSelection::Navy { force, .. } => {
            views
                .navy
                .render(&mut commands, &mut widgets, &session.game, force);
            Some(views.navy.page)
        }
        StrategicSelection::None | StrategicSelection::Army(None) => None,
    };
    for page in [views.civilian.page, views.army.page, views.navy.page] {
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
    use imperialism_formats::fourcc;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn map_pages_follow_selection_and_keep_the_legend_during_camera_motion() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let game = test_support::beginning_of_game();
        let province = game
            .military_units()
            .find_map(|(_, unit)| unit.stationed_province())
            .unwrap();
        insert_game_session_world(app.world_mut(), game);
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(StrategicMapPlugin);
        app.world_mut().spawn((PrimaryWindow, Window::default()));
        app.update();

        let (pages, legend) = app
            .world_mut()
            .run_system_once(|tree: RetailTree, view: Single<&MapToolbars>| {
                (
                    [view.civilian.page, view.army.page, view.navy.page],
                    tree.child(view.civilian.page, fourcc!("back")),
                )
            })
            .unwrap();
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
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        assert_eq!(
            items(&app),
            initial_items,
            "unchanged legend must preserve its entities"
        );
        for zoom in [false, true] {
            app.world_mut()
                .run_system_once(
                    move |mut map: ResMut<StrategicMapSession>, session: Res<GameSession>| {
                        if zoom {
                            map.view.toggle_zoom(&session.game);
                        } else {
                            map.view.scroll(&session.game, MapEdges::RIGHT);
                        }
                    },
                )
                .unwrap();
            app.update();
            assert_eq!(items(&app), initial_items);
        }
        for (selection, active) in [
            (StrategicSelection::Army(Some(province)), Some(army)),
            (StrategicSelection::Army(None), None),
            (
                StrategicSelection::Navy {
                    zone: None,
                    force: None,
                },
                Some(navy),
            ),
            (StrategicSelection::None, None),
            (StrategicSelection::Civilian(None), Some(civilian)),
        ] {
            app.world_mut()
                .resource_mut::<StrategicMapSession>()
                .selection = selection;
            app.update();
            check_pages(&app, active);
        }
        assert!(app.world().get::<Children>(legend).is_none());
        Ok(())
    }
}
