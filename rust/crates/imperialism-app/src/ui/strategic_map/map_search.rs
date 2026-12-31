//! Province and sea-zone searches in `TWorldView::DoKeyEvent` (0x00595130).

use super::StrategicView;
use crate::AppState;
use crate::ui::generated;
use crate::ui::linger::{bind_linger_dialog, open_linger_dialog};
use crate::ui::retail::{RetailTextAssets, RetailUiAssets, SceneParts};
use crate::ui::window::{DialogChoice, bind_dialog_choice, bind_modal_keys, open_dialog};
use bevy::input_focus::AutoFocus;
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::prelude::*;
use bevy::text::EditableText;
use bevy::ui_widgets::SelectAllOnFocus;
use imperialism_core::*;
use imperialism_formats::RetailTextStylePreset;

#[derive(Clone, Copy)]
pub(super) enum MapSearch {
    Province,
    SeaZone,
}

impl MapSearch {
    fn target(
        self,
        name: &str,
        map: &MapMgr,
        provinces: &Provinces,
        ocean: &Ocean,
    ) -> Option<TileId> {
        // CString::Compare is exact. Even an empty query is looked up first.
        let tile = match self {
            Self::Province => {
                provinces
                    .iter()
                    .find(|province| province.name == name)?
                    .city_tile
            }
            // The TZone linked-list head is the most recently created zone.
            Self::SeaZone => {
                ocean
                    .zones
                    .iter()
                    .rev()
                    .map(ZoneKind::zone)
                    .find(|zone| zone.display_name == name)?
                    .target_tile
            }
        };
        // CenterOn receives -1 for an unset tile. Signed division gives row 0,
        // column -1, which wraps or clamps at the left edge of the viewport.
        Some(tile.unwrap_or_else(|| {
            if map.geometry().wraps_horizontally() {
                TileId::new(STRATEGIC_MAP_WIDTH - 1)
            } else {
                TileId::new(0)
            }
        }))
    }

    pub(super) fn open(self, commands: &mut Commands) {
        open_dialog(
            commands,
            AppState::StrategicMap,
            generated::linger_954(),
            bind_search,
            |root| (root, self),
        );
    }
}

/// MakePlanetSeedDialog(prompt, "", 0, 0, 0, false).
fn bind_search(
    In((root, kind)): In<(Entity, MapSearch)>,
    scenes: SceneParts<generated::Linger954>,
    assets: RetailTextAssets,
    mut commands: Commands,
) {
    let scene = scenes.of(root);
    let prompt = match kind {
        MapSearch::Province => assets.get_string(0x2758, 0xb),
        MapSearch::SeaZone => assets.get_string(0x2758, 0xc),
    };
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(14, 0));
    commands
        .entity(scene.inst)
        .insert((Text::new(prompt), font, layout, height));
    let field = scene.plan;
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 0));
    commands
        .entity(field)
        .insert((AutoFocus, SelectAllOnFocus, font, layout, height));
    for control in [scene.n1or2, scene.canc] {
        commands.entity(control).insert(Visibility::Hidden);
    }

    let okay = scene.okay;
    bind_dialog_choice(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);
    commands.entity(okay).insert(TabIndex(1)).observe(
        move |_: On<DialogChoice>,
              fields: Query<&EditableText>,
              map_state: Res<MapMgr>,
              provinces: Provinces,
              ocean: Res<Ocean>,
              mut map: ResMut<StrategicView>,
              mut commands: Commands| {
            let name = fields
                .get(field)
                .expect("bound map search field")
                .value()
                .to_string();
            if let Some(tile) = kind.target(&name, &map_state, &provinces, &ocean) {
                map.center_on(tile, &map_state);
            } else if !name.is_empty() {
                open_linger_dialog(
                    &mut commands,
                    AppState::StrategicMap,
                    bind_search_miss,
                    |root| (root, kind, name),
                );
            }
        },
    );
}

fn bind_search_miss(
    In((root, kind, name)): In<(Entity, MapSearch, String)>,
    scenes: SceneParts<generated::Linger2020>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    mut commands: Commands,
) {
    let template = match kind {
        MapSearch::Province => assets.get_string(0x2758, 0xd),
        MapSearch::SeaZone => assets.get_string(0x2758, 0xe),
    };
    let body = assets.fill_brackets(&template, &[&name]);
    let dialog = bind_linger_dialog(&mut commands, root, scenes.of(root));
    dialog.set_minister(
        &mut commands,
        &mut assets,
        turn.active_nation,
        crate::ui::linger::Minister::Foreign,
    );
    dialog.set_notice_body(&mut commands, &assets, body);
}

#[cfg(test)]
mod tests {
    use super::super::map_interaction::OceanViewport;
    use super::*;
    use crate::ui::strategic_map::StrategicView;
    use crate::ui::test_support::beginning_of_game_parts;

    #[test]
    fn province_search_compares_verbatim_and_takes_the_first_record() {
        let mut parts = beginning_of_game_parts();
        let mut cities = ProvinceId::all().filter(|&id| parts.provinces[id].city_tile.is_some());
        let first = cities.next().unwrap();
        let second = cities.next().unwrap();
        let city = parts.provinces[first].city_tile.unwrap();
        for id in [first, second] {
            parts.provinces[id].name = "Twin City".into();
        }
        let game = parts.with_loaded_stacks();

        assert_eq!(
            game.read(
                |map: Res<MapMgr>, provinces: Provinces, ocean: Res<Ocean>| MapSearch::Province
                    .target("Twin City", &map, &provinces, &ocean)
            ),
            Some(city)
        );
        for query in ["twin city", "Twin City ", "Twin"] {
            assert_eq!(
                game.read(
                    |map: Res<MapMgr>, provinces: Provinces, ocean: Res<Ocean>| MapSearch::Province
                        .target(query, &map, &provinces, &ocean)
                ),
                None
            );
        }
    }

    #[test]
    fn sea_zone_search_centers_either_view_on_the_newest_matching_zones_target() {
        let mut parts = beginning_of_game_parts();
        let mut zone = parts.ocean.zones[0].zone().clone();
        zone.display_name = "Twin Bay".into();
        zone.target_tile = Some(TileId::new(700));
        parts.ocean.zones.push(ZoneKind::Zone(zone.clone()));
        let target = parts.map.geometry().tile(25, 35).unwrap();
        zone.target_tile = Some(target);
        zone.active_tile = Some(TileId::new(800));
        parts.ocean.zones.push(ZoneKind::PortZone(PortZone {
            zone,
            port_tile: TileId::new(900),
        }));
        let game = parts.with_loaded_stacks();

        assert_eq!(
            game.read(
                |map: Res<MapMgr>, provinces: Provinces, ocean: Res<Ocean>| MapSearch::SeaZone
                    .target("Twin bay", &map, &provinces, &ocean)
            ),
            None
        );
        let tile = game
            .read(
                |map: Res<MapMgr>, provinces: Provinces, ocean: Res<Ocean>| {
                    MapSearch::SeaZone.target("Twin Bay", &map, &provinces, &ocean)
                },
            )
            .unwrap();
        assert_eq!(tile, target);
        let mut view = StrategicView::default();
        view.center_on(tile, &game.map);
        assert_eq!(
            view,
            StrategicView::Detailed {
                origin: game.map.geometry().tile(22, 31).unwrap(),
            }
        );
        let mut view = StrategicView::Overview(default());
        view.center_on(tile, &game.map);
        assert_eq!(
            view,
            StrategicView::Overview(OceanViewport {
                origin: IVec2::new(19, 11)
            })
        );
    }

    #[test]
    fn empty_query_can_match_an_unassigned_province_before_the_miss_check() {
        for (topology, x) in [(MapTopology::Wrapping, 91), (MapTopology::Bounded, 0)] {
            let mut parts = beginning_of_game_parts();
            parts.map.topology = topology;
            parts.provinces[ProvinceId::new(0)] = ProvinceRecord::default();
            let game = parts.with_loaded_stacks();
            let tile = game
                .read(
                    |map: Res<MapMgr>, provinces: Provinces, ocean: Res<Ocean>| {
                        MapSearch::Province.target("", &map, &provinces, &ocean)
                    },
                )
                .unwrap();
            let mut view = StrategicView::Overview(OceanViewport {
                origin: IVec2::new(12, 12),
            });
            view.center_on(tile, &game.map);
            assert_eq!(
                view,
                StrategicView::Overview(OceanViewport {
                    origin: IVec2::new(x, 0)
                })
            );
        }
    }
}
