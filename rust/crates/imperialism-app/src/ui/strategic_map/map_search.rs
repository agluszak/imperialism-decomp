//! Province and sea-zone searches in `TWorldView::DoKeyEvent` (0x00595130).

use super::StrategicMapSession;
use crate::AppState;
use crate::ui::linger::{bind_linger_dialog, spawn_linger_dialog};
use crate::ui::retail::{RetailTextAssets, RetailTree, RetailUiAssets};
use crate::ui::window::{bind_modal_keys, spawn_modal_window};
use crate::ui::{GameSession, fill_brackets, generated};
use bevy::input_focus::AutoFocus;
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::prelude::*;
use bevy::text::EditableText;
use bevy::ui_widgets::{Activate, SelectAllOnFocus};
use imperialism_core::*;
use imperialism_formats::{OKAY, RetailTextStylePreset, fourcc};

pub(super) fn register(app: &mut App) {
    app.add_systems(
        Update,
        (bind_search, bind_search_miss).run_if(in_state(AppState::StrategicMap)),
    );
}

#[derive(Component, Clone, Copy)]
pub(super) enum MapSearch {
    Province,
    SeaZone,
}

#[derive(Component)]
struct SearchMiss {
    kind: MapSearch,
    name: String,
}

impl MapSearch {
    fn target(self, game: &GameState, name: &str) -> Option<TileId> {
        // CString::Compare is exact. Even an empty query is looked up first.
        let tile = match self {
            Self::Province => game
                .map()
                .provinces
                .as_array()
                .iter()
                .find(|province| province.name == name)?
                .city_tile(),
            // The TZone linked-list head is the most recently created zone.
            Self::SeaZone => {
                game.ocean()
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
            if game.map().geometry().wraps_horizontally() {
                TileId::new(STRATEGIC_MAP_WIDTH - 1)
            } else {
                TileId::new(0)
            }
        }))
    }

    pub(super) fn open(self, commands: &mut Commands) {
        let (modal, _) = spawn_modal_window(commands, generated::linger_954());
        commands
            .entity(modal)
            .insert((self, DespawnOnExit(AppState::StrategicMap)));
    }
}

/// MakePlanetSeedDialog(prompt, "", 0, 0, 0, false).
fn bind_search(
    root: Single<(Entity, &MapSearch), Added<MapSearch>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    mut commands: Commands,
) {
    let (root, &kind) = root.into_inner();
    let prompt = match kind {
        MapSearch::Province => assets.get_string(0x2758, 0xb),
        MapSearch::SeaZone => assets.get_string(0x2758, 0xc),
    };
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(14, 0));
    commands.entity(tree.find(root, fourcc!("inst"))).insert((
        Text::new(prompt),
        font,
        layout,
        height,
    ));
    let field = tree.find(root, fourcc!("plan"));
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 0));
    commands
        .entity(field)
        .insert((AutoFocus, SelectAllOnFocus, font, layout, height));
    for tag in [fourcc!("1or2"), fourcc!("canc")] {
        commands
            .entity(tree.find(root, tag))
            .insert(Visibility::Hidden);
    }

    let okay = tree.find(root, OKAY);
    bind_modal_keys(&mut commands, root, Some(okay), None);
    commands.entity(okay).insert(TabIndex(1)).observe(
        move |_: On<Activate>,
              fields: Query<&EditableText>,
              session: Res<GameSession>,
              mut map: ResMut<StrategicMapSession>,
              mut commands: Commands| {
            let name = fields
                .get(field)
                .expect("bound map search field")
                .value()
                .to_string();
            commands.entity(root).despawn();
            if let Some(tile) = kind.target(&session.game, &name) {
                map.view.center_on(&session.game, tile);
            } else if !name.is_empty() {
                spawn_linger_dialog(
                    &mut commands,
                    SearchMiss { kind, name },
                    AppState::StrategicMap,
                );
            }
        },
    );
}

fn bind_search_miss(
    root: Single<(Entity, &SearchMiss), Added<SearchMiss>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
    mut commands: Commands,
) {
    let (root, miss) = root.into_inner();
    let template = match miss.kind {
        MapSearch::Province => assets.get_string(0x2758, 0xd),
        MapSearch::SeaZone => assets.get_string(0x2758, 0xe),
    };
    let body = fill_brackets(&template, &[&miss.name]);
    let dialog = bind_linger_dialog(&mut commands, root, &tree);
    dialog.set_minister(
        &mut commands,
        &mut assets,
        session.game.turn().active_nation,
        crate::ui::linger::Minister::Foreign,
    );
    dialog.set_body(&mut commands, &mut assets, body);
    commands.entity(dialog.cancel).insert(Visibility::Hidden);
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
        let mut cities =
            ProvinceId::all().filter(|&id| parts.map.provinces[id].city_tile().is_some());
        let first = cities.next().unwrap();
        let second = cities.next().unwrap();
        let city = parts.map.provinces[first].city_tile().unwrap();
        for id in [first, second] {
            parts.map.provinces[id].name = "Twin City".into();
        }
        let game = GameState::from_parts(parts);

        assert_eq!(MapSearch::Province.target(&game, "Twin City"), Some(city));
        for query in ["twin city", "Twin City ", "Twin"] {
            assert_eq!(MapSearch::Province.target(&game, query), None);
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
        let game = GameState::from_parts(parts);

        assert_eq!(MapSearch::SeaZone.target(&game, "Twin bay"), None);
        let tile = MapSearch::SeaZone.target(&game, "Twin Bay").unwrap();
        assert_eq!(tile, target);
        let mut view = StrategicView::default();
        view.center_on(&game, tile);
        assert_eq!(
            view,
            StrategicView::Detailed {
                origin: game.map().geometry().tile(22, 31).unwrap(),
            }
        );
        let mut view = StrategicView::Overview(default());
        view.center_on(&game, tile);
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
            parts.map.provinces[ProvinceId::new(0)] = ProvinceState::default();
            let game = GameState::from_parts(parts);
            let tile = MapSearch::Province.target(&game, "").unwrap();
            let mut view = StrategicView::Overview(OceanViewport {
                origin: IVec2::new(12, 12),
            });
            view.center_on(&game, tile);
            assert_eq!(
                view,
                StrategicView::Overview(OceanViewport {
                    origin: IVec2::new(x, 0)
                })
            );
        }
    }
}
