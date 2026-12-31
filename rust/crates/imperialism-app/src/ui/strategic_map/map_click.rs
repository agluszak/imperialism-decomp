//! `TWorldView::HandleMapClickByInteractionMode` (0x005964b0).

use super::map_modals::{
    spawn_army_report, spawn_civilian_report, spawn_developer_purchase,
    spawn_engineer_construction, spawn_fleet_report, spawn_garrison, spawn_navy_roster,
};
use super::ocean_view::OceanMapCanvas;
use super::{
    MapHover, MapInteraction, MapSelection, SelectMapTile, StrategicBaseTerrainCanvas,
    StrategicView, TileHighlight,
};
use crate::media::RetailAudioAssets;
use crate::ui::cursor::RequestedCursor;
use crate::ui::input::ctrl_held;
use crate::ui::strategic_map::map_interaction::order_from_map;
use bevy::ecs::system::SystemParam;
use bevy::picking::events::PointerPress;
use bevy::picking::pointer::PointerButton;
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use imperialism_core::*;
use imperialism_formats::SoundId;

const CIVILIAN_SELECTED_SOUND: SoundId = SoundId::new(0x2338);

const fn civilian_cursor_token(action: CivilianTileAction) -> u16 {
    match action {
        CivilianTileAction::None | CivilianTileAction::SelectUnit(_) => 0,
        CivilianTileAction::Blocked => 1008,
        CivilianTileAction::MoveUnit => 1004,
        CivilianTileAction::EngineerSameTile => 1003,
        CivilianTileAction::EngineerDirection14 => 1002,
        CivilianTileAction::EngineerDirection03 => 1018,
        CivilianTileAction::EngineerDirection25 => 1019,
        CivilianTileAction::Prospect => 1001,
        CivilianTileAction::DevelopResource(_) => 1003,
        CivilianTileAction::ShowOrderReport(_) => 1011,
        CivilianTileAction::PurchaseLand => 1025,
    }
}

const fn army_cursor_token(state: ArmyMapCursorState) -> u16 {
    match state {
        ArmyMapCursorState::None => 0,
        ArmyMapCursorState::EmptyOrBlocked => 1008,
        ArmyMapCursorState::SelectProvince => 1000,
        ArmyMapCursorState::FriendlyAdjacent => 1005,
        ArmyMapCursorState::FriendlyNonAdjacent => 1006,
        ArmyMapCursorState::Hostile => 1007,
        ArmyMapCursorState::MarchOverlay | ArmyMapCursorState::SameProvinceCity => 1011,
        ArmyMapCursorState::SpyReport => 1010,
    }
}

const fn navy_cursor_token(action: NavyMapAction) -> u16 {
    match action {
        NavyMapAction::None => 0,
        NavyMapAction::Blocked => 1008,
        NavyMapAction::SelectZone(_) => 1009,
        NavyMapAction::Intelligence(_) => 1010,
        NavyMapAction::Roster | NavyMapAction::InspectForce => 1011,
        NavyMapAction::Blockade(_) => 1012,
        NavyMapAction::SailToSea(_) => 1013,
        NavyMapAction::Patrol => 1014,
        NavyMapAction::Marines(_) => 1015,
        NavyMapAction::SailToPort(_) => 1016,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MapClick {
    Inspect,
    Center,
    Normal,
}

/// TWorldView::HandleMouseDown (0x00596100) checks the secondary button
/// before querying either modifier.
fn map_click(button: PointerButton, keys: &ButtonInput<KeyCode>) -> Option<MapClick> {
    match button {
        PointerButton::Secondary => Some(MapClick::Inspect),
        PointerButton::Primary if ctrl_held(keys) => Some(MapClick::Center),
        PointerButton::Primary if keys.any_pressed([KeyCode::ShiftLeft, KeyCode::ShiftRight]) => {
            Some(MapClick::Inspect)
        }
        PointerButton::Primary => Some(MapClick::Normal),
        _ => None,
    }
}

type MapCanvas = Or<(With<StrategicBaseTerrainCanvas>, With<OceanMapCanvas>)>;

pub(super) fn on_strategic_map_click(
    click: On<PointerPress>,
    keys: Res<ButtonInput<KeyCode>>,
    mut commands: Commands,
    canvases: Query<Has<OceanMapCanvas>, MapCanvas>,
    map: Res<MapMgr>,
    view: Res<StrategicView>,
) {
    let Some(action) = map_click(click.button, &keys) else {
        return;
    };
    if click.original_event_target() != click.entity
        || canvases.get(click.entity).ok() != Some(view.is_overview())
    {
        return;
    }
    let Some(tile) = click
        .hit
        .position
        .and_then(|hit| view.tile_at(hit.truncate(), &map))
    else {
        return;
    };
    match action {
        MapClick::Inspect => commands.trigger(super::terrain_help::InspectTile(tile)),
        MapClick::Center => commands.trigger(super::map_keys::MapShortcut::CenterTile(tile)),
        MapClick::Normal => commands.trigger(SelectMapTile {
            entity: click.entity,
            tile,
        }),
    }
}

pub(super) fn select_map_tile(event: On<SelectMapTile>, mut commands: Commands) {
    let tile = event.tile;
    order_from_map(
        &mut commands,
        move |from, world| {
            Some((
                from,
                tile,
                imperialism_core::click_strategic_map(from, tile, world),
            ))
        },
        show_click,
    );
}

fn show_click(
    In((from, tile, outcome)): In<(StrategicSelection, TileId, StrategicMapOutcome)>,
    mut commands: Commands,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    provinces: Provinces,
    ocean: Res<Ocean>,
    nations: Res<Nations>,
    civilian_units: Res<CivilianUnits>,
    navy: Navy,
    mut map: MapInteraction,
    mut audio: RetailAudioAssets,
) {
    use StrategicMapClick as Click;
    let StrategicMapOutcome {
        click,
        selection,
        completion,
    } = outcome;

    match click {
        Click::Ignored | Click::StaleMarker | Click::ArmyOrderRejected(_) | Click::Marched => {}
        Click::SelectProvince(_) => map.show(selection, &map_state),
        Click::SelectCivilian(unit) => {
            if unit.is_some() {
                audio.play(&mut commands, CIVILIAN_SELECTED_SOUND);
            }
            map.show(selection, &map_state);
        }
        Click::SelectZone(_) => map.show_centered(
            selection,
            &turn,
            &map_state,
            &provinces,
            &ocean,
            &nations,
            &civilian_units,
            &navy,
        ),
        Click::Garrison(province) => spawn_garrison(&mut commands, province),
        Click::SpyReport(province) => spawn_army_report(&mut commands, province),
        Click::CivilianReport(unit) => spawn_civilian_report(&mut commands, unit),
        Click::FleetReport(report) => spawn_fleet_report(&mut commands, report),
        Click::Roster(force) => spawn_navy_roster(&mut commands, NavyRosterKind::TaskForce(force)),
        Click::CivilianOrderRejected(unit, reason) => match reason {
            CivilianOrderRejection::ConstructionRequiresChoice => {
                spawn_engineer_construction(&mut commands, unit)
            }
            CivilianOrderRejection::PurchaseLandRequiresConfirmation => {
                spawn_developer_purchase(&mut commands, unit, tile)
            }
            CivilianOrderRejection::Blocked | CivilianOrderRejection::InsufficientFunds => {}
        },
        Click::CivilianOrderIssued(_) | Click::OrdersIssued => {
            let sound = match click {
                Click::CivilianOrderIssued(action) => civilian_order_sound(action),
                // TArmyMgr::MoveArmies and the accepted hostile move.
                Click::OrdersIssued if from.army().is_some() => Some(SoundId::new(0x3aa7)),
                _ => None,
            };
            if let Some(sound) = sound {
                audio.play(&mut commands, sound);
            }
            map.show_cycle(
                &mut commands,
                (selection, completion),
                &turn,
                &map_state,
                &provinces,
                &ocean,
                &nations,
                &civilian_units,
                &navy,
            );
        }
    }
}

const fn civilian_order_sound(action: CivilianTileAction) -> Option<SoundId> {
    match action {
        CivilianTileAction::MoveUnit => Some(SoundId::new(0x2328)),
        CivilianTileAction::EngineerDirection14
        | CivilianTileAction::EngineerDirection03
        | CivilianTileAction::EngineerDirection25 => completion_sound(CivilianCompletion::Rail),
        CivilianTileAction::Prospect => Some(SoundId::new(0x232e)),
        CivilianTileAction::DevelopResource(kind) => {
            completion_sound(CivilianCompletion::Development(kind))
        }
        _ => None,
    }
}

pub(in crate::ui) const fn completion_sound(completion: CivilianCompletion) -> Option<SoundId> {
    use CivilianCompletion::*;
    use CivilianUnitKind::*;
    match completion {
        Rail => Some(SoundId::new(0x2329)),
        Depot => Some(SoundId::new(0x232a)),
        Port => Some(SoundId::new(0x232b)),
        MineralsDiscovered => Some(SoundId::new(0x232f)),
        Development(Miner) => Some(SoundId::new(0x232d)),
        Development(Farmer) => Some(SoundId::new(0x2332)),
        Development(Forester) => Some(SoundId::new(0x2331)),
        Development(Rancher) => Some(SoundId::new(0x2333)),
        Development(Developer) => Some(SoundId::new(0x2335)),
        Development(Driller) => Some(SoundId::new(0x2339)),
        _ => None,
    }
}

/// The game state that decides what the map cursor offers.
#[derive(SystemParam)]
pub(super) struct PointedGame<'w, 's> {
    turn: Res<'w, TurnState>,
    map: Res<'w, MapMgr>,
    provinces: Provinces<'w, 's>,
    province_changes: ProvinceChanges<'w, 's>,
    ocean: Res<'w, Ocean>,
    technology: Res<'w, TechnologyState>,
    diplomacy: Res<'w, DiplomacyState>,
    nations: Res<'w, Nations>,
    military_units: MilitaryUnits<'w, 's>,
    army_changes: MilitaryUnitChanges<'w, 's>,
    civilian_units: Res<'w, CivilianUnits>,
    navy: Navy<'w, 's>,
    navy_changes: NavyChanges<'w, 's>,
}

impl PointedGame<'_, '_> {
    fn is_changed(&self) -> bool {
        self.turn.is_changed()
            || self.map.is_changed()
            || self.province_changes.is_changed()
            || self.ocean.is_changed()
            || self.technology.is_changed()
            || self.diplomacy.is_changed()
            || self.nations.is_changed()
            || self.army_changes.is_changed()
            || self.civilian_units.is_changed()
            || self.navy_changes.is_changed()
    }
}

pub(super) fn sync_strategic_map_cursor(
    game: PointedGame,
    camera: Res<StrategicView>,
    selection: Single<(Ref<MapSelection>, &mut RequestedCursor)>,
    canvases: Query<(&Visibility, Ref<RelativeCursorPosition>), MapCanvas>,
    mut overlay: Single<&mut MapHover>,
) {
    let (selection, mut requested) = selection.into_inner();
    // Bevy samples only visible nodes in PreUpdate. Both canvases occupy the
    // same rectangle, so project the last visible sample through the new view
    // before sync_ocean_view_frames changes their visibility on zoom.
    let Some((_, cursor)) = canvases
        .iter()
        .find(|(visibility, _)| **visibility != Visibility::Hidden)
    else {
        return;
    };
    if !cursor.is_changed() && !game.is_changed() && !camera.is_changed() && !selection.is_changed()
    {
        return;
    }
    let tile = cursor
        .normalized
        .filter(|_| cursor.cursor_over())
        .and_then(|pos| camera.tile_at(pos, &game.map));
    let (token, highlight) = map_hover(
        selection.0,
        tile,
        &game.turn,
        &game.map,
        &game.provinces,
        &game.ocean,
        &game.technology,
        &game.diplomacy,
        &game.nations,
        &game.military_units,
        &game.civilian_units,
        &game.navy,
    );
    overlay.set_if_neq(MapHover(highlight));
    requested.set_if_neq(match token {
        0 | 0x3e7 => RequestedCursor::Arrow,
        _ => RequestedCursor::TurnEvent(token),
    });
}

fn map_hover(
    selection: StrategicSelection,
    tile: Option<TileId>,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    civilian_units: &CivilianUnits,
    navy: &Navy,
) -> (u16, Option<TileHighlight>) {
    let Some(tile) = tile else { return (0, None) };
    match strategic_map_action(
        selection,
        tile,
        turn,
        map,
        provinces,
        ocean,
        technology,
        diplomacy,
        nations,
        military_units,
        civilian_units,
        navy,
    ) {
        StrategicMapAction::Army(action) => (army_cursor_token(action), None),
        StrategicMapAction::Navy(action) => (navy_cursor_token(action), None),
        StrategicMapAction::Civilian(action) => {
            let highlight = selection
                .civilian()
                .and_then(|_| TileHighlight::for_action(tile, action, turn, map));
            (civilian_cursor_token(action), highlight)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::press_top_left_tile;
    use super::*;
    use crate::ui::{insert_game_session_world, test_support};
    use bevy::ecs::change_detection::Tick;

    #[test]
    fn mouse_inspection_takes_precedence_over_control_then_shift_then_orders() {
        let mut keys = ButtonInput::default();
        assert_eq!(
            map_click(PointerButton::Primary, &keys),
            Some(MapClick::Normal)
        );
        keys.press(KeyCode::ShiftRight);
        assert_eq!(
            map_click(PointerButton::Primary, &keys),
            Some(MapClick::Inspect)
        );
        keys.press(KeyCode::ControlLeft);
        assert_eq!(
            map_click(PointerButton::Primary, &keys),
            Some(MapClick::Center)
        );
        assert_eq!(
            map_click(PointerButton::Secondary, &keys),
            Some(MapClick::Inspect)
        );
        assert_eq!(map_click(PointerButton::Middle, &keys), None);
    }

    #[test]
    fn waking_a_civilian_updates_both_cursor_and_highlight_without_moving_the_pointer() {
        let (game, selected, origin, hovered) = super::super::tests::two_engineers();

        let mut app = App::new();
        let root = app
            .world_mut()
            .spawn(MapSelection(StrategicSelection::Civilian(Some(selected))))
            .id();
        game.install(app.world_mut());
        app.insert_resource(StrategicView::Detailed { origin })
            .add_systems(Update, sync_strategic_map_cursor);
        app.world_mut().spawn((
            StrategicBaseTerrainCanvas::default(),
            Visibility::Visible,
            RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(Vec2::new(160.0 / 512.0 - 0.5, 160.0 / 448.0 - 0.5)),
            },
        ));
        let overlay = app.world_mut().spawn(MapHover::default()).id();
        app.update();
        assert_eq!(
            *app.world().get::<RequestedCursor>(root).unwrap(),
            RequestedCursor::TurnEvent(1011)
        );
        assert_eq!(
            app.world()
                .get::<MapHover>(overlay)
                .unwrap()
                .0
                .unwrap()
                .tile,
            hovered
        );

        let tick = app
            .world()
            .entity(root)
            .get_ref::<RequestedCursor>()
            .unwrap()
            .last_changed();
        app.update();
        assert_eq!(
            app.world()
                .entity(root)
                .get_ref::<RequestedCursor>()
                .unwrap()
                .last_changed(),
            tick
        );

        wake_civilians(StrategicSelection::None, app.world_mut());
        app.update();
        assert_eq!(
            *app.world().get::<RequestedCursor>(root).unwrap(),
            RequestedCursor::Arrow
        );
        assert!(app.world().get::<MapHover>(overlay).unwrap().0.is_none());
    }

    #[test]
    fn selecting_a_province_keeps_the_selection_until_orders_are_issued() {
        let mut game = test_support::beginning_of_game();
        let tile = TileId::all()
            .find(|&tile| {
                game.read(
                    |turn: Res<TurnState>,
                     map: Res<MapMgr>,
                     provinces: Provinces,
                     ocean: Res<Ocean>,
                     technology: Res<TechnologyState>,
                     diplomacy: Res<DiplomacyState>,
                     nations: Res<Nations>,
                     military_units: MilitaryUnits,
                     civilian_units: Res<CivilianUnits>,
                     navy: Navy| {
                        strategic_map_action(
                            StrategicSelection::None,
                            tile,
                            &turn,
                            &map,
                            &provinces,
                            &ocean,
                            &technology,
                            &diplomacy,
                            &nations,
                            &military_units,
                            &civilian_units,
                            &navy,
                        )
                    },
                ) == StrategicMapAction::Army(ArmyMapCursorState::SelectProvince)
            })
            .expect("friendly city");
        let province = game.map[tile].province.unwrap();
        assert_eq!(
            game.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits,
                 civilian_units: Res<CivilianUnits>,
                 navy: Navy| map_hover(
                    StrategicSelection::None,
                    Some(tile),
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &civilian_units,
                    &navy
                )
            ),
            (1000, None)
        );
        assert_eq!(
            game.run(|world| click_strategic_map(StrategicSelection::None, tile, world))
                .click,
            StrategicMapClick::SelectProvince(province)
        );
        let selection = StrategicSelection::Army(province);
        assert_eq!(
            game.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits,
                 civilian_units: Res<CivilianUnits>,
                 navy: Navy| map_hover(
                    selection,
                    Some(tile),
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &civilian_units,
                    &navy
                )
            ),
            (1011, None)
        );
        assert_eq!(
            game.run(|world| click_strategic_map(selection, tile, world))
                .click,
            StrategicMapClick::Garrison(province)
        );
    }

    fn map_app(game: GameSnapshot) -> anyhow::Result<App> {
        let mut app = test_support::retail_app(crate::AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), game);
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(super::super::StrategicMapPlugin);
        app.update();
        Ok(app)
    }

    fn input_ticks(app: &App, root: Entity) -> (Tick, Tick) {
        (
            app.world()
                .entity(root)
                .get_ref::<MapSelection>()
                .unwrap()
                .last_changed(),
            app.world().resource_ref::<StrategicView>().last_changed(),
        )
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn blocked_press_skips_redraw_and_an_order_advances_selection() -> anyhow::Result<()> {
        let mut app = map_app(test_support::beginning_of_game())?;
        let root = super::super::tests::map_root(&mut app);
        let selection = app.world().get::<MapSelection>(root).unwrap().0;
        let worker = selection.civilian().expect("initial civilian");
        let game = GameSnapshot::capture(app.world());
        let target = |action| {
            TileId::all()
                .find(|&tile| {
                    game.read(
                        |map: Res<MapMgr>,
                         provinces: Provinces,
                         technology: Res<TechnologyState>,
                         diplomacy: Res<DiplomacyState>,
                         nations: Res<Nations>,
                         civilian_units: Res<CivilianUnits>| {
                            civilian_tile_action(
                                worker,
                                tile,
                                &map,
                                &provinces,
                                &technology,
                                &diplomacy,
                                &nations,
                                &civilian_units,
                            )
                        },
                    ) == action
                        && game
                            .read(
                                |turn: Res<TurnState>,
                                 map: Res<MapMgr>,
                                 provinces: Provinces,
                                 ocean: Res<Ocean>,
                                 technology: Res<TechnologyState>,
                                 diplomacy: Res<DiplomacyState>,
                                 nations: Res<Nations>,
                                 military_units: MilitaryUnits,
                                 civilian_units: Res<CivilianUnits>,
                                 navy: Navy| {
                                    map_hover(
                                        selection,
                                        Some(tile),
                                        &turn,
                                        &map,
                                        &provinces,
                                        &ocean,
                                        &technology,
                                        &diplomacy,
                                        &nations,
                                        &military_units,
                                        &civilian_units,
                                        &navy,
                                    )
                                },
                            )
                            .0
                            == civilian_cursor_token(action)
                })
                .unwrap()
        };
        let blocked = target(CivilianTileAction::Blocked);
        let destination = target(CivilianTileAction::MoveUnit);

        *app.world_mut().resource_mut::<StrategicView>() =
            StrategicView::Detailed { origin: blocked };
        app.update();
        let before = input_ticks(&app, root);
        let game = GameSnapshot::capture(app.world());
        let images = app.world().resource_ref::<Assets<Image>>().last_changed();
        press_top_left_tile(&mut app, PointerButton::Primary);
        app.update();
        assert_eq!(input_ticks(&app, root), before);
        assert!(GameSnapshot::capture(app.world()) == game);
        assert_eq!(
            app.world().resource_ref::<Assets<Image>>().last_changed(),
            images
        );

        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Detailed {
            origin: destination,
        };
        app.update();
        let before = input_ticks(&app, root);
        press_top_left_tile(&mut app, PointerButton::Primary);
        app.update();
        let after = input_ticks(&app, root);
        assert_ne!(after.0, before.0);
        let game = GameSnapshot::capture(app.world());
        assert_eq!(
            game.civilian_units.get(&worker).unwrap().location().tile(),
            Some(destination)
        );
        assert_ne!(app.world().get::<MapSelection>(root).unwrap().0, selection);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn unselected_foreign_city_opens_a_report_without_advancing_selection() -> anyhow::Result<()> {
        let game = test_support::beginning_of_game();
        let nation = game.turn.active_nation;
        let tile = TileId::all()
            .find(|&tile| {
                game.map[tile].province.is_some()
                    && game.read(
                        |map: Res<MapMgr>,
                         provinces: Provinces,
                         diplomacy: Res<DiplomacyState>,
                         nations: Res<Nations>,
                         military_units: MilitaryUnits,
                         civilian_units: Res<CivilianUnits>| {
                            army_map_cursor_state(
                                nation,
                                None,
                                tile,
                                0,
                                false,
                                &map,
                                &provinces,
                                &diplomacy,
                                &nations,
                                &military_units,
                                &civilian_units,
                            )
                        },
                    ) == ArmyMapCursorState::SpyReport
            })
            .expect("foreign city");
        let city = {
            let arg0 = game.map[tile].province.unwrap();
            game.read(
                |turn: Res<TurnState>,
                 provinces: Provinces,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits| {
                    army_report_model(arg0, &turn, &provinces, &nations, &military_units)
                },
            )
        }
        .city_name;
        assert_eq!(
            game.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits,
                 civilian_units: Res<CivilianUnits>,
                 navy: Navy| map_hover(
                    StrategicSelection::Civilian(None),
                    Some(tile),
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &civilian_units,
                    &navy
                )
            ),
            (1010, None)
        );

        let mut app = map_app(game)?;
        let root = super::super::tests::map_root(&mut app);
        app.world_mut()
            .entity_mut(root)
            .insert(MapSelection::default());
        app.insert_resource(StrategicView::Detailed { origin: tile });
        let window = app
            .world_mut()
            .spawn((bevy::window::PrimaryWindow, Window::default()))
            .id();
        app.update();
        let before = input_ticks(&app, root);
        let game = GameSnapshot::capture(app.world());
        press_top_left_tile(&mut app, PointerButton::Primary);
        // W would cycle from no selection to a worker and redirect the click.
        app.world_mut().trigger(crate::ui::test_support::key_event(
            window,
            KeyCode::KeyW,
            "w",
        ));
        press_top_left_tile(&mut app, PointerButton::Primary);
        app.update();
        assert_eq!(input_ticks(&app, root), before);
        assert!(GameSnapshot::capture(app.world()) == game);
        app.world_mut()
            .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
            .single(app.world())?;
        let orders =
            crate::ui::test_support::scene::<crate::ui::generated::Mapview3100>(app.world_mut())
                .ords;
        let orders = app.world().get::<Text>(orders).unwrap();
        assert!(!city.is_empty() && orders.0.contains(&city));
        Ok(())
    }

    #[test]
    fn civilian_order_sounds_match_tcivmgr_order_acceptance_cues() {
        assert_eq!(
            civilian_order_sound(CivilianTileAction::MoveUnit),
            Some(SoundId::new(0x2328))
        );
        assert_eq!(
            civilian_order_sound(CivilianTileAction::EngineerDirection14),
            Some(SoundId::new(0x2329))
        );
        assert_eq!(
            civilian_order_sound(CivilianTileAction::DevelopResource(CivilianUnitKind::Miner)),
            Some(SoundId::new(0x232d))
        );
        assert_eq!(
            civilian_order_sound(CivilianTileAction::DevelopResource(
                CivilianUnitKind::Fisherman
            )),
            None
        );
        assert_eq!(
            civilian_order_sound(CivilianTileAction::DevelopResource(
                CivilianUnitKind::Driller
            )),
            Some(SoundId::new(0x2339))
        );
    }

    fn two_frigates_in_player_port() -> (GameSnapshot, OceanZoneId, TaskForceId, ShipId) {
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let location = parts
            .ocean
            .zones
            .iter()
            .enumerate()
            .rev()
            .find_map(|(index, kind)| {
                let ZoneKind::PortZone(port) = kind else {
                    return None;
                };
                (parts.map[port.port_tile]
                    .former_owner_nation
                    .and_then(TileOwnerTag::nation)
                    == Some(nation))
                .then_some(OceanZoneId::new(index as u16))
            })
            .expect("active nation has a port zone");
        let first = parts.object_ids.ship();
        let second = parts.object_ids.ship();
        let force = parts.object_ids.task_force();
        let ship = |name: &str| ShipRecord {
            ship_type: ShipType::Frigate,
            location,
            aggression: NavalAggression::Balanced,
            nation,
            name: name.to_string(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        };
        parts.navy.insert_ship(first, ship("Alpha"));
        parts.navy.insert_ship(second, ship("Beta"));
        parts
            .navy
            .insert_task_force(
                force,
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    TaskForceOrder::None,
                    TaskForceTarget::None,
                    location,
                    nation,
                    false,
                    None,
                    [(first, true), (second, true)]
                        .into_iter()
                        .collect::<indexmap::IndexMap<_, _>>(),
                ),
            )
            .unwrap();
        (parts.with_loaded_stacks(), location, force, first)
    }

    #[test]
    fn switching_to_land_orders_releases_the_temporary_fleet() {
        let (mut game, _, force, ship) = two_frigates_in_player_port();
        let fleet = StrategicSelection::Navy(Some(NavyFocus::Force(force)));
        let army = game.run(|world| select_army(fleet, ProvinceId::new(1), world));
        assert!(!game.navy.task_forces().any(|(id, _)| id == force));
        assert!(game.navy.ships().any(|(id, _)| id == ship));
        assert_eq!(army, StrategicSelection::Army(ProvinceId::new(1)));
    }

    #[test]
    fn fleet_marker_cursors_follow_the_linked_zone_and_current_selection() {
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let zone = OceanZoneId::new(0);
        parts.ocean.zones = vec![ZoneKind::Zone(Zone::default())];
        let cases = [
            (-16, 0),
            (-1, 0),
            (0, 0),
            (1, 0),
            (2, 1011),
            (3, 0),
            (4, 1011),
            (5, 1011),
            (6, 1011),
            (7, 1010),
            (8, 1010),
            (9, 1010),
            (10, 1010),
            (11, 1010),
            (12, 1010),
            (13, 1010),
            // A docked marker resolves via ports. With no port and no selection
            // both contexts are empty, so retail requests the roster cursor.
            (14, 1011),
            (15, 1009),
            (16, 1009),
            (17, 1009),
            (18, 1009),
            (19, 1009),
            (20, 1009),
            (21, 1009),
            (22, 0),
        ];
        for (tile, (marker, _)) in TileId::all().zip(cases) {
            parts.map[tile].action = TileAction::try_from_retail(marker);
            parts.map[tile].owner_nation = Some(TileOwnerTag::new(NATION_COUNT as u8));
        }
        let game = parts.with_loaded_stacks();
        for (tile, (marker, expected)) in TileId::all().zip(cases) {
            let cursor = |selected: Option<OceanZoneId>| {
                navy_cursor_token(game.read(
                    |turn: Res<TurnState>,
                     map: Res<MapMgr>,
                     provinces: Provinces,
                     ocean: Res<Ocean>,
                     diplomacy: Res<DiplomacyState>,
                     navy: Navy| {
                        navy_map_action(
                            tile,
                            selected.map(NavyFocus::Zone),
                            &turn,
                            &map,
                            &provinces,
                            &ocean,
                            &diplomacy,
                            &navy,
                        )
                    },
                ))
            };
            assert_eq!(cursor(None), expected, "marker {marker}");
            match marker {
                14 => assert_eq!(cursor(Some(zone)), 1009),
                16 | 21 => assert_eq!(cursor(Some(zone)), 1011),
                _ => {}
            }
        }
    }

    #[test]
    fn navy_map_cursors_distinguish_port_and_open_sea_orders() {
        let zone = OceanZoneId::new(0);
        use NavyMapAction as Action;
        for (action, expected) in [
            (Action::None, 0),
            (Action::Blocked, 1008),
            (Action::SelectZone(Some(zone)), 1009),
            (Action::Intelligence(NationId::new(5)), 1010),
            (Action::Roster, 1011),
            (Action::InspectForce, 1011),
            (Action::Blockade(zone), 1012),
            (Action::SailToSea(zone), 1013),
            (Action::Patrol, 1014),
            (Action::Marines(ProvinceId::new(0)), 1015),
            (Action::SailToPort(zone), 1016),
        ] {
            assert_eq!(navy_cursor_token(action), expected);
        }
    }

    #[test]
    fn navy_mission_flow_selects_a_map_target_without_mission_buttons() {
        let (state, zone, force, first) = two_frigates_in_player_port();
        let mut session = state;
        let mut world = World::new();
        let mut state = super::super::map_interaction::test_map(&mut world);
        let mut map = state.get_mut(&mut world).unwrap();
        let fleet = StrategicSelection::Navy(Some(NavyFocus::Force(force)));
        session.read(
            |turn: Res<TurnState>,
             map_state: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             nations: Res<Nations>,
             civilian_units: Res<CivilianUnits>,
             navy: Navy| {
                map.show_centered(
                    fleet,
                    &turn,
                    &map_state,
                    &provinces,
                    &ocean,
                    &nations,
                    &civilian_units,
                    &navy,
                )
            },
        );
        assert_eq!(map.selection.navy_force(), Some(force));
        assert_eq!(
            session.read(|navy: Navy| map.selection.navy().unwrap().zone(&navy)),
            Some(zone)
        );
        let center =
            super::super::map_interaction::navy_zone_center_tile(zone, &session.ocean).unwrap();
        assert_eq!(
            map.view.detailed_origin(&session.map),
            session.map.viewport_origin_centered_on(center)
        );

        session.access(|mut navy: NavyMut| {
            set_task_force_ship_selected(force, first, false, &mut navy)
        });
        assert_eq!(
            session
                .read(|navy: Navy| navy_toolbar_counts(Some(force), &navy))
                .selected[NavyToolbarClass::Class1],
            1
        );

        session
            .access(|mut navy: NavyMut| {
                set_task_force_aggression(force, NavalAggression::Aggressive, &mut navy)
            })
            .unwrap();
        assert_eq!(session.navy[force].aggression, NavalAggression::Aggressive);

        let focus = map.selection.navy();
        let (tile, destination) = session
            .read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 navy: Navy| {
                    TileId::all().find_map(|tile| {
                        match navy_map_action(
                            tile, focus, &turn, &map, &provinces, &ocean, &diplomacy, &navy,
                        ) {
                            NavyMapAction::SailToSea(target) => Some((tile, target)),
                            _ => None,
                        }
                    })
                },
            )
            .expect("selected frigates can reach open sea");
        assert_eq!(
            session
                .run(|world| click_strategic_map(map.selection.0, tile, world))
                .click,
            StrategicMapClick::OrdersIssued
        );
        let fleet = &session.navy[force];
        assert_eq!(fleet.order, TaskForceOrder::Sail);
        assert_eq!(fleet.target, TaskForceTarget::Zone(destination));
        assert!(fleet.ships().all(|(id, _)| id != first));
    }
}
