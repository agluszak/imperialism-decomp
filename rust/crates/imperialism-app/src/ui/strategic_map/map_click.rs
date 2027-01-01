//! `TWorldView::HandleMapClickByInteractionMode` (0x005964b0).

use super::map_interaction::CenterSelection;
use super::map_modals::{
    OpenArmyReport, OpenEngineering, OpenFleetReport, OpenGarrison, OpenNavyRoster,
    spawn_civilian_report, spawn_developer_purchase,
};
use super::ocean_view::OceanMapCanvas;
use super::{
    MapHover, MapInteraction, MapSelection, SelectMapTile, StrategicBaseTerrainCanvas,
    StrategicView, TileHighlight,
};
use crate::media::RetailAudioAssets;
use crate::ui::cursor::RequestedCursor;
use crate::ui::input::ctrl_held;
use bevy::picking::events::PointerPress;
use bevy::picking::pointer::PointerButton;
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use imperialism_formats::SoundId;
use imperialism_model::*;
use imperialism_simulation::*;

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

pub(super) fn select_map_tile(
    event: On<SelectMapTile>,
    selection: Single<&MapSelection>,
    mut commands: Commands,
) {
    commands.trigger(MapPointer::press(selection.0, event.tile));
}

pub(super) fn show_click(
    outcome: On<StrategicMapOutcome>,
    mut commands: Commands,
    map_state: Res<MapMgr>,
    mut map: MapInteraction,
    mut audio: RetailAudioAssets,
) {
    use StrategicMapClick as Click;
    let StrategicMapOutcome {
        from,
        tile,
        click,
        selection,
        completion,
    } = *outcome;

    match click {
        Click::Ignored | Click::StaleMarker | Click::ArmyOrderRejected(_) | Click::Marched => {}
        Click::SelectProvince(_) => map.show(selection, &map_state),
        Click::SelectCivilian(unit) => {
            if unit.is_some() {
                audio.play(&mut commands, CIVILIAN_SELECTED_SOUND);
            }
            map.show(selection, &map_state);
        }
        Click::SelectZone(_) => {
            map.show(selection, &map_state);
            commands.trigger(CenterSelection);
        }
        Click::Garrison(province) => commands.trigger(OpenGarrison(province)),
        Click::SpyReport(province) => commands.trigger(OpenArmyReport(province)),
        Click::CivilianReport(unit) => spawn_civilian_report(&mut commands, unit),
        Click::FleetReport(report) => commands.trigger(OpenFleetReport(report)),
        Click::Roster(force) => commands.trigger(OpenNavyRoster(NavyRosterKind::TaskForce(force))),
        Click::CivilianOrderRejected(unit, reason) => match reason {
            CivilianOrderRejection::ConstructionRequiresChoice => {
                commands.trigger(OpenEngineering(unit))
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
            map.show_cycle(&mut commands, (selection, completion), &map_state);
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

/// Everything on the map can change what a click would do, so this looks again
/// in every frame. It costs one lookup while the pointer is over the map.
pub(super) fn sync_strategic_map_cursor(
    mut commands: Commands,
    map: Res<MapMgr>,
    camera: Res<StrategicView>,
    selection: Single<(&MapSelection, &mut RequestedCursor)>,
    canvases: Query<(&Visibility, &RelativeCursorPosition), MapCanvas>,
    mut overlay: Single<&mut MapHover>,
) {
    let (&MapSelection(selection), mut requested) = selection.into_inner();
    // Bevy samples only visible nodes in PreUpdate. Both canvases occupy the
    // same rectangle, so project the last visible sample through the new view
    // before sync_ocean_view_frames changes their visibility on zoom.
    let Some((_, cursor)) = canvases
        .iter()
        .find(|(visibility, _)| **visibility != Visibility::Hidden)
    else {
        return;
    };
    let tile = cursor
        .normalized
        .filter(|_| cursor.cursor_over())
        .and_then(|pos| camera.tile_at(pos, &map));
    if let Some(tile) = tile {
        commands.trigger(MapPointer::hover(selection, tile));
    } else {
        overlay.set_if_neq(MapHover(None));
        requested.set_if_neq(RequestedCursor::Arrow);
    }
}

pub(super) fn show_hover(
    hover: On<MapHovered>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    mut requested: Single<&mut RequestedCursor, With<MapSelection>>,
    mut overlay: Single<&mut MapHover>,
) {
    let (token, highlight) = map_hover(hover.from, hover.tile, hover.action, &turn, &map);
    overlay.set_if_neq(MapHover(highlight));
    requested.set_if_neq(match token {
        0 | 0x3e7 => RequestedCursor::Arrow,
        _ => RequestedCursor::TurnEvent(token),
    });
}

/// The cursor and the highlight for what a click on a tile would do.
fn map_hover(
    selection: StrategicSelection,
    tile: TileId,
    action: StrategicMapAction,
    turn: &TurnState,
    map: &MapMgr,
) -> (u16, Option<TileHighlight>) {
    match action {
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

    /// Exercise the same live hover and press observers as the open map.
    fn pointer<T: Event + Copy>(event: MapPointer, world: &mut World) -> T {
        #[derive(Resource)]
        struct Answer<T>(T);
        let id = world
            .add_observer(|answer: On<T>, mut commands: Commands| {
                commands.insert_resource(Answer(*answer));
            })
            .id();
        world.trigger(event);
        world.flush();
        world.despawn(id);
        world.remove_resource::<Answer<T>>().unwrap().0
    }

    fn actions(selection: StrategicSelection, world: &mut World) -> Vec<StrategicMapAction> {
        #[derive(Resource, Default)]
        struct Actions(Vec<StrategicMapAction>);
        world.init_resource::<Actions>();
        let id = world
            .add_observer(|hover: On<MapHovered>, mut actions: ResMut<Actions>| {
                actions.0.push(hover.action);
            })
            .id();
        for tile in TileId::all() {
            world.trigger(MapPointer::hover(selection, tile));
            world.flush();
        }
        world.despawn(id);
        world.remove_resource::<Actions>().unwrap().0
    }

    fn hover(
        selection: StrategicSelection,
        tile: TileId,
        world: &mut World,
    ) -> (u16, Option<TileHighlight>) {
        let event = pointer::<MapHovered>(MapPointer::hover(selection, tile), world);
        map_hover(
            selection,
            tile,
            event.action,
            world.resource(),
            world.resource(),
        )
    }

    #[test]
    fn waking_a_civilian_updates_both_cursor_and_highlight_without_moving_the_pointer() {
        let (game, selected, origin, hovered) = super::super::tests::two_engineers();

        let mut app = App::new();
        app.add_plugins(SimulationPlugin).add_observer(show_hover);
        game.install(app.world_mut());
        let selected = test_support::civilian(selected, app.world_mut());
        let root = app
            .world_mut()
            .spawn(MapSelection(StrategicSelection::Civilian(Some(selected))))
            .id();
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

        app.world_mut()
            .trigger(WakeCivilians(StrategicSelection::None));
        app.world_mut().flush();
        app.update();
        assert_eq!(
            *app.world().get::<RequestedCursor>(root).unwrap(),
            RequestedCursor::Arrow
        );
        assert!(app.world().get::<MapHover>(overlay).unwrap().0.is_none());
    }

    #[test]
    fn selecting_a_province_keeps_the_selection_until_orders_are_issued() {
        let world = &mut test_support::beginning_of_game().start();
        let tile = TileId::all()
            .zip(actions(StrategicSelection::None, world))
            .find(|&(_, action)| {
                action == StrategicMapAction::Army(ArmyMapCursorState::SelectProvince)
            })
            .map(|(tile, _)| tile)
            .expect("friendly city");
        let province = world.resource::<MapMgr>()[tile].province.unwrap();
        assert_eq!(hover(StrategicSelection::None, tile, world), (1000, None));
        assert_eq!(
            pointer::<StrategicMapOutcome>(
                MapPointer::press(StrategicSelection::None, tile),
                world
            )
            .click,
            StrategicMapClick::SelectProvince(province)
        );
        let selection = StrategicSelection::Army(province);
        assert_eq!(hover(selection, tile, world), (1011, None));
        assert_eq!(
            pointer::<StrategicMapOutcome>(MapPointer::press(selection, tile), world).click,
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
        let actions = actions(selection, app.world_mut());
        let target = |action| {
            TileId::all()
                .zip(&actions)
                .find(|&(_, &found)| found == StrategicMapAction::Civilian(action))
                .map(|(tile, _)| tile)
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
        let location = app.world().get::<CivilianLocation>(worker).unwrap();
        assert_eq!(location.tile(), Some(destination));
        assert_ne!(app.world().get::<MapSelection>(root).unwrap().0, selection);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn unselected_foreign_city_opens_a_report_without_advancing_selection() -> anyhow::Result<()> {
        let mut app = map_app(test_support::beginning_of_game())?;
        let world = app.world_mut();
        let tile = TileId::all()
            .zip(actions(StrategicSelection::Civilian(None), world))
            .find(|&(_, action)| action == StrategicMapAction::Army(ArmyMapCursorState::SpyReport))
            .map(|(tile, _)| tile)
            .expect("foreign city");
        let province = world.resource::<MapMgr>()[tile].province.unwrap();
        let province = world.resource::<ProvinceEntities>()[province];
        let city = world.get::<ProvinceName>(province).unwrap().0.clone();
        assert_eq!(
            hover(StrategicSelection::Civilian(None), tile, world),
            (1010, None)
        );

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
        let (game, _, force, ship) = two_frigates_in_player_port();
        let world = &mut game.start();
        let force = test_support::task_force(force, world);
        let ship = test_support::ship(ship, world);
        let fleet = StrategicSelection::Navy(Some(NavyFocus::Force(force)));
        world.trigger(SelectArmy {
            from: fleet,
            province: ProvinceId::new(1),
        });
        world.flush();
        assert!(world.get_entity(force).is_err());
        assert!(world.get_entity(ship).is_ok());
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
        let world = &mut parts.with_loaded_stacks().start();
        for (tile, (marker, expected)) in TileId::all().zip(cases) {
            let cursor = |selected: Option<OceanZoneId>| {
                navy_cursor_token(
                    NavyMapAction::marker(tile, selected, world.resource(), world.resource())
                        .unwrap_or(NavyMapAction::None),
                )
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
        let (state, zone, force_id, first) = two_frigates_in_player_port();
        let mut game = state.start();
        let force = test_support::task_force(force_id, &game);
        let first_ship = test_support::ship(first, &game);
        let fleet = StrategicSelection::Navy(Some(NavyFocus::Force(force)));
        assert_eq!(
            fleet
                .navy()
                .unwrap()
                .zone(|id| game.get::<SeaZone>(id).map(|zone| zone.0)),
            Some(zone)
        );

        game.trigger(ToggleShip {
            ship: first_ship,
            force,
        });
        let counts = NavyToolbarCounts::for_fleet(game.get(force), |id| {
            Some((game.get(id)?, game.get(id)?))
        });
        assert_eq!(counts.selected[NavyToolbarClass::Class1], 1);

        game.trigger(SetAggression {
            force,
            aggression: NavalAggression::Aggressive,
        });
        assert_eq!(
            game.get::<NavalAggression>(force),
            Some(&NavalAggression::Aggressive)
        );

        let (tile, destination) = TileId::all()
            .zip(actions(fleet, &mut game))
            .find_map(|(tile, action)| match action {
                StrategicMapAction::Navy(NavyMapAction::SailToSea(target)) => Some((tile, target)),
                _ => None,
            })
            .expect("selected frigates can reach open sea");
        assert_eq!(
            pointer::<StrategicMapOutcome>(MapPointer::press(fleet, tile), &mut game).click,
            StrategicMapClick::OrdersIssued
        );
        let game = GameSnapshot::capture(&game);
        let fleet = &game.navy[force_id];
        assert_eq!(fleet.order, TaskForceOrder::Sail);
        assert_eq!(fleet.target, TaskForceTarget::Zone(destination));
        assert!(fleet.ships().all(|(id, _)| id != first));
    }
}
