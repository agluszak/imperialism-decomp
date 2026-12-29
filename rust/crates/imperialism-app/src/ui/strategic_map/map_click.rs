//! `TWorldView::HandleMapClickByInteractionMode` (0x005964b0).

use super::map_interaction::{StrategicMapSession, StrategicSelection, StrategicView};
use super::map_modals::{
    spawn_army_report, spawn_civilian_report, spawn_developer_purchase,
    spawn_engineer_construction, spawn_fleet_report, spawn_garrison, spawn_navy_roster,
};
use super::ocean_view::{OceanMapCanvas, ocean_tile_at_cursor};
use super::{
    CivilianHighlight, StrategicBaseTerrainCanvas, StrategicSelectionCanvas,
    strategic_base_terrain_tile_at_cursor,
};
use crate::media::RetailAudioAssets;
use crate::ui::GameSession;
use crate::ui::cursor::{RequestedCursor, request_arrow_cursor, request_turn_event_cursor};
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

const fn army_unselected_cursor_token(state: ArmyMapCursorState) -> u16 {
    match state {
        ArmyMapCursorState::SelectProvince => 1000,
        ArmyMapCursorState::MarchOverlay | ArmyMapCursorState::SameProvinceCity => 1011,
        ArmyMapCursorState::SpyReport => 1010,
        _ => 0,
    }
}

const fn army_selected_cursor_token(state: ArmyMapCursorState) -> u16 {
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
        PointerButton::Primary
            if keys.any_pressed([KeyCode::ControlLeft, KeyCode::ControlRight]) =>
        {
            Some(MapClick::Center)
        }
        PointerButton::Primary if keys.any_pressed([KeyCode::ShiftLeft, KeyCode::ShiftRight]) => {
            Some(MapClick::Inspect)
        }
        PointerButton::Primary => Some(MapClick::Normal),
        _ => None,
    }
}

pub(super) fn on_strategic_map_click(
    click: On<PointerPress>,
    keys: Res<ButtonInput<KeyCode>>,
    mut commands: Commands,
    land: Query<
        &RelativeCursorPosition,
        (With<StrategicBaseTerrainCanvas>, Without<OceanMapCanvas>),
    >,
    ocean_maps: Query<&RelativeCursorPosition, With<OceanMapCanvas>>,
    mut session: ResMut<GameSession>,
    mut map: ResMut<StrategicMapSession>,
    mut audio: RetailAudioAssets,
) {
    let Some(action) = map_click(click.button, &keys) else {
        return;
    };
    let tile = match map.view {
        StrategicView::Detailed { origin } => land.get(click.entity).ok().and_then(|cursor| {
            strategic_base_terrain_tile_at_cursor(&session.game, origin, cursor)
        }),
        StrategicView::Overview(viewport) => ocean_maps
            .get(click.entity)
            .ok()
            .and_then(|cursor| ocean_tile_at_cursor(&session.game, cursor, &viewport)),
    };
    let Some(tile) = tile else {
        return;
    };
    match action {
        MapClick::Inspect => commands.trigger(super::terrain_help::InspectTile(tile)),
        MapClick::Center => map.view.center_on(&session.game, tile),
        MapClick::Normal => {
            let result =
                handle_map_click(&mut commands, &mut session.game, &mut map, &mut audio, tile);
            if result == ClickResult::AdvanceSelection {
                map.cycle_selection(&mut session.game, &mut commands);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClickResult {
    Ignored,
    Consumed,
    AdvanceSelection,
}

fn handle_map_click(
    commands: &mut Commands,
    game: &mut GameState,
    map: &mut StrategicMapSession,
    audio: &mut RetailAudioAssets,
    tile: TileId,
) -> ClickResult {
    let nation = game.turn().active_nation;
    let selection = map.selection;
    let army = game.handle_army_map_click(nation, None, tile, 0, selection.has_target());
    let result = apply_army_click(commands, game, map, army);
    if result != ClickResult::Ignored {
        return result;
    }

    // Outside the civilian tool a clicked civilian takes priority over fleet markers.
    if !matches!(selection, StrategicSelection::Civilian(_)) {
        let result = apply_civilian_click(commands, game, map, audio, None, tile);
        if result != ClickResult::Ignored {
            return result;
        }
    }
    let result = apply_navy_tile_click(commands, game, map, tile);
    if result != ClickResult::Ignored {
        return result;
    }
    match selection {
        StrategicSelection::Civilian(unit) => {
            apply_civilian_click(commands, game, map, audio, unit, tile)
        }
        StrategicSelection::Army(Some(pending)) => {
            let army = game.handle_army_map_click(nation, Some(pending), tile, 0, true);
            apply_army_click(commands, game, map, army)
        }
        StrategicSelection::Army(None)
        | StrategicSelection::Navy { .. }
        | StrategicSelection::None => ClickResult::Ignored,
    }
}

/// Both army classifiers can open the same report. Only a submitted order cycles selection.
fn apply_army_click(
    commands: &mut Commands,
    game: &GameState,
    map: &mut StrategicMapSession,
    outcome: ArmyMapClickOutcome,
) -> ClickResult {
    match outcome {
        ArmyMapClickOutcome::Ignored => return ClickResult::Ignored,
        ArmyMapClickOutcome::SelectedProvince(province) => {
            map.select(game, StrategicSelection::Army(Some(province)));
        }
        ArmyMapClickOutcome::IssuedOrders => return ClickResult::AdvanceSelection,
        ArmyMapClickOutcome::Marched | ArmyMapClickOutcome::OrderRejected(_) => {}
        ArmyMapClickOutcome::Garrison(province) => spawn_garrison(commands, province),
        ArmyMapClickOutcome::SpyReport(province) => spawn_army_report(commands, province),
    }
    ClickResult::Consumed
}

fn apply_civilian_click(
    commands: &mut Commands,
    game: &mut GameState,
    map: &mut StrategicMapSession,
    audio: &mut RetailAudioAssets,
    selected: Option<CivilianUnitId>,
    tile: TileId,
) -> ClickResult {
    let action = if let Some(unit) = selected {
        if game.civilian_unit(unit).is_none() {
            map.selection = StrategicSelection::Civilian(None);
            return ClickResult::Consumed;
        }
        match game.handle_selected_civilian_click(unit, tile) {
            Ok(action) => action,
            Err(CivilianOrderRejection::ConstructionRequiresChoice) => {
                spawn_engineer_construction(commands, unit);
                return ClickResult::Consumed;
            }
            Err(CivilianOrderRejection::PurchaseLandRequiresConfirmation) => {
                spawn_developer_purchase(commands, unit, tile);
                return ClickResult::Consumed;
            }
            Err(CivilianOrderRejection::Blocked | CivilianOrderRejection::InsufficientFunds) => {
                return ClickResult::Consumed;
            }
        }
    } else {
        game.unselected_civilian_action(tile)
    };
    match action {
        CivilianTileAction::None => return ClickResult::Ignored,
        CivilianTileAction::SelectUnit(id) => {
            map.select(game, StrategicSelection::Civilian(Some(id)));
            game.activate_civilian_selection(id);
            audio.play(commands, CIVILIAN_SELECTED_SOUND);
        }
        CivilianTileAction::ShowOrderReport(id) => spawn_civilian_report(commands, id),
        _ => {
            if let Some(sound) = civilian_order_sound(action) {
                audio.play(commands, sound);
            }
            map.selection = StrategicSelection::Civilian(None);
            return ClickResult::AdvanceSelection;
        }
    }
    ClickResult::Consumed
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

fn apply_navy_tile_click(
    commands: &mut Commands,
    game: &mut GameState,
    map: &mut StrategicMapSession,
    tile: TileId,
) -> ClickResult {
    match game.navy_do_tile_click(tile, map.selection.navy_force(), map.selection.navy_zone()) {
        NavyTileClick::Ignored => return ClickResult::Ignored,
        NavyTileClick::StaleMarker => {}
        NavyTileClick::SelectZone { zone, force } => map.select_navy(game, zone, force),
        NavyTileClick::Report(report) => spawn_fleet_report(commands, report),
        NavyTileClick::Roster(force) => {
            spawn_navy_roster(commands, NavyRosterKind::TaskForce(force))
        }
        NavyTileClick::Submitted => return ClickResult::AdvanceSelection,
    }
    ClickResult::Consumed
}

pub(super) fn sync_strategic_map_cursor(
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    land: Query<&RelativeCursorPosition, With<StrategicBaseTerrainCanvas>>,
    mut overlays: Query<&mut StrategicSelectionCanvas>,
    mut ocean: Query<(&RelativeCursorPosition, &mut OceanMapCanvas)>,
    mut requested: ResMut<RequestedCursor>,
) {
    let game = &session.game;
    let token = match map.view {
        StrategicView::Overview(viewport) => {
            let Ok((cursor, mut canvas)) = ocean.single_mut() else {
                return;
            };
            let tile = ocean_tile_at_cursor(game, cursor, &viewport);
            let (token, highlight) = map_hover(game, map.selection, tile);
            canvas.set_if_neq(OceanMapCanvas(highlight));
            token
        }
        StrategicView::Detailed { origin } => {
            let Ok(cursor) = land.single() else { return };
            let tile = strategic_base_terrain_tile_at_cursor(game, origin, cursor);
            let (token, highlight) = map_hover(game, map.selection, tile);
            if let Ok(mut overlay) = overlays.single_mut() {
                overlay.set_if_neq(StrategicSelectionCanvas(highlight));
            }
            token
        }
    };
    if token == 0 || token == 0x3e7 {
        request_arrow_cursor(&mut requested);
    } else {
        request_turn_event_cursor(&mut requested, token);
    }
}

fn map_hover(
    game: &GameState,
    selection: StrategicSelection,
    tile: Option<TileId>,
) -> (u16, Option<CivilianHighlight>) {
    let Some(tile) = tile else { return (0, None) };
    let nation = game.turn().active_nation;
    let army = army_unselected_cursor_token(game.army_map_cursor_state(
        nation,
        None,
        tile,
        0,
        selection.has_target(),
    ));
    if army != 0 {
        return (army, None);
    }
    if !matches!(selection, StrategicSelection::Civilian(_)) {
        let action = game.unselected_civilian_action(tile);
        if action != CivilianTileAction::None {
            return (civilian_cursor_token(action), None);
        }
    }
    let navy = game.navy_map_action(tile, selection.navy_force(), selection.navy_zone());
    if !matches!(navy, NavyMapAction::None | NavyMapAction::Blocked) {
        return (navy_cursor_token(navy), None);
    }
    let token = match selection {
        StrategicSelection::Civilian(Some(unit)) => {
            let action = game.civilian_tile_action(unit, tile);
            return (
                civilian_cursor_token(action),
                CivilianHighlight::for_action(game, tile, action),
            );
        }
        StrategicSelection::Civilian(None) => {
            civilian_cursor_token(game.unselected_civilian_action(tile))
        }
        StrategicSelection::Army(Some(pending)) => army_selected_cursor_token(
            game.army_map_cursor_state(nation, Some(pending), tile, 0, true),
        ),
        _ => navy_cursor_token(navy),
    };
    (token, None)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let origin = parts.map.geometry().tile(10, 10).unwrap();
        let hovered = parts.map.geometry().tile(12, 12).unwrap();
        parts.map[hovered].action = None;
        parts.map[hovered].per_tile_visited = 0;
        parts.civilian_units.clear();
        let selected = CivilianUnitId::from_serialized(999);
        for (id, tile, order) in [
            (selected, origin, CivilianWorkOrder::Idle),
            (
                CivilianUnitId::from_serialized(1000),
                hovered,
                CivilianWorkOrder::Done,
            ),
        ] {
            parts.civilian_units.insert(
                id,
                CivilianUnitState::new(
                    nation,
                    CivilianUnitKind::Engineer,
                    CivilianLocation::OnMap(tile),
                    order,
                    nation,
                    0,
                    false,
                )
                .unwrap(),
            );
        }
        let mut app = App::new();
        app.insert_resource(GameSession::new(GameState::from_parts(parts)))
            .insert_resource(StrategicMapSession {
                selection: StrategicSelection::Civilian(Some(selected)),
                view: StrategicView::Detailed { origin },
            })
            .init_resource::<RequestedCursor>()
            .add_systems(Update, sync_strategic_map_cursor);
        app.world_mut().spawn((
            StrategicBaseTerrainCanvas,
            RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(Vec2::new(160.0 / 512.0 - 0.5, 160.0 / 448.0 - 0.5)),
            },
        ));
        let overlay = app
            .world_mut()
            .spawn(StrategicSelectionCanvas::default())
            .id();
        app.update();
        assert_eq!(
            *app.world().resource::<RequestedCursor>(),
            RequestedCursor::TurnEvent(1011)
        );
        assert_eq!(
            app.world()
                .get::<StrategicSelectionCanvas>(overlay)
                .unwrap()
                .0
                .unwrap()
                .tile,
            hovered
        );

        app.world_mut()
            .resource_mut::<GameSession>()
            .game
            .clear_nation_civilian_action_modes(nation);
        app.update();
        assert_eq!(
            *app.world().resource::<RequestedCursor>(),
            RequestedCursor::Arrow
        );
        assert!(
            app.world()
                .get::<StrategicSelectionCanvas>(overlay)
                .unwrap()
                .0
                .is_none()
        );
    }

    #[test]
    fn selecting_a_province_keeps_the_selection_until_orders_are_issued() {
        let game = crate::ui::test_support::beginning_of_game();
        let tile = TileId::new(1);
        let mut map = StrategicMapSession::from_origin(tile);
        let mut world = World::new();
        let mut commands = world.commands();
        let province = ProvinceId::new(1);
        assert_eq!(
            apply_army_click(
                &mut commands,
                &game,
                &mut map,
                ArmyMapClickOutcome::SelectedProvince(province)
            ),
            ClickResult::Consumed
        );
        assert_eq!(map.selection, StrategicSelection::Army(Some(province)));
        assert_eq!(
            apply_army_click(
                &mut commands,
                &game,
                &mut map,
                ArmyMapClickOutcome::IssuedOrders
            ),
            ClickResult::AdvanceSelection
        );
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn unselected_foreign_city_opens_a_report_without_advancing_selection() -> anyhow::Result<()> {
        use crate::ui::{insert_game_session_world, retail::RetailTag, test_support};
        use bevy::ecs::system::RunSystemOnce;
        use imperialism_formats::fourcc;

        let game = test_support::beginning_of_game();
        let nation = game.turn().active_nation;
        let tile = TileId::all()
            .find(|&tile| {
                game.map()[tile].province.is_some()
                    && game.army_map_cursor_state(nation, None, tile, 0, false)
                        == ArmyMapCursorState::SpyReport
            })
            .expect("foreign city");
        let city = game
            .army_report_model(game.map()[tile].province.unwrap())
            .city_name;
        assert_eq!(
            map_hover(&game, StrategicSelection::Civilian(None), Some(tile)),
            (1010, None)
        );

        let mut app = test_support::retail_app(crate::AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), game);
        super::super::register_map_modals(&mut app);
        let result = app
            .world_mut()
            .run_system_once(
                move |mut commands: Commands,
                      mut session: ResMut<GameSession>,
                      mut map: ResMut<StrategicMapSession>,
                      mut audio: RetailAudioAssets| {
                    handle_map_click(&mut commands, &mut session.game, &mut map, &mut audio, tile)
                },
            )
            .unwrap();
        assert_eq!(result, ClickResult::Consumed);
        app.update();
        let mut labels = app.world_mut().query::<(&RetailTag, &Text)>();
        let (_, orders) = labels
            .iter(app.world())
            .find(|(tag, _)| tag.0 == fourcc!("ords"))
            .expect("army report orders");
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

    fn two_frigates_in_player_port() -> (GameState, OceanZoneId, TaskForceId, ShipId) {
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
        let ship = |name: &str| ShipState {
            ship_type: ShipType::Frigate,
            location,
            aggression: NavalAggression::Balanced,
            nation,
            name: name.to_string(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        };
        parts.ships.insert(first, ship("Alpha"));
        parts.ships.insert(second, ship("Beta"));
        parts.task_forces.insert(
            force,
            TaskForceState::from_parts(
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
        );
        (GameState::from_parts(parts), location, force, first)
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
        let game = GameState::from_parts(parts);
        for (tile, (marker, expected)) in TileId::all().zip(cases) {
            let cursor = |selected| navy_cursor_token(game.navy_map_action(tile, None, selected));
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
        let mut session = GameSession::new(state);
        let mut map = StrategicMapSession::from_origin(TileId::new(1));
        map.select_navy(&session.game, zone, Some(force));
        assert_eq!(
            map.selection,
            StrategicSelection::Navy {
                zone: Some(zone),
                force: Some(force),
            }
        );

        session
            .game
            .set_task_force_ship_selected(force, first, false);
        assert_eq!(
            session.game.navy_toolbar_counts(Some(force)).selected[NavyToolbarClass::Class1],
            1
        );

        session
            .game
            .set_task_force_aggression(force, NavalAggression::Aggressive);
        assert_eq!(
            session.game.task_force(force).map(|entry| entry.aggression),
            Some(NavalAggression::Aggressive)
        );

        let (tile, destination) = TileId::all()
            .find_map(
                |tile| match session.game.navy_map_action(tile, Some(force), Some(zone)) {
                    NavyMapAction::SailToSea(target) => Some((tile, target)),
                    _ => None,
                },
            )
            .expect("selected frigates can reach open sea");
        assert_eq!(
            apply_navy_tile_click(
                &mut World::new().commands(),
                &mut session.game,
                &mut map,
                tile
            ),
            ClickResult::AdvanceSelection
        );
        let fleet = session.game.task_force(force).expect("committed force");
        assert_eq!(fleet.order, TaskForceOrder::Sail);
        assert_eq!(fleet.target, TaskForceTarget::Zone(destination));
        assert!(fleet.ships().all(|(id, _)| id != first));
    }
}
