//! Map-triggered recovered report/roster/garrison dialogs.

mod civilians;
mod garrison;
mod roster;

use roster::{StrengthBar, spawn_strength_bar};

use super::MapInteraction;
use crate::AppState;
use crate::media::RetailAudioAssets;
use crate::ui::GameSession;
use crate::ui::generated;
use crate::ui::linger::{bind_linger_dialog, spawn_linger_dialog};
use crate::ui::retail::resources::CivilianUnitKindRetailResources;
use crate::ui::retail::resources::EngineerConstructionChoiceRetailResources;
use crate::ui::retail::resources::ResourceKindRetailResources;
use crate::ui::retail::resources::ShipTypeRetailResources;
use crate::ui::retail::{RetailTextAssets, RetailTree, absolute_node as rect};
use crate::ui::session::{ScreenAction, enqueue_screen_action};
use crate::ui::widgets::{EnabledControls, bind_paged_rows};
use crate::ui::window::{
    DialogChoice, bind_dialog_choice, bind_modal_keys, spawn_modal_window,
    window_control_accepts_input,
};
use crate::ui::{RetailUiAssets, format_currency};
use bevy::ecs::system::IntoObserverSystem;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
#[cfg(test)]
use bevy::ui_widgets::Activate;
use bevy::ui_widgets::Button;
use enum_map::Enum;
use imperialism_core::*;
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId, fourcc};

#[derive(Component)]
struct MapModal;

// A page turn hides the row immediately, before Bevy propagates visibility
// to its children. Recheck both when applying queued actions in command order.
fn bind_roster_action<M: 'static>(
    commands: &mut Commands,
    root: Entity,
    row: Entity,
    button: Entity,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    let accepts = move || {
        window_control_accepts_input(root, row)
            .and_then(move |controls: EnabledControls| button == row || controls.contains(button))
    };
    commands
        .entity(button)
        .insert(Button)
        .observe(enqueue_screen_action.run_if(accepts()))
        .observe(action.run_if(accepts()));
}

const ROSTER_ROW_WIDTH: f32 = 229.0;
const COLUMNS_PER_PAGE: usize = 2;

#[derive(Clone, Copy)]
struct RosterLayout {
    rows_per_column: usize,
    height: f32,
}

const CIVILIAN_LAYOUT: RosterLayout = RosterLayout {
    rows_per_column: 4,
    height: 64.0,
};
const GARRISON_LAYOUT: RosterLayout = RosterLayout {
    rows_per_column: 6,
    height: 49.0,
};
const MINI_ROSTER_LAYOUT: RosterLayout = RosterLayout {
    // TPageView fits 18px lines through frameHeight - 1 (309).
    rows_per_column: 17,
    height: 18.0,
};

#[derive(Component)]
struct CivilianLedger;

#[derive(Component)]
enum CivilianModal {
    Engineer(CivilianUnitId),
    Purchase(CivilianUnitId, TileId),
    Report(CivilianUnitId),
    Disband(CivilianUnitId),
    Notice { title: String, body: String },
}

#[derive(Component)]
struct ArmyReportDialog(ProvinceId);

#[derive(Component)]
struct GarrisonDialog(ProvinceId);

#[derive(Component)]
struct ArmyRosterDialog;

#[derive(Component)]
struct FleetReportDialog(FleetReportKind);

#[derive(Component)]
struct NavyRosterDialog(NavyRosterKind);

pub(super) fn register(app: &mut App) {
    garrison::register(app);
    roster::register(app);
    app.add_systems(
        Update,
        (
            bind_added_map_modals,
            civilians::bind_added_civilian_ledgers,
            bind_added_civilian_modals,
            bind_added_army_reports,
            garrison::bind_added_garrisons,
            roster::bind_added_army_rosters,
            bind_added_fleet_reports,
            roster::bind_added_navy_rosters,
        )
            // Some civilian prompts use the shared linger dialog and have
            // no MapModal marker. Both kinds bind only on creation.
            .run_if(
                in_state(AppState::StrategicMap).and_then(
                    any_match_filter::<Added<MapModal>>
                        .or_eager(any_match_filter::<Added<CivilianModal>>),
                ),
            ),
    );
}

pub(crate) fn spawn_garrison(commands: &mut Commands, province: ProvinceId) {
    let modal = spawn_modal(commands, generated::mapview_3500());
    commands.entity(modal).insert(GarrisonDialog(province));
}

pub(crate) fn spawn_army_report(commands: &mut Commands, province: ProvinceId) {
    let modal = spawn_modal(commands, generated::mapview_3100());
    commands.entity(modal).insert(ArmyReportDialog(province));
}

pub(crate) fn spawn_fleet_report(commands: &mut Commands, kind: FleetReportKind) {
    let modal = match kind {
        FleetReportKind::Friendly(_) => spawn_modal(commands, generated::mapview_9474()),
        FleetReportKind::Intelligence { .. } | FleetReportKind::Invasion { .. } => {
            spawn_modal(commands, generated::mapview_9475())
        }
    };
    commands.entity(modal).insert(FleetReportDialog(kind));
}

pub(crate) fn spawn_navy_roster(commands: &mut Commands, kind: NavyRosterKind) {
    let modal = spawn_modal(commands, generated::mapview_9478());
    commands.entity(modal).insert(NavyRosterDialog(kind));
}

pub(crate) fn spawn_army_roster(commands: &mut Commands) {
    let modal = spawn_modal(commands, generated::mapview_3500());
    commands.entity(modal).insert(ArmyRosterDialog);
}

pub(crate) fn spawn_civilian_roster(commands: &mut Commands) {
    let modal = spawn_modal(commands, generated::mapview_3500());
    commands.entity(modal).insert(CivilianLedger);
}

pub(crate) fn spawn_engineer_construction(commands: &mut Commands, unit: CivilianUnitId) {
    let modal = spawn_modal(commands, generated::mapview_7200());
    commands.entity(modal).insert(CivilianModal::Engineer(unit));
}

pub(crate) fn spawn_developer_purchase(
    commands: &mut Commands,
    unit: CivilianUnitId,
    tile: TileId,
) {
    spawn_linger_dialog(
        commands,
        CivilianModal::Purchase(unit, tile),
        AppState::StrategicMap,
    );
}

pub(crate) fn spawn_civilian_report(commands: &mut Commands, unit: CivilianUnitId) {
    let modal = spawn_modal(commands, generated::mapview_3012());
    commands.entity(modal).insert(CivilianModal::Report(unit));
}

pub(crate) fn spawn_civilian_disband(commands: &mut Commands, unit: CivilianUnitId) {
    spawn_linger_dialog(
        commands,
        CivilianModal::Disband(unit),
        AppState::StrategicMap,
    );
}

fn spawn_modal(commands: &mut Commands, scene: impl Scene) -> Entity {
    spawn_modal_window(commands, scene, MapModal, AppState::StrategicMap)
}

fn bind_added_map_modals(
    mut commands: Commands,
    added: Query<Entity, (Added<MapModal>, Without<CivilianModal>)>,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    for root in &added {
        if tree.try_find(root, fourcc!("page")).is_some() {
            for (tag, index) in [
                (fourcc!("okay"), 0x22),
                (fourcc!("lcor"), 0x0c),
                (fourcc!("rcor"), 0x0b),
            ] {
                if let Some(control) = tree.try_find(root, tag) {
                    commands
                        .entity(control)
                        .insert(crate::ui::hover_help::HoverHelpText(
                            assets.ui_string(0x2730, index),
                        ));
                }
            }
        }
        for tag in [fourcc!("okay"), fourcc!("end ")] {
            if let Some(entity) = tree.try_find(root, tag) {
                bind_dialog_choice(&mut commands, entity, root);
                bind_modal_keys(&mut commands, root, Some(entity), None);
                break;
            }
        }
    }
}

fn bind_added_civilian_modals(
    mut commands: Commands,
    added: Query<(Entity, &CivilianModal), Added<CivilianModal>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    for (root, modal) in &added {
        match modal {
            CivilianModal::Engineer(unit) => bind_engineer_dialog(
                &mut commands,
                root,
                *unit,
                &tree,
                &mut assets,
                &session.game,
            ),
            CivilianModal::Purchase(unit, tile) => bind_purchase_dialog(
                &mut commands,
                root,
                *unit,
                *tile,
                &tree,
                &assets,
                &session.game,
            ),
            CivilianModal::Report(unit) => civilians::bind_civilian_report(
                &mut commands,
                root,
                *unit,
                &tree,
                &assets,
                &session.game,
            ),
            CivilianModal::Disband(unit) => {
                let unit = *unit;
                let linger = bind_linger_dialog(&mut commands, root, &tree);
                let kind = session
                    .game
                    .civilian_unit(unit)
                    .expect("disband dialog retains its civilian")
                    .unit_type();
                let title = assets.get_string(0x274d, 3);
                let body = assets.string(kind.disband_confirmation_string());
                linger.set_title(&mut commands, &assets, title);
                linger.set_confirmation_body(&mut commands, &assets, body);
                commands.entity(linger.okay).observe(
                    move |_: On<DialogChoice>,
                          mut commands: Commands,
                          mut map: MapInteraction,
                          mut session: ResMut<GameSession>| {
                        if session.game.disband_civilian(unit) {
                            map.cycle_selection(&mut session.game, &mut commands);
                        }
                    },
                );
            }
            CivilianModal::Notice { title, body } => {
                let linger = bind_linger_dialog(&mut commands, root, &tree);
                linger.set_notice(&mut commands, &assets, title, body);
            }
        }
    }
}

fn bind_engineer_dialog(
    commands: &mut Commands,
    root: Entity,
    unit: CivilianUnitId,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
    state: &GameState,
) {
    let dialog = tree.find(root, fourcc!("DLOG"));
    let title = tree.find(root, fourcc!("titl"));
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(14, 1));
    let color = TextColor(assets.palette_color(0x5c));
    commands.entity(title).insert((
        Text::new(assets.ui_string(0x1c20, 6)),
        font,
        layout,
        height,
        color,
    ));
    let options = state.engineer_construction_previews(unit);
    let tile = state
        .civilian_unit(unit)
        .and_then(|unit| unit.location().tile())
        .expect("engineer dialog retains its map unit");
    let fort_level = state.map()[tile]
        .province
        .map(|province| state.map().provinces[province].fort_level())
        .unwrap_or(FortLevel::None);
    let mut y = 40;
    for (option, yields) in options {
        let option_button = commands
            .spawn((
                rect(17, y + 1, 38, 32),
                Button,
                ImageNode::new(assets.picture(option.choice.picture())),
                ChildOf(dialog),
            ))
            .observe(
                move |_: On<DialogChoice>,
                      mut map: MapInteraction,
                      mut session: ResMut<GameSession>,
                      mut commands: Commands,
                      assets: Res<crate::RetailAssetsResource>,
                      mut audio: RetailAudioAssets| {
                    match session
                        .game
                        .queue_engineer_construction(unit, option.choice)
                    {
                        Ok(()) => {
                            audio.play(&mut commands, option.choice.confirm_sound());
                            map.cycle_selection(&mut session.game, &mut commands);
                        }
                        Err(CivilianOrderRejection::InsufficientFunds) => {
                            let cost = session
                                .game
                                .engineer_construction_options(unit)
                                .into_iter()
                                .find(|entry| entry.choice == option.choice)
                                .map(|entry| entry.cost)
                                .unwrap_or(0);
                            let body = assets.fill_brackets(
                                &assets.get_string(0x2745, 8),
                                &[&format_currency(cost)],
                            );
                            spawn_notice(&mut commands, String::new(), body);
                        }
                        Err(_) => {}
                    }
                },
            )
            .id();
        bind_dialog_choice(commands, option_button, root);
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(10, -2));
        commands.spawn((
            ChildOf(dialog),
            rect(84, y, 236, 38),
            Text::new(assets.string(option.choice.label_string(fort_level))),
            font,
            layout,
            height,
            color,
        ));
        y += 42;
        for (resource, amount) in yields {
            if amount <= 0 {
                continue;
            }
            // TIconBar::Draw places 32x24 keyed commodity frames in the
            // remaining dialog width, overlapping them for larger yields.
            let count = i32::from(amount);
            let spacing = ((328 - 0x60) / (count + 1)).min(32);
            let icon = assets.keyed_picture(resource.material_picture(), 0x10);
            for index in 0..count {
                commands.spawn((
                    rect(0x54 + index * spacing, y, 32, 24),
                    ImageNode::new(icon.clone()),
                    Pickable::IGNORE,
                    ChildOf(dialog),
                ));
            }
            y += 28;
        }
    }
    let cancel = commands
        .spawn((
            rect(17, y - 2, 61, 24),
            Button,
            ImageNode::new(assets.picture(PictureId::new(0x24c4))),
            ChildOf(dialog),
        ))
        .id();
    bind_dialog_choice(commands, cancel, root);
    bind_modal_keys(commands, root, Some(cancel), Some(cancel));
    // TViewMgr::MakeEngineeringDialog calls GetTopLeftFor after StuffValues
    // sizes both frames, centering the menu on the strategic map.
    let height = y + 30;
    let window = tree.find(root, fourcc!("WIND"));
    commands.entity(window).insert(rect(
        (512 - 328) / 2 + 5,
        (448 - height) / 2 + 22,
        328,
        height,
    ));
    commands.entity(dialog).insert(rect(0, 1, 328, height));
    let height = height as f32;
    spawn_engineer_background(commands, assets, dialog, 0.0, 56.0, PictureId::new(0x1c30));
    let mut background_y = 56.0;
    while background_y < height - 14.0 {
        spawn_engineer_background(
            commands,
            assets,
            dialog,
            background_y,
            14.0,
            PictureId::new(0x1c32),
        );
        background_y += 14.0;
    }
    spawn_engineer_background(
        commands,
        assets,
        dialog,
        height - 14.0,
        14.0,
        PictureId::new(0x1c31),
    );
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn engineer_dialog_stacks_commodity_rows_and_overlaps_large_yields() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, retail::RetailTag, test_support};

    let mut parts = test_support::beginning_of_game_parts();
    let nation = parts.turn.active_nation;
    let major = MajorNationId::from_nation(nation).unwrap();
    let geometry = parts.map.geometry();
    let towns = &parts.nations.major(major).towns;
    let origin = TileId::all()
        .find(|&tile| {
            let neighbors = geometry.neighbors(tile);
            neighbors.into_iter().all(|neighbor| {
                neighbor.is_some_and(|id| {
                    geometry
                        .neighbors(id)
                        .into_iter()
                        .flatten()
                        .chain([id])
                        .all(|other| !towns.contains_key(&other))
                })
            })
        })
        .unwrap();
    let east = geometry.neighbor(origin, HexDirection::East).unwrap();
    for tile in geometry
        .neighbors(origin)
        .into_iter()
        .flatten()
        .chain([origin])
    {
        parts.map[tile] = TileState {
            terrain: TerrainKind::Water,
            ..default()
        };
        if tile == origin || tile == east {
            parts.map[tile].terrain = TerrainKind::Plains;
            parts.map[tile].gate = 1;
            parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
            parts.map[tile].edge_resources = [Some(ResourceKind::Grain), None];
            parts.map[tile].development.surface = DevelopmentLevel::new(3);
        }
    }
    let id = CivilianUnitId::from_serialized(1);
    parts.civilian_units.clear();
    parts.civilian_units.insert(
        id,
        CivilianUnitState::new(
            nation,
            CivilianUnitKind::Engineer,
            CivilianLocation::OnMap(origin),
            CivilianWorkOrder::Idle,
            nation,
            0,
            false,
        )
        .unwrap(),
    );
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
    app.add_systems(Update, bind_added_civilian_modals);
    spawn_engineer_construction(&mut app.world_mut().commands(), id);
    app.world_mut().flush();
    app.update();
    let world = app.world_mut();
    let mut text = world.query::<(&Node, &Text)>();
    let assets = world.resource::<crate::RetailAssetsResource>();
    // Direct string entries 1 and 2 label the depot and port buttons.
    for (top, index) in [(4, 6), (40, 1), (110, 2)] {
        let expected = assets.ui_string(0x1c20, index);
        assert!(
            text.iter(world)
                .any(|(node, text)| node.top == px(top) && text.0 == expected)
        );
    }
    let mut icons = world.query_filtered::<&Node, With<ImageNode>>();
    for (top, count, spacing) in [(82, 8, 25), (152, 5, 32)] {
        let mut positions = icons
            .iter(world)
            .filter(|node| node.top == px(top) && node.width == px(32) && node.height == px(24))
            .map(|node| match node.left {
                Val::Px(x) => x as i32,
                _ => unreachable!(),
            })
            .collect::<Vec<_>>();
        positions.sort_unstable();
        assert_eq!(
            positions,
            (0..count).map(|i| 84 + i * spacing).collect::<Vec<_>>()
        );
    }
    let mut tags = world.query::<(&RetailTag, &Node)>();
    assert!(tags.iter(world).any(|(tag, node)| tag.0 == fourcc!("WIND")
        && node.left == px(97)
        && node.top == px(141)
        && node.height == px(210)));
    assert!(
        tags.iter(world)
            .any(|(tag, node)| tag.0 == fourcc!("DLOG") && node.height == px(210))
    );
    Ok(())
}

fn spawn_engineer_background(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    parent: Entity,
    top: f32,
    height: f32,
    picture: PictureId,
) {
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(top),
            width: px(328),
            height: px(height),
            ..default()
        },
        ImageNode::new(assets.picture(picture)),
        ZIndex(-1),
        Pickable::IGNORE,
        ChildOf(parent),
    ));
}

fn bind_purchase_dialog(
    commands: &mut Commands,
    root: Entity,
    unit: CivilianUnitId,
    tile: TileId,
    tree: &RetailTree,
    assets: &RetailTextAssets,
    state: &GameState,
) {
    let linger = bind_linger_dialog(commands, root, tree);
    let title = assets.get_string(0x274d, 0);
    let city = city_name(state, tile);
    let cost = format_currency(state.developer_tile_purchase_cost(tile));
    let affordable = state.can_afford_developer_tile_purchase(unit, tile);
    let body = assets.fill_brackets(
        &assets.get_string(0x274d, if affordable { 1 } else { 2 }),
        &[&city, &cost],
    );
    linger.set_title(commands, assets, title);
    if affordable {
        linger.set_confirmation_body(commands, assets, body);
        commands.entity(linger.okay).observe(
            move |_: On<DialogChoice>,
                  mut map: MapInteraction,
                  mut session: ResMut<GameSession>,
                  mut audio: RetailAudioAssets,
                  mut commands: Commands| {
                if session
                    .game
                    .confirm_developer_tile_purchase(unit, tile)
                    .is_ok()
                {
                    audio.play(&mut commands, SoundId::new(0x2335));
                    map.cycle_selection(&mut session.game, &mut commands);
                }
            },
        );
    } else {
        linger.set_notice_body(commands, assets, body);
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn escape_declines_an_affordable_developer_purchase() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};
    use bevy::input::ButtonState;
    use bevy::input::keyboard::{Key, KeyboardInput};
    use bevy::input_focus::dispatch_focused_input;
    use bevy::window::PrimaryWindow;

    let mut parts = test_support::beginning_of_game_parts();
    let nation = parts.turn.active_nation;
    let seller = NationId::new(7);
    let source = parts.map.geometry().tile(5, 10).unwrap();
    let target = parts.map.geometry().tile(5, 12).unwrap();
    parts.map[target] = TileState {
        terrain: TerrainKind::Plains,
        owner_nation: Some(TileOwnerTag::from_nation(seller)),
        gate: 8,
        edge_resources: [Some(ResourceKind::Timber), None],
        ..default()
    };
    parts.market.rows[TradeCommodity::Timber].price = 1;
    parts.diplomacy.mission_levels[nation][seller] = DiplomaticMissionLevel::Embassy;
    parts.civilian_units.clear();
    let developer = CivilianUnitId::from_serialized(1);
    parts.civilian_units.insert(
        developer,
        CivilianUnitState::new(
            nation,
            CivilianUnitKind::Developer,
            CivilianLocation::OnMap(source),
            CivilianWorkOrder::Idle,
            nation,
            0,
            false,
        )
        .unwrap(),
    );
    let game = GameState::from_parts(parts);
    assert_eq!(
        game.civilian_tile_action(developer, target),
        CivilianTileAction::PurchaseLand
    );
    assert!(game.can_afford_developer_tile_purchase(developer, target));

    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), game.clone());
    app.add_message::<KeyboardInput>()
        .add_systems(PreUpdate, dispatch_focused_input::<KeyboardInput>);
    register(&mut app);
    let window = app.world_mut().spawn(PrimaryWindow).id();
    spawn_developer_purchase(&mut app.world_mut().commands(), developer, target);
    app.world_mut().flush();
    app.update();
    let modal = app
        .world_mut()
        .query_filtered::<Entity, With<CivilianModal>>()
        .single(app.world())?;
    app.world_mut().write_message(KeyboardInput {
        key_code: KeyCode::Escape,
        logical_key: Key::Escape,
        state: ButtonState::Pressed,
        text: None,
        repeat: false,
        window,
    });
    app.update();
    assert!(app.world().get_entity(modal).is_err());
    assert_eq!(app.world().resource::<GameSession>().game, game);
    Ok(())
}

fn city_name(state: &GameState, tile: TileId) -> String {
    state.map()[tile]
        .province
        .map(|province| state.map().provinces[province].name.clone())
        .unwrap_or_default()
}

fn spawn_notice(commands: &mut Commands, title: String, body: String) {
    spawn_linger_dialog(
        commands,
        CivilianModal::Notice { title, body },
        AppState::StrategicMap,
    );
}

fn bind_added_army_reports(
    mut commands: Commands,
    added: Query<(Entity, &ArmyReportDialog), Added<ArmyReportDialog>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    for (root, ArmyReportDialog(province)) in &added {
        let report = session.game.army_report_model(*province);
        let view = tree.view(root);
        let title = assets.get_string(0x2744, 0xb);
        let lab2 = assets.get_string(0x2744, 0xc);
        let lab3 = assets.get_string(0x2744, 0xd);
        let composition = army_composition_text(&assets, &report.composition);
        let order_template =
            assets.get_string(0x2744, if report.owned_by_viewer { 0xa } else { 0xe });
        let orders = assets.fill_brackets(&order_template, &[&report.city_name]);
        insert_styled_text(
            &mut commands,
            &assets,
            view.find(fourcc!("titl")),
            &title,
            14,
            1,
        );
        insert_styled_text(
            &mut commands,
            &assets,
            view.find(fourcc!("lab2")),
            &lab2,
            12,
            0,
        );
        insert_styled_text(
            &mut commands,
            &assets,
            view.find(fourcc!("lab3")),
            &lab3,
            12,
            0,
        );
        insert_styled_text(
            &mut commands,
            &assets,
            view.find(fourcc!("whom")),
            &composition,
            10,
            3,
        );
        insert_styled_text(
            &mut commands,
            &assets,
            view.find(fourcc!("gene")),
            "",
            10,
            3,
        );
        insert_styled_text(
            &mut commands,
            &assets,
            view.find(fourcc!("ords")),
            &orders,
            10,
            3,
        );
        let cancel = view.find(fourcc!("canc"));
        bind_dialog_choice(&mut commands, cancel, root);
        bind_modal_keys(&mut commands, root, None, Some(cancel));
    }
}

fn bind_added_fleet_reports(
    mut commands: Commands,
    added: Query<(Entity, &FleetReportDialog), Added<FleetReportDialog>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    for (root, FleetReportDialog(kind)) in &added {
        let Some(model) = session.game.fleet_report_model(*kind) else {
            commands.entity(root).try_despawn();
            continue;
        };
        match model {
            FleetReportModel::Friendly(report) => {
                bind_friendly_fleet_report(&mut commands, root, &tree, &assets, &report);
            }
            FleetReportModel::Intelligence(report) => {
                bind_enemy_fleet_report(&mut commands, root, &tree, &assets, &report);
            }
        }
    }
}

fn bind_friendly_fleet_report(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailTextAssets,
    report: &FriendlyFleetReport,
) {
    let view = tree.view(root);
    let title = assets.get_string(0x2762, 7);
    let lab1 = assets.get_string(0x2762, 8);
    let lab2 = assets.get_string(0x2762, 9);
    let lab3 = assets.get_string(0x2762, 0xa);
    let composition = ship_composition_text(assets, &report.composition);
    let orders = friendly_orders_text(assets, report);
    let agro = assets.get_string(0x2762, report.aggression.retail() as u16 + 4);
    let authority = assets.fill_brackets(
        &assets.get_string(0x2762, 0),
        &[&fleet_authority_text(assets, &report.authority)],
    );
    insert_styled_text(commands, assets, view.find(fourcc!("titl")), &title, 14, 1);
    insert_styled_text(commands, assets, view.find(fourcc!("lab1")), &lab1, 10, 3);
    insert_styled_text(
        commands,
        assets,
        view.find(fourcc!("zone")),
        &report.zone_name,
        12,
        1,
    );
    insert_styled_text(commands, assets, view.find(fourcc!("lab2")), &lab2, 12, 0);
    insert_styled_text(commands, assets, view.find(fourcc!("lab3")), &lab3, 12, 0);
    insert_styled_text(
        commands,
        assets,
        view.find(fourcc!("whom")),
        &composition,
        10,
        3,
    );
    insert_styled_text(commands, assets, view.find(fourcc!("ords")), &orders, 10, 3);
    insert_styled_text(commands, assets, view.find(fourcc!("agro")), &agro, 10, 0);
    insert_styled_text(
        commands,
        assets,
        view.find(fourcc!("adam")),
        &authority,
        10,
        3,
    );
    let cancel = view.find(fourcc!("canc"));
    let force = report.force;
    commands.entity(cancel).observe(
        move |_: On<DialogChoice>, mut map: MapInteraction, mut session: ResMut<GameSession>| {
            let zone = NavyFocus::Force(force).zone(&session.game);
            session.game.cancel_task_force(force);
            map.select(
                &mut session.game,
                StrategicSelection::Navy(zone.map(NavyFocus::Zone)),
            );
        },
    );
    bind_dialog_choice(commands, cancel, root);
    bind_modal_keys(commands, root, None, Some(cancel));
}

fn bind_enemy_fleet_report(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailTextAssets,
    report: &EnemyFleetReport,
) {
    let view = tree.view(root);
    let (first, source) = match &report.source {
        EnemyFleetSource::Observation(authority) => {
            (0x29, intelligence_source_text(assets, authority))
        }
        EnemyFleetSource::Invasion { target_city } => (
            0x2e,
            assets.fill_brackets(&assets.ui_string(0x2762, 0x34), &[target_city]),
        ),
    };
    for (offset, tag, size, alignment) in [
        (0, fourcc!("titl"), 14, 1),
        (1, fourcc!("lab1"), 10, 3),
        (2, fourcc!("lab2"), 10, 3),
        (3, fourcc!("lab3"), 12, 0),
        (4, fourcc!("lab4"), 10, 3),
    ] {
        let text = assets.get_string(0x2762, first + offset);
        insert_styled_text(commands, assets, view.find(tag), &text, size, alignment);
    }
    let composition = ship_composition_text(assets, &report.composition);
    insert_styled_text(
        commands,
        assets,
        view.find(fourcc!("gpee")),
        &report.nation_name,
        12,
        1,
    );
    insert_styled_text(
        commands,
        assets,
        view.find(fourcc!("zone")),
        &report.zone_name,
        12,
        1,
    );
    insert_styled_text(
        commands,
        assets,
        view.find(fourcc!("ship")),
        &composition,
        10,
        3,
    );
    insert_styled_text(commands, assets, view.find(fourcc!("adam")), &source, 10, 3);
}

/// A row always occupies the same slot on its two-column page. Build it once,
/// then turn pages by changing visibility on only the outgoing and incoming rows.
struct RosterBuilder {
    page: Entity,
    count: usize,
    layout: RosterLayout,
}

impl RosterBuilder {
    fn new(tree: &RetailTree, root: Entity, layout: RosterLayout) -> Self {
        Self {
            page: tree.find(root, fourcc!("page")),
            count: 0,
            layout,
        }
    }

    fn spawn_row_container(&mut self, commands: &mut Commands) -> Entity {
        let column = self.count / self.layout.rows_per_column;
        let row = self.count % self.layout.rows_per_column;
        self.count += 1;
        commands
            .spawn((
                rect(
                    (column % COLUMNS_PER_PAGE) as f32 * ROSTER_ROW_WIDTH,
                    row as f32 * self.layout.height,
                    ROSTER_ROW_WIDTH,
                    self.layout.height,
                ),
                ChildOf(self.page),
            ))
            .id()
    }

    fn bind(self, commands: &mut Commands, root: Entity) {
        bind_paged_rows(
            commands,
            root,
            [self.page],
            self.layout.rows_per_column * COLUMNS_PER_PAGE,
        );
    }
}

#[cfg(test)]
fn roster_controls(world: &mut World) -> [Entity; 3] {
    use crate::ui::widgets::PageIndex;
    use bevy::ecs::system::RunSystemOnce;
    world
        .run_system_once(|root: Single<Entity, With<PageIndex>>, tree: RetailTree| {
            [
                *root,
                tree.find(*root, fourcc!("page")),
                tree.find(*root, fourcc!("rcor")),
            ]
        })
        .unwrap()
}

#[test]
fn roster_action_requires_a_live_row_and_button() {
    use crate::ui::{UiWindowPlugin, test_support, window::ModalWindow};

    #[derive(Resource, Default)]
    struct Actions(u32);

    let mut app = test_support::scene_app();
    app.add_plugins(UiWindowPlugin)
        .init_resource::<NextState<AppState>>()
        .init_resource::<Actions>();
    let world = app.world_mut();
    let root = world.spawn(ModalWindow).id();
    let row = world.spawn((Node::default(), ChildOf(root))).id();
    let button = world.spawn((Node::default(), ChildOf(row))).id();
    bind_roster_action(
        &mut world.commands(),
        root,
        row,
        button,
        |_: On<ScreenAction>, mut actions: ResMut<Actions>| actions.0 += 1,
    );
    app.update();

    let world = app.world_mut();
    let press = |world: &mut World| {
        world.trigger(Activate { entity: button });
        world.flush();
        world.resource::<Actions>().0
    };
    for target in [button, row] {
        world.entity_mut(target).insert(InteractionDisabled);
        assert_eq!(press(world), 0);
        world.entity_mut(target).remove::<InteractionDisabled>();
    }
    let cover = world.spawn(ModalWindow).id();
    assert_eq!(press(world), 0);
    world.despawn(cover);
    assert_eq!(press(world), 1);
    world
        .resource_mut::<NextState<AppState>>()
        .set(AppState::City);
    assert_eq!(press(world), 1);
}

#[cfg(test)]
#[test]
fn repeated_roster_arrows_never_split_a_two_column_page() {
    use crate::ui::{retail::stub_picture, test_support};
    use bevy::ecs::system::RunSystemOnce;

    let mut app = test_support::scene_app();
    app.init_resource::<NextState<AppState>>();
    stub_picture(&mut app, 3500);
    stub_picture(&mut app, 3507);
    let root = app
        .world_mut()
        .spawn_scene(generated::mapview_3500())
        .unwrap()
        .id();
    let capacity = CIVILIAN_LAYOUT.rows_per_column * COLUMNS_PER_PAGE;
    let [panel, previous, next] = app
        .world_mut()
        .run_system_once(move |mut commands: Commands, tree: RetailTree| {
            let controls =
                [fourcc!("page"), fourcc!("lcor"), fourcc!("rcor")].map(|tag| tree.find(root, tag));
            for _ in 0..2 * capacity {
                commands.spawn((Node::default(), ChildOf(controls[0])));
            }
            bind_paged_rows(&mut commands, root, [controls[0]], capacity);
            controls
        })
        .unwrap();
    app.world_mut().entity_mut(root).insert(Visibility::Hidden);
    app.update();
    app.world_mut().trigger(Activate { entity: next });
    assert_eq!(
        app.world().get::<Visibility>(previous),
        Some(&Visibility::Hidden)
    );
    app.world_mut()
        .entity_mut(root)
        .insert(Visibility::Inherited);
    app.update();
    for (button, expected) in [(previous, 0), (next, 1), (next, 1), (previous, 0)] {
        app.world_mut().trigger(Activate { entity: button });
        app.update();
        let world = app.world();
        for (index, entity) in world.get::<Children>(panel).unwrap().iter().enumerate() {
            assert_eq!(
                world.get::<Visibility>(entity) == Some(&Visibility::Inherited),
                index / capacity == expected
            );
        }
        assert_eq!(
            world.get::<Visibility>(previous) == Some(&Visibility::Inherited),
            expected == 1
        );
        assert_eq!(
            world.get::<Visibility>(next) == Some(&Visibility::Inherited),
            expected == 0
        );
    }
}

fn spawn_roster_title(
    commands: &mut Commands,
    dialog: Entity,
    assets: &RetailTextAssets,
    group: u16,
    offset: u16,
) {
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(14, -2));
    let title = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: Val::Px(77.0),
                top: Val::Px(17.0),
                width: Val::Px(128.0),
                height: Val::Px(18.0),
                ..default()
            },
            Text::new(assets.get_string(group, offset)),
            font,
            layout,
            line_height,
            TextColor(assets.palette_color(0x5c)),
            Pickable::IGNORE,
        ))
        .id();
    commands.entity(dialog).add_child(title);
}

fn navy_roster_type_label(assets: &crate::RetailAssetsResource, ship_type: ShipType) -> String {
    match ship_type.navy_roster_status_string() {
        Some(id) => format!("{} ", assets.string(id)),
        None => String::new(),
    }
}

fn army_composition_text(
    assets: &crate::RetailAssetsResource,
    composition: &[(ArmyUnitCategory, i32)],
) -> String {
    join_counted_labels(composition.iter().map(|(category, count)| {
        let name = assets.get_string(0x2726, category.into_usize() as u16);
        (*count, name)
    }))
}

fn ship_composition_text(
    assets: &crate::RetailAssetsResource,
    composition: &[(ShipType, i32)],
) -> String {
    join_counted_labels(composition.iter().map(|(kind, count)| {
        let name = assets.string(if *count < 2 {
            kind.name_string()
        } else {
            kind.plural_name_string()
        });
        (*count, name)
    }))
}

fn join_counted_labels(items: impl Iterator<Item = (i32, String)>) -> String {
    let mut text = String::new();
    for (count, name) in items {
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(&count.to_string());
        text.push(' ');
        text.push_str(&name);
    }
    text
}

fn friendly_orders_text(
    assets: &crate::RetailAssetsResource,
    report: &FriendlyFleetReport,
) -> String {
    match report.order {
        TaskForceOrder::Sail => assets.fill_brackets(
            &assets.get_string(0x2762, 0xb),
            &[report.target_name.as_deref().unwrap_or("")],
        ),
        TaskForceOrder::Patrol => assets.fill_brackets(
            &assets.get_string(0x2762, 1),
            &[report.target_name.as_deref().unwrap_or(&report.zone_name)],
        ),
        TaskForceOrder::Marines => assets.get_string(0x2762, 2),
        TaskForceOrder::Blockade => assets.fill_brackets(
            &assets.get_string(0x2762, 0x39),
            &[report.target_name.as_deref().unwrap_or("")],
        ),
        _ => assets.get_string(0x2762, 3),
    }
}

fn fleet_authority_text(
    assets: &crate::RetailAssetsResource,
    authority: &FleetAuthority,
) -> String {
    match (&authority.admiral, &authority.ship) {
        (None, None) => assets.get_string(0x2762, 0xd),
        (Some(admiral), Some(ship)) => assets.fill_brackets(
            &assets.get_string(0x2762, 0xe),
            &[&format!("Adm. {admiral}"), ship],
        ),
        (None, Some(ship)) => assets.fill_brackets(&assets.get_string(0x2762, 0xf), &[ship]),
        (Some(admiral), None) => format!("Adm. {admiral}"),
    }
}

fn intelligence_source_text(
    assets: &crate::RetailAssetsResource,
    authority: &FleetAuthority,
) -> String {
    match (&authority.admiral, &authority.ship) {
        (None, None) => assets.get_string(0x2762, 0x10),
        _ => fleet_authority_text(assets, authority),
    }
}

fn insert_styled_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    entity: Entity,
    text: &str,
    point_size: i32,
    alignment: i32,
) {
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 0, point_size, alignment));
    commands.entity(entity).insert((
        Text::new(text.to_owned()),
        font,
        layout,
        line_height,
        TextColor(Color::BLACK),
    ));
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn invasion_marker_uses_the_beachhead_report_and_target_city() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, retail::RetailTag, test_support};

    let mut parts = test_support::beginning_of_game_parts();
    let zone = OceanZoneId::new(0);
    let nation = NationId::new(2);
    let ship = parts.object_ids.ship();
    parts.ships.insert(
        ship,
        ShipState {
            ship_type: ShipType::Frigate,
            location: zone,
            aggression: NavalAggression::Balanced,
            nation,
            name: "Scout".into(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        },
    );
    let force = parts.object_ids.task_force();
    let target = ProvinceId::new(0);
    parts.map.provinces[target].name = "Haven".into();
    parts.task_forces.insert(
        force,
        TaskForceState::from_parts(
            NavalAggression::Balanced,
            TaskForceOrder::Marines,
            TaskForceTarget::Province(target),
            zone,
            nation,
            false,
            None,
            [(ship, true)].into_iter().collect(),
        ),
    );
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
    app.add_systems(Update, bind_added_fleet_reports);
    spawn_fleet_report(
        &mut app.world_mut().commands(),
        FleetReportKind::Invasion { zone, force },
    );
    app.world_mut().flush();
    app.update();
    let mut labels = app.world_mut().query::<(&RetailTag, &Text)>();
    for (tag, expected) in [
        (fourcc!("titl"), "Enemy Beachhead Report"),
        (fourcc!("adam"), "Coastwatchers in Haven"),
    ] {
        let (_, text) = labels
            .iter(app.world())
            .find(|(id, _)| id.0 == tag)
            .unwrap();
        assert_eq!(text.0, expected);
    }
    Ok(())
}
