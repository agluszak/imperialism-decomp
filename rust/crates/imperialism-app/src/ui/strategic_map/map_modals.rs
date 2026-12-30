//! Map-triggered recovered report/roster/garrison dialogs.

use super::map_interaction::StrategicMapSession;
use crate::AppState;
use crate::media::RetailAudioAssets;
use crate::ui::generated;
use crate::ui::linger::{AlternateInteriorMinister, bind_linger_dialog, spawn_linger_dialog};
use crate::ui::retail::resources::CivilianUnitKindRetailResources;
use crate::ui::retail::resources::EngineerConstructionChoiceRetailResources;
use crate::ui::retail::resources::ResourceKindRetailResources;
use crate::ui::retail::resources::ShipTypeRetailResources;
use crate::ui::retail::{RetailTextAssets, RetailTree};
use crate::ui::window::{
    DialogChoice, bind_dialog_choice, bind_modal_keys, dismiss_on_activate, spawn_modal_window,
    window_accepts_input,
};
use crate::ui::{GamePreferences, GameSession, RetailUiAssets, format_currency};
use bevy::prelude::*;
use bevy::text::LineHeight;
use bevy::ui_widgets::{Activate, Button};
use enum_map::Enum;
use imperialism_core::*;
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId, fourcc};

#[derive(Component)]
struct MapModal;

const ROSTER_ROW_WIDTH: f32 = 229.0;
const COLUMNS_PER_PAGE: usize = 2;

#[derive(Clone, Copy)]
struct RosterLayout {
    rows_per_column: usize,
    height: f32,
    padding: f32,
}

const CIVILIAN_LAYOUT: RosterLayout = RosterLayout {
    rows_per_column: 4,
    height: 64.0,
    padding: 4.0,
};
const GARRISON_LAYOUT: RosterLayout = RosterLayout {
    rows_per_column: 6,
    height: 49.0,
    padding: 2.0,
};
const MINI_ROSTER_LAYOUT: RosterLayout = RosterLayout {
    rows_per_column: 8,
    height: 36.0,
    padding: 2.0,
};

#[derive(Component)]
struct CivilianLedger;

#[derive(Component)]
struct PagedRows {
    current: usize,
    rows_per_page: usize,
    rows: Vec<Entity>,
    previous: Entity,
    next: Entity,
}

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
struct GarrisonDisband(ProvinceId);

#[derive(Component)]
struct ArmyRosterDialog;

#[derive(Component)]
struct FleetReportDialog(FleetReportKind);

#[derive(Component)]
struct NavyRosterDialog(NavyRosterKind);

pub(super) fn register(app: &mut App) {
    app.add_systems(
        Update,
        (
            bind_added_map_modals,
            bind_added_civilian_ledgers,
            bind_added_civilian_modals,
            bind_added_army_reports,
            bind_added_garrisons,
            bind_added_army_rosters,
            bind_added_fleet_reports,
            bind_added_navy_rosters,
        )
            // Shared linger prompts have no MapModal marker.
            .run_if(
                in_state(AppState::StrategicMap).and_then(
                    any_match_filter::<Added<MapModal>>
                        .or_eager(any_match_filter::<Added<CivilianModal>>)
                        .or_eager(any_match_filter::<Added<GarrisonDisband>>),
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
    let (modal, _window) = spawn_modal_window(commands, scene);
    commands
        .entity(modal)
        .insert((MapModal, DespawnOnExit(AppState::StrategicMap)));
    modal
}

fn bind_added_map_modals(
    mut commands: Commands,
    added: Query<Entity, (Added<MapModal>, Without<CivilianModal>)>,
    tree: RetailTree,
) {
    for root in &added {
        for tag in [fourcc!("okay"), fourcc!("end ")] {
            if let Some(entity) = tree.try_find(root, tag) {
                bind_dialog_choice(&mut commands, entity, root);
                bind_modal_keys(&mut commands, root, Some(entity), None);
                break;
            }
        }
    }
}

fn bind_added_civilian_ledgers(
    mut commands: Commands,
    added: Query<Entity, Added<CivilianLedger>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    for root in &added {
        let mut roster = RosterBuilder::new(&tree, root, &assets, CIVILIAN_LAYOUT);
        spawn_roster_title(
            &mut commands,
            tree.view(root).find(fourcc!("DLOG")),
            &assets,
            0x2746,
            0xa,
        );
        let nation = session.game.turn().active_nation;
        for (_, unit) in session.game.civilian_units() {
            if unit.owner_nation() != nation {
                continue;
            }
            let Some(tile) = unit.location().tile() else {
                continue;
            };
            let name = assets.string(unit.unit_type().name_string());
            let location = city_name(&session.game, tile);
            let row = roster.spawn_row(&mut commands, format!("{name}\n{location}"));
            // TMiniCivView selects the tile. Resolve its current stack on activation.
            commands.entity(row).insert(Button).observe(
                move |_: On<Activate>,
                      mut map: ResMut<StrategicMapSession>,
                      mut session: ResMut<GameSession>,
                      mut commands: Commands,
                      mut audio: RetailAudioAssets| {
                    map.view.center_on(&session.game, tile);
                    let nation = session.game.turn().active_nation;
                    if let Some((id, unit)) = session.game.civilian_on_tile_for_nation(tile, nation)
                        && unit.order().is_selectable()
                    {
                        map.select(&mut session.game, StrategicSelection::Civilian(Some(id)));
                        session.game.activate_civilian_selection(id);
                        audio.play(&mut commands, SoundId::new(0x2338));
                    }
                    commands.entity(root).try_despawn();
                },
            );
        }
        roster.bind(&mut commands, root, &tree);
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
            CivilianModal::Report(unit) => {
                bind_civilian_report(&mut commands, root, *unit, &tree, &assets, &session.game)
            }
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
                          mut map: ResMut<StrategicMapSession>,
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
    insert_retail_text(commands, assets, title, &assets.get_string(0x1c20, 6), 14);
    let options = state.engineer_construction_options(unit);
    let tile = state
        .civilian_unit(unit)
        .and_then(|unit| unit.location().tile())
        .expect("engineer dialog retains its map unit");
    let fort_level = state.map()[tile]
        .province
        .map(|province| state.map().provinces[province].fort_level())
        .unwrap_or(FortLevel::None);
    let mut y = 40.0;
    for option in options {
        let option_button = commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    left: px(17),
                    top: px(y + 1.0),
                    width: px(38),
                    height: px(32),
                    ..default()
                },
                Button,
                ImageNode::new(assets.picture(option.choice.picture())),
                ChildOf(dialog),
            ))
            .observe(
                move |_: On<Activate>,
                      mut map: ResMut<StrategicMapSession>,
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
        dismiss_on_activate(commands, option_button, root);
        let label = commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    left: px(84),
                    top: px(y),
                    width: px(236),
                    height: px(38),
                    ..default()
                },
                ChildOf(dialog),
            ))
            .id();
        insert_retail_text(
            commands,
            assets,
            label,
            &assets.string(option.choice.label_string(fort_level)),
            10,
        );
        y += 42.0;
    }
    let cancel = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(17),
                top: px(y - 2.0),
                width: px(61),
                height: px(24),
                ..default()
            },
            Button,
            ImageNode::new(assets.picture(PictureId::new(0x24c4))),
            ChildOf(dialog),
        ))
        .id();
    dismiss_on_activate(commands, cancel, root);
    bind_modal_keys(commands, root, None, Some(cancel));
    let height = y + 30.0;
    let window = tree.find(root, fourcc!("WIND"));
    commands.entity(window).insert(Node {
        position_type: PositionType::Absolute,
        left: px(94),
        top: px(99),
        width: px(328),
        height: px(height + 1.0),
        ..default()
    });
    commands.entity(dialog).insert(Node {
        position_type: PositionType::Absolute,
        left: px(0),
        top: px(1),
        width: px(328),
        height: px(height),
        ..default()
    });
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
                  mut map: ResMut<StrategicMapSession>,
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

fn bind_civilian_report(
    commands: &mut Commands,
    root: Entity,
    unit: CivilianUnitId,
    tree: &RetailTree,
    assets: &RetailTextAssets,
    state: &GameState,
) {
    for (tag, offset, point_size) in [
        (fourcc!("ttl0"), 12, 14),
        (fourcc!("ttl1"), 13, 12),
        (fourcc!("ttl2"), 14, 12),
    ] {
        insert_retail_text(
            commands,
            assets,
            tree.find(root, tag),
            &assets.ui_string(0x2724, offset),
            point_size,
        );
    }
    insert_retail_text(
        commands,
        assets,
        tree.find(root, fourcc!("info")),
        &civilian_report_text(assets, state, unit),
        12,
    );
    let okay = tree.find(root, fourcc!("okay"));
    dismiss_on_activate(commands, okay, root);
    let cancel = tree.find(root, fourcc!("canc"));
    commands.entity(cancel).observe(
        move |_: On<Activate>,
              mut map: ResMut<StrategicMapSession>,
              mut session: ResMut<GameSession>| {
            if session.game.cancel_civilian_work_order(unit).is_ok() {
                map.select(&mut session.game, StrategicSelection::Civilian(Some(unit)));
            }
        },
    );
    dismiss_on_activate(commands, cancel, root);
    bind_modal_keys(commands, root, Some(okay), Some(cancel));
}

fn civilian_report_text(
    assets: &crate::RetailAssetsResource,
    state: &GameState,
    unit: CivilianUnitId,
) -> String {
    let civilian = state
        .civilian_unit(unit)
        .expect("civilian report retains its order");
    let tile = civilian
        .location()
        .tile()
        .expect("reported civilian is on the strategic map");
    let kind = assets.string(civilian.unit_type().name_string());
    let city = city_name(state, tile);
    let mut report = assets.fill_brackets(&assets.get_string(0x2724, 0), &[&kind, &city]);
    report.push('\n');
    let (line, turns) = match civilian.order() {
        CivilianWorkOrder::Redeploy { .. } => (assets.get_string(0x2724, 8), None),
        CivilianWorkOrder::LayRail { turns, .. } => (assets.get_string(0x2724, 1), Some(*turns)),
        CivilianWorkOrder::BuildDepot { turns, .. } => (assets.get_string(0x2724, 2), Some(*turns)),
        CivilianWorkOrder::BuildPort { turns, .. } => (assets.get_string(0x2724, 3), Some(*turns)),
        CivilianWorkOrder::Prospect { turns, .. } => (assets.get_string(0x2724, 4), Some(*turns)),
        CivilianWorkOrder::DevelopResource { turns, .. } => {
            if civilian.unit_type() == CivilianUnitKind::Miner
                && state.map()[tile].development.extractive.get() == 0
            {
                let mut primary = String::new();
                let mut secondary = String::new();
                let mut count = 0;
                for (edge, resource) in state.map()[tile].edge_resources.into_iter().enumerate() {
                    let Some(resource) = resource else {
                        continue;
                    };
                    if !matches!(
                        resource,
                        ResourceKind::Coal
                            | ResourceKind::Iron
                            | ResourceKind::Oil
                            | ResourceKind::Gems
                            | ResourceKind::Gold
                    ) {
                        continue;
                    }
                    let name = assets.string(resource.name_string());
                    if edge == 0 {
                        primary = name;
                    } else {
                        secondary = name;
                    }
                    count += 1;
                }
                let template = assets.get_string(0x2724, if count > 1 { 6 } else { 10 });
                let line = if count > 1 {
                    assets.fill_brackets(&template, &[&primary, &secondary])
                } else {
                    assets.fill_brackets(&template, &[&primary])
                };
                (line, Some(*turns))
            } else {
                let action = assets.string(civilian.unit_type().work_action_string());
                let template = assets.string(civilian.unit_type().work_report_template_string());
                (assets.fill_brackets(&template, &[&action]), Some(*turns))
            }
        }
        CivilianWorkOrder::BuildFort { turns, .. }
        | CivilianWorkOrder::PurchaseLand { turns, .. } => (String::new(), Some(*turns)),
        CivilianWorkOrder::Idle
        | CivilianWorkOrder::Sleep
        | CivilianWorkOrder::Later
        | CivilianWorkOrder::Done => (String::new(), None),
    };
    report.push_str(&line);
    if let Some(turns) = turns {
        report.push('\n');
        report.push_str(
            &assets.fill_brackets(&assets.get_string(0x2724, 9), &[&(turns * 3).to_string()]),
        );
    }
    report
}

fn city_name(state: &GameState, tile: TileId) -> String {
    state.map()[tile]
        .province
        .map(|province| state.map().provinces[province].name.clone())
        .unwrap_or_default()
}

fn insert_retail_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    entity: Entity,
    text: &str,
    point_size: i32,
) {
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 0, point_size, 1));
    commands.entity(entity).insert((
        Text::new(text.to_owned()),
        font,
        layout,
        line_height,
        TextColor(Color::BLACK),
    ));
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
        dismiss_on_activate(&mut commands, cancel, root);
        bind_modal_keys(&mut commands, root, None, Some(cancel));
    }
}

fn bind_added_garrisons(
    mut commands: Commands,
    added: Query<(Entity, &GarrisonDialog), Added<GarrisonDialog>>,
    confirmations: Query<(Entity, &GarrisonDisband), Added<GarrisonDisband>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    for (root, &GarrisonDialog(province)) in &added {
        let model = session.game.garrison_model(province);
        let mut roster = RosterBuilder::new(&tree, root, &assets, GARRISON_LAYOUT);
        for row in model.units {
            let kind = garrison_order_text(&assets, row.order);
            let row_entity = roster.spawn_row(&mut commands, format!("{}\n{kind}", row.name));
            if !row.militia {
                let unit = row.unit;
                let toggle =
                    move |activate: On<Activate>,
                          keys: Res<ButtonInput<KeyCode>>,
                          mut texts: Query<&mut Text>,
                          mut session: ResMut<GameSession>,
                          assets: Res<crate::RetailAssetsResource>| {
                        let ctrl = keys.any_pressed([KeyCode::ControlLeft, KeyCode::ControlRight]);
                        session.game.toggle_garrison_unit_ready(unit, ctrl);
                        let Some(state) = session.game.military_unit(unit) else {
                            return;
                        };
                        let kind = garrison_order_text(&assets, state.order().code);
                        if let Ok(mut text) = texts.get_mut(activate.entity) {
                            text.0 = format!("{}\n{kind}", state.name());
                        }
                    };
                commands
                    .entity(row_entity)
                    .insert(Button)
                    .observe(toggle.run_if(window_accepts_input(root)));
            }
        }
        roster.bind(&mut commands, root, &tree);
        // TGarrisonView resolves all marked units together on closing the roster.
        let close = move |_: On<DialogChoice>,
                          mut commands: Commands,
                          prefs: Res<GamePreferences>,
                          mut session: ResMut<GameSession>| {
            if !session.game.has_pending_garrison_disband(province) {
                return;
            }
            if prefs.turn_alerts_enabled() {
                spawn_linger_dialog(
                    &mut commands,
                    GarrisonDisband(province),
                    AppState::StrategicMap,
                );
            } else {
                disband_garrison(&mut commands, &mut session.game, province);
            }
        };
        commands
            .entity(tree.find(root, fourcc!("okay")))
            .observe(close);
    }
    for (root, &GarrisonDisband(province)) in &confirmations {
        let linger = bind_linger_dialog(&mut commands, root, &tree);
        linger.set_confirmation_body(&mut commands, &assets, assets.ui_string(0x2746, 9));
        let confirm =
            move |_: On<DialogChoice>, mut commands: Commands, mut session: ResMut<GameSession>| {
                disband_garrison(&mut commands, &mut session.game, province);
            };
        commands.entity(linger.okay).observe(confirm);
    }
}

fn disband_garrison(commands: &mut Commands, game: &mut GameState, province: ProvinceId) {
    // TGarrisonView::Close (0x4a8b34) checks both names before freeing the unit.
    let player = game.turn().active_nation;
    if game.nations().display_name(player) == Some("Frog")
        && game.capitol_province(player) == Some(province)
        && game
            .stationed_units(province)
            .any(|unit| unit.order().code == MilitaryOrderCode::Disband && unit.name() == "Snidely")
    {
        commands.insert_resource(AlternateInteriorMinister);
    }
    game.disband_garrison_units(province);
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn ctrl_click_marks_garrison_units_for_disband_on_close() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, retail::RetailTag, test_support};

    fn activate(app: &mut App, tag: imperialism_formats::FourCc) {
        let entity = app
            .world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find_map(|(id, found)| (found.0 == tag).then_some(id))
            .unwrap();
        app.world_mut().trigger(Activate { entity });
        app.update();
    }

    let mut parts = test_support::beginning_of_game_parts();
    let nation = parts.turn.active_nation;
    let major = MajorNationId::from_nation(nation).unwrap();
    let mut player = parts.nations.major(major).clone();
    player.common.display_name = "Frog".into();
    let province = parts.map[parts.nations.home_tile(nation).unwrap()]
        .province
        .unwrap();
    parts.nations = Nations::new([(major, player)], indexmap::IndexMap::new());
    let unit = MilitaryUnitId::from_serialized(parts.unit_ids.current() + 1);
    parts.military_units.insert(
        unit,
        MilitaryUnitState::new(
            nation,
            MilitaryUnitKind::Regulars,
            Some(province),
            MilitaryOrder::at(MilitaryOrderCode::Idle, Some(province)),
            nation,
            0,
            true,
            "Snidely".into(),
            400,
            MilitaryEra::First,
            0,
            0,
        ),
    );
    let game = GameState::from_parts(parts);
    let index = game
        .garrison_model(province)
        .units
        .iter()
        .position(|row| row.unit == unit)
        .unwrap();
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    app.init_resource::<ButtonInput<KeyCode>>();
    register(&mut app);
    let open = |app: &mut App| {
        spawn_garrison(&mut app.world_mut().commands(), province);
        app.world_mut().flush();
        app.update();
        app.world_mut()
            .query::<&PagedRows>()
            .single(app.world())
            .unwrap()
            .rows[index]
    };
    let assets = app.world().resource::<crate::RetailAssetsResource>();
    let marked = format!("Snidely\n{}", assets.get_string(0x2746, 7));
    let prompt = assets.ui_string(0x2746, 9);
    for (alerts, key) in [(true, KeyCode::ControlLeft), (false, KeyCode::ControlRight)] {
        insert_game_session_world(app.world_mut(), game.clone());
        if !alerts {
            let directory = tempfile::tempdir()?;
            std::fs::write(
                directory.path().join("settings.ini"),
                "[Settings]\nPref8=0\n",
            )?;
            app.insert_resource(GamePreferences::load(directory.path()));
        }
        let entity = open(&mut app);
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .press(key);
        for _ in 0..2 {
            app.world_mut().trigger(Activate { entity });
            assert_eq!(app.world().get::<Text>(entity).unwrap().0, marked);
        }
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .release(key);
        activate(&mut app, fourcc!("okay"));
        if alerts {
            let mut labels = app.world_mut().query::<&Text>();
            assert!(labels.iter(app.world()).any(|label| label.0 == prompt));
            activate(&mut app, fourcc!("cncl"));
            assert!(!app.world().contains_resource::<AlternateInteriorMinister>());
            let row = open(&mut app);
            assert_eq!(app.world().get::<Text>(row).unwrap().0, marked);
            activate(&mut app, fourcc!("okay"));
            activate(&mut app, fourcc!("okay"));
        }
        assert!(app.world().contains_resource::<AlternateInteriorMinister>());
        assert!(
            app.world()
                .resource::<GameSession>()
                .game
                .military_unit(unit)
                .is_none()
        );
    }
    Ok(())
}

fn bind_added_army_rosters(
    mut commands: Commands,
    added: Query<Entity, Added<ArmyRosterDialog>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    for root in &added {
        let model = session.game.army_roster_model();
        let mut roster = RosterBuilder::new(&tree, root, &assets, MINI_ROSTER_LAYOUT);
        spawn_roster_title(
            &mut commands,
            tree.view(root).find(fourcc!("DLOG")),
            &assets,
            0x2746,
            0xb,
        );
        for row in model.units {
            let province = row.province;
            let row_entity =
                roster.spawn_row(&mut commands, format!("{}\n{}", row.name, row.city_name));
            commands.entity(row_entity).insert(Button).observe(
                move |_: On<Activate>,
                      mut map: ResMut<StrategicMapSession>,
                      mut session: ResMut<GameSession>,
                      mut commands: Commands| {
                    map.select_army(&mut session.game, province);
                    commands.entity(root).try_despawn();
                },
            );
        }
        roster.bind(&mut commands, root, &tree);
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
        move |_: On<Activate>,
              mut map: ResMut<StrategicMapSession>,
              mut session: ResMut<GameSession>| {
            let zone = NavyFocus::Force(force).zone(&session.game);
            session.game.cancel_task_force(force);
            map.select(
                &mut session.game,
                StrategicSelection::Navy(zone.map(NavyFocus::Zone)),
            );
        },
    );
    dismiss_on_activate(commands, cancel, root);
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

fn bind_added_navy_rosters(
    mut commands: Commands,
    added: Query<(Entity, &NavyRosterDialog), Added<NavyRosterDialog>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    session: Res<GameSession>,
) {
    for (root, NavyRosterDialog(kind)) in &added {
        let ships = session.game.navy_roster_rows(*kind);
        let mut roster = RosterBuilder::new(&tree, root, &assets, MINI_ROSTER_LAYOUT);
        if let NavyRosterKind::Nation = kind {
            spawn_roster_title(
                &mut commands,
                tree.view(root).find(fourcc!("DLOG")),
                &assets,
                0x2746,
                0xc,
            );
        }
        for row in ships {
            let kind_name = navy_roster_type_label(&assets, row.ship_type);
            let label = || format!("{kind_name}{}\n{}", row.name, row.zone_name);
            let row_entity = roster.spawn_row(
                &mut commands,
                match kind {
                    NavyRosterKind::Nation => label(),
                    NavyRosterKind::TaskForce(_) => navy_selection_marker(row.selected).to_owned(),
                },
            );
            let ship = row.ship;
            match kind {
                NavyRosterKind::Nation => {
                    commands.entity(row_entity).insert(Button).observe(
                        move |_: On<Activate>,
                              mut map: ResMut<StrategicMapSession>,
                              mut session: ResMut<GameSession>,
                              mut commands: Commands| {
                            match session
                                .game
                                .select_navy_roster_ship(map.selection.navy(), ship)
                            {
                                Some(NavyRosterTarget::Focus(focus)) => {
                                    map.select_navy(&mut session.game, focus)
                                }
                                Some(NavyRosterTarget::Order(marker)) => {
                                    map.select(&mut session.game, StrategicSelection::None);
                                    if let Some(tile) = marker {
                                        map.view.center_on(&session.game, tile);
                                    }
                                }
                                None => {}
                            }
                            commands.entity(root).try_despawn();
                        },
                    );
                }
                NavyRosterKind::TaskForce(force) => {
                    let force = *force;
                    // Only the selection marker changes. The name and location
                    // remain a separate span even for ships named with a star.
                    commands
                        .entity(row_entity)
                        .insert(Button)
                        .with_child((
                            TextSpan::new(label()),
                            roster.font.clone(),
                            roster.line_height,
                            TextColor(Color::BLACK),
                        ))
                        .observe(
                            move |activate: On<Activate>,
                                  mut session: ResMut<GameSession>,
                                  mut texts: Query<&mut Text>| {
                                if let Some(selected) =
                                    session.game.toggle_task_force_ship(force, ship)
                                    && let Ok(mut text) = texts.get_mut(activate.entity)
                                {
                                    text.0.clear();
                                    text.0.push_str(navy_selection_marker(selected));
                                }
                            },
                        );
                }
            }
        }
        roster.bind(&mut commands, root, &tree);
    }
}

fn navy_selection_marker(selected: bool) -> &'static str {
    if selected { "* " } else { "" }
}

#[cfg(test)]
fn paged_navy_roster() -> (GameState, TaskForceId, ShipId) {
    let mut parts = crate::ui::test_support::beginning_of_game_parts();
    let force = parts.object_ids.task_force();
    let location = OceanZoneId::new(0);
    let nation = parts.turn.active_nation;
    let mut members = indexmap::IndexMap::new();
    for index in 0..=MINI_ROSTER_LAYOUT.rows_per_column * COLUMNS_PER_PAGE {
        let id = parts.object_ids.ship();
        parts.ships.insert(
            id,
            ShipState {
                ship_type: ShipType::Frigate,
                location,
                aggression: NavalAggression::Balanced,
                nation,
                name: format!("Ship {index}"),
                strength: 900,
                experience: 0,
                selection: ShipSelection::Available,
            },
        );
        members.insert(id, false);
    }
    let ship = *members.last().unwrap().0;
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
            members,
        ),
    );
    (GameState::from_parts(parts), force, ship)
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn national_roster_resolves_ship_membership_when_activated() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};

    let (game, force, ship) = paged_navy_roster();
    let zone = game.ship(ship).unwrap().location;
    let index = game
        .navy_roster_rows(NavyRosterKind::Nation)
        .iter()
        .position(|row| row.ship == ship)
        .unwrap();
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), game);
    app.add_systems(Update, bind_added_navy_rosters);
    for cancel_before_activation in [false, true] {
        spawn_navy_roster(&mut app.world_mut().commands(), NavyRosterKind::Nation);
        app.world_mut().flush();
        app.update();
        let rows = app.world_mut().query::<&PagedRows>().single(app.world())?;
        let entity = rows.rows[index];
        if cancel_before_activation {
            app.world_mut()
                .resource_mut::<GameSession>()
                .game
                .cancel_task_force(force);
        }
        app.world_mut().trigger(Activate { entity });
        app.update();
        let selection = app.world().resource::<StrategicMapSession>().selection;
        let selected = selection.navy_force().expect("ship assembled for orders");
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(selected != force, cancel_before_activation);
        let fleet = game.task_force(selected).expect("live fleet");
        assert_eq!(fleet.location, zone);
        assert!(fleet.ships().any(|(id, _)| id == ship));
    }
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn navy_roster_toggles_the_live_ship_without_resetting_the_second_page() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};

    let (game, force, ship) = paged_navy_roster();
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), game);
    app.add_systems(Update, bind_added_navy_rosters);
    spawn_navy_roster(
        &mut app.world_mut().commands(),
        NavyRosterKind::TaskForce(force),
    );
    app.world_mut().flush();
    app.update();
    let (root, page) = app
        .world_mut()
        .query::<(Entity, &PagedRows)>()
        .single(app.world())?;
    let row = *page.rows.last().unwrap();
    let next = page.next;
    app.world_mut().trigger(Activate { entity: next });
    app.update();

    // Selection may have changed since the observer was bound.
    app.world_mut()
        .resource_mut::<GameSession>()
        .game
        .set_task_force_ship_selected(force, ship, true);
    for expected in [false, true, false] {
        app.world_mut().trigger(Activate { entity: row });
        app.update();
        let page = app.world().get::<PagedRows>(root).unwrap();
        assert_eq!(page.current, 1);
        assert_eq!(*page.rows.last().unwrap(), row);
        assert_eq!(
            app.world().get::<Visibility>(row),
            Some(&Visibility::Inherited)
        );
        assert_eq!(
            app.world().get::<Text>(row).unwrap().0,
            if expected { "* " } else { "" }
        );
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(
            game.task_force(force).unwrap().ships().last(),
            Some((ship, expected))
        );
    }
    Ok(())
}

/// A row always occupies the same slot on its two-column page. Build it once,
/// then turn pages by changing visibility on only the outgoing and incoming rows.
struct RosterBuilder {
    page: Entity,
    rows: Vec<Entity>,
    layout: RosterLayout,
    font: TextFont,
    text_layout: TextLayout,
    line_height: LineHeight,
}

impl RosterBuilder {
    fn new(
        tree: &RetailTree,
        root: Entity,
        assets: &RetailTextAssets,
        layout: RosterLayout,
    ) -> Self {
        let (font, text_layout, line_height, _) =
            assets.text_style(RetailTextStylePreset::explicit(3, 0, 12, -2));
        Self {
            page: tree.find(root, fourcc!("page")),
            rows: Vec::new(),
            layout,
            font,
            text_layout,
            line_height,
        }
    }

    fn spawn_row(&mut self, commands: &mut Commands, text: String) -> Entity {
        let index = self.rows.len();
        let column = index / self.layout.rows_per_column;
        let row = index % self.layout.rows_per_column;
        let entity = commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    left: px((column % COLUMNS_PER_PAGE) as f32 * ROSTER_ROW_WIDTH),
                    top: px(row as f32 * self.layout.height),
                    width: px(ROSTER_ROW_WIDTH),
                    height: px(self.layout.height),
                    padding: UiRect::all(px(self.layout.padding)),
                    ..default()
                },
                Text::new(text),
                self.font.clone(),
                self.text_layout,
                self.line_height,
                TextColor(Color::BLACK),
                if column < COLUMNS_PER_PAGE {
                    Visibility::Inherited
                } else {
                    Visibility::Hidden
                },
                ChildOf(self.page),
            ))
            .id();
        self.rows.push(entity);
        entity
    }

    fn bind(self, commands: &mut Commands, root: Entity, tree: &RetailTree) {
        let page = PagedRows {
            current: 0,
            rows_per_page: self.layout.rows_per_column * COLUMNS_PER_PAGE,
            rows: self.rows,
            previous: tree.find(root, fourcc!("lcor")),
            next: tree.find(root, fourcc!("rcor")),
        };
        page.bind(commands, root);
    }
}

impl PagedRows {
    fn bind(self, commands: &mut Commands, root: Entity) {
        self.show_arrows(commands);
        for (button, forward) in [(self.previous, false), (self.next, true)] {
            commands.entity(button).insert(Button).observe(
                move |_: On<Activate>, mut pages: Query<&mut PagedRows>, mut commands: Commands| {
                    let Ok(mut page) = pages.get_mut(root) else {
                        return;
                    };
                    let next = if forward {
                        page.current + 1
                    } else {
                        page.current.saturating_sub(1)
                    };
                    if next == page.current || next > page.last() {
                        return;
                    }
                    page.show_rows(&mut commands, Visibility::Hidden);
                    page.current = next;
                    page.show_rows(&mut commands, Visibility::Inherited);
                    page.show_arrows(&mut commands);
                },
            );
        }
        commands.entity(root).insert(self);
    }

    fn last(&self) -> usize {
        self.rows.len().saturating_sub(1) / self.rows_per_page
    }

    fn show_rows(&self, commands: &mut Commands, visibility: Visibility) {
        let start = self.current * self.rows_per_page;
        for &row in self.rows[start..].iter().take(self.rows_per_page) {
            commands.entity(row).insert(visibility);
        }
    }

    fn show_arrows(&self, commands: &mut Commands) {
        for (entity, visible) in [
            (self.previous, self.current > 0),
            (self.next, self.current < self.last()),
        ] {
            commands.entity(entity).insert(if visible {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            });
        }
    }
}

#[cfg(test)]
#[test]
fn repeated_roster_arrows_never_split_a_two_column_page() {
    let mut world = World::new();
    let root = world.spawn_empty().id();
    let previous = world.spawn_empty().id();
    let next = world.spawn_empty().id();
    let capacity = CIVILIAN_LAYOUT.rows_per_column * COLUMNS_PER_PAGE;
    let rows = (0..2 * capacity)
        .map(|i| {
            world
                .spawn(if i < capacity {
                    Visibility::Inherited
                } else {
                    Visibility::Hidden
                })
                .id()
        })
        .collect();
    PagedRows {
        current: 0,
        rows_per_page: capacity,
        rows,
        previous,
        next,
    }
    .bind(&mut world.commands(), root);
    world.flush();
    for (button, expected) in [(previous, 0), (next, 1), (next, 1), (previous, 0)] {
        world.trigger(Activate { entity: button });
        world.flush();
        let pages = world.get::<PagedRows>(root).unwrap();
        assert_eq!(pages.current, expected);
        for (index, &entity) in pages.rows.iter().enumerate() {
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
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 0, 12, -2));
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
            TextColor(Color::BLACK),
            Pickable::IGNORE,
        ))
        .id();
    commands.entity(dialog).add_child(title);
}

fn garrison_order_text(assets: &crate::RetailAssetsResource, order: MilitaryOrderCode) -> String {
    if order == MilitaryOrderCode::Disband {
        assets.get_string(0x2746, 7)
    } else {
        assets.get_string(0x272c, order as u16)
    }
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
