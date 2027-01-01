//! Post-combat `TBattleReportView` / `TBattleDetailBook`.

use super::diplomacy_map::{TileInk, compose_diplomacy_map};
use super::generated;
use super::input::{ScreenAction, bind_screen_action, screen_accepts_input};
use super::retail::raster::IndexedRasterExt;
use super::retail::resources::{SHIP_ROSTER_ATLAS, ShipTypeRetailResources};
use super::retail::{RetailTextAssets, SceneParts, absolute_node};
use super::satellite_preview::nation_owner_palette;
use super::session::TurnResponse;
use super::widgets::{bind_paged_rows, set_control_visible};
use super::window::{bind_dialog_choice, bind_modal_keys, open_dialog};
use crate::{AppState, RetailAssetsResource};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use imperialism_formats::{PictureId, RetailTextStylePreset};
use imperialism_model::*;
use imperialism_simulation::*;

mod caption;
mod detail;
mod map;
#[cfg(test)]
mod tests;

use caption::generate_battle_report_caption;
use detail::{KEYED_TRANSPARENT, on_battle_report_detail};
use map::{blink_selected_battle_report_marker, spawn_battle_report_map};

#[derive(Component)]
struct BattleReportView {
    selected: usize,
}

impl BattleReportView {
    fn has_details(&self, turn: &TurnState, battle_reports: &BattleReports) -> bool {
        battle_reports.get(self.selected).is_some_and(|report| {
            report
                .sides
                .values()
                .any(|side| side.nation == turn.active_nation)
        })
    }
}

pub(crate) struct BattleReportPlugin;

impl Plugin for BattleReportPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::BattleReport),
            (
                prepare_battle_report,
                spawn_battle_report,
                bind_battle_report,
            )
                .chain(),
        )
        .add_systems(
            Update,
            (
                render_battle_report,
                super::diplomacy_map::layout_diplomacy_nation_label_entities,
                blink_selected_battle_report_marker,
            )
                .run_if(in_state(AppState::BattleReport).and_then(resource_exists::<TurnState>)),
        );
    }
}

fn spawn_battle_report(mut commands: Commands) {
    let root = commands.spawn_scene(generated::diplo_1351()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::BattleReport));
}

fn prepare_battle_report(
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    homes: Query<&HomeTile>,
    mut anchors: Query<&mut OverlayAnchor>,
    mut battle_reports: ResMut<BattleReports>,
    assets: super::retail::RetailTextAssets,
) {
    remember_overlay_anchors(&map, &nations, &homes, &mut anchors);
    // Every surviving player with reports visits this screen before the
    // newspaper autosave. Reopening the book preserves the original captions.
    capture_battle_report_captions(
        |report, side| {
            generate_battle_report_caption(&assets, report, side, &ocean, &nations, &names)
        },
        &mut battle_reports,
    );
}

fn bind_battle_report(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Diplo1351), Added<generated::Diplo1351>>,
    mut assets: super::RetailUiAssets,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    statuses: Query<&CountryStatus>,
    anchors: Query<&OverlayAnchor>,
    battle_reports: Res<BattleReports>,
) {
    let (root, scene) = *scene;
    let main = scene.main;
    spawn_battle_report_map(
        &mut commands,
        &mut assets,
        main,
        &turn,
        &map,
        &ocean,
        &nations,
        &names,
        &statuses,
        &anchors,
        &battle_reports,
    );
    let okay = scene.okay;
    let query = scene.quer;
    commands.entity(query).remove::<InteractionDisabled>();
    super::game_shell::bind_report_navigation(
        &mut commands,
        root,
        okay,
        query,
        on_battle_report_close,
    );
    bind_modal_keys(&mut commands, root, Some(okay), None);
    bind_screen_action(&mut commands, scene.info, on_battle_report_detail);
    let last = battle_reports.len().saturating_sub(1);
    for (entity, is_previous) in [(scene.prev, true), (scene.next, false)] {
        bind_screen_action(
            &mut commands,
            entity,
            move |_: On<ScreenAction>, view: Single<&mut BattleReportView>| {
                let selected = if is_previous {
                    view.selected.saturating_sub(1)
                } else {
                    (view.selected + 1).min(last)
                };
                view.into_inner()
                    .map_unchanged(|view| &mut view.selected)
                    .set_if_neq(selected);
            },
        );
    }
    commands
        .entity(root)
        .insert(BattleReportView { selected: 0 });
}

fn captured_caption(side: &BattleReportSide) -> &BattleReportCaption {
    side.caption
        .as_ref()
        .expect("captions captured on report entry")
}

/// Projects the selected report's text, flags, and step/info visibility.
fn render_battle_report(
    mut commands: Commands,
    turn: Res<TurnState>,
    provinces: Res<ProvinceEntities>,
    titles: Query<(&ProvinceName, &ProvinceOwner)>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    homes: Query<&HomeTile>,
    battle_reports: Res<BattleReports>,
    screen: Single<(&generated::Diplo1351, &BattleReportView), Changed<BattleReportView>>,
    mut assets: super::RetailUiAssets,
    mut texts: Query<&mut Text>,
    mut flags: Query<&mut ImageNode>,
) {
    let (scene, view) = *screen;
    let reports = &*battle_reports;
    let Some(report) = reports.get(view.selected) else {
        for entity in [
            scene.resu, scene.loca, scene.fadm, scene.eadm, scene.fshp, scene.eshp,
        ] {
            texts
                .get_mut(entity)
                .expect("bound battle-report text")
                .0
                .clear();
        }
        return;
    };
    let participant = report.displayed_side;
    let other = other_side(participant);
    let mut set_text = |entity, value| {
        texts.get_mut(entity).expect("bound battle-report text").0 = value;
    };
    let (group, index) = battle_report_result_string_index(report, &turn, &map, &nations, &homes);
    set_text(scene.resu, assets.get_string(group, index));
    set_text(
        scene.loca,
        battle_report_location_text(
            &assets,
            report.kind,
            &provinces,
            &titles,
            &ocean,
            &nations,
            &names,
        ),
    );
    for (name, overlay, flag, slot) in [
        (scene.fadm, scene.fshp, scene.fflg, participant),
        (scene.eadm, scene.eshp, scene.eflg, other),
    ] {
        let side = &report.sides[slot];
        let caption = captured_caption(side);
        set_text(name, caption.name.clone());
        set_text(overlay, caption.overlay.clone());
        flags.get_mut(flag).expect("bound battle-report flag").image =
            assets.picture(battle_report_flag_picture(side.nation));
    }
    let count = reports.len();
    for (entity, visible) in [
        (scene.prev, view.selected != 0),
        (scene.next, view.selected + 1 < count),
        (scene.info, view.has_details(&turn, &battle_reports)),
    ] {
        set_control_visible(&mut commands, entity, visible);
    }
}

fn battle_report_flag_picture(nation: NationId) -> PictureId {
    PictureId::new(0x1130 + i16::from(nation.get()))
}

fn battle_report_zone_name(zone: OceanZoneId, ocean: &Ocean) -> &str {
    ocean
        .zones
        .get(usize::from(zone.get()))
        .map(|zone| zone.zone().display_name.as_str())
        .unwrap_or_default()
}

fn battle_report_location_text(
    assets: &RetailAssetsResource,
    kind: BattleReportKind,
    provinces: &ProvinceEntities,
    titles: &Query<(&ProvinceName, &ProvinceOwner)>,
    ocean: &Ocean,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> String {
    match kind {
        BattleReportKind::SeaBattle(zone) | BattleReportKind::MerchantInterception(zone) => {
            battle_report_zone_name(zone, ocean).to_owned()
        }
        BattleReportKind::Land(id, _) => {
            let (province, owner) = titles
                .get(provinces[id])
                .expect("a province has all its components");
            // TBattleReportView uses the current province owner. The retail
            // template has annotated fields such as "[1: provinceName]".
            let owner = owner
                .0
                .and_then(|nation| nations.get(nation, names).map(|name| name.0.as_str()))
                .map(|name| assets.assets().language().plain_country_name(name))
                .unwrap_or_default();
            assets.fill_brackets(&assets.get_string(0x273d, 7), &[&province.0, owner]) + " "
        }
    }
}

/// `RefreshMapContextSelectionPanelAndInfoLabels`: the `resu` string group and
/// (0-based, pre-`GetString` increment) index recovered from the report kind,
/// the winner/active-nation relation, and land-battle site ownership.
fn battle_report_result_string_index(
    report: &BattleReport,
    turn: &TurnState,
    map: &MapMgr,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
) -> (u16, u16) {
    let active = turn.active_nation;
    let winner = report.participant.unwrap_or(report.displayed_side);
    let other = report.sides[other_side(winner)].nation;
    let relation = if report.sides[winner].nation == active {
        1_i16
    } else if other == active {
        -1
    } else {
        0
    };
    match report.kind {
        BattleReportKind::MerchantInterception(_) => (0x273c, (relation + 4) as u16),
        BattleReportKind::SeaBattle(_) => (0x273c, (relation + 7) as u16),
        BattleReportKind::Land(_, LandBattleOutcome::Preempted) => (0x273d, (relation + 39) as u16),
        BattleReportKind::Land(_, LandBattleOutcome::UncontestedTakeover) => {
            (0x273d, (relation + 42) as u16)
        }
        BattleReportKind::Land(province, LandBattleOutcome::Fought) => {
            let at_home = capitol_province(active, map, nations, homes) == Some(province);
            let index = match (relation, report.displayed_side == winner) {
                _ if at_home && report.sides[report.displayed_side].nation == active => 47,
                (-1, _) if at_home => 48,
                (1, true) if capitol_province(other, map, nations, homes) == Some(province) => 47,
                (1, true) => 3,
                (1, false) => 6,
                (-1, true) => 4,
                (-1, false) => 1,
                (_, true) => 2,
                (_, false) => 5,
            };
            (0x273d, index)
        }
    }
}

fn other_side(side: BattleReportSideSlot) -> BattleReportSideSlot {
    match side {
        BattleReportSideSlot::Left => BattleReportSideSlot::Right,
        BattleReportSideSlot::Right => BattleReportSideSlot::Left,
    }
}

fn on_battle_report_close(_activate: On<ScreenAction>, turn: TurnResponse) {
    turn.close_report(TurnAnswer::CloseBattleReports);
}
