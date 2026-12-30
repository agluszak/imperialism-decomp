//! Right-hand army command page (`uarm` / `TArmyToolbar`).

use super::super::retail::RetailTree;
use super::map_interaction::StrategicMapSession;
use super::map_modals::{spawn_army_roster, spawn_garrison};
use super::toolbar::{ToolbarWidgets, UnitRow, UnitRowParts};
use crate::ui::GameSession;
use crate::ui::retail::resources::MilitaryUnitKindRetailResources;
use bevy::prelude::*;
use bevy::ui_widgets::Activate;
use imperialism_core::*;
use imperialism_formats::*;

pub(super) struct ArmyToolbarView {
    pub(super) page: Entity,
    rows: ArmyCategoryTable<UnitRow>,
    garrison: Entity,
}

pub(super) fn bind_army_toolbar(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    parts: &UnitRowParts,
) -> ArmyToolbarView {
    let page = tree.find(root, fourcc!("uarm"));
    let rows = ArmyCategoryTable::from_fn(|category| {
        let (placard, arrow) = match category {
            ArmyUnitCategory::Garrison => (fourcc!("pic0"), fourcc!("arr0")),
            ArmyUnitCategory::LightInfantry => (fourcc!("pic1"), fourcc!("arr1")),
            ArmyUnitCategory::LineInfantry => (fourcc!("pic2"), fourcc!("arr2")),
            ArmyUnitCategory::EliteInfantry => (fourcc!("pic3"), fourcc!("arr3")),
            ArmyUnitCategory::LightCavalry => (fourcc!("pic4"), fourcc!("arr4")),
            ArmyUnitCategory::HeavyCavalry => (fourcc!("pic5"), fourcc!("arr5")),
            ArmyUnitCategory::FieldArtillery => (fourcc!("pic6"), fourcc!("arr6")),
            ArmyUnitCategory::SiegeArtillery => (fourcc!("pic7"), fourcc!("arr7")),
            ArmyUnitCategory::Engineers => (fourcc!("pic8"), fourcc!("arr8")),
            ArmyUnitCategory::Generals => (fourcc!("pic9"), fourcc!("arr9")),
        };
        let (row, [upper, lower]) = parts.bind(tree.child(page, placard), tree.child(page, arrow));
        for (button, change) in [
            (upper, ArmyAvailabilityChange::Increase),
            (lower, ArmyAvailabilityChange::Decrease),
        ] {
            commands.entity(button).observe(
                move |_: On<Activate>,
                      mut session: ResMut<GameSession>,
                      map: Res<StrategicMapSession>| {
                    if let Some(province) = map.selection.army() {
                        session
                            .game
                            .adjust_army_availability(province, category, change);
                    }
                },
            );
        }
        row
    });
    let garrison = tree.child(page, fourcc!("garr"));
    for (tag, mode) in [
        (fourcc!("dfnd"), ArmyIdleOrderMode::Sleep),
        (fourcc!("latr"), ArmyIdleOrderMode::Latr),
        (fourcc!("done"), ArmyIdleOrderMode::Done),
    ] {
        commands.entity(tree.child(page, tag)).observe(
            move |_: On<Activate>,
                  mut commands: Commands,
                  mut session: ResMut<GameSession>,
                  mut map: ResMut<StrategicMapSession>| {
                let Some(province) = map.selection.army() else {
                    return;
                };
                session
                    .game
                    .set_idle_unit_orders_on_province(province, mode);
                map.cycle_selection(&mut session.game, &mut commands);
            },
        );
    }
    commands.entity(garrison).observe(
        |_: On<Activate>,
         keys: Res<ButtonInput<KeyCode>>,
         mut commands: Commands,
         map: Res<StrategicMapSession>| {
            let Some(province) = map.selection.army() else {
                return;
            };
            if keys.pressed(KeyCode::ControlLeft) || keys.pressed(KeyCode::ControlRight) {
                spawn_army_roster(&mut commands);
            } else {
                spawn_garrison(&mut commands, province);
            }
        },
    );
    ArmyToolbarView {
        page,
        rows,
        garrison,
    }
}

impl ArmyToolbarView {
    pub(super) fn render(
        &self,
        widgets: &mut ToolbarWidgets,
        session: &GameSession,
        province: ProvinceId,
    ) {
        let counts = session.game.army_toolbar_counts(province);
        let capabilities =
            &session.game.technology().selected_capability_slots[session.active_major_nation()];
        for (category, row) in &self.rows {
            let total = counts.totals[category];
            widgets.set_picture(
                row.placard,
                capabilities[category].army_toolbar_placard_picture(total <= 0),
            );
            widgets.set_count(row.total, (total != 0).then_some(total));
            let show_arrow = total != 0 && category != ArmyUnitCategory::Garrison;
            widgets.set_arrow(row, show_arrow.then_some(counts.available[category]));
        }
        widgets.set_picture(
            self.garrison,
            PictureId::new(if counts.can_upgrade { 0x24d5 } else { 0x04b5 }),
        );
    }
}
