//! Right-hand army command page (`uarm` / `TArmyToolbar`).

use super::MapSelection;
use super::map_modals::{spawn_army_roster, spawn_garrison};
use super::toolbar::{ToolbarWidgets, UnitRow, UnitRowParts};
use crate::ui::generated::ArmyToolbar;
use crate::ui::input::{ScreenAction, bind_screen_action};
use crate::ui::retail::resources::MilitaryUnitKindRetailResources;
use crate::ui::strategic_map::map_interaction::{order_from_map, show_next_cycle};
use bevy::prelude::*;
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;

pub(super) struct ArmyToolbarView {
    pub(super) page: Entity,
    rows: ArmyCategoryTable<UnitRow>,
    garrison: Entity,
}

pub(super) fn bind_army_toolbar(
    commands: &mut Commands,
    scene: &ArmyToolbar,
    parts: &UnitRowParts,
) -> ArmyToolbarView {
    let rows = ArmyCategoryTable::from_fn(|category| {
        let (placard, arrow) = match category {
            ArmyUnitCategory::Garrison => (scene.pic0, scene.arr0),
            ArmyUnitCategory::LightInfantry => (scene.pic1, scene.arr1),
            ArmyUnitCategory::LineInfantry => (scene.pic2, scene.arr2),
            ArmyUnitCategory::EliteInfantry => (scene.pic3, scene.arr3),
            ArmyUnitCategory::LightCavalry => (scene.pic4, scene.arr4),
            ArmyUnitCategory::HeavyCavalry => (scene.pic5, scene.arr5),
            ArmyUnitCategory::FieldArtillery => (scene.pic6, scene.arr6),
            ArmyUnitCategory::SiegeArtillery => (scene.pic7, scene.arr7),
            ArmyUnitCategory::Engineers => (scene.pic8, scene.arr8),
            ArmyUnitCategory::Generals => (scene.pic9, scene.arr9),
        };
        let (row, [upper, lower]) = parts.bind(placard, arrow);
        for (button, change) in [
            (upper, ArmyAvailabilityChange::Increase),
            (lower, ArmyAvailabilityChange::Decrease),
        ] {
            bind_screen_action(
                commands,
                button,
                move |_: On<ScreenAction>,
                      provinces: Res<ProvinceEntities>,
                      selection: Single<&MapSelection>,
                      mut commands: Commands| {
                    if let Some(province) = selection.army() {
                        commands.trigger(AdjustAvailability {
                            province: provinces[province],
                            category,
                            change,
                        });
                    }
                },
            );
        }
        row
    });
    let garrison = scene.garr;
    for (control, mode) in [
        (scene.dfnd, ArmyIdleOrderMode::Sleep),
        (scene.latr, ArmyIdleOrderMode::Latr),
        (scene.done, ArmyIdleOrderMode::Done),
    ] {
        bind_screen_action(
            commands,
            control,
            move |_: On<ScreenAction>, mut commands: Commands| {
                order_from_map(
                    &mut commands,
                    move |from, world| imperialism_simulation::finish_army(from, mode, world).ok(),
                    show_next_cycle,
                );
            },
        );
    }
    bind_screen_action(
        commands,
        garrison,
        |press: On<ScreenAction>, mut commands: Commands, selection: Single<&MapSelection>| {
            let Some(province) = selection.army() else {
                return;
            };
            if press.ctrl {
                spawn_army_roster(&mut commands);
            } else {
                spawn_garrison(&mut commands, province);
            }
        },
    );
    ArmyToolbarView {
        page: scene.node,
        rows,
        garrison,
    }
}

impl ArmyToolbarView {
    pub(super) fn render(
        &self,
        widgets: &mut ToolbarWidgets,
        province: Entity,
        turn: &TurnState,
        technology: &TechnologyState,
        units: &StandingOrders,
    ) {
        let counts = army_toolbar_counts(province, technology, units);
        let capabilities = &technology.selected_capability_slots[turn.active_major_nation()];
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
