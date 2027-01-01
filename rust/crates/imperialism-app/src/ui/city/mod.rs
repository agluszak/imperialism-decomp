use super::game_shell::{bind_game_status_display, bind_management_nav};
use super::hover_help::HoverHelpText;
use super::retail::resources::{
    CityFacilityRetailResources, CivilianUnitKindRetailResources, MilitaryUnitKindRetailResources,
    ResourceKindRetailResources, ShipTypeRetailResources,
};
use super::retail::{RetailUiAssets, SceneParts};
use super::widgets::placard_text_layout;
use super::window::{
    CaptionedWindow, CaptionedWindowParts, bind_captioned_close, bind_modal_keys, open_dialog,
    set_window_position, window_position,
};
use super::{CityWindows, format_currency, generated, set_child_visible};
use crate::{AppState, RetailAssetsResource};
use bevy::ecs::system::SystemParam;
use bevy::log::warn;
use bevy::picking::events::PointerClick;
use bevy::picking::hover::DirectlyHovered;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled, RelativeCursorPosition};
#[cfg(test)]
use bevy::ui_widgets::{Activate, ValueChange};
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;
use std::time::Duration;

mod building_layout_generated;
mod building_visuals;
mod dialogs;
mod lifecycle;
use building_visuals::*;
use dialogs::*;
use lifecycle::*;

const CITY_TEXT_STRING_GROUP: u16 = 0x2738;

fn city_text(assets: &RetailAssetsResource, zero_based_index: u16) -> String {
    assets.get_string(CITY_TEXT_STRING_GROUP, zero_based_index)
}

fn format_retail_number(assets: &RetailAssetsResource, template: &str, value: i16) -> String {
    assets.fill_brackets(template, &[&value.to_string()])
}

#[derive(SystemParam)]
struct CityUi<'w, 's> {
    commands: Commands<'w, 's>,
    texts: Query<'w, 's, &'static mut Text>,
    colors: Query<'w, 's, &'static mut TextColor>,
    visibility: Query<'w, 's, &'static mut Visibility>,
    images: Query<'w, 's, &'static mut ImageNode>,
    checked: Query<'w, 's, Has<Checked>>,
}

impl CityUi<'_, '_> {
    fn text(&mut self, entity: Entity, value: impl Into<String>) {
        self.texts
            .get_mut(entity)
            .expect("text")
            .set_if_neq(Text::new(value));
    }

    fn visible(&mut self, entity: Entity, visible: bool) {
        self.visibility
            .get_mut(entity)
            .expect("vis")
            .set_if_neq(if visible {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            });
    }

    fn color(&mut self, entity: Entity, color: Color) {
        self.colors
            .get_mut(entity)
            .expect("color")
            .set_if_neq(TextColor(color));
    }

    fn image(&mut self, entity: Entity, image: Handle<Image>) {
        self.images
            .get_mut(entity)
            .expect("image")
            .map_unchanged(|node| &mut node.image)
            .set_if_neq(image);
    }

    fn checked(&mut self, entity: Entity, checked: bool) {
        let is_checked = self.checked.get(entity).unwrap_or(false);
        if checked && !is_checked {
            self.commands.entity(entity).insert(Checked);
        } else if !checked && is_checked {
            self.commands.entity(entity).remove::<Checked>();
        }
    }
}

pub(crate) struct CityPlugin;

impl Plugin for CityPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::City),
            (enter_city_screen, restore_city_dialogs).chain(),
        )
        .add_systems(OnExit(AppState::City), leave_city_screen)
        .add_systems(
            Update,
            (
                // A counter that appears or disappears changes its caption.
                (
                    render_city_summary.run_if(city_summary_changed()),
                    render_city_summary_help.run_if(
                        resource_exists_and_changed::<TurnState>.or_eager(
                            any_match_filter::<
                                Or<(
                                    Changed<Holdings>,
                                    Changed<NationCapacities>,
                                    Changed<TransportNeeds>,
                                    Changed<PendingActions>,
                                    Changed<CityOrders>,
                                    Changed<Production>,
                                    Changed<Stockpile>,
                                    Changed<Workforce>,
                                    Changed<CityPhase>,
                                    Changed<CityCondition>,
                                    Added<CitySummaryUi>,
                                )>,
                            >,
                        ),
                    ),
                )
                    .chain(),
                render_city_hover.run_if(
                    resource_exists_and_changed::<TurnState>
                        .or_eager(resource_exists_and_changed::<TechnologyState>)
                        .or_eager(
                            any_match_filter::<
                                Or<(
                                    Changed<Holdings>,
                                    Changed<PendingActions>,
                                    Changed<CityOrders>,
                                    Changed<Production>,
                                    (
                                        With<CityCanvas>,
                                        Or<(
                                            Changed<RelativeCursorPosition>,
                                            Changed<DirectlyHovered>,
                                        )>,
                                    ),
                                )>,
                            >,
                        ),
                ),
                (
                    render_city_buildings.run_if(
                        resource_exists_and_changed::<TurnState>
                            .or_eager(resource_exists_and_changed::<TechnologyState>)
                            .or_eager(
                                any_match_filter::<
                                    Or<(
                                        Changed<Holdings>,
                                        Changed<PendingActions>,
                                        Changed<CityOrders>,
                                        Changed<Production>,
                                        Added<CityCanvas>,
                                    )>,
                                >,
                            ),
                    ),
                    animate_city_building_actions,
                )
                    .chain(),
                render_industry.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<CityOrders>,
                            Changed<Production>,
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Added<IndustryControls>,
                        )>,
                    >,
                )),
                render_training.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Treasury>,
                            Changed<Credit>,
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Added<generated::Citydlog9209>,
                        )>,
                    >,
                )),
                render_armory.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Treasury>,
                            Changed<CityOrders>,
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Changed<ArmoryUi>,
                        )>,
                    >,
                )),
                render_university.run_if(
                    resource_exists_and_changed::<TurnState>
                        .or_eager(resource_exists_and_changed::<TechnologyState>)
                        .or_eager(
                            any_match_filter::<
                                Or<(
                                    Changed<Treasury>,
                                    Changed<CityOrders>,
                                    Changed<Stockpile>,
                                    Changed<Workforce>,
                                    Changed<UniversityUi>,
                                )>,
                            >,
                        ),
                ),
                render_shipyard.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(Changed<CityOrders>, Changed<Stockpile>, Changed<ShipyardUi>)>,
                    >,
                )),
                render_warehouse.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Production>,
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Added<generated::Citydlog9213>,
                        )>,
                    >,
                )),
                render_food.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Added<generated::Citydlog9212>,
                        )>,
                    >,
                )),
                render_order_bars.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Treasury>,
                            Changed<Credit>,
                            Changed<CityOrders>,
                            Changed<Production>,
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Added<OrderBar>,
                        )>,
                    >,
                )),
                render_transport.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Stockpile>,
                            Changed<Workforce>,
                            Added<generated::Citydlog9214>,
                        )>,
                    >,
                )),
                render_population.run_if(resource_exists_and_changed::<TurnState>.or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Holdings>,
                            Changed<PendingActions>,
                            Changed<Production>,
                            Changed<Stockpile>,
                            Added<generated::Citydlog9215>,
                        )>,
                    >,
                )),
            )
                .run_if(in_state(AppState::City)),
        );
    }
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with the English installation"]
fn generated_city_dialogs_bind_and_leave_text_unchanged_on_idle_frames() -> anyhow::Result<()> {
    use crate::ui::widgets::{AmountBarParts, step_arrow::Step};
    use crate::ui::{insert_game_session_world, test_support};
    use std::collections::{BTreeMap, BTreeSet};

    let mut app = test_support::retail_app(AppState::City)?;
    insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
    let nation = GameSnapshot::capture(app.world())
        .turn
        .active_major_nation();
    for (_, position) in &mut app.world_mut().resource_mut::<CityWindows>().0[nation] {
        *position = Some(CityWindowPosition { left: 0, top: 0 });
    }
    app.add_plugins(CityPlugin);
    app.update();

    // Marker controls are blank in the recovered scene until DoStartup binds them.
    let world = app.world_mut();
    let textile = test_support::scene::<generated::Citydlog9200>(world);
    let school = test_support::scene::<generated::Citydlog9209>(world);
    for marker in [
        textile.cott,
        textile.wool,
        school.pap1,
        school.mon2,
        school.trav,
    ] {
        assert_eq!(world.get::<Text>(marker).unwrap().0, "X");
    }
    let assets = world.resource::<RetailAssetsResource>();
    for (control, index) in [(textile.equa, 0), (textile.expa, 0x12), (school.equ5, 0x1f)] {
        assert_eq!(
            world.get::<HoverHelpText>(control).unwrap().0,
            city_text(assets, index)
        );
    }

    let mut dialogs = ProductionTable::<Option<Entity>>::default();
    for (entity, dialog) in app
        .world_mut()
        .query::<(Entity, &CityBuildingDialog)>()
        .iter(app.world())
    {
        assert!(
            dialogs[dialog.slot].replace(entity).is_none(),
            "duplicate {:?} dialog",
            dialog.slot
        );
    }
    assert!(dialogs.values().all(Option::is_some));
    let mill = dialogs[CityFacilitySlot::LumberMill].unwrap();
    let university = test_support::scene::<generated::Univ9210>(app.world_mut());
    let levels = [university.fix2, university.fix3, university.fix4];
    let row = test_support::scene::<generated::Citydlog9204>(app.world_mut()).lumb;
    let (bar, quantity, increase) = (row.bar, row.move_, row.rght);
    for (entity, caption) in levels.into_iter().zip(["Level 1", "Level 2", "Level 3"]) {
        assert_eq!(app.world().get::<Text>(entity).unwrap().0, caption);
    }

    let parts = *app.world().get::<AmountBarParts>(bar).unwrap();
    let mut labels = app.world_mut().query::<(Entity, Ref<Text>)>();
    let mut text_ticks = |world: &World| {
        labels
            .iter(world)
            .map(|(id, text)| (id, text.last_changed()))
            .collect::<BTreeMap<_, _>>()
    };
    let images = |world: &World| {
        world
            .resource::<Assets<Image>>()
            .ids()
            .collect::<BTreeSet<_>>()
    };
    let ticks = text_ticks(app.world());
    let artwork = images(app.world());
    app.update();
    assert_eq!(
        text_ticks(app.world()),
        ticks,
        "idle dialog text was rewritten"
    );

    let order = CityOrderId::Item(ManufacturedItem::Lumber);
    let amount = |app: &mut App| test_support::city_order_quantity(nation, order, app.world_mut());
    let initial = amount(&mut app);
    app.world_mut().entity_mut(mill).insert(Visibility::Hidden);
    app.update();
    assert!(
        !app.world()
            .get::<InheritedVisibility>(increase)
            .unwrap()
            .get()
    );
    app.world_mut().trigger(Step { entity: increase });
    assert_eq!(amount(&mut app), initial);
    app.world_mut()
        .entity_mut(mill)
        .insert(Visibility::Inherited);
    app.update();
    app.world_mut().trigger(Step { entity: increase });
    app.update();
    let value = amount(&mut app);
    assert_eq!(value, initial + 1);
    assert_eq!(
        app.world().get::<Text>(quantity).unwrap().0,
        value.to_string()
    );

    let game = GameSnapshot::capture(app.world());
    let capacity =
        game.nations.major(nation).city.production.production_orders[CityFacilitySlot::LumberMill];
    let span = |value| px((150 * i32::from(value) / i32::from(capacity)).clamp(0, 150));
    assert_eq!(
        app.world().get::<Node>(parts.fill).unwrap().width,
        span(value)
    );
    let limit = test_support::city_order_limit(nation, order, app.world_mut()).maximum;
    assert_eq!(
        app.world().get::<Node>(parts.limit).unwrap().left,
        span(limit)
    );
    assert!(text_ticks(app.world()).keys().eq(ticks.keys()));
    assert_eq!(images(app.world()), artwork);
    Ok(())
}
