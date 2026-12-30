use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_native_game_screen_nav};
use super::generated;
use super::retail::{RetailTree, RetailUiAssets, placard_text_layout};
use super::retail_amount_bar::{amount_bar_counter_offset, production_amount_bar_geometry};
use super::retail_resources::{
    CityFacilityRetailResources, CivilianUnitKindRetailResources, MilitaryUnitKindRetailResources,
    ResourceKindRetailResources, ShipTypeRetailResources,
};
use super::window::{
    CaptionedWindow, CaptionedWindowParts, bind_captioned_close, bind_modal_keys,
    dismiss_on_activate, set_window_position, spawn_modal_window, window_position,
};
use super::{CityWindows, GameSession};
use crate::{AppState, RetailAssetsResource};
use bevy::ecs::system::SystemParam;
use bevy::log::warn;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::{Activate, ValueChange};
use enum_map::Enum;
use imperialism_core::*;
use imperialism_formats::*;
use std::time::Duration;

mod building_layout_generated;
mod building_visuals;
mod control_tags;
mod dialogs;
mod lifecycle;
use building_visuals::*;
use control_tags::resource_control_tag;
use dialogs::*;
use lifecycle::*;

const CITY_TEXT_STRING_GROUP: u16 = 0x2738;

#[derive(Clone, Copy)]
struct AmountBarView {
    root: Entity,
    fill: Entity,
    limit: Option<Entity>,
    quantity: Option<Entity>,
}

fn city_text(assets: &RetailUiAssets, zero_based_index: u16) -> String {
    assets.get_string(CITY_TEXT_STRING_GROUP, zero_based_index)
}

fn format_retail_number(assets: &RetailUiAssets, template: &str, value: i16) -> String {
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
    nodes: Query<'w, 's, &'static mut Node>,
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
                Visibility::Visible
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

    /// Production amount bar: fill span, optional limit marker, optional quantity caption.
    fn amount_bar(&mut self, view: AmountBarView, value: i16, range: i16, maximum: i16) {
        let geometry = production_amount_bar_geometry(range);
        self.nodes
            .get_mut(view.fill)
            .expect("amount bar fill")
            .map_unchanged(|node| &mut node.width)
            .set_if_neq(Val::Px(f32::from(geometry.span(value))));
        if let Some(limit) = view.limit {
            self.nodes
                .get_mut(limit)
                .expect("amount bar limit")
                .map_unchanged(|node| &mut node.left)
                .set_if_neq(Val::Px(f32::from(geometry.span(maximum))));
        }
        let Some(quantity) = view.quantity else {
            return;
        };
        self.text(quantity, value.to_string());
        let offset = amount_bar_counter_offset(geometry, value);
        let (bar_left, bar_top) = {
            let node = self.nodes.get(view.root).expect("bound amount bar node");
            let (Val::Px(left), Val::Px(top)) = (node.left, node.top) else {
                return;
            };
            (left, top)
        };
        let mut counter = self.nodes.get_mut(quantity).expect("bound quantity node");
        let (left, top) = (px(bar_left + offset.x), px(bar_top + offset.y));
        if (counter.left, counter.top) != (left, top) {
            counter.left = left;
            counter.top = top;
        }
    }
}

#[derive(Clone, Copy)]
struct SelectionRow(Entity, Entity);

fn sync_recruitment_row(ui: &mut CityUi, row: SelectionRow, selected: bool, quantity_text: String) {
    ui.checked(row.0, selected);
    ui.text(row.1, quantity_text);
}

fn bind_row_selection<V: Component<Mutability = bevy::ecs::component::Mutable>>(
    commands: &mut Commands,
    tree: &RetailTree,
    root: Entity,
    row: Entity,
    button: Entity,
    select: impl Fn(Mut<V>) + Copy + Send + Sync + 'static,
) {
    for tag in [fourcc!("minu"), fourcc!("plus")] {
        commands.entity(tree.find(row, tag)).observe(
            move |_: On<Activate>, mut views: Query<&mut V>| {
                if let Ok(view) = views.get_mut(root) {
                    select(view);
                }
            },
        );
    }
    commands.entity(button).observe(
        move |change: On<ValueChange<bool>>, mut views: Query<&mut V>| {
            if change.value
                && let Ok(view) = views.get_mut(root)
            {
                select(view);
            }
        },
    );
}

pub(crate) struct CityPlugin;

impl Plugin for CityPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::City),
            (enter_city_screen, bind_city_screen).chain(),
        )
        .add_systems(OnExit(AppState::City), leave_city_screen)
        .add_systems(
            Update,
            (
                restore_city_dialogs,
                bind_building_change_dialogs,
                bind_city_dialogs,
            )
                .chain()
                .run_if(in_state(AppState::City)),
        )
        .add_systems(
            Update,
            (
                render_city_summary,
                render_city_hover,
                render_city_buildings,
                (
                    render_industry,
                    render_training,
                    render_armory,
                    render_university,
                    render_shipyard,
                    render_warehouse,
                    render_food,
                    render_power,
                    render_transport,
                    render_population,
                )
                    .after(bind_city_dialogs),
                animate_city_building_actions,
            )
                .run_if(in_state(AppState::City)),
        );
    }
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn city_orders_keep_dialog_labels_and_artwork_alive() -> anyhow::Result<()> {
    use crate::ui::test_support;
    let mut app = test_support::retail_app(AppState::City)?;
    crate::ui::insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
    app.add_plugins(CityPlugin);
    app.update();
    for slot in [
        CityFacilitySlot::TextileMill,
        CityFacilitySlot::LumberMill,
        CityFacilitySlot::Shipyard,
        CityFacilitySlot::University,
        CityFacilitySlot::TradeSchool,
        CityFacilitySlot::Armory,
        CityFacilitySlot::PowerPlant,
        CityFacilitySlot::Warehouse,
        CityFacilitySlot::FoodProcessing,
        CityFacilitySlot::Transport,
        CityFacilitySlot::RegionalPopulation,
    ] {
        open_city_dialog(&mut app.world_mut().commands(), slot, None);
    }
    app.world_mut().flush();
    app.update();

    let labels = |world: &mut World| {
        let mut labels: Vec<_> = world
            .query_filtered::<Entity, With<Text>>()
            .iter(world)
            .collect();
        labels.sort_unstable();
        labels
    };
    let before = labels(app.world_mut());
    let images_before = app.world().resource::<Assets<Image>>().len();
    let mut session = app.world_mut().resource_mut::<GameSession>();
    let nation = session.active_major_nation();
    assert_eq!(
        session
            .game
            .adjust_city_order(nation, CityOrderId::Item(ManufacturedItem::Lumber), 1),
        CityOrderUpdate::Applied
    );
    app.update();
    assert_eq!(before, labels(app.world_mut()));
    assert_eq!(images_before, app.world().resource::<Assets<Image>>().len());
    Ok(())
}
