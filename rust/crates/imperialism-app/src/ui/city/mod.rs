use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_native_game_screen_nav};
use super::generated;
use super::hover_help::HoverHelpText;
use super::retail::resources::{
    CityFacilityRetailResources, CivilianUnitKindRetailResources, MilitaryUnitKindRetailResources,
    ResourceKindRetailResources, ShipTypeRetailResources,
};
use super::retail::{RetailTree, RetailUiAssets};
use super::widgets::placard_text_layout;
use super::window::{
    CaptionedWindow, CaptionedWindowParts, bind_captioned_close, bind_modal_keys,
    dismiss_on_activate, set_window_position, spawn_modal_window, window_position,
};
use super::{CityWindows, GameSession, set_child_visible};
use crate::{AppState, RetailAssetsResource};
use bevy::ecs::system::SystemParam;
use bevy::log::warn;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::{Activate, ValueChange};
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
            (enter_city_screen, bind_city_screen, restore_city_dialogs).chain(),
        )
        .add_systems(OnExit(AppState::City), leave_city_screen)
        .add_systems(
            Update,
            (bind_building_change_dialogs, bind_city_dialogs)
                .chain()
                .run_if(in_state(AppState::City)),
        )
        .add_systems(
            Update,
            (
                render_city_summary,
                render_city_summary_help,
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
                    render_order_bars,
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
    use crate::ui::widgets::{AmountBarParts, Step};
    use bevy::ecs::system::RunSystemOnce;
    let mut app = test_support::retail_app(AppState::City)?;
    crate::ui::insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
    app.add_plugins(CityPlugin);
    app.update();
    let mill = open_city_dialog(
        &mut app.world_mut().commands(),
        CityFacilitySlot::LumberMill,
    );
    for slot in [
        CityFacilitySlot::TextileMill,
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
        open_city_dialog(&mut app.world_mut().commands(), slot);
    }
    app.world_mut().flush();
    app.update();

    // Marker controls are blank in the recovered scene until DoStartup binds them.
    let world = app.world_mut();
    let mut controls = world.query::<(&crate::ui::retail::RetailTag, &Text)>();
    for tag in [
        fourcc!("cott"),
        fourcc!("wool"),
        fourcc!("pap1"),
        fourcc!("mon2"),
        fourcc!("traV"),
    ] {
        assert!(
            controls
                .iter(world)
                .any(|(id, text)| id.0 == tag && text.0 == "X"),
            "{tag:?}"
        );
    }
    let mut help = world.query::<(&crate::ui::retail::RetailTag, &HoverHelpText)>();
    for (tag, index) in [
        (fourcc!("equa"), 0),
        (fourcc!("expa"), 0x12),
        (fourcc!("equ5"), 0x1f),
    ] {
        let expected = world
            .resource::<RetailAssetsResource>()
            .get_string(CITY_TEXT_STRING_GROUP, index);
        assert!(
            help.iter(world)
                .any(|(id, text)| id.0 == tag && text.0 == expected),
            "{tag:?}"
        );
    }

    let [bar, quantity, increase] = app
        .world_mut()
        .run_system_once(move |tree: RetailTree| {
            let row = tree.view(tree.find(mill, fourcc!("lumb")));
            [fourcc!("bar "), fourcc!("move"), fourcc!("rght")].map(|tag| row.find(tag))
        })
        .unwrap();
    let parts = *app.world().get::<AmountBarParts>(bar).unwrap();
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
    let session = app.world().resource::<GameSession>();
    let nation = session.active_major_nation();
    let order = CityOrderId::Item(ManufacturedItem::Lumber);
    let initial = session.game.city_order_quantity(nation, order);
    app.world_mut().trigger(Step { entity: increase });
    app.update();
    let game = &app.world().resource::<GameSession>().game;
    let value = game.city_order_quantity(nation, order);
    assert_eq!(value, initial + 1);
    let capacity =
        game.nations().major(nation).city.production_orders[CityFacilitySlot::LumberMill];
    let span = |value| px((150 * i32::from(value) / i32::from(capacity)).clamp(0, 150));
    assert_eq!(
        app.world().get::<Text>(quantity).unwrap().0,
        value.to_string()
    );
    assert_eq!(
        app.world().get::<Node>(parts.fill).unwrap().width,
        span(value)
    );
    assert_eq!(
        app.world().get::<Node>(parts.limit).unwrap().left,
        span(game.city_order_limit(nation, order).maximum)
    );
    assert_eq!(before, labels(app.world_mut()));
    assert_eq!(images_before, app.world().resource::<Assets<Image>>().len());
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with the English installation"]
fn generated_city_dialogs_bind_and_leave_text_unchanged_on_idle_frames() -> anyhow::Result<()> {
    use crate::ui::widgets::{AmountBarParts, Step};
    use crate::ui::{insert_game_session_world, test_support};
    use bevy::ecs::system::RunSystemOnce;
    use std::collections::{BTreeMap, BTreeSet};

    let mut app = test_support::retail_app(AppState::City)?;
    insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
    let nation = app.world().resource::<GameSession>().active_major_nation();
    for (_, position) in &mut app.world_mut().resource_mut::<CityWindows>().0[nation] {
        *position = Some(CityWindowPosition { left: 0, top: 0 });
    }
    app.add_plugins(CityPlugin);
    app.update();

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
    let university = dialogs[CityFacilitySlot::University].unwrap();
    let mill = dialogs[CityFacilitySlot::LumberMill].unwrap();
    let (levels, bar, quantity, increase) = app
        .world_mut()
        .run_system_once(move |tree: RetailTree| {
            let levels = [fourcc!("fix2"), fourcc!("fix3"), fourcc!("fix4")]
                .map(|tag| tree.find(university, tag));
            let row = tree.view(tree.find(mill, fourcc!("lumb")));
            (
                levels,
                row.find(fourcc!("bar ")),
                row.find(fourcc!("move")),
                row.find(fourcc!("rght")),
            )
        })
        .unwrap();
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
    let amount = |app: &App| {
        app.world()
            .resource::<GameSession>()
            .game
            .city_order_quantity(nation, order)
    };
    let initial = amount(&app);
    app.world_mut().entity_mut(mill).insert(Visibility::Hidden);
    app.update();
    assert!(
        !app.world()
            .get::<InheritedVisibility>(increase)
            .unwrap()
            .get()
    );
    app.world_mut().trigger(Step { entity: increase });
    assert_eq!(amount(&app), initial);
    app.world_mut()
        .entity_mut(mill)
        .insert(Visibility::Inherited);
    app.update();
    app.world_mut().trigger(Step { entity: increase });
    app.update();
    let value = amount(&app);
    assert_eq!(value, initial + 1);
    assert_eq!(
        app.world().get::<Text>(quantity).unwrap().0,
        value.to_string()
    );

    let game = &app.world().resource::<GameSession>().game;
    let capacity =
        game.nations().major(nation).city.production_orders[CityFacilitySlot::LumberMill];
    let span = |value| px((150 * i32::from(value) / i32::from(capacity)).clamp(0, 150));
    assert_eq!(
        app.world().get::<Node>(parts.fill).unwrap().width,
        span(value)
    );
    assert_eq!(
        app.world().get::<Node>(parts.limit).unwrap().left,
        span(game.city_order_limit(nation, order).maximum)
    );
    assert!(text_ticks(app.world()).keys().eq(ticks.keys()));
    assert_eq!(images(app.world()), artwork);
    Ok(())
}
