use super::*;

#[derive(Component)]
pub(in crate::ui::city) struct WarehouseUi {
    stocks: Vec<(Entity, ResourceKind)>,
    labor: Entity,
    power: Entity,
}

#[derive(Component)]
pub(in crate::ui::city) struct FoodUi {
    labor: Entity,
    grain: Entity,
    fruit: Entity,
    fish_and_livestock: Entity,
}

#[derive(Component)]
pub(in crate::ui::city) struct TransportUi {
    labor: Entity,
    lumber: Entity,
    steel: Entity,
}

#[derive(Component)]
pub(in crate::ui::city) struct PopulationUi {
    food: Entity,
    clothing: Entity,
    furniture: Entity,
    capacity: Entity,
    provinces: Entity,
}

pub(in crate::ui::city) fn bind_warehouse(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    root: Entity,
    tree: &RetailTree,
    state: &GameState,
) {
    let advanced_production_unlocked = state.technology().advanced_production_unlocked();

    let stocks: Vec<_> = (0..=ResourceKind::Livestock.retail())
        .filter_map(ResourceKind::from_index)
        .filter(|resource| *resource != ResourceKind::Fish)
        .map(|resource| (tree.find(root, resource_control_tag(resource)), resource))
        .collect();
    let labor = tree.find(root, fourcc!("labo"));
    let power = tree.find(root, fourcc!("powe"));
    let advanced = stocks.iter().filter_map(|&(entity, resource)| {
        matches!(resource, ResourceKind::Oil | ResourceKind::Fuel).then_some(entity)
    });
    for control in advanced.chain([power]) {
        set_child_visible(commands, control, advanced_production_unlocked);
        if advanced_production_unlocked {
            commands.entity(control).remove::<InteractionDisabled>();
        } else {
            commands.entity(control).insert(InteractionDisabled);
        }
    }
    if advanced_production_unlocked {
        let dialog = tree.find(root, fourcc!("DLOG"));
        commands
            .entity(dialog)
            .insert(ImageNode::new(assets.picture(PictureId::new(9215))));
        commands
            .entity(dialog)
            .entry::<Node>()
            .and_modify(|mut node| node.overflow = Overflow::clip());
        for entity in [root, dialog] {
            commands
                .entity(entity)
                .entry::<Node>()
                .and_modify(|mut node| {
                    node.width = px(176);
                    node.height = px(335);
                });
        }
        let shifted = stocks.iter().filter_map(|&(entity, resource)| {
            matches!(
                resource,
                ResourceKind::Horses
                    | ResourceKind::Food
                    | ResourceKind::Grain
                    | ResourceKind::Fruit
                    | ResourceKind::Livestock
            )
            .then_some(entity)
        });
        for entity in shifted.chain([labor]) {
            commands
                .entity(entity)
                .entry::<Node>()
                .and_modify(|mut node| {
                    let Val::Px(top) = node.top else {
                        panic!("generated Warehouse control has fixed retail coordinates");
                    };
                    node.top = px(top + 176.0);
                });
        }
    }
    commands.entity(root).insert(WarehouseUi {
        stocks,
        labor,
        power,
    });
}

pub(in crate::ui::city) fn bind_food(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailUiAssets,
    session: &GameSession,
) {
    bind_order_bar(
        commands,
        root,
        tree,
        session,
        CityOrderId::FoodProcessing,
        fourcc!("food"),
    );
    let view = FoodUi {
        labor: bind_input_marker(commands, assets, tree.find(root, fourcc!("labV"))),
        grain: bind_input_marker(commands, assets, tree.find(root, fourcc!("grai"))),
        fruit: bind_input_marker(commands, assets, tree.find(root, fourcc!("prod"))),
        fish_and_livestock: bind_input_marker(commands, assets, tree.find(root, fourcc!("fish"))),
    };
    commands.entity(root).insert(view);
}

pub(in crate::ui::city) fn bind_power(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailUiAssets,
    session: &GameSession,
) {
    bind_order_bar(
        commands,
        root,
        tree,
        session,
        CityOrderId::PowerPlant,
        fourcc!("powe"),
    );
    let fuel = bind_input_marker(commands, assets, tree.find(root, fourcc!("fuel")));
    commands.entity(fuel).insert(Visibility::Hidden);
}

pub(in crate::ui::city) fn bind_transport(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailUiAssets,
    session: &GameSession,
) {
    bind_order_bar(
        commands,
        root,
        tree,
        session,
        CityOrderId::TransportCapacity,
        fourcc!("rail"),
    );
    let view = TransportUi {
        labor: bind_input_marker(commands, assets, tree.find(root, fourcc!("labV"))),
        lumber: bind_input_marker(commands, assets, tree.find(root, fourcc!("lumb"))),
        steel: bind_input_marker(commands, assets, tree.find(root, fourcc!("stee"))),
    };
    commands.entity(root).insert(view);
}

pub(in crate::ui::city) fn bind_population(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &RetailUiAssets,
    session: &GameSession,
) {
    bind_order_bar(
        commands,
        root,
        tree,
        session,
        CityOrderId::PopulationGrowth,
        fourcc!("popu"),
    );
    let view = PopulationUi {
        food: bind_input_marker(commands, assets, tree.find(root, fourcc!("food"))),
        clothing: bind_input_marker(commands, assets, tree.find(root, fourcc!("clot"))),
        furniture: bind_input_marker(commands, assets, tree.find(root, fourcc!("furn"))),
        capacity: tree.find(root, fourcc!("capT")),
        provinces: tree.find(root, fourcc!("prov")),
    };
    commands.entity(root).insert(view);
}

pub(in crate::ui::city) fn render_warehouse(
    view: Single<Ref<WarehouseUi>>,
    session: Res<GameSession>,
    mut ui: CityUi,
) {
    let view = view.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let city = &session
        .game
        .nations()
        .major(session.active_major_nation())
        .city;
    for &(entity, resource) in &view.stocks {
        let value = if resource == ResourceKind::Livestock {
            city.stockpile[ResourceKind::Fish] + city.stockpile[ResourceKind::Livestock]
        } else {
            city.stockpile[resource]
        };
        ui.text(entity, value.to_string());
    }
    ui.text(view.labor, city.population.strength().to_string());
    ui.text(view.power, city.power_available.to_string());
}

pub(in crate::ui::city) fn render_food(
    view: Single<Ref<FoodUi>>,
    session: Res<GameSession>,
    mut ui: CityUi,
) {
    let view = view.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let city = &session.game.nations().major(nation).city;
    ui.visible(view.labor, city.population.strength() >= 2);
    ui.visible(view.grain, city.stockpile[ResourceKind::Grain] >= 2);
    ui.visible(view.fruit, city.stockpile[ResourceKind::Fruit] >= 1);
    ui.visible(
        view.fish_and_livestock,
        city.stockpile[ResourceKind::Fish] + city.stockpile[ResourceKind::Livestock] >= 1,
    );
}

pub(in crate::ui::city) fn render_transport(
    view: Single<Ref<TransportUi>>,
    session: Res<GameSession>,
    mut ui: CityUi,
) {
    let view = view.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let city = &session.game.nations().major(nation).city;
    ui.visible(view.labor, city.population.strength() >= 2);
    ui.visible(view.lumber, city.stockpile[ResourceKind::Lumber] < 1);
    ui.visible(view.steel, city.stockpile[ResourceKind::Steel] < 1);
}

pub(in crate::ui::city) fn render_population(
    view: Single<Ref<PopulationUi>>,
    session: Res<GameSession>,
    assets: Res<RetailAssetsResource>,
    mut ui: CityUi,
) {
    let view = view.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let major = session.game.nations().major(nation);
    let city = &major.city;
    let capacity_template = city_text(&assets, 0x10);
    let province_template = city_text(&assets, 0x1d);
    ui.visible(view.food, city.stockpile[ResourceKind::Food] >= 1);
    ui.visible(view.clothing, city.stockpile[ResourceKind::Clothing] >= 1);
    ui.visible(view.furniture, city.stockpile[ResourceKind::Furniture] >= 1);
    let owned_regions = major.common.owned_region_count();
    let building = city.building_type(
        CityFacilitySlot::RegionalPopulation,
        &major.economy,
        owned_regions,
    );
    ui.text(
        view.capacity,
        format_retail_number(&assets, &capacity_template, building),
    );
    ui.text(
        view.provinces,
        format_retail_number(&assets, &province_template, owned_regions as i16),
    );
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn food_slider_keeps_its_opening_scale_when_power_changes() -> anyhow::Result<()> {
    use crate::ui::test_support;
    use crate::ui::widgets::AmountBarParts;
    use bevy::ecs::system::RunSystemOnce;
    let mut parts = test_support::beginning_of_game_parts();
    let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
    let mut major = parts.nations.major(nation).clone();
    major.city.orders.food_processing.quantity = 2;
    major.city.stockpile[ResourceKind::Fuel] = 1;
    parts.nations = Nations::new([(nation, major)], indexmap::IndexMap::new());
    let mut app = test_support::retail_app(AppState::City)?;
    crate::ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
    app.add_plugins(CityPlugin);
    app.update();
    let root = open_city_dialog(
        &mut app.world_mut().commands(),
        CityFacilitySlot::FoodProcessing,
    );
    app.world_mut().flush();
    app.update();
    let world = app.world_mut();
    let control = world
        .run_system_once(move |tree: RetailTree| {
            tree.view(tree.find(root, fourcc!("food")))
                .find(fourcc!("bar "))
        })
        .unwrap();
    let bar = *world.get::<AmountBarParts>(control).unwrap();
    let width = world.get::<Node>(bar.fill).unwrap().width;
    assert!(matches!(width, Val::Px(value) if value > 0.0));
    let game = &mut world.resource_mut::<GameSession>().game;
    assert_eq!(
        game.adjust_city_order(nation, CityOrderId::PowerPlant, 6),
        CityOrderUpdate::Applied
    );
    app.update();
    assert_eq!(app.world().get::<Node>(bar.fill).unwrap().width, width);
    Ok(())
}
