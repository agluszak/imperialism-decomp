use super::*;
use crate::ui::generated;

fn warehouse_stocks(scene: &generated::Citydlog9213) -> [(Entity, ResourceKind); 20] {
    [
        (scene.cott, ResourceKind::Cotton),
        (scene.wool, ResourceKind::Wool),
        (scene.timb, ResourceKind::Timber),
        (scene.coal, ResourceKind::Coal),
        (scene.iron, ResourceKind::Iron),
        (scene.hors, ResourceKind::Horses),
        (scene.oil, ResourceKind::Oil),
        (scene.food, ResourceKind::Food),
        (scene.fabr, ResourceKind::Fabric),
        (scene.lumb, ResourceKind::Lumber),
        (scene.pape, ResourceKind::Paper),
        (scene.stee, ResourceKind::Steel),
        (scene.fuel, ResourceKind::Fuel),
        (scene.clot, ResourceKind::Clothing),
        (scene.furn, ResourceKind::Furniture),
        (scene.hard, ResourceKind::Hardware),
        (scene.arma, ResourceKind::Arms),
        (scene.grai, ResourceKind::Grain),
        (scene.prod, ResourceKind::Fruit),
        (scene.live, ResourceKind::Livestock),
    ]
}

pub(in crate::ui::city) fn bind_warehouse(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9213>,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let scene = scenes.of(root);
    let advanced_production_unlocked = session.game().technology().advanced_production_unlocked();
    for control in [scene.oil, scene.fuel, scene.powe] {
        set_child_visible(&mut commands, control, advanced_production_unlocked);
        if advanced_production_unlocked {
            commands.entity(control).remove::<InteractionDisabled>();
        } else {
            commands.entity(control).insert(InteractionDisabled);
        }
    }
    if advanced_production_unlocked {
        let dialog = scene.dlog;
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
        for entity in [
            scene.hors, scene.food, scene.grai, scene.prod, scene.live, scene.labo,
        ] {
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
}

pub(in crate::ui::city) fn bind_food(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9212>,
    assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let scene = scenes.of(root);
    let slot = CityFacilitySlot::FoodProcessing;
    bind_dialog_name(&mut commands, &assets, scene.name, slot);
    bind_equation(&mut commands, &assets, scene.equa, slot);
    bind_connective(&mut commands, &assets, scene.or);
    bind_order_bar(
        &mut commands,
        scene.food,
        &session,
        CityOrderId::FoodProcessing,
    );
    for control in [scene.labv, scene.grai, scene.prod, scene.fish] {
        bind_input_marker(&mut commands, &assets, control);
    }
}

pub(in crate::ui::city) fn bind_power(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9211>,
    assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let scene = scenes.of(root);
    let slot = CityFacilitySlot::PowerPlant;
    bind_dialog_name(&mut commands, &assets, scene.name, slot);
    bind_equation(&mut commands, &assets, scene.equa, slot);
    bind_order_bar(&mut commands, scene.powe, &session, CityOrderId::PowerPlant);
    bind_input_marker(&mut commands, &assets, scene.fuel);
    commands.entity(scene.fuel).insert(Visibility::Hidden);
}

pub(in crate::ui::city) fn bind_transport(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9214>,
    assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let scene = scenes.of(root);
    let slot = CityFacilitySlot::Transport;
    bind_dialog_name(&mut commands, &assets, scene.name, slot);
    bind_equation(&mut commands, &assets, scene.equa, slot);
    bind_order_bar(
        &mut commands,
        scene.rail,
        &session,
        CityOrderId::TransportCapacity,
    );
    for control in [scene.labv, scene.lumb, scene.stee] {
        bind_input_marker(&mut commands, &assets, control);
    }
}

pub(in crate::ui::city) fn bind_population(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9215>,
    assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let scene = scenes.of(root);
    let slot = CityFacilitySlot::RegionalPopulation;
    bind_dialog_name(&mut commands, &assets, scene.name, slot);
    bind_equation(&mut commands, &assets, scene.equa, slot);
    bind_order_bar(
        &mut commands,
        scene.popu,
        &session,
        CityOrderId::PopulationGrowth,
    );
    for control in [scene.food, scene.clot, scene.furn] {
        bind_input_marker(&mut commands, &assets, control);
    }
}

pub(in crate::ui::city) fn render_warehouse(
    scene: Single<Ref<generated::Citydlog9213>>,
    session: Res<GameSession>,
    mut ui: CityUi,
) {
    if !scene.is_added() && !session.is_changed() {
        return;
    }
    let city = &session
        .game()
        .nations()
        .major(session.active_major_nation())
        .city;
    for (entity, resource) in warehouse_stocks(&scene) {
        let value = if resource == ResourceKind::Livestock {
            city.stockpile[ResourceKind::Fish] + city.stockpile[ResourceKind::Livestock]
        } else {
            city.stockpile[resource]
        };
        ui.text(entity, value.to_string());
    }
    ui.text(scene.labo, city.population.strength().to_string());
    ui.text(scene.powe, city.power_available.to_string());
}

pub(in crate::ui::city) fn render_food(
    scene: Single<Ref<generated::Citydlog9212>>,
    session: Res<GameSession>,
    mut ui: CityUi,
) {
    if !scene.is_added() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let city = &session.game().nations().major(nation).city;
    ui.visible(scene.labv, city.population.strength() >= 2);
    ui.visible(scene.grai, city.stockpile[ResourceKind::Grain] >= 2);
    ui.visible(scene.prod, city.stockpile[ResourceKind::Fruit] >= 1);
    ui.visible(
        scene.fish,
        city.stockpile[ResourceKind::Fish] + city.stockpile[ResourceKind::Livestock] >= 1,
    );
}

pub(in crate::ui::city) fn render_transport(
    scene: Single<Ref<generated::Citydlog9214>>,
    session: Res<GameSession>,
    mut ui: CityUi,
) {
    if !scene.is_added() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let city = &session.game().nations().major(nation).city;
    ui.visible(scene.labv, city.population.strength() >= 2);
    ui.visible(scene.lumb, city.stockpile[ResourceKind::Lumber] < 1);
    ui.visible(scene.stee, city.stockpile[ResourceKind::Steel] < 1);
}

pub(in crate::ui::city) fn render_population(
    scene: Single<Ref<generated::Citydlog9215>>,
    session: Res<GameSession>,
    assets: Res<RetailAssetsResource>,
    mut ui: CityUi,
) {
    if !scene.is_added() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let major = session.game().nations().major(nation);
    let city = &major.city;
    let capacity_template = city_text(&assets, 0x10);
    let province_template = city_text(&assets, 0x1d);
    ui.visible(scene.food, city.stockpile[ResourceKind::Food] >= 1);
    ui.visible(scene.clot, city.stockpile[ResourceKind::Clothing] >= 1);
    ui.visible(scene.furn, city.stockpile[ResourceKind::Furniture] >= 1);
    let owned_regions = major.common.owned_region_count();
    let building = city.building_type(
        CityFacilitySlot::RegionalPopulation,
        &major.economy,
        owned_regions,
    );
    ui.text(
        scene.capt,
        format_retail_number(&assets, &capacity_template, building),
    );
    ui.text(
        scene.prov,
        format_retail_number(&assets, &province_template, owned_regions as i16),
    );
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn food_slider_keeps_its_opening_scale_when_power_changes() -> anyhow::Result<()> {
    use crate::ui::test_support;
    use crate::ui::widgets::AmountBarParts;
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
    open_city_dialog(
        &mut app.world_mut().commands(),
        CityFacilitySlot::FoodProcessing,
    );
    app.world_mut().flush();
    app.update();
    let world = app.world_mut();
    let control = test_support::scene::<generated::Citydlog9212>(world)
        .food
        .bar;
    let bar = *world.get::<AmountBarParts>(control).unwrap();
    let width = world.get::<Node>(bar.fill).unwrap().width;
    assert!(matches!(width, Val::Px(value) if value > 0.0));
    assert_eq!(
        world
            .resource_mut::<GameSession>()
            .edit(|game| game.adjust_city_order(nation, CityOrderId::PowerPlant, 6)),
        CityOrderUpdate::Applied
    );
    app.update();
    assert_eq!(app.world().get::<Node>(bar.fill).unwrap().width, width);
    Ok(())
}
