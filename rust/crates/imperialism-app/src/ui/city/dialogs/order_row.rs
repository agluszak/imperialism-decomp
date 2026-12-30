use super::*;
use crate::ui::session::screen_control_accepts_input;
use crate::ui::widgets::amount_bar::{
    AmountBarGeometry, amount_bar_click_value, amount_bar_counter_offset,
    amount_bar_x_from_normalized, production_amount_bar_geometry, quantize_amount_bar_value,
};
use crate::ui::widgets::{AmountBarParts, Step, bind_step_pair};
use bevy::ui_widgets::Activate;

/// Interactive bar for a single order. The generated widget owns its fill
/// and limit, while quantity is the counter in the surrounding row.
#[derive(Component)]
pub(in crate::ui::city) struct OrderBar {
    order: CityOrderId,
    geometry: AmountBarGeometry,
    quantity: Entity,
}

impl OrderBar {
    fn step(&self) -> i16 {
        match self.order {
            CityOrderId::FoodProcessing => 2,
            CityOrderId::PowerPlant => 6,
            _ => 1,
        }
    }
}

pub(in crate::ui::city) fn bind_order_bar(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    session: &GameSession,
    order: CityOrderId,
    tag: FourCc,
) {
    // TRailAmtBar::DoPostCreate captures auxValueA when the dialog opens.
    // UpdateMax moves the limit marker without rescaling clicks or the fill.
    let nation = session.active_major_nation();
    let city = &session.game.nations().major(nation).city;
    let range = match order {
        CityOrderId::Item(item) => city.production_orders[item.facility()],
        CityOrderId::FoodProcessing | CityOrderId::TransportCapacity => {
            let labor = city.population.production_labor();
            ((labor.high * 2 + labor.medium) * 2 + city.population.extra() + labor.low) / 2
        }
        _ => session.game.city_order_limit(nation, order).maximum,
    };
    let row = tree.find(root, tag);
    let bar = OrderBar {
        order,
        geometry: production_amount_bar_geometry(range),
        quantity: tree.find(row, fourcc!("move")),
    };
    let step = bar.step();
    bind_step_pair(commands, tree, row, move |direction| {
        let delta = direction * step;
        move |_: On<Step>, mut session: ResMut<GameSession>| {
            let nation = session.active_major_nation();
            session.game.adjust_city_order(nation, order, delta);
        }
    });
    let gauge = tree.find(row, fourcc!("bar "));
    commands
        .entity(gauge)
        .insert(bar)
        .observe(on_order_bar_click.run_if(screen_control_accepts_input(gauge)));
}

fn on_order_bar_click(
    mut click: On<PointerClick>,
    bars: Query<&OrderBar>,
    mut session: ResMut<GameSession>,
) {
    let Some(position) = click.hit.position else {
        return;
    };
    click.propagate(false);
    let bar = bars.get(click.entity).expect("bound city order bar");
    let nation = session.active_major_nation();
    let game = &session.game;
    let previous = game.city_order_quantity(nation, bar.order);
    let geometry = bar.geometry;
    let x = amount_bar_x_from_normalized(geometry, position.x);
    let value = amount_bar_click_value(geometry, x, previous);
    let quantity = quantize_amount_bar_value(value, bar.step());
    session
        .game
        .set_city_order_quantity(nation, bar.order, quantity);
}

pub(in crate::ui::city) fn render_order_bars(
    session: Res<GameSession>,
    bars: Query<(Ref<OrderBar>, &AmountBarParts, &Node)>,
    mut children: Query<&mut Node, Without<AmountBarParts>>,
    mut texts: Query<&mut Text>,
) {
    let nation = session.active_major_nation();
    let game = &session.game;
    for (bar, parts, node) in &bars {
        if !session.is_changed() && !bar.is_added() {
            continue;
        }
        let value = game.city_order_quantity(nation, bar.order);
        let maximum = game.city_order_limit(nation, bar.order).maximum;
        let geometry = bar.geometry;
        children
            .get_mut(parts.fill)
            .expect("amount bar fill")
            .map_unchanged(|node| &mut node.width)
            .set_if_neq(px(f32::from(geometry.span(value))));
        children
            .get_mut(parts.limit)
            .expect("amount bar limit")
            .map_unchanged(|node| &mut node.left)
            .set_if_neq(px(f32::from(geometry.span(maximum))));
        texts
            .get_mut(bar.quantity)
            .expect("quantity counter")
            .set_if_neq(Text::new(value.to_string()));
        let (Val::Px(left), Val::Px(top)) = (node.left, node.top) else {
            continue;
        };
        let offset = amount_bar_counter_offset(geometry, value);
        let mut counter = children.get_mut(bar.quantity).expect("quantity node");
        let (left, top) = (px(left + offset.x), px(top + offset.y));
        if (counter.left, counter.top) != (left, top) {
            counter.left = left;
            counter.top = top;
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct SelectionRow {
    pub(super) button: Entity,
    quantity: Entity,
}

impl SelectionRow {
    pub(super) fn render(self, ui: &mut CityUi, selected: bool, value: i16) {
        ui.checked(self.button, selected);
        ui.text(self.quantity, value.to_string());
    }
}

pub(super) fn bind_recruitment_order_row<
    V: Component<Mutability = bevy::ecs::component::Mutable>,
>(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    order: CityOrderId,
    (order_tag, button_tag): (FourCc, FourCc),
    available: bool,
    select: impl Fn(Mut<V>) + Copy + Send + Sync + 'static,
) -> SelectionRow {
    let row = tree.find(root, order_tag);
    let button = tree.find(root, button_tag);
    let quantity = tree.find(row, fourcc!("numb"));
    commands.entity(quantity).insert(InteractionDisabled);

    // Inaccessible ships and recruits stay unbound even if a hidden button
    // receives a keyboard activation.
    set_child_visible(commands, row, available);
    set_child_visible(commands, button, available);
    if !available {
        commands.entity(button).insert(InteractionDisabled);
        return SelectionRow { button, quantity };
    }
    let on_select = move |change: On<ValueChange<bool>>, mut views: Query<&mut V>| {
        if change.value
            && let Ok(view) = views.get_mut(root)
        {
            select(view);
        }
    };
    commands
        .entity(button)
        .remove::<InteractionDisabled>()
        .observe(on_select.run_if(screen_control_accepts_input(button)));
    for (tag, delta) in [(fourcc!("minu"), -1), (fourcc!("plus"), 1)] {
        let control = tree.find(row, tag);
        let adjust =
            move |_: On<Activate>, mut views: Query<&mut V>, mut session: ResMut<GameSession>| {
                let Ok(view) = views.get_mut(root) else {
                    return;
                };
                select(view);
                let nation = session.active_major_nation();
                session.game.adjust_city_order(nation, order, delta);
            };
        commands
            .entity(control)
            .observe(adjust.run_if(screen_control_accepts_input(control)));
    }
    SelectionRow { button, quantity }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::retail::RetailTag;
    use crate::ui::test_support::{beginning_of_game, enable_visibility};
    use bevy::ui_widgets::{Button, ButtonPlugin, RadioButton};

    const ORDER: CityOrderId = CityOrderId::Item(ManufacturedItem::Lumber);

    fn order_app() -> App {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, ButtonPlugin))
            .init_resource::<NextState<AppState>>()
            .insert_resource(GameSession::new(beginning_of_game()));
        enable_visibility(&mut app);
        app
    }

    fn quantity(app: &App) -> i16 {
        let session = app.world().resource::<GameSession>();
        session
            .game
            .city_order_quantity(session.active_major_nation(), ORDER)
    }

    #[test]
    fn recruitment_plus_activate_adjusts_order() {
        let mut app = order_app();
        let world = app.world_mut();
        #[derive(Component)]
        struct Selected(bool);
        let root = world.spawn((Node::default(), Selected(false))).id();
        let row = world
            .spawn((Node::default(), RetailTag(fourcc!("clu0")), ChildOf(root)))
            .id();
        let button = world
            .spawn((
                Node::default(),
                RadioButton,
                RetailTag(fourcc!("civ0")),
                ChildOf(root),
            ))
            .id();
        let number = world
            .spawn((Text::default(), RetailTag(fourcc!("numb")), ChildOf(row)))
            .id();
        let [minus, plus] = [fourcc!("minu"), fourcc!("plus")].map(|tag| {
            world
                .spawn((Node::default(), Button, RetailTag(tag), ChildOf(row)))
                .id()
        });
        app.add_systems(Startup, move |mut commands: Commands, tree: RetailTree| {
            let bound = bind_recruitment_order_row(
                &mut commands,
                root,
                &tree,
                ORDER,
                (fourcc!("clu0"), fourcc!("civ0")),
                true,
                |mut selected: Mut<Selected>| selected.0 = true,
            );
            assert_eq!(bound.button, button);
            assert_eq!(bound.quantity, number);
        });
        app.update();
        assert!(app.world().get::<InteractionDisabled>(number).is_some());
        let before = quantity(&app);
        app.world_mut().entity_mut(row).insert(Visibility::Hidden);
        app.update();
        app.world_mut().trigger(Activate { entity: plus });
        assert_eq!(quantity(&app), before);
        assert!(!app.world().get::<Selected>(root).unwrap().0);
        app.world_mut()
            .entity_mut(row)
            .insert(Visibility::Inherited);
        app.update();
        app.world_mut().trigger(Activate { entity: plus });
        assert_eq!(quantity(&app), before + 1);
        assert!(app.world().get::<Selected>(root).unwrap().0);
        app.world_mut().get_mut::<Selected>(root).unwrap().0 = false;
        app.world_mut().trigger(Activate { entity: minus });
        assert_eq!(quantity(&app), before);
        assert!(app.world().get::<Selected>(root).unwrap().0);
    }

    #[test]
    fn sideways_step_adjusts_order_without_activate() {
        let mut app = order_app();
        let world = app.world_mut();
        let root = world.spawn(Node::default()).id();
        let row = world
            .spawn((Node::default(), RetailTag(fourcc!("lumb")), ChildOf(root)))
            .id();
        let [left, right, number] =
            [fourcc!("left"), fourcc!("rght"), fourcc!("move")].map(|tag| {
                world
                    .spawn((Node::default(), RetailTag(tag), ChildOf(row)))
                    .id()
            });
        let bar = world
            .spawn((Node::default(), RetailTag(fourcc!("bar ")), ChildOf(row)))
            .id();
        let [fill, limit] =
            std::array::from_fn(|_| world.spawn((Node::default(), ChildOf(bar))).id());
        world.entity_mut(bar).insert(AmountBarParts { fill, limit });
        app.add_systems(
            Startup,
            move |mut commands: Commands, tree: RetailTree, session: Res<GameSession>| {
                bind_order_bar(&mut commands, root, &tree, &session, ORDER, fourcc!("lumb"));
            },
        );
        app.update();
        let bound = app.world().get::<OrderBar>(bar).unwrap();
        assert_eq!(bound.order, ORDER);
        assert_eq!(bound.quantity, number);
        let before = quantity(&app);
        app.world_mut().trigger(Activate { entity: right });
        assert_eq!(quantity(&app), before);
        app.world_mut().trigger(Step { entity: right });
        assert_eq!(quantity(&app), before + 1);
        app.world_mut().trigger(Step { entity: left });
        assert_eq!(quantity(&app), before);
    }
}
