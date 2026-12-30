use super::*;
use crate::ui::retail::{AmountBarParts, Step};
use crate::ui::retail_amount_bar::{
    AmountBarGeometry, amount_bar_click_value, amount_bar_counter_offset,
    amount_bar_x_from_normalized, production_amount_bar_geometry, quantize_amount_bar_value,
};
use bevy::ui_widgets::Activate;

/// Interactive bar for a single order. The generated widget owns its fill
/// and limit, while quantity is the counter in the surrounding row.
#[derive(Component)]
pub(in crate::ui::city) struct OrderBar {
    order: CityOrderId,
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

    fn geometry(&self, city: &CityState, maximum: i16) -> AmountBarGeometry {
        let range = match self.order {
            CityOrderId::Item(item) => city.production_orders[item.facility()],
            CityOrderId::FoodProcessing | CityOrderId::TransportCapacity => {
                let labor = city.population.production_labor();
                ((labor.high * 2 + labor.medium) * 2 + city.population.extra() + labor.low) / 2
            }
            _ => maximum,
        };
        production_amount_bar_geometry(range)
    }
}

pub(in crate::ui::city) fn bind_order_bar(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    order: CityOrderId,
    tag: FourCc,
) {
    let row = tree.view(tree.find(root, tag));
    let bar = OrderBar {
        order,
        quantity: row.find(fourcc!("move")),
    };
    bind_sideways_step(commands, row.find(fourcc!("left")), order, -bar.step());
    bind_sideways_step(commands, row.find(fourcc!("rght")), order, bar.step());
    commands
        .entity(row.find(fourcc!("bar ")))
        .insert(bar)
        .observe(on_order_bar_click);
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
    let maximum = game.city_order_limit(nation, bar.order).maximum;
    let geometry = bar.geometry(&game.nations().major(nation).city, maximum);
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
    let city = &game.nations().major(nation).city;
    for (bar, parts, node) in &bars {
        if !session.is_changed() && !bar.is_added() {
            continue;
        }
        let value = game.city_order_quantity(nation, bar.order);
        let maximum = game.city_order_limit(nation, bar.order).maximum;
        let geometry = bar.geometry(city, maximum);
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
    tag: FourCc,
    button_tag: FourCc,
    available: bool,
    select: impl Fn(Mut<V>) + Copy + Send + Sync + 'static,
) -> SelectionRow {
    let row = tree.find(root, tag);
    let button = tree.find(root, button_tag);
    let quantity = tree.find(row, fourcc!("numb"));
    commands.entity(quantity).insert(InteractionDisabled);

    // Inaccessible ships and recruits stay unbound even if a hidden button
    // receives a keyboard activation.
    if !available {
        commands.entity(row).insert(Visibility::Hidden);
        commands
            .entity(button)
            .insert((Visibility::Hidden, InteractionDisabled));
        return SelectionRow { button, quantity };
    }
    commands.entity(row).insert(Visibility::Visible);
    commands
        .entity(button)
        .insert(Visibility::Visible)
        .remove::<InteractionDisabled>()
        .observe(
            move |change: On<ValueChange<bool>>, mut views: Query<&mut V>| {
                if change.value
                    && let Ok(view) = views.get_mut(root)
                {
                    select(view);
                }
            },
        );
    for (tag, delta) in [(fourcc!("minu"), -1), (fourcc!("plus"), 1)] {
        let entity = tree.find(row, tag);
        bind_order_activate(commands, entity, root, order, delta, select);
    }
    SelectionRow { button, quantity }
}

fn bind_sideways_step(commands: &mut Commands, entity: Entity, order: CityOrderId, delta: i16) {
    commands
        .entity(entity)
        .observe(move |_: On<Step>, mut session: ResMut<GameSession>| {
            let nation = session.active_major_nation();
            session.game.adjust_city_order(nation, order, delta);
        });
}

fn bind_order_activate<V: Component<Mutability = bevy::ecs::component::Mutable>>(
    commands: &mut Commands,
    entity: Entity,
    root: Entity,
    order: CityOrderId,
    delta: i16,
    select: impl Fn(Mut<V>) + Send + Sync + 'static,
) {
    commands.entity(entity).observe(
        move |_: On<Activate>, mut views: Query<&mut V>, mut session: ResMut<GameSession>| {
            let Ok(view) = views.get_mut(root) else {
                return;
            };
            select(view);
            let nation = session.active_major_nation();
            session.game.adjust_city_order(nation, order, delta);
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::session::insert_game_session_world;
    use crate::ui::test_support::beginning_of_game;
    use bevy::ui_widgets::{Activate, Button, ButtonPlugin};
    use imperialism_core::{CityOrderId, ManufacturedItem};

    #[test]
    fn recruitment_plus_activate_adjusts_order() {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, ButtonPlugin));
        insert_game_session_world(app.world_mut(), beginning_of_game());
        #[derive(Component)]
        struct Selected(bool);
        let root = app.world_mut().spawn(Selected(false)).id();
        let entity = app.world_mut().spawn(Button).id();
        bind_order_activate(
            &mut app.world_mut().commands(),
            entity,
            root,
            CityOrderId::Item(ManufacturedItem::Lumber),
            1,
            |mut view: Mut<Selected>| view.0 = true,
        );
        app.update();
        let nation = app.world().resource::<GameSession>().active_major_nation();
        let before = app
            .world()
            .resource::<GameSession>()
            .game
            .city_order_quantity(nation, CityOrderId::Item(ManufacturedItem::Lumber));
        app.world_mut().trigger(Activate { entity });
        app.update();
        let after = app
            .world()
            .resource::<GameSession>()
            .game
            .city_order_quantity(nation, CityOrderId::Item(ManufacturedItem::Lumber));
        assert_eq!(after, before + 1);
        assert!(app.world().get::<Selected>(root).unwrap().0);
    }

    #[test]
    fn sideways_step_adjusts_order_without_activate() {
        let mut app = App::new();
        app.add_plugins(MinimalPlugins);
        insert_game_session_world(app.world_mut(), beginning_of_game());
        let entity = app.world_mut().spawn_empty().id();
        bind_sideways_step(
            &mut app.world_mut().commands(),
            entity,
            CityOrderId::Item(ManufacturedItem::Lumber),
            1,
        );
        app.update();
        let nation = app.world().resource::<GameSession>().active_major_nation();
        let before = app
            .world()
            .resource::<GameSession>()
            .game
            .city_order_quantity(nation, CityOrderId::Item(ManufacturedItem::Lumber));
        app.world_mut().trigger(Step { entity });
        app.update();
        let after = app
            .world()
            .resource::<GameSession>()
            .game
            .city_order_quantity(nation, CityOrderId::Item(ManufacturedItem::Lumber));
        assert_eq!(after, before + 1);
    }
}
