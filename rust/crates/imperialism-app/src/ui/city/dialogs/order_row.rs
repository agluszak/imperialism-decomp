use super::*;
use crate::ui::input::{ScreenAction, bind_radio_action, bind_screen_action};
use crate::ui::widgets::amount_bar::{
    AmountBarClick, AmountBarGeometry, amount_bar_click_value, amount_bar_counter_offset,
    amount_bar_x_from_normalized, bind_amount_bar_click, production_amount_bar_geometry,
    quantize_amount_bar_value,
};
use crate::ui::widgets::{AmountBarParts, bind_step_pair};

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
    row: generated::OrderRow,
    order: CityOrderId,
    turn: &TurnState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) {
    // TRailAmtBar::DoPostCreate captures auxValueA when the dialog opens.
    // UpdateMax moves the limit marker without rescaling clicks or the fill.
    let nation = turn.active_major_nation();

    let range = match order {
        CityOrderId::Item(item) => {
            nations.city(nation, production).production_orders[item.facility()]
        }
        CityOrderId::FoodProcessing | CityOrderId::TransportCapacity => {
            nations.city(nation, workforces).available_labor() / 2
        }
        _ => {
            city_order_limit(
                nation,
                order,
                nations,
                treasuries,
                eligible,
                credits,
                city_orders,
                production,
                stockpiles,
                workforces,
            )
            .maximum
        }
    };
    let bar = OrderBar {
        order,
        geometry: production_amount_bar_geometry(range),
        quantity: row.move_,
    };
    let step = bar.step();
    bind_step_pair(commands, [row.left, row.rght], move |direction| {
        let delta = direction * step;
        move |_: On<ScreenAction>, mut commands: Commands| {
            commands.trigger(AdjustCityOrder {
                order,
                change: delta,
            });
        }
    });
    let gauge = row.bar;
    commands.entity(gauge).insert(bar);
    bind_amount_bar_click(commands, gauge, on_order_bar_click);
}

fn on_order_bar_click(
    click: On<AmountBarClick>,
    bars: Query<&OrderBar>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    city_orders: Query<&CityOrders>,
    mut commands: Commands,
) {
    let bar = bars.get(click.entity).expect("bound city order bar");
    let nation = turn.active_major_nation();

    let previous = city_order_quantity(nation, bar.order, &nations, &city_orders);
    let geometry = bar.geometry;
    let x = amount_bar_x_from_normalized(geometry, click.x);
    let value = amount_bar_click_value(geometry, x, previous);
    let quantity = quantize_amount_bar_value(value, bar.step());
    commands.trigger(SetCityOrder {
        order: bar.order,
        quantity,
    });
}

pub(in crate::ui::city) fn render_order_bars(
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    eligible: Query<&DiplomacyEligible>,
    credits: Query<&Credit>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
    bars: Query<(&OrderBar, &AmountBarParts, &Node)>,
    mut children: Query<&mut Node, Without<AmountBarParts>>,
    mut texts: Query<&mut Text>,
) {
    let nation = turn.active_major_nation();

    for (bar, parts, node) in &bars {
        let value = city_order_quantity(nation, bar.order, &nations, &city_orders);
        let maximum = city_order_limit(
            nation,
            bar.order,
            &nations,
            &treasuries,
            &eligible,
            &credits,
            &city_orders,
            &production,
            &stockpiles,
            &workforces,
        )
        .maximum;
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

/// One recruit or ship: its picture button and the stepped quantity below it.
#[derive(Clone, Copy)]
pub(super) struct RecruitmentRow {
    pub(super) button: Entity,
    order: Entity,
    quantity: Entity,
    minus: Entity,
    plus: Entity,
}

impl From<(Entity, generated::PictureQuantity)> for RecruitmentRow {
    fn from((button, row): (Entity, generated::PictureQuantity)) -> Self {
        Self {
            button,
            order: row.node,
            quantity: row.numb,
            minus: row.minu,
            plus: row.plus,
        }
    }
}

impl From<(Entity, generated::Quantity)> for RecruitmentRow {
    fn from((button, row): (Entity, generated::Quantity)) -> Self {
        Self {
            button,
            order: row.node,
            quantity: row.numb,
            minus: row.minu,
            plus: row.plus,
        }
    }
}

impl RecruitmentRow {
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
    row: RecruitmentRow,
    order: CityOrderId,
    available: bool,
    select: impl Fn(Mut<V>) + Copy + Send + Sync + 'static,
) {
    let RecruitmentRow {
        button, quantity, ..
    } = row;
    commands.entity(quantity).insert(InteractionDisabled);

    // Inaccessible ships and recruits stay unbound even if a hidden button
    // receives a keyboard activation.
    set_child_visible(commands, row.order, available);
    set_child_visible(commands, button, available);
    if !available {
        commands.entity(button).insert(InteractionDisabled);
        return;
    }
    commands.entity(button).remove::<InteractionDisabled>();
    let on_select = move |_: On<ScreenAction>, mut views: Query<&mut V>| {
        if let Ok(view) = views.get_mut(root) {
            select(view);
        }
    };
    bind_radio_action(commands, button, on_select);
    for (control, delta) in [(row.minus, -1), (row.plus, 1)] {
        let adjust =
            move |_: On<ScreenAction>, mut views: Query<&mut V>, mut commands: Commands| {
                let Ok(view) = views.get_mut(root) else {
                    return;
                };
                select(view);
                commands.trigger(AdjustCityOrder {
                    order,
                    change: delta,
                });
            };
        bind_screen_action(commands, control, adjust);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{beginning_of_game, city_order_quantity, enable_visibility};
    use crate::ui::widgets::step_arrow::Step;
    use bevy::ui_widgets::{Button, ButtonPlugin, RadioButton};

    const ORDER: CityOrderId = CityOrderId::Item(ManufacturedItem::Lumber);

    fn order_app() -> App {
        let mut app = App::new();
        app.init_resource::<ButtonInput<KeyCode>>();
        app.add_plugins((MinimalPlugins, ButtonPlugin, SimulationPlugin))
            .init_resource::<NextState<AppState>>();
        beginning_of_game().install(app.world_mut());
        enable_visibility(&mut app);
        app
    }

    fn quantity(app: &mut App) -> i16 {
        let nation = app.world().resource::<TurnState>().active_major_nation();
        city_order_quantity(nation, ORDER, app.world_mut())
    }

    #[test]
    fn recruitment_plus_activate_adjusts_order() {
        let mut app = order_app();
        let world = app.world_mut();
        #[derive(Component)]
        struct Selected(bool);
        let root = world.spawn((Node::default(), Selected(false))).id();
        let row = world.spawn((Node::default(), ChildOf(root))).id();
        let button = world
            .spawn((Node::default(), RadioButton, ChildOf(root)))
            .id();
        let number = world.spawn((Text::default(), ChildOf(row))).id();
        let [minus, plus] =
            std::array::from_fn(|_| world.spawn((Node::default(), Button, ChildOf(row))).id());
        let controls = RecruitmentRow {
            button,
            order: row,
            quantity: number,
            minus,
            plus,
        };
        app.add_systems(Startup, move |mut commands: Commands| {
            bind_recruitment_order_row(
                &mut commands,
                root,
                controls,
                ORDER,
                true,
                |mut selected: Mut<Selected>| selected.0 = true,
            );
        });
        app.update();
        assert!(app.world().get::<InteractionDisabled>(number).is_some());
        let before = quantity(&mut app);
        app.world_mut().entity_mut(row).insert(Visibility::Hidden);
        app.update();
        app.world_mut().trigger(Activate { entity: plus });
        app.world_mut().flush();
        assert_eq!(quantity(&mut app), before);
        assert!(!app.world().get::<Selected>(root).unwrap().0);
        app.world_mut()
            .entity_mut(row)
            .insert(Visibility::Inherited);
        app.update();
        app.world_mut().trigger(Activate { entity: plus });
        app.world_mut().flush();
        assert_eq!(quantity(&mut app), before + 1);
        assert!(app.world().get::<Selected>(root).unwrap().0);
        app.world_mut().get_mut::<Selected>(root).unwrap().0 = false;
        app.world_mut().trigger(Activate { entity: minus });
        app.world_mut().flush();
        assert_eq!(quantity(&mut app), before);
        assert!(app.world().get::<Selected>(root).unwrap().0);
    }

    #[test]
    fn sideways_step_adjusts_order_without_activate() {
        let mut app = order_app();
        let world = app.world_mut();
        let row = world.spawn(Node::default()).id();
        let [left, right, number, bar] =
            std::array::from_fn(|_| world.spawn((Node::default(), ChildOf(row))).id());
        let controls = generated::OrderRow {
            node: row,
            bar,
            left,
            move_: number,
            rght: right,
        };
        let [fill, limit] =
            std::array::from_fn(|_| world.spawn((Node::default(), ChildOf(bar))).id());
        world.entity_mut(bar).insert(AmountBarParts { fill, limit });
        app.add_systems(
            Startup,
            move |mut commands: Commands,
                  turn: Res<TurnState>,
                  nations: Res<NationEntities>,
                  treasuries: Query<&Treasury>,
                  eligible: Query<&DiplomacyEligible>,
                  credits: Query<&Credit>,
                  city_orders: Query<&CityOrders>,
                  production: Query<&Production>,
                  stockpiles: Query<&Stockpile>,
                  workforces: Query<&Workforce>| {
                bind_order_bar(
                    &mut commands,
                    controls,
                    ORDER,
                    &turn,
                    &nations,
                    &treasuries,
                    &eligible,
                    &credits,
                    &city_orders,
                    &production,
                    &stockpiles,
                    &workforces,
                );
            },
        );
        app.update();
        let bound = app.world().get::<OrderBar>(bar).unwrap();
        assert_eq!(bound.order, ORDER);
        assert_eq!(bound.quantity, number);
        let before = quantity(&mut app);
        app.world_mut().trigger(Activate { entity: right });
        app.world_mut().flush();
        assert_eq!(quantity(&mut app), before);
        app.world_mut().trigger(Step { entity: right });
        app.world_mut().flush();
        assert_eq!(quantity(&mut app), before + 1);
        app.world_mut().trigger(Step { entity: left });
        app.world_mut().flush();
        assert_eq!(quantity(&mut app), before);
    }
}
