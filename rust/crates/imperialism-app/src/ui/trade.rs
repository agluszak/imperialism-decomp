use super::GameSession;
use super::RetailUiAssets;
use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_native_game_screen_nav};
use super::generated;
use super::retail::{AmountBarParts, RetailTree, Step};
use super::retail_amount_bar::{
    amount_bar_x_from_normalized, trade_amount_bar_click_value, trade_amount_bar_geometry,
};
use crate::AppState;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::text::LineHeight;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::{Activate, Button as UiButton};
use imperialism_core::*;
use imperialism_formats::*;

const TRADE_ROW_TAGS: TradeCommodityTable<FourCc> = TradeCommodityTable::from_array([
    fourcc!("rs0 "),
    fourcc!("rs1 "),
    fourcc!("rs2 "),
    fourcc!("rs3 "),
    fourcc!("rs4 "),
    fourcc!("rs5 "),
    fourcc!("rs6 "),
    fourcc!("ma0 "),
    fourcc!("ma1 "),
    fourcc!("ma2 "),
    fourcc!("ma3 "),
    fourcc!("ma4 "),
    fourcc!("ma5 "),
    fourcc!("gd0 "),
    fourcc!("gd1 "),
    fourcc!("gd2 "),
    fourcc!("gd3 "),
]);

#[derive(Clone, Copy)]
enum TradeAdvisory {
    Food,
    Input(TransportAllocation),
}

const TRADE_ADVISORIES: [(FourCc, TradeAdvisory); 10] = [
    (fourcc!("food"), TradeAdvisory::Food),
    (
        fourcc!("cott"),
        TradeAdvisory::Input(TransportAllocation::COTTON_AND_WOOL),
    ),
    (
        fourcc!("wool"),
        TradeAdvisory::Input(TransportAllocation::COTTON_AND_WOOL),
    ),
    (
        fourcc!("timb"),
        TradeAdvisory::Input(TransportAllocation::TIMBER),
    ),
    (
        fourcc!("coal"),
        TradeAdvisory::Input(TransportAllocation::COAL),
    ),
    (
        fourcc!("iron"),
        TradeAdvisory::Input(TransportAllocation::IRON),
    ),
    (
        fourcc!("oil "),
        TradeAdvisory::Input(TransportAllocation::OIL),
    ),
    (
        fourcc!("fabr"),
        TradeAdvisory::Input(TransportAllocation::FABRIC),
    ),
    (
        fourcc!("lumb"),
        TradeAdvisory::Input(TransportAllocation::LUMBER),
    ),
    (
        fourcc!("stee"),
        TradeAdvisory::Input(TransportAllocation::STEEL),
    ),
];

/// All rows except Clothing share one set of retail tab pictures.
struct TradeCardPictures {
    bid: Handle<Image>,
    idle_bid: Handle<Image>,
    offer: Handle<Image>,
    idle_offer: Handle<Image>,
}

impl TradeCardPictures {
    fn load(assets: &mut RetailUiAssets, base: PictureId) -> Self {
        Self {
            bid: assets.picture(base),
            idle_bid: assets.picture(base.offset(1)),
            offer: assets.picture(base.offset(2)),
            idle_offer: assets.picture(base.offset(3)),
        }
    }
}

#[derive(Component)]
struct TradeScreen;

#[derive(Component)]
struct TradeView {
    cards: TradeCardPictures,
    clothing_cards: TradeCardPictures,
    rows: TradeCommodityTable<TradeRowView>,
}

#[derive(Clone, Copy)]
struct TradeRowView {
    bid: Entity,
    offer: Entity,
    decrease: Entity,
    increase: Entity,
    quantity: Entity,
    offer_indicator: Entity,
    gauge: Entity,
    gauge_limit: Entity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TradeCardKind {
    Bid,
    Offer,
}

pub(crate) struct TradePlugin;

impl Plugin for TradePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Trade),
            (enter_trade_screen, bind_trade_screen).chain(),
        )
        .add_systems(OnExit(AppState::Trade), remember_trade_orders)
        .add_systems(Update, render_trade.run_if(in_state(AppState::Trade)));
    }
}

fn enter_trade_screen(mut commands: Commands, mut session: ResMut<GameSession>) {
    let nation = session.active_major_nation();
    session.game.refresh_merchant_capacity(nation);
    session.game.recall_player_trade_orders(nation);
    let root = if session.game.technology().advanced_production_unlocked() {
        commands.spawn_scene(generated::trade_2010()).id()
    } else {
        commands.spawn_scene(generated::trade_2009()).id()
    };
    commands
        .entity(root)
        .insert((TradeScreen, DespawnOnExit(AppState::Trade)));
}

fn bind_trade_screen(
    mut commands: Commands,
    root: Single<Entity, Added<TradeScreen>>,
    tree: RetailTree,
    amount_bars: Query<&AmountBarParts>,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
) {
    let root = *root;
    bind_native_game_screen_nav(
        &mut commands,
        root,
        &tree,
        fourcc!("topB"),
        Some(fourcc!("tool")),
        true,
        AppState::Trade,
    );
    bind_game_status_display(&mut commands, &assets, root, &tree);

    // Editing orders leaves cargo capacity, stock, prices and supply needs
    // fixed until we leave the board. Bind those displays once.
    let nation = session.active_major_nation();
    let major = session.game.nations().major(nation);
    let capacity = major.economy.capacities.trade_offer;
    let geometry = trade_amount_bar_geometry(capacity);
    commands
        .entity(tree.find(root, fourcc!("mCap")))
        .insert((InteractionDisabled, Text::new(capacity.to_string())));
    for (tag, rule) in TRADE_ADVISORIES {
        commands
            .entity(tree.find(root, tag))
            .insert(trade_visibility(trade_advisory_needed(
                &session.game,
                nation,
                rule,
            )));
    }
    let advanced = session.game.technology().advanced_production_unlocked();
    let text_style = assets.text_style(RetailTextStylePreset::explicit(2, 0, 14, -1));
    let rows = TRADE_ROW_TAGS.map(|commodity, tag| {
        let row = tree.find(root, tag);
        if !advanced && matches!(commodity, TradeCommodity::Oil | TradeCommodity::Fuel) {
            commands.entity(row).insert(Visibility::Hidden);
        }
        let stock = major.city.stockpile[commodity.resource()];
        let price = format_currency(session.game.market().rows[commodity].price);
        spawn_trade_row_text(&mut commands, row, 180.0, 58.0, &text_style, price);
        spawn_trade_row_text(
            &mut commands,
            row,
            238.0,
            62.0,
            &text_style,
            match stock {
                0 => "--".to_owned(),
                _ => stock.to_string(),
            },
        );
        let gauge = tree.find(row, fourcc!("bar "));
        let parts = amount_bars.get(gauge).expect("bound trade amount bar");
        let marker = geometry.span(capacity.saturating_sub(stock));
        commands
            .entity(parts.fill)
            .insert(trade_visibility(marker > 0))
            .entry::<Node>()
            .and_modify(move |mut node| node.left = px(f32::from(marker.saturating_sub(1))));
        bind_trade_row(&mut commands, &tree, row, commodity, gauge, parts.limit)
    });
    commands.entity(root).insert(TradeView {
        cards: TradeCardPictures::load(&mut assets, PictureId::new(2111)),
        clothing_cards: TradeCardPictures::load(&mut assets, PictureId::new(2125)),
        rows,
    });
}

fn bind_trade_row(
    commands: &mut Commands,
    tree: &RetailTree,
    row: Entity,
    commodity: TradeCommodity,
    gauge: Entity,
    gauge_limit: Entity,
) -> TradeRowView {
    commands.entity(row).insert(Pickable::IGNORE);

    let card = tree.find(row, fourcc!("card"));
    let offer = tree.find(row, fourcc!("offr"));
    let bid = bind_trade_card(commands, card, commodity, TradeCardKind::Bid);
    let offer = bind_trade_card(commands, offer, commodity, TradeCardKind::Offer);

    let [decrease, increase] = [(fourcc!("left"), -1), (fourcc!("rght"), 1)].map(|(tag, delta)| {
        let step = tree.find(row, tag);
        commands.entity(step).observe(
            move |step_event: On<Step>,
                  disabled: Query<Has<InteractionDisabled>>,
                  mut session: ResMut<GameSession>| {
                if disabled.get(step_event.entity).unwrap_or(false) {
                    return;
                }
                let nation = session.active_major_nation();
                session
                    .game
                    .step_player_trade_offer(nation, commodity, delta);
            },
        );
        step
    });

    let quantity = tree.find(row, fourcc!("Sell"));
    let offer_indicator = tree.find(row, fourcc!("gree"));
    commands.entity(gauge).observe(
        move |mut click: On<PointerClick>, mut session: ResMut<GameSession>| {
            let Some(position) = click.hit.position else {
                return;
            };
            let nation = session.active_major_nation();
            if !matches!(
                session.game.player_trade_order(nation, commodity),
                PlayerTradeOrder::Sell(_)
            ) {
                return;
            }
            let capacity = session
                .game
                .nations()
                .major(nation)
                .economy
                .capacities
                .trade_offer;
            if capacity <= 0 {
                return;
            }
            click.propagate(false);
            let geometry = trade_amount_bar_geometry(capacity);
            let x = amount_bar_x_from_normalized(geometry, position.x);
            let quantity = trade_amount_bar_click_value(geometry, x);
            let order = if quantity == 0 {
                PlayerTradeOrder::None
            } else {
                PlayerTradeOrder::Sell(quantity)
            };
            session
                .game
                .set_player_trade_order(nation, commodity, order);
        },
    );
    TradeRowView {
        bid,
        offer,
        decrease,
        increase,
        quantity,
        offer_indicator,
        gauge,
        gauge_limit,
    }
}

fn spawn_trade_row_text(
    commands: &mut Commands,
    row: Entity,
    left: f32,
    width: f32,
    text_style: &(TextFont, TextLayout, LineHeight, bool),
    text: String,
) {
    let (font, layout, line_height, underline) = text_style;
    assert!(!underline, "retail Trade row text is not underlined");
    commands.spawn((
        Text::new(text),
        font.clone(),
        *layout,
        *line_height,
        TextColor(Color::BLACK),
        Node {
            position_type: PositionType::Absolute,
            left: px(left),
            top: px(0),
            width: px(width),
            height: px(14),
            ..default()
        },
        Pickable::IGNORE,
        ZIndex(1),
        ChildOf(row),
    ));
}

fn remember_trade_orders(mut session: ResMut<GameSession>) {
    let nation = session.active_major_nation();
    session.game.remember_trade_bids(nation);
}

fn render_trade(
    session: Res<GameSession>,
    view: Single<Ref<TradeView>>,
    mut texts: Query<&mut Text>,
    mut images: Query<&mut ImageNode>,
    mut nodes: Query<&mut Node>,
    mut visibility: Query<&mut Visibility>,
) {
    if !session.is_changed() && !view.is_added() {
        return;
    }
    let nation = session.active_major_nation();
    let major = session.game.nations().major(nation);
    let capacity = major.economy.capacities.trade_offer;
    let geometry = trade_amount_bar_geometry(capacity);
    let orders = TradeCommodityTable::from_fn(|commodity| {
        session.game.player_trade_order(nation, commodity)
    });
    let bid_count = orders
        .values()
        .filter(|&&order| order == PlayerTradeOrder::Buy)
        .count();
    let mut show = |entity, visible| {
        visibility
            .get_mut(entity)
            .expect("bound trade control")
            .set_if_neq(trade_visibility(visible));
    };

    for (commodity, row) in &view.rows {
        let order = orders[commodity];
        let buying = order == PlayerTradeOrder::Buy;
        let quantity = match order {
            PlayerTradeOrder::Sell(quantity) => quantity,
            _ => 0,
        };
        let offering = quantity > 0;
        let cards = if commodity == TradeCommodity::Clothing {
            &view.clothing_cards
        } else {
            &view.cards
        };
        for (entity, kind, active) in [
            (row.bid, TradeCardKind::Bid, buying),
            (row.offer, TradeCardKind::Offer, offering),
        ] {
            let picture = match (kind, active) {
                (TradeCardKind::Bid, true) => &cards.bid,
                (TradeCardKind::Bid, false) => &cards.idle_bid,
                (TradeCardKind::Offer, true) => &cards.offer,
                (TradeCardKind::Offer, false) => &cards.idle_offer,
            };
            let mut image = images.get_mut(entity).expect("bound trade card image");
            if image.image != *picture {
                image.image = picture.clone();
                let mut node = nodes.get_mut(entity).expect("bound trade card");
                node.width = px(if active { 65 } else { 17 });
                if kind == TradeCardKind::Offer {
                    node.left = px(if active { 115 } else { 163 });
                }
            }
        }
        // Retail hides every idle bid tab when the fourth bid is placed.
        show(row.bid, trade_bid_tab_visible(capacity, buying, bid_count));
        show(
            row.offer,
            trade_offer_tab_visible(
                capacity,
                offering,
                major.city.stockpile[commodity.resource()],
            ),
        );
        let selling = offering && capacity > 0;
        for entity in [
            row.decrease,
            row.increase,
            row.quantity,
            row.offer_indicator,
            row.gauge,
        ] {
            show(entity, selling);
        }
        texts
            .get_mut(row.quantity)
            .expect("bound trade quantity")
            .set_if_neq(if offering {
                Text::new(quantity.to_string())
            } else {
                Text::default()
            });
        let marker = geometry.span(quantity);
        nodes
            .get_mut(row.gauge_limit)
            .expect("bound trade offer marker")
            .map_unchanged(|node| &mut node.left)
            .set_if_neq(px(f32::from(marker.saturating_sub(1))));
        show(row.gauge_limit, marker > 0);
    }
}

fn trade_advisory_needed(state: &GameState, nation: MajorNationId, rule: TradeAdvisory) -> bool {
    let major = state.nations().major(nation);
    let city = &major.city;
    let economy = &major.economy;
    match rule {
        TradeAdvisory::Food => {
            let on_hand = i32::from(city.stockpile[ResourceKind::Food])
                + i32::from(city.stockpile[ResourceKind::Livestock])
                + i32::from(city.stockpile[ResourceKind::Grain])
                + i32::from(city.stockpile[ResourceKind::Fruit])
                + i32::from(economy.need_target_by_type[ResourceKind::Livestock])
                + i32::from(economy.need_target_by_type[ResourceKind::Fruit])
                + i32::from(economy.need_target_by_type[ResourceKind::Fish])
                + i32::from(economy.need_target_by_type[ResourceKind::Grain]);
            let required = i32::from(city.population.predicted_need(ResourceKind::Livestock))
                + i32::from(city.population.predicted_need(ResourceKind::Fruit))
                + i32::from(city.population.predicted_need(ResourceKind::Grain));
            on_hand < required
        }
        TradeAdvisory::Input(allocation) => trade_input_short(state, nation, allocation),
    }
}

fn trade_input_short(
    state: &GameState,
    nation: MajorNationId,
    allocation: TransportAllocation,
) -> bool {
    let Some(required) = state.transport_requirement(nation, allocation) else {
        return false;
    };
    let major = state.nations().major(nation);
    let (primary, secondary) = allocation.resources();
    let on_hand = |resource| {
        i32::from(major.city.stockpile[resource])
            + i32::from(major.economy.need_target_by_type[resource])
    };
    on_hand(primary) + secondary.map_or(0, on_hand) < i32::from(required)
}

fn trade_visibility(visible: bool) -> Visibility {
    if visible {
        Visibility::Inherited
    } else {
        Visibility::Hidden
    }
}

/// Idle buy tabs follow retail `fieldEc` / merchant-capacity gating.
const fn trade_bid_tab_visible(capacity: i16, active: bool, bid_count: usize) -> bool {
    active || (capacity > 0 && bid_count < 4)
}

fn bind_trade_card(
    commands: &mut Commands,
    entity: Entity,
    commodity: TradeCommodity,
    kind: TradeCardKind,
) -> Entity {
    commands
        .entity(entity)
        .entry::<Node>()
        .and_modify(move |mut node| {
            node.left = px(match kind {
                TradeCardKind::Bid => 82,
                TradeCardKind::Offer => 163,
            });
            node.width = px(17);
            node.height = px(20);
        });
    commands
        .entity(entity)
        .entry::<ImageNode>()
        .and_modify(|mut image| image.image_mode = NodeImageMode::Stretch);
    commands
        .entity(entity)
        .insert((UiButton, Pickable::default(), ZIndex(1)))
        .observe(
            move |activate: On<Activate>,
                  disabled: Query<Has<InteractionDisabled>>,
                  visibility: Query<&Visibility>,
                  mut session: ResMut<GameSession>| {
                if disabled.get(activate.entity).unwrap_or(false) {
                    return;
                }
                // C++ `TView::Show(0)` clears actionability; hidden buy tabs must not toggle.
                if visibility.get(activate.entity).ok() == Some(&Visibility::Hidden) {
                    return;
                }
                let nation = session.active_major_nation();
                let current = session.game.player_trade_order(nation, commodity);
                let order = match (kind, current) {
                    (TradeCardKind::Bid, PlayerTradeOrder::Buy)
                    | (TradeCardKind::Offer, PlayerTradeOrder::Sell(_)) => PlayerTradeOrder::None,
                    (TradeCardKind::Bid, _) => PlayerTradeOrder::Buy,
                    (TradeCardKind::Offer, _) => PlayerTradeOrder::Sell(i16::MAX),
                };
                session
                    .game
                    .set_player_trade_order(nation, commodity, order);
            },
        );
    entity
}

/// Idle `offr` tabs stay shown when merchant capacity is 0: C++ skips
/// `SetTradeOfferSecondaryBitmap` and leaves the DoPostCreate-enabled control.
/// With capacity, C++ hides the tab unless the row is selling or has stockpile.
const fn trade_offer_tab_visible(capacity: i16, active: bool, stockpile: i16) -> bool {
    capacity == 0 || active || stockpile > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_offer_tabs_follow_retail_capacity_and_stockpile_gates() {
        assert!(trade_offer_tab_visible(0, false, 0));
        assert!(!trade_offer_tab_visible(4, false, 0));
        assert!(trade_offer_tab_visible(4, false, 2));
        assert!(trade_offer_tab_visible(4, true, 0));
    }

    #[test]
    fn idle_bid_tabs_follow_retail_four_bid_and_capacity_gates() {
        assert!(trade_bid_tab_visible(4, false, 0));
        assert!(trade_bid_tab_visible(4, false, 3));
        assert!(!trade_bid_tab_visible(4, false, 4));
        assert!(trade_bid_tab_visible(4, true, 4));
        assert!(!trade_bid_tab_visible(0, false, 0));
        assert!(trade_bid_tab_visible(0, true, 1));
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn trade_steps_keep_idle_controls_unchanged_and_four_bids_hide_them() -> anyhow::Result<()> {
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let capacity = 4 * ShipType::Trader.cargo_hold();
        let majors = MajorNationTable::from_fn(|nation| {
            let mut major = parts.nations.major(nation).clone();
            major.city.ship_order_count_by_type = default();
            major.city.ship_order_count_by_type[ShipType::Trader] = 4;
            major.city.stockpile[ResourceKind::Timber] = capacity;
            major.economy.remembered_trade_offers_by_resource = default();
            major
        });
        parts.nations = Nations::new(majors, indexmap::IndexMap::new());
        let mut app = crate::ui::test_support::retail_app(AppState::Trade)?;
        crate::ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.add_plugins(TradePlugin);
        app.update();
        let rows = app
            .world_mut()
            .query::<&TradeView>()
            .single(app.world())?
            .rows;
        let sale = rows[TradeCommodity::Timber];
        let idle = rows[TradeCommodity::Clothing];
        app.world_mut().trigger(Activate { entity: sale.offer });
        app.update();
        assert_eq!(
            app.world().get::<Text>(sale.quantity).unwrap().0,
            capacity.to_string()
        );
        assert_eq!(
            app.world().get::<Node>(sale.gauge_limit).unwrap().left,
            px(99)
        );
        assert_eq!(app.world().get::<Node>(sale.offer).unwrap().width, px(65));

        let last_changed = |world: &World| {
            (
                world
                    .entity(sale.offer)
                    .get_ref::<ImageNode>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(idle.quantity)
                    .get_ref::<Text>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(idle.bid)
                    .get_ref::<Visibility>()
                    .unwrap()
                    .last_changed(),
            )
        };
        let before = last_changed(app.world());
        app.world_mut().trigger(Step {
            entity: sale.decrease,
        });
        app.update();
        assert_eq!(
            app.world().get::<Text>(sale.quantity).unwrap().0,
            (capacity - 1).to_string()
        );
        assert_eq!(before, last_changed(app.world()));

        for commodity in [
            TradeCommodity::Cotton,
            TradeCommodity::Wool,
            TradeCommodity::Coal,
            TradeCommodity::Iron,
        ] {
            app.world_mut().trigger(Activate {
                entity: rows[commodity].bid,
            });
        }
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(idle.bid),
            Some(&Visibility::Hidden)
        );
        app.world_mut().trigger(Activate {
            entity: rows[TradeCommodity::Iron].bid,
        });
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(idle.bid),
            Some(&Visibility::Inherited)
        );
        Ok(())
    }
}
