use super::GameSession;
use super::RetailUiAssets;
use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_management_nav};
use super::generated;
use super::retail::{RetailTree, absolute_node};
use super::session::screen_control_accepts_input;
use super::widgets::amount_bar::{
    amount_bar_x_from_normalized, trade_amount_bar_click_value, trade_amount_bar_geometry,
};
use super::widgets::{AmountBarParts, Step, bind_step_pair};
use crate::AppState;
use crate::media::ButtonClickSound;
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

// TViewMgr::RefreshTradeAndIndustryOverviewScreen, STR# 0x2731.
const TRADE_ADVISORIES: [(FourCc, TradeCommodity, u16); 10] = [
    (fourcc!("food"), TradeCommodity::Food, 4),
    (fourcc!("cott"), TradeCommodity::Cotton, 0x13),
    (fourcc!("wool"), TradeCommodity::Wool, 0x13),
    (fourcc!("timb"), TradeCommodity::Timber, 0x15),
    (fourcc!("coal"), TradeCommodity::Coal, 0x16),
    (fourcc!("iron"), TradeCommodity::Iron, 0x17),
    (fourcc!("oil "), TradeCommodity::Oil, 0x18),
    (fourcc!("fabr"), TradeCommodity::Fabric, 0x19),
    (fourcc!("lumb"), TradeCommodity::Lumber, 0x1a),
    (fourcc!("stee"), TradeCommodity::Steel, 0x1b),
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
    offer_fill: Entity,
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
    bind_management_nav(&mut commands, root, &tree, ManagementScreen::Trade, |i| {
        assets.get_string(0x2730, i)
    });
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
    for (tag, commodity, help) in TRADE_ADVISORIES {
        let shortage = session.game.trade_shortage(nation, commodity);
        let mut icon = commands.entity(tree.find(root, tag));
        icon.insert(trade_visibility(shortage));
        if shortage {
            icon.insert(super::hover_help::HoverHelpText(
                assets.get_string(0x2731, help),
            ));
        }
    }
    let text_style = assets.text_style(RetailTextStylePreset::explicit(2, 0, 14, -1));
    let rows = TRADE_ROW_TAGS.map(|commodity, tag| {
        let row = tree.find(root, tag);
        if !session.game.trade_commodity_unlocked(commodity) {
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
            .entity(parts.limit)
            .insert(trade_visibility(marker > 0))
            .entry::<Node>()
            .and_modify(move |mut node| node.left = px(f32::from(marker.saturating_sub(1))));
        bind_trade_row(&mut commands, &tree, row, commodity, gauge, parts.fill)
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
    offer_fill: Entity,
) -> TradeRowView {
    commands.entity(row).insert(Pickable::IGNORE);

    let card = tree.find(row, fourcc!("card"));
    let offer = tree.find(row, fourcc!("offr"));
    let bid = bind_trade_card(commands, card, commodity, TradeCardKind::Bid);
    let offer = bind_trade_card(commands, offer, commodity, TradeCardKind::Offer);

    let [decrease, increase] = bind_step_pair(commands, tree, row, move |delta| {
        move |_: On<Step>, mut session: ResMut<GameSession>| {
            let nation = session.active_major_nation();
            if session
                .bypass_change_detection()
                .game
                .step_player_trade_offer(nation, commodity, delta)
            {
                session.set_changed();
            }
        }
    });

    let quantity = tree.find(row, fourcc!("Sell"));
    let offer_indicator = tree.find(row, fourcc!("gree"));
    let on_gauge_click = move |mut click: On<PointerClick>, session: ResMut<GameSession>| {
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
        submit_order(session, nation, commodity, order);
    };
    commands
        .entity(gauge)
        .observe(on_gauge_click.run_if(screen_control_accepts_input(gauge)));
    TradeRowView {
        bid,
        offer,
        decrease,
        increase,
        quantity,
        offer_indicator,
        gauge,
        offer_fill,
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
        TextColor(Color::WHITE),
        absolute_node(left, 0, width, 14),
        Pickable::IGNORE,
        ZIndex(1),
        ChildOf(row),
    ));
}

fn submit_order(
    mut session: ResMut<GameSession>,
    nation: MajorNationId,
    commodity: TradeCommodity,
    order: PlayerTradeOrder,
) {
    if session
        .bypass_change_detection()
        .game
        .set_player_trade_order(nation, commodity, order)
    {
        session.set_changed();
    }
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
    let free_bid = session.game.has_free_trade_bid(nation);
    let mut show = |entity, visible| {
        visibility
            .get_mut(entity)
            .expect("bound trade control")
            .set_if_neq(trade_visibility(visible));
    };

    for (commodity, row) in &view.rows {
        let order = session.game.player_trade_order(nation, commodity);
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
        show(row.bid, trade_bid_tab_visible(capacity, buying, free_bid));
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
        // TTraderAmtBar::DrawAmt strokes from the origin to amount - 1
        // with a five-pixel pen. The green track stays visible underneath.
        let width = geometry.span(quantity);
        nodes
            .get_mut(row.offer_fill)
            .expect("bound trade offer fill")
            .map_unchanged(|node| &mut node.width)
            .set_if_neq(px(f32::from(width)));
        show(row.offer_fill, width > 0);
    }
}

fn trade_visibility(visible: bool) -> Visibility {
    if visible {
        Visibility::Inherited
    } else {
        Visibility::Hidden
    }
}

/// Idle buy tabs follow retail `fieldEc` / merchant-capacity gating.
const fn trade_bid_tab_visible(capacity: i16, active: bool, free_bid: bool) -> bool {
    active || (capacity > 0 && free_bid)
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
    let on_activate = move |_: On<Activate>, session: ResMut<GameSession>| {
        let nation = session.active_major_nation();
        let current = session.game.player_trade_order(nation, commodity);
        let order = match (kind, current) {
            (TradeCardKind::Bid, PlayerTradeOrder::Buy)
            | (TradeCardKind::Offer, PlayerTradeOrder::Sell(_)) => PlayerTradeOrder::None,
            (TradeCardKind::Bid, _) => PlayerTradeOrder::Buy,
            (TradeCardKind::Offer, _) => {
                PlayerTradeOrder::Sell(session.game.maximum_trade_offer(nation, commodity))
            }
        };
        submit_order(session, nation, commodity, order);
    };
    commands
        .entity(entity)
        .insert((
            UiButton,
            Pickable::default(),
            ZIndex(1),
            // TTradeOrderPicture::DoMouseCommand uses this wave for both tabs.
            ButtonClickSound(SoundId::new(0x4269)),
        ))
        .observe(on_activate.run_if(screen_control_accepts_input(entity)));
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
    use crate::ui::test_support::{beginning_of_game, enable_visibility};

    #[test]
    fn bid_card_rejects_activation_while_hidden_or_leaving_trade() {
        let mut app = App::new();
        app.add_plugins(MinimalPlugins)
            .init_resource::<NextState<AppState>>();
        enable_visibility(&mut app);
        let mut session = GameSession::new(beginning_of_game());
        let nation = session.active_major_nation();
        // Exercise an unlocked commodity so a core technology check cannot mask an input bug.
        let commodity = TradeCommodity::Timber;
        session.game.refresh_merchant_capacity(nation);
        session
            .game
            .set_player_trade_order(nation, commodity, PlayerTradeOrder::None);
        app.insert_resource(session);

        let world = app.world_mut();
        let row = world.spawn(Visibility::Hidden).id();
        let group = world.spawn((Visibility::Inherited, ChildOf(row))).id();
        let card = world.spawn((Node::default(), ChildOf(group))).id();
        bind_trade_card(&mut world.commands(), card, commodity, TradeCardKind::Bid);
        world.entity_mut(card).insert(trade_visibility(true));
        app.update();

        let order = |app: &App| {
            app.world()
                .resource::<GameSession>()
                .game
                .player_trade_order(nation, commodity)
        };
        assert!(!app.world().get::<InheritedVisibility>(card).unwrap().get());
        app.world_mut().trigger(Activate { entity: card });
        assert_eq!(order(&app), PlayerTradeOrder::None);

        app.world_mut()
            .entity_mut(row)
            .insert(Visibility::Inherited);
        app.update();
        // A row can close before PostUpdate propagates visibility to its cards.
        app.world_mut().entity_mut(row).insert(Visibility::Hidden);
        assert!(app.world().get::<InheritedVisibility>(card).unwrap().get());
        app.world_mut().trigger(Activate { entity: card });
        app.world_mut().flush();
        assert_eq!(order(&app), PlayerTradeOrder::None);

        // An explicitly visible group stops inheriting the row's visibility.
        app.world_mut()
            .entity_mut(group)
            .insert(Visibility::Visible);
        app.update();
        assert!(app.world().get::<InheritedVisibility>(card).unwrap().get());
        app.world_mut().trigger(Activate { entity: card });
        assert_eq!(order(&app), PlayerTradeOrder::Buy);

        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::StrategicMap);
        app.world_mut().trigger(Activate { entity: card });
        assert_eq!(order(&app), PlayerTradeOrder::Buy);
        app.world_mut()
            .insert_resource(NextState::<AppState>::Unchanged);

        app.world_mut().entity_mut(card).insert(Visibility::Hidden);
        app.world_mut().trigger(Activate { entity: card });
        assert_eq!(order(&app), PlayerTradeOrder::Buy);
    }

    #[test]
    fn idle_offer_tabs_follow_retail_capacity_and_stockpile_gates() {
        assert!(trade_offer_tab_visible(0, false, 0));
        assert!(!trade_offer_tab_visible(4, false, 0));
        assert!(trade_offer_tab_visible(4, false, 2));
        assert!(trade_offer_tab_visible(4, true, 0));
    }

    #[test]
    fn only_idle_bid_tabs_require_a_free_slot_and_capacity() {
        assert!(trade_bid_tab_visible(4, false, true));
        assert!(!trade_bid_tab_visible(4, false, false));
        assert!(trade_bid_tab_visible(4, true, false));
        assert!(!trade_bid_tab_visible(0, false, true));
        assert!(trade_bid_tab_visible(0, true, true));
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn board_binds_shortage_help_to_the_recovered_controls() -> anyhow::Result<()> {
        use crate::ui::{hover_help::HoverHelpText, retail::RetailTag};

        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let majors = MajorNationTable::from_fn(|nation| {
            let mut major = parts.nations.major(nation).clone();
            major.city.production_orders[CityFacilitySlot::TextileMill] = 2;
            major.city.stockpile[ResourceKind::Wool] = 1;
            major.city.stockpile[ResourceKind::Cotton] = 1;
            major.city.stockpile[ResourceKind::Food] = 100;
            major.economy.need_target_by_type = default();
            major
        });
        parts.nations = Nations::new(majors, indexmap::IndexMap::new());
        let mut app = crate::ui::test_support::retail_app(AppState::Trade)?;
        crate::ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.add_plugins(TradePlugin);
        app.update();
        let mut controls = app
            .world_mut()
            .query::<(&RetailTag, &Visibility, Option<&HoverHelpText>)>();
        for tag in [fourcc!("cott"), fourcc!("wool"), fourcc!("food")] {
            let (_, visible, help) = controls
                .iter(app.world())
                .find(|(control, ..)| control.0 == tag)
                .unwrap();
            if tag == fourcc!("food") {
                assert_eq!(*visible, Visibility::Hidden);
            } else {
                assert_eq!(*visible, Visibility::Inherited);
                let text = app
                    .world()
                    .resource::<crate::RetailAssetsResource>()
                    .get_string(0x2731, 0x13);
                assert!(!text.is_empty());
                assert_eq!(help.unwrap().0, text);
            }
        }
        Ok(())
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
        for tab in [sale.offer, idle.bid] {
            assert_eq!(
                app.world().get::<ButtonClickSound>(tab).unwrap().0,
                SoundId::new(17001)
            );
        }
        app.world_mut().trigger(Activate { entity: sale.offer });
        app.update();
        assert_eq!(
            app.world().get::<Text>(sale.quantity).unwrap().0,
            capacity.to_string()
        );
        let fill = app.world().get::<Node>(sale.offer_fill).unwrap();
        assert_eq!(
            (fill.left, fill.width, fill.height),
            (px(0), px(100), px(5))
        );
        let color = app.world().get::<TextColor>(sale.quantity).unwrap();
        assert_eq!(color.0, Color::srgb_u8(255, 255, 255));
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
        // A held arrow can repeat at the sale ceiling. It must leave the
        // change tick untouched, even when the button itself is enabled.
        let tick = app.world().resource_ref::<GameSession>().last_changed();
        app.world_mut().trigger(Step {
            entity: sale.increase,
        });
        app.update();
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            tick
        );
        app.world_mut().trigger(Step {
            entity: sale.decrease,
        });
        app.update();
        assert_eq!(
            app.world().get::<Text>(sale.quantity).unwrap().0,
            (capacity - 1).to_string()
        );
        let fill = app.world().get::<Node>(sale.offer_fill).unwrap();
        assert_eq!(fill.left, px(0));
        assert_eq!(fill.width, px(f32::from(100 * (capacity - 1) / capacity)));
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
        // The fifth click arrives before the renderer hides the idle tabs.
        let tick = app.world().resource_ref::<GameSession>().last_changed();
        app.world_mut().trigger(Activate { entity: idle.bid });
        app.update();
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            tick
        );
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
