use super::game_shell::{bind_game_status_display, bind_management_nav};
use super::generated::{self, TradeCluster};
use super::input::{ScreenAction, bind_screen_action};
use super::retail::absolute_node;
use super::widgets::amount_bar::{
    AmountBarClick, amount_bar_x_from_normalized, bind_amount_bar_click,
    trade_amount_bar_click_value, trade_amount_bar_geometry,
};
use super::widgets::{AmountBarParts, bind_step_pair};
use super::{RetailUiAssets, format_currency};
use crate::AppState;
use crate::media::ButtonClickSound;
use crate::ui::game_shell::ManagementNav;
use bevy::prelude::*;
use bevy::text::LineHeight;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Button as UiButton;
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;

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
struct TradeCards {
    common: TradeCardPictures,
    clothing: TradeCardPictures,
}

fn trade_rows(scene: &generated::Trade2009) -> TradeCommodityTable<TradeCluster> {
    TradeCommodityTable::from_array([
        scene.rs0, scene.rs1, scene.rs2, scene.rs3, scene.rs4, scene.rs5, scene.rs6, scene.ma0,
        scene.ma1, scene.ma2, scene.ma3, scene.ma4, scene.ma5, scene.gd0, scene.gd1, scene.gd2,
        scene.gd3,
    ])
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
            (open_trade, enter_trade_screen, bind_trade_screen).chain(),
        )
        .add_systems(OnExit(AppState::Trade), close_trade)
        .add_systems(
            Update,
            render_trade.run_if(in_state(AppState::Trade)).run_if(
                resource_exists_and_changed::<TurnState>
                    .or_eager(resource_exists_and_changed::<TechnologyState>)
                    .or_eager(
                        any_match_filter::<
                            Or<(
                                Changed<TradeLedger>,
                                Changed<NationCapacities>,
                                Changed<Stockpile>,
                                Added<generated::Trade2009>,
                            )>,
                        >,
                    ),
            ),
        );
    }
}

fn enter_trade_screen(mut commands: Commands, technology: Res<TechnologyState>) {
    let root = if technology.advanced_production_unlocked() {
        commands.spawn_scene(generated::trade_2010()).id()
    } else {
        commands.spawn_scene(generated::trade_2009()).id()
    };
    commands.entity(root).insert(DespawnOnExit(AppState::Trade));
}

fn bind_trade_screen(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Trade2009), Added<generated::Trade2009>>,
    amount_bars: Query<&AmountBarParts>,
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    _statuses: Query<&CountryStatus>,
    capacities: Query<&NationCapacities>,
    ledgers: Query<&TradeLedger>,
    (holdings, needs, pending_actions, city_orders): (
        Query<&Holdings>,
        Query<&TransportNeeds>,
        Query<&PendingActions>,
        Query<&CityOrders>,
    ),
    (production, stockpiles, workforces, city_phases): (
        Query<&Production>,
        Query<&Stockpile>,
        Query<&Workforce>,
        Query<&CityPhase>,
    ),
    mut assets: RetailUiAssets,
) {
    let (root, scene) = *scene;
    bind_management_nav(
        &mut commands,
        root,
        &ManagementNav {
            toolbar: scene.topb,
            query: scene.quer,
            end: scene.end,
        },
        ManagementScreen::Trade,
        |i| assets.get_string(0x2730, i),
    );
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);

    // Editing orders leaves cargo capacity, stock, prices and supply needs
    // fixed until we leave the board. Bind those displays once.
    let nation = turn.active_major_nation();
    let capacity = trade_capacity(nation, &nations, &capacities);
    let geometry = trade_amount_bar_geometry(capacity);
    commands
        .entity(scene.mcap)
        .insert((InteractionDisabled, Text::new(capacity.to_string())));
    let shortage = |commodity| {
        trade_shortage(
            nation,
            commodity,
            &nations,
            &holdings,
            &needs,
            &pending_actions,
            &city_orders,
            &production,
            &stockpiles,
            &workforces,
            &city_phases,
        )
    };
    for (control, commodity, help) in [
        (scene.food, TradeCommodity::Food, 4),
        (scene.cott, TradeCommodity::Cotton, 0x13),
        (scene.wool, TradeCommodity::Wool, 0x13),
        (scene.timb, TradeCommodity::Timber, 0x15),
        (scene.coal, TradeCommodity::Coal, 0x16),
        (scene.iron, TradeCommodity::Iron, 0x17),
        (scene.oil, TradeCommodity::Oil, 0x18),
        (scene.fabr, TradeCommodity::Fabric, 0x19),
        (scene.lumb, TradeCommodity::Lumber, 0x1a),
        (scene.stee, TradeCommodity::Steel, 0x1b),
    ] {
        let shortage = shortage(commodity);
        let mut icon = commands.entity(control);
        icon.insert(trade_visibility(shortage));
        if shortage {
            icon.insert(super::hover_help::HoverHelpText(
                assets.get_string(0x2731, help),
            ));
        }
    }
    let text_style = assets.text_style(RetailTextStylePreset::explicit(2, 0, 14, -1));
    for (commodity, row) in &trade_rows(scene) {
        let status = trade_row_status(
            nation,
            commodity,
            &market,
            &technology,
            &nations,
            &ledgers,
            &stockpiles,
        );
        if !status.unlocked {
            commands.entity(row.node).insert(Visibility::Hidden);
        }
        let stock = status.stock;
        let price = format_currency(status.price);
        spawn_trade_row_text(&mut commands, row.node, 180.0, 58.0, &text_style, price);
        spawn_trade_row_text(
            &mut commands,
            row.node,
            238.0,
            62.0,
            &text_style,
            match stock {
                0 => "--".to_owned(),
                _ => stock.to_string(),
            },
        );
        let parts = amount_bars.get(row.bar).expect("bound trade amount bar");
        let marker = geometry.span(capacity.saturating_sub(stock));
        commands
            .entity(parts.limit)
            .insert(trade_visibility(marker > 0))
            .entry::<Node>()
            .and_modify(move |mut node| node.left = px(f32::from(marker.saturating_sub(1))));
        bind_trade_row(&mut commands, row, commodity, capacity);
    }
    commands.entity(root).insert(TradeCards {
        common: TradeCardPictures::load(&mut assets, PictureId::new(2111)),
        clothing: TradeCardPictures::load(&mut assets, PictureId::new(2125)),
    });
}

fn open_trade(mut commands: Commands) {
    commands.trigger(OpenTradeBoard);
}

fn close_trade(mut commands: Commands) {
    commands.trigger(CloseTradeBoard);
}

fn bind_trade_row(
    commands: &mut Commands,
    row: &TradeCluster,
    commodity: TradeCommodity,
    capacity: i16,
) {
    commands.entity(row.node).insert(Pickable::IGNORE);

    bind_trade_card(commands, row.card, commodity, TradeCardKind::Bid);
    bind_trade_card(commands, row.offr, commodity, TradeCardKind::Offer);

    bind_step_pair(commands, [row.left, row.rght], move |delta| {
        move |_: On<ScreenAction>, mut commands: Commands| {
            commands.trigger(EditTradeOrder {
                commodity,
                edit: TradeOrderEdit::StepOffer(delta),
            });
        }
    });

    let geometry = trade_amount_bar_geometry(capacity);
    let on_gauge_click = move |click: On<AmountBarClick>, mut commands: Commands| {
        let x = amount_bar_x_from_normalized(geometry, click.x);
        let quantity = trade_amount_bar_click_value(geometry, x);
        commands.trigger(EditTradeOrder {
            commodity,
            edit: TradeOrderEdit::SetOfferQuantity(quantity),
        });
    };
    bind_amount_bar_click(commands, row.bar, on_gauge_click);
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

fn render_trade(
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    capacities: Query<&NationCapacities>,
    ledgers: Query<&TradeLedger>,
    stockpiles: Query<&Stockpile>,
    board_view: Single<(&generated::Trade2009, &TradeCards)>,
    amount_bars: Query<&AmountBarParts>,
    mut texts: Query<&mut Text>,
    mut images: Query<&mut ImageNode>,
    mut nodes: Query<&mut Node>,
    mut visibility: Query<&mut Visibility>,
) {
    let (scene, cards) = *board_view;
    let nation = turn.active_major_nation();
    let capacity = trade_capacity(nation, &nations, &capacities);
    let geometry = trade_amount_bar_geometry(capacity);
    let can_add_bid = can_add_trade_bid(nation, &nations, &capacities, &ledgers);
    let mut show = |entity, visible| {
        visibility
            .get_mut(entity)
            .expect("bound trade control")
            .set_if_neq(trade_visibility(visible));
    };

    for (commodity, row) in &trade_rows(scene) {
        let status = trade_row_status(
            nation,
            commodity,
            &market,
            &technology,
            &nations,
            &ledgers,
            &stockpiles,
        );
        let order = status.order;
        let buying = order == PlayerTradeOrder::Buy;
        let quantity = match order {
            PlayerTradeOrder::Sell(quantity) => quantity,
            _ => 0,
        };
        let offering = quantity > 0;
        let cards = if commodity == TradeCommodity::Clothing {
            &cards.clothing
        } else {
            &cards.common
        };
        for (entity, kind, active) in [
            (row.card, TradeCardKind::Bid, buying),
            (row.offr, TradeCardKind::Offer, offering),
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
        show(row.card, buying || can_add_bid);
        show(
            row.offr,
            trade_offer_tab_visible(capacity, offering, status.stock),
        );
        let selling = offering && capacity > 0;
        for entity in [row.left, row.rght, row.sell, row.gree, row.bar] {
            show(entity, selling);
        }
        texts
            .get_mut(row.sell)
            .expect("bound trade quantity")
            .set_if_neq(if offering {
                Text::new(quantity.to_string())
            } else {
                Text::default()
            });
        // TTraderAmtBar::DrawAmt strokes from the origin to amount - 1
        // with a five-pixel pen. The green track stays visible underneath.
        let fill = amount_bars
            .get(row.bar)
            .expect("bound trade amount bar")
            .fill;
        let width = geometry.span(quantity);
        nodes
            .get_mut(fill)
            .expect("bound trade offer fill")
            .map_unchanged(|node| &mut node.width)
            .set_if_neq(px(f32::from(width)));
        show(fill, width > 0);
    }
}

fn trade_visibility(visible: bool) -> Visibility {
    if visible {
        Visibility::Inherited
    } else {
        Visibility::Hidden
    }
}

fn bind_trade_card(
    commands: &mut Commands,
    entity: Entity,
    commodity: TradeCommodity,
    kind: TradeCardKind,
) {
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
    let edit = match kind {
        TradeCardKind::Bid => TradeOrderEdit::ToggleBid,
        TradeCardKind::Offer => TradeOrderEdit::ToggleOffer,
    };
    commands.entity(entity).insert((
        UiButton,
        Pickable::default(),
        ZIndex(1),
        // TTradeOrderPicture::DoMouseCommand uses this wave for both tabs.
        ButtonClickSound(SoundId::new(0x4269)),
    ));
    let toggle = move |_: On<ScreenAction>, mut commands: Commands| {
        commands.trigger(EditTradeOrder { commodity, edit });
    };
    bind_screen_action(commands, entity, toggle);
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
    use crate::ui::test_support::{beginning_of_game, enable_visibility, player_trade_order};
    use crate::ui::widgets::step_arrow::Step;
    use bevy::ui_widgets::Activate;

    fn refresh_merchant_capacity(nation: MajorNationId, world: &mut World) {
        world.access(
            |nations: Res<NationEntities>,
             mut capacities: Query<&mut NationCapacities>,
             output_counts: Query<&OutputCounts>| {
                super::refresh_merchant_capacity(nation, &nations, &mut capacities, &output_counts)
            },
        )
    }

    fn set_player_trade_order(
        nation: MajorNationId,
        commodity: TradeCommodity,
        order: PlayerTradeOrder,
        world: &mut World,
    ) -> Result<(), OrderRefused> {
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             capacities: Query<&NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             stockpiles: Query<&Stockpile>| {
                super::set_player_trade_order(
                    nation,
                    commodity,
                    order,
                    &technology,
                    &nations,
                    &eligible,
                    &capacities,
                    &mut ledgers,
                    &stockpiles,
                )
            },
        )
    }

    #[test]
    fn bid_card_rejects_activation_while_hidden_or_leaving_trade() {
        let mut app = App::new();
        app.init_resource::<ButtonInput<KeyCode>>();
        app.add_plugins(MinimalPlugins)
            .init_resource::<NextState<AppState>>();
        enable_visibility(&mut app);
        beginning_of_game().install(app.world_mut());
        app.add_plugins(SimulationPlugin);
        let world = app.world_mut();
        let nation = world.resource::<TurnState>().active_major_nation();
        // Exercise an unlocked commodity so a core technology check cannot mask an input bug.
        let commodity = TradeCommodity::Timber;
        refresh_merchant_capacity(nation, world);
        let _ = set_player_trade_order(nation, commodity, PlayerTradeOrder::None, world);

        let row = world.spawn(Visibility::Hidden).id();
        let group = world.spawn((Visibility::Inherited, ChildOf(row))).id();
        let card = world.spawn((Node::default(), ChildOf(group))).id();
        bind_trade_card(&mut world.commands(), card, commodity, TradeCardKind::Bid);
        world.entity_mut(card).insert(trade_visibility(true));
        app.update();

        let order = |app: &mut App| player_trade_order(nation, commodity, app.world_mut());
        assert!(!app.world().get::<InheritedVisibility>(card).unwrap().get());
        app.world_mut().trigger(Activate { entity: card });
        app.world_mut().flush();
        assert_eq!(order(&mut app), PlayerTradeOrder::None);

        app.world_mut()
            .entity_mut(row)
            .insert(Visibility::Inherited);
        app.update();
        // A row can close before PostUpdate propagates visibility to its cards.
        app.world_mut().entity_mut(row).insert(Visibility::Hidden);
        assert!(app.world().get::<InheritedVisibility>(card).unwrap().get());
        app.world_mut().trigger(Activate { entity: card });
        app.world_mut().flush();
        assert_eq!(order(&mut app), PlayerTradeOrder::None);

        // An explicitly visible group stops inheriting the row's visibility.
        app.world_mut()
            .entity_mut(group)
            .insert(Visibility::Visible);
        app.update();
        assert!(app.world().get::<InheritedVisibility>(card).unwrap().get());
        app.world_mut().trigger(Activate { entity: card });
        app.world_mut().flush();
        assert_eq!(order(&mut app), PlayerTradeOrder::Buy);

        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::StrategicMap);
        app.world_mut().trigger(Activate { entity: card });
        app.world_mut().flush();
        assert_eq!(order(&mut app), PlayerTradeOrder::Buy);
        app.world_mut()
            .insert_resource(NextState::<AppState>::Unchanged);

        app.world_mut().entity_mut(card).insert(Visibility::Hidden);
        app.world_mut().trigger(Activate { entity: card });
        app.world_mut().flush();
        assert_eq!(order(&mut app), PlayerTradeOrder::Buy);
    }

    /// Every press can arrive before Bevy flushes the commands of the first.
    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn a_bid_only_counts_before_leaving_trade_by_button_or_key() -> anyhow::Result<()> {
        use crate::ui::{GameShellPlugin, test_support};

        let commodity = TradeCommodity::Timber;
        let mut app = test_support::retail_app(AppState::Trade)?;
        let game = beginning_of_game();
        let nation = MajorNationId::from_nation(game.turn.active_nation).unwrap();
        crate::ui::insert_game_session_world(app.world_mut(), game);
        refresh_merchant_capacity(nation, app.world_mut());
        app.add_plugins((GameShellPlugin, TradePlugin));
        let window = app
            .world_mut()
            .spawn((Window::default(), bevy::window::PrimaryWindow))
            .id();
        app.update();
        let scene = test_support::scene::<generated::Trade2009>(app.world_mut());
        let bid = trade_rows(&scene)[commodity].card;

        let world = app.world_mut();
        for by_key in [false, true] {
            let leave = |world: &mut World| {
                if by_key {
                    world.trigger(test_support::key_event(window, KeyCode::Digit1, "1"));
                } else {
                    let entity = scene.topb.tran;
                    world.trigger(Activate { entity });
                }
            };
            for (bid_first, expected) in [
                (true, PlayerTradeOrder::Buy),
                (false, PlayerTradeOrder::None),
            ] {
                if bid_first {
                    world.trigger(Activate { entity: bid });
                }
                leave(world);
                world.trigger(Activate { entity: bid });
                world.flush();

                let mut next = world.resource_mut::<NextState<AppState>>();
                assert!(matches!(*next, NextState::Pending(AppState::Transport)));
                *next = NextState::Unchanged;
                assert_eq!(
                    player_trade_order(nation, commodity, world),
                    expected,
                    "key: {by_key}, bid first: {bid_first}"
                );
                let _ = set_player_trade_order(nation, commodity, PlayerTradeOrder::None, world);
            }
        }
        Ok(())
    }

    #[test]
    fn idle_offer_tabs_follow_retail_capacity_and_stockpile_gates() {
        assert!(trade_offer_tab_visible(0, false, 0));
        assert!(!trade_offer_tab_visible(4, false, 0));
        assert!(trade_offer_tab_visible(4, false, 2));
        assert!(trade_offer_tab_visible(4, true, 0));
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn board_binds_shortage_help_to_the_recovered_controls() -> anyhow::Result<()> {
        use crate::ui::hover_help::HoverHelpText;

        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let majors = MajorNationTable::from_fn(|nation| {
            let mut major = parts.nations.major(nation).clone();
            major.city.production.production_orders[CityFacilitySlot::TextileMill] = 2;
            major.city.stockpile[ResourceKind::Wool] = 1;
            major.city.stockpile[ResourceKind::Cotton] = 1;
            major.city.stockpile[ResourceKind::Food] = 100;
            major.economy.needs.need_target_by_type = default();
            major
        });
        parts.nations = NationRecords::new(majors, indexmap::IndexMap::new());
        let mut app = crate::ui::test_support::retail_app(AppState::Trade)?;
        crate::ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.add_plugins(TradePlugin);
        app.update();
        let scene = *app
            .world_mut()
            .query::<&generated::Trade2009>()
            .single(app.world())?;
        for control in [scene.cott, scene.wool, scene.food] {
            let visible = app.world().get::<Visibility>(control).unwrap();
            if control == scene.food {
                assert_eq!(*visible, Visibility::Hidden);
            } else {
                assert_eq!(*visible, Visibility::Inherited);
                let text = app
                    .world()
                    .resource::<crate::RetailAssetsResource>()
                    .get_string(0x2731, 0x13);
                assert!(!text.is_empty());
                assert_eq!(app.world().get::<HoverHelpText>(control).unwrap().0, text);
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
            major.city.output_counts.ship_order_count_by_type = default();
            major.city.output_counts.ship_order_count_by_type[ShipType::Trader] = 4;
            major.city.stockpile[ResourceKind::Timber] = capacity;
            major.economy.ledger.remembered_trade_offers_by_resource = default();
            major
        });
        parts.nations = NationRecords::new(majors, indexmap::IndexMap::new());
        let mut app = crate::ui::test_support::retail_app(AppState::Trade)?;
        crate::ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.add_plugins(TradePlugin);
        app.update();
        let rows = trade_rows(
            app.world_mut()
                .query::<&generated::Trade2009>()
                .single(app.world())?,
        );
        let sale = rows[TradeCommodity::Timber];
        let idle = rows[TradeCommodity::Clothing];
        let sale_fill = app.world().get::<AmountBarParts>(sale.bar).unwrap().fill;
        for tab in [sale.offr, idle.card] {
            assert_eq!(
                app.world().get::<ButtonClickSound>(tab).unwrap().0,
                SoundId::new(17001)
            );
        }
        app.world_mut().trigger(Activate { entity: sale.offr });
        app.update();
        assert_eq!(
            app.world().get::<Text>(sale.sell).unwrap().0,
            capacity.to_string()
        );
        let fill = app.world().get::<Node>(sale_fill).unwrap();
        assert_eq!(
            (fill.left, fill.width, fill.height),
            (px(0), px(100), px(5))
        );
        let color = app.world().get::<TextColor>(sale.sell).unwrap();
        assert_eq!(color.0, Color::srgb_u8(255, 255, 255));
        assert_eq!(app.world().get::<Node>(sale.offr).unwrap().width, px(65));

        let last_changed = |world: &World| {
            (
                world
                    .entity(sale.offr)
                    .get_ref::<ImageNode>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(idle.sell)
                    .get_ref::<Text>()
                    .unwrap()
                    .last_changed(),
                world
                    .entity(idle.card)
                    .get_ref::<Visibility>()
                    .unwrap()
                    .last_changed(),
            )
        };
        let before = last_changed(app.world());
        // A held arrow can repeat at the sale ceiling. It must leave
        // the game alone, even when the button itself is enabled.
        let game = GameSnapshot::capture(app.world());
        app.world_mut().trigger(Step { entity: sale.rght });
        app.update();
        assert!(GameSnapshot::capture(app.world()) == game);
        app.world_mut().trigger(Step { entity: sale.left });
        app.update();
        assert_eq!(
            app.world().get::<Text>(sale.sell).unwrap().0,
            (capacity - 1).to_string()
        );
        let fill = app.world().get::<Node>(sale_fill).unwrap();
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
                entity: rows[commodity].card,
            });
            app.world_mut().flush();
        }
        // The fifth click arrives before the renderer hides the idle tabs.
        let game = GameSnapshot::capture(app.world());
        app.world_mut().trigger(Activate { entity: idle.card });
        app.update();
        assert!(GameSnapshot::capture(app.world()) == game);
        assert_eq!(
            app.world().get::<Visibility>(idle.card),
            Some(&Visibility::Hidden)
        );
        app.world_mut().trigger(Activate {
            entity: rows[TradeCommodity::Iron].card,
        });
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(idle.card),
            Some(&Visibility::Inherited)
        );
        Ok(())
    }
}
