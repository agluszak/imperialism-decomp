use super::deal_book::{DealBookView, bind_offer_book};
use super::format_currency;
use super::game_shell::bind_game_status_display;
use super::generated;
use super::hover_help::bind_hover_help_texts;
use super::linger::{bind_linger_dialog, spawn_linger_dialog};
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailTextAssets, RetailTree, RetailUiAssets};
use super::session::{Briefings, GameSession, TurnResponse, next_prompt, screen_accepts_input};
use crate::AppState;
use bevy::input_focus::AutoFocus;
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::prelude::*;
use bevy::text::{EditableText, EditableTextFilter, TextCursorStyle};
use bevy::ui::{Checked, InteractionDisabled};
use bevy::ui_widgets::{Activate, SelectAllOnFocus, TextInput, checkbox_self_update};
use imperialism_core::*;
use imperialism_formats::fourcc;

const OFFER_STRING_GROUP: u16 = 0x2740;

#[derive(Component)]
struct OfferSheetRoot;

#[derive(Component)]
struct OfferSheetView {
    offer: Entity,
    advice: Entity,
    /// Reserved until the dialog is spawned and owns input.
    pending_notice: Option<Entity>,
    no_offer: Entity,
    merchant_capacity: Entity,
    amount: Entity,
    icon: Entity,
    stop_buying: Entity,
}

pub(crate) struct OfferSheetPlugin;

impl Plugin for OfferSheetPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::OfferSheet),
            (
                spawn_offer_sheet,
                bind_offer_sheet,
                render_offer_sheet,
                render_advice,
            )
                .chain(),
        )
        .add_systems(
            next_prompt(AppState::OfferSheet),
            (render_offer_sheet, render_advice),
        )
        .add_systems(
            Update,
            (bind_invalid_quantity, sync_stop_buying_mark).run_if(in_state(AppState::OfferSheet)),
        );
    }
}

fn spawn_offer_sheet(mut commands: Commands) {
    let root = commands.spawn_scene(generated::flagview_8500()).id();
    commands
        .entity(root)
        .insert((OfferSheetRoot, DespawnOnExit(AppState::OfferSheet)));
}

fn bind_offer_sheet(
    mut commands: Commands,
    root: Single<Entity, Added<OfferSheetRoot>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let root = *root;
    bind_offer_book(&mut commands, root, &tree, &mut assets, &session);
    commands.entity(tree.find(root, fourcc!("quer"))).observe(
        (|_: On<Activate>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::OfferSheet);
        })
        .run_if(screen_accepts_input()),
    );
    bind_hover_help_texts(
        &mut commands,
        root,
        &tree,
        [
            (fourcc!("quer"), assets.ui_string(0x2730, 3)),
            (fourcc!("ForM"), assets.ui_string(0x2764, 0x12)),
            (fourcc!("mPic"), assets.ui_string(OFFER_STRING_GROUP, 1)),
            (fourcc!("done"), assets.ui_string(OFFER_STRING_GROUP, 5)),
            (fourcc!("reje"), assets.ui_string(OFFER_STRING_GROUP, 6)),
            (fourcc!("acce"), assets.ui_string(OFFER_STRING_GROUP, 7)),
        ],
    );
    // HoverHelpBar + recovered curs / offe/purT/unit/noof/purc/mCap/info styles
    // come from codegen / Windows deltas (including STR# 0x2740 index 10 on info).
    bind_game_status_display(&mut commands, &assets, root, &tree);
    for (tag, offset) in [(fourcc!("purT"), 0xe), (fourcc!("unit"), 0xf)] {
        commands
            .entity(tree.find(root, tag))
            .insert(Text::new(assets.ui_string(OFFER_STRING_GROUP, offset)));
    }
    commands
        .entity(tree.find(root, fourcc!("ForM")))
        .remove::<InteractionDisabled>()
        .observe(
            (|_: On<Activate>, mut briefings: ResMut<Briefings>| briefings.0.cycle_trade_advice())
                .pipe(render_advice)
                .run_if(offer_accepts_input()),
        );
    let accept = tree.find(root, fourcc!("acce"));
    let reject = tree.find(root, fourcc!("reje"));
    let purc = tree.find(root, fourcc!("purc"));
    let nomo = tree.find(root, fourcc!("nomo"));
    commands.entity(accept).remove::<InteractionDisabled>();
    commands.entity(reject).remove::<InteractionDisabled>();
    bind_offer_answer(&mut commands, accept, true);
    bind_offer_answer(&mut commands, reject, false);
    super::window::bind_modal_keys(&mut commands, root, Some(accept), Some(reject));
    commands
        .entity(nomo)
        .remove::<(Checked, InteractionDisabled)>()
        .observe(checkbox_self_update.run_if(screen_accepts_input()));
    commands.entity(purc).remove::<Text>().insert((
        TextInput,
        TabIndex(0),
        SelectAllOnFocus,
        AutoFocus,
        TextCursorStyle::default(),
        EditableTextFilter::new(|character| character.is_ascii_digit() || character == '-'),
    ));
    commands.entity(root).insert(OfferSheetView {
        offer: tree.find(root, fourcc!("offe")),
        advice: tree.find(root, fourcc!("info")),
        pending_notice: None,
        no_offer: tree.find(root, fourcc!("noof")),
        merchant_capacity: tree.find(root, fourcc!("mCap")),
        amount: purc,
        icon: tree.find(root, fourcc!("icon")),
        stop_buying: nomo,
    });
}

fn offer_accepts_input() -> impl SystemCondition<()> {
    screen_accepts_input().and_then(|view: Single<&OfferSheetView>| view.pending_notice.is_none())
}

fn render_advice(
    view: Single<&OfferSheetView>,
    session: Res<GameSession>,
    briefings: Res<Briefings>,
    assets: Res<crate::RetailAssetsResource>,
    mut advice: Query<(&mut Text, &mut TextLayout)>,
) {
    let (mut text, mut layout) = advice.get_mut(view.advice).expect("bound trade advice");
    (text.0, layout.justify) = trade_advice(
        &assets,
        &session.game,
        briefings.0.trade_advice_detail_level(),
    );
}

fn sync_stop_buying_mark(
    view: Single<&OfferSheetView>,
    mut marks: Query<(&mut ImageNode, Has<Checked>)>,
) {
    // TToggleButton::Select hides the mark, but its hit target stays active.
    let (image, marked) = marks
        .get_mut(view.stop_buying)
        .expect("bound stop-buying mark");
    image
        .map_unchanged(|node| &mut node.color)
        .set_if_neq(if marked { Color::WHITE } else { Color::NONE });
}

fn render_offer_sheet(
    view: Single<&OfferSheetView>,
    mut book: Single<&mut DealBookView>,
    mut commands: Commands,
    mut amounts: Query<&mut EditableText>,
    mut texts: Query<&mut Text>,
    mut images: Query<&mut ImageNode>,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    // Enter and Escape can answer an offer while its book is open.
    // Always show the editor when presenting the next offer.
    book.go_home();
    let game = &session.game;
    let offer = game
        .pending_trade_offer()
        .expect("Offer Sheet requires a core trade continuation");
    let seller = game
        .nations()
        .display_name(offer.seller)
        .unwrap_or_default();
    let commodity = assets.string(offer.commodity.resource().name_string());
    let amount = offer.amount.to_string();
    let price = format_currency(i32::from(offer.price));
    texts.get_mut(view.offer).expect("bound offer text").0 = assets.fill_brackets(
        &assets.get_string(OFFER_STRING_GROUP, 0xc),
        &[seller, &amount, &commodity, &price],
    );
    texts
        .get_mut(view.no_offer)
        .expect("bound no-offer label")
        .0 = assets.fill_brackets(&assets.get_string(OFFER_STRING_GROUP, 0xf), &[&commodity]);
    let major = game.nations().major(session.active_major_nation());
    texts
        .get_mut(view.merchant_capacity)
        .expect("bound merchant capacity")
        .0 = major.economy.capacities.available_merchant.to_string();
    *amounts.get_mut(view.amount).expect("bound offer quantity") = EditableText {
        max_characters: Some(6),
        allow_newlines: false,
        ..EditableText::new(purchase_limit(offer).to_string())
    };
    images.get_mut(view.icon).expect("bound offer icon").image =
        assets.keyed_picture(offer.commodity.resource().material_picture(), 0x10);
    commands.entity(view.stop_buying).remove::<Checked>();
}

fn trade_advice(
    assets: &crate::RetailAssetsResource,
    game: &GameState,
    level: i16,
) -> (String, Justify) {
    if level == 0 {
        return (assets.get_string(OFFER_STRING_GROUP, 9), Justify::Center);
    }
    let offer = game
        .pending_trade_offer()
        .expect("trade advice requires an offer");
    let seller = game
        .nations()
        .display_name(offer.seller)
        .unwrap_or_default();
    let commodity = &*assets.string(offer.commodity.resource().name_string());
    let advice = offer.advice(game);
    let clause =
        |offset, args: &[&str]| assets.fill_brackets(&assets.get_string(0x2764, offset), args);
    if level == 1 {
        let diplomatic = advice.improves_relations();
        let need = advice.needs_goods();
        let mut message = String::new();
        if diplomatic || need {
            message += &clause(0, &[]);
            if diplomatic {
                let mission = if advice.mission == DiplomaticMissionLevel::Embassy {
                    1
                } else {
                    2
                };
                message += &clause(mission, &[seller]);
            }
            message += &clause(if need { 3 } else { 4 }, &[commodity]);
        } else {
            if advice.colony {
                message += &clause(16, &[seller]);
            } else {
                message += &clause(5, &[]);
                message += &clause(6, &[seller]);
            }
            message += &clause(7, &[commodity]);
        }
        return (message, Justify::Left);
    }
    let mut message = if MajorNationId::from_nation(offer.seller).is_some() {
        clause(8, &[seller])
    } else {
        let partner = game.favorite_trade_partner(MinorNationId::new(offer.seller.get()));
        if partner.map(MajorNationId::nation) == Some(offer.buyer) {
            clause(14, &[seller])
        } else {
            let name = partner
                .and_then(|id| game.nations().display_name(id.nation()))
                .unwrap_or_default();
            clause(9, &[seller, name])
        }
    };
    let verdict = match advice.mission {
        DiplomaticMissionLevel::Embassy if advice.colony => 15,
        DiplomaticMissionLevel::Embassy => 10,
        DiplomaticMissionLevel::TradeConsulate => 11,
        DiplomaticMissionLevel::None => 12,
    };
    message += &clause(verdict, &[seller]);
    message += &clause(
        13,
        &[
            commodity,
            &advice.warehouse.to_string(),
            &advice.industrial_need.to_string(),
            &advice.transport.to_string(),
            &advice.purchased.to_string(),
        ],
    );
    (message, Justify::Left)
}

// TGreatPower::ReplyToTradeOffer passes the unit price as the fourth
// PoseOfferSheet argument. The editor clamps to it, but the prose still
// displays the full quantity available from the seller.
fn purchase_limit(offer: PendingTradeOffer) -> i16 {
    offer.amount.min(offer.price)
}

fn purchase_quantity(input: &str, offered: i16) -> Option<i16> {
    input
        .parse::<i16>()
        .ok()
        .filter(|amount| (0..=offered).contains(amount))
}

fn bind_offer_answer(commands: &mut Commands, button: Entity, accept: bool) {
    let answer = move |_: On<Activate>,
                       mut view: Single<&mut OfferSheetView>,
                       amounts: Query<&EditableText>,
                       stop_buying: Query<Has<Checked>>,
                       turn: TurnResponse,
                       mut commands: Commands| {
        let Some(offer) = turn.game().pending_trade_offer() else {
            return;
        };
        let amount = if accept {
            let input = amounts.get(view.amount).expect("bound offer quantity");
            let Some(amount) = purchase_quantity(&input.value().to_string(), purchase_limit(offer))
            else {
                view.pending_notice =
                    Some(spawn_linger_dialog(&mut commands, (), AppState::OfferSheet));
                return;
            };
            amount
        } else {
            0
        };
        let stop_buying = stop_buying
            .get(view.stop_buying)
            .expect("bound stop-buying checkbox");
        turn.answer(|game| game.answer_trade_offer(amount, stop_buying));
    };
    commands
        .entity(button)
        .observe(answer.run_if(offer_accepts_input()));
}

fn bind_invalid_quantity(
    mut commands: Commands,
    session: Res<GameSession>,
    mut view: Single<&mut OfferSheetView, Changed<OfferSheetView>>,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    let Some(notice) = view.pending_notice else {
        return;
    };
    let linger = bind_linger_dialog(&mut commands, notice, &tree);
    let offer = session
        .game
        .pending_trade_offer()
        .expect("invalid quantity retains offer");
    let body = if offer.amount > offer.price {
        assets.fill_brackets(
            &assets.get_string(OFFER_STRING_GROUP, 0x11),
            &[&purchase_limit(offer).to_string()],
        )
    } else {
        assets.get_string(OFFER_STRING_GROUP, 0x10)
    };
    linger.set_notice_body(&mut commands, &assets, body);
    view.pending_notice = None;
}

#[cfg(test)]
mod tests {
    use super::super::retail::RetailTag;
    use super::*;
    use crate::ui::test_support::beginning_of_game_parts;
    use indexmap::IndexMap;

    fn fixture_state() -> GameState {
        let mut parts = beginning_of_game_parts();
        let buyer =
            MajorNationId::from_nation(parts.turn.active_nation).expect("active nation is a major");
        let seller = MajorNationId::new(if buyer.get() == 0 { 1 } else { 0 });
        let majors = MajorNationTable::from_fn(|nation| {
            let mut major = parts.nations.major(nation).clone();
            major.city.ship_order_count_by_type[ShipType::Trader] = 2;
            major.city.ship_order_count_by_type[ShipType::Paddlewheeler] = 1;
            major.city.ship_order_count_by_type[ShipType::Freighter] = 1;
            major.city.stockpile[ResourceKind::Clothing] = 10;
            major.city.stockpile[ResourceKind::Furniture] = 10;
            major.city.stockpile[ResourceKind::Timber] = 12;
            major.common.treasury = 20_000;
            if nation == buyer {
                major.economy.remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
                major.economy.remembered_trade_offers_by_resource[ResourceKind::Furniture] = -1;
                major.economy.remembered_trade_offers_by_resource[ResourceKind::Timber] = 5;
            }
            if nation == seller {
                major.economy.remembered_trade_offers_by_resource[ResourceKind::Clothing] = 4;
                major.economy.remembered_trade_offers_by_resource[ResourceKind::Furniture] = 2;
            }
            major
        });
        parts.nations = Nations::new(majors, IndexMap::new());
        GameState::from_parts(parts)
    }

    fn control(app: &mut App, tag: imperialism_formats::FourCc) -> Entity {
        app.world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find(|(_, id)| id.0 == tag)
            .expect("offer sheet control")
            .0
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn browse_trade_book_and_return_to_an_edited_offer() -> anyhow::Result<()> {
        use bevy::camera::NormalizedRenderTarget;
        use bevy::input::{
            ButtonState,
            keyboard::{Key, KeyboardInput},
        };
        use bevy::input_focus::FocusedInput;
        use bevy::picking::backend::HitData;
        use bevy::picking::events::{Pointer, PointerClick};
        use bevy::picking::pointer::{Location, PointerButton, PointerId};
        use bevy::ui_widgets::ValueChange;

        let mut state = fixture_state();
        assert!(matches!(state.begin_trade_phase(), TradeProgress::Offer(_)));
        let mut app = crate::ui::test_support::retail_app(AppState::OfferSheet)?;
        crate::ui::insert_game_session_world(app.world_mut(), state.clone());
        let window = app.world_mut().spawn(Window::default()).id();
        app.add_plugins((OfferSheetPlugin, crate::ui::DealBookPlugin));
        app.update();
        let [sheet, book, tabs, done, amount, stop, title, sold, bought] = [
            fourcc!("shee"),
            fourcc!("book"),
            fourcc!("tabs"),
            fourcc!("done"),
            fourcc!("purc"),
            fourcc!("nomo"),
            fourcc!("titL"),
            fourcc!("tsol"),
            fourcc!("tbou"),
        ]
        .map(|tag| control(&mut app, tag));
        let world = app.world_mut();
        assert_eq!(world.get::<Visibility>(book), Some(&Visibility::Hidden));
        assert_eq!(world.get::<ImageNode>(stop).unwrap().color, Color::NONE);
        world.entity_mut(amount).insert(EditableText::new("1"));
        world.trigger(ValueChange {
            source: stop,
            value: true,
            is_final: true,
        });
        let select = |world: &mut World, row: f32| {
            let y = (25. * row + 12.) / 423. - 0.5;
            world.trigger(PointerClick {
                entity: tabs,
                pointer: Pointer::new(
                    PointerId::Mouse,
                    Location {
                        target: NormalizedRenderTarget::None {
                            width: 31,
                            height: 423,
                        },
                        position: Vec2::ZERO,
                    },
                ),
                button: PointerButton::Primary,
                hit: HitData::new(Entity::PLACEHOLDER, 0., Some(Vec3::new(0., y, 0.)), None),
                duration: std::time::Duration::ZERO,
                count: 1,
            });
        };
        select(world, 0.);
        app.update();
        let world = app.world_mut();
        let sheet_node = world.get::<Node>(sheet).unwrap();
        assert_eq!((sheet_node.left, sheet_node.top), (px(2000), px(2000)));
        assert_eq!(world.get::<Visibility>(book), Some(&Visibility::Inherited));
        assert_eq!(world.get::<Node>(book).unwrap().left, px(58));
        assert!(world.get::<Children>(sold).is_some());
        assert!(world.get::<Children>(bought).is_some());
        let first = world.get::<Text>(title).unwrap().0.clone();
        select(world, 1.);
        app.update();
        assert_ne!(app.world().get::<Text>(title).unwrap().0, first);
        app.world_mut().trigger(Activate { entity: done });
        app.update();
        let world = app.world();
        assert_eq!(world.get::<Visibility>(book), Some(&Visibility::Hidden));
        let sheet_node = world.get::<Node>(sheet).unwrap();
        assert_eq!((sheet_node.left, sheet_node.top), (px(45), px(128)));
        assert_eq!(
            world
                .get::<EditableText>(amount)
                .unwrap()
                .value()
                .to_string(),
            "1"
        );
        assert!(world.get::<Checked>(stop).is_some());
        assert_eq!(world.get::<ImageNode>(stop).unwrap().color, Color::WHITE);
        assert_eq!(world.resource::<GameSession>().game, state);

        // TOfferDeskPicture::DoKeyEvent still answers the offer from the book.
        select(app.world_mut(), 0.);
        app.update();
        let key = KeyboardInput {
            key_code: KeyCode::Escape,
            logical_key: Key::Escape,
            state: ButtonState::Pressed,
            text: None,
            repeat: false,
            window,
        };
        app.world_mut()
            .trigger(FocusedInput::new(amount, key, window));
        app.update();
        state.answer_trade_offer(0, true);
        let world = app.world();
        assert_eq!(
            world.resource::<GameSession>().game.pending_trade_offer(),
            state.pending_trade_offer()
        );
        assert_eq!(world.get::<Visibility>(book), Some(&Visibility::Hidden));
        Ok(())
    }

    #[test]
    fn purchase_limit_uses_the_smaller_offer_desk_argument() {
        let mut offer = PendingTradeOffer {
            buyer: NationId::new(0),
            seller: NationId::new(1),
            commodity: TradeCommodity::Cotton,
            amount: 10,
            price: 8,
        };
        assert_eq!(purchase_limit(offer), 8);
        offer.amount = 5;
        assert_eq!(purchase_limit(offer), 5);
    }

    #[test]
    fn purchase_quantity_must_fit_the_offer() {
        assert_eq!(purchase_quantity("0", 3), Some(0));
        assert_eq!(purchase_quantity("3", 3), Some(3));
        for invalid in ["", "-1", "-", "4", "999999"] {
            assert_eq!(purchase_quantity(invalid, 3), None);
        }
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn minister_cycles_advice_without_touching_the_purchase() -> anyhow::Result<()> {
        let mut state = fixture_state();
        assert!(matches!(state.begin_trade_phase(), TradeProgress::Offer(_)));
        let mut app = crate::ui::test_support::retail_app(AppState::OfferSheet)?;
        crate::ui::insert_game_session_world(app.world_mut(), state.clone());
        app.add_plugins(OfferSheetPlugin);
        app.update();
        let view = app
            .world_mut()
            .query::<&OfferSheetView>()
            .single(app.world())?;
        let (info, amount, stop) = (view.advice, view.amount, view.stop_buying);
        let input = app.world().entity(amount);
        assert!(input.contains::<TextInput>());
        assert!(input.contains::<TabIndex>());
        assert!(!input.contains::<Text>());
        for (tag, label) in [(fourcc!("purT"), "Purchase"), (fourcc!("unit"), "units")] {
            let entity = control(&mut app, tag);
            assert_eq!(app.world().get::<Text>(entity).unwrap().0, label);
        }
        let minister = control(&mut app, fourcc!("ForM"));
        assert!(app.world().get::<InteractionDisabled>(minister).is_none());
        let initial = app.world().get::<Text>(info).unwrap().0.clone();
        assert!(initial.starts_with("Purchase ") && !initial.contains('['));
        app.world_mut()
            .entity_mut(amount)
            .insert(EditableText::new("1"));
        app.world_mut().entity_mut(stop).insert(Checked);
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        for (expected, justify) in [
            ("Industrial Need:", Justify::Left),
            ("Trade Book", Justify::Center),
            (initial.as_str(), Justify::Left),
        ] {
            app.world_mut().trigger(Activate { entity: minister });
            app.update();
            let message = &app.world().get::<Text>(info).unwrap().0;
            assert!(
                message.contains(expected) && !message.contains('['),
                "{message}"
            );
            assert_eq!(
                app.world().get::<TextLayout>(info).unwrap().justify,
                justify
            );
            assert_eq!(
                app.world()
                    .get::<EditableText>(amount)
                    .unwrap()
                    .value()
                    .to_string(),
                "1"
            );
            assert!(app.world().get::<Checked>(stop).is_some());
        }
        assert_eq!(app.world().resource::<GameSession>().game, state);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn invalid_quantity_owns_input_until_dismissed_and_preserves_the_edit() -> anyhow::Result<()> {
        use bevy::ecs::system::RunSystemOnce;

        let mut state = fixture_state();
        assert!(matches!(state.begin_trade_phase(), TradeProgress::Offer(_)));
        let mut app = crate::ui::test_support::retail_app(AppState::OfferSheet)?;
        crate::ui::insert_game_session_world(app.world_mut(), state.clone());
        app.add_plugins(OfferSheetPlugin);
        app.update();
        let accept = control(&mut app, fourcc!("acce"));
        let reject = control(&mut app, fourcc!("reje"));
        let minister = control(&mut app, fourcc!("ForM"));
        let input = control(&mut app, fourcc!("purc"));
        let stop = control(&mut app, fourcc!("nomo"));
        let level = app
            .world()
            .resource::<Briefings>()
            .0
            .trade_advice_detail_level();
        app.world_mut()
            .entity_mut(input)
            .insert(EditableText::new("-1"));
        app.world_mut().entity_mut(stop).insert(Checked);
        for entity in [accept, accept, reject, minister] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        let modal = app
            .world_mut()
            .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
            .single(app.world())?;
        let (dismiss, cancel) = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| {
                let view = tree.view(modal);
                (view.find(fourcc!("okay")), view.find(fourcc!("cncl")))
            })
            .unwrap();
        assert_eq!(
            app.world().get::<Visibility>(cancel),
            Some(&Visibility::Hidden)
        );
        assert!(app.world().get::<InteractionDisabled>(cancel).is_some());
        for entity in [accept, reject, minister, dismiss] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert!(app.world().get_entity(modal).is_err());
        assert_eq!(app.world().resource::<GameSession>().game, state);
        assert_eq!(
            app.world()
                .resource::<Briefings>()
                .0
                .trade_advice_detail_level(),
            level
        );
        assert_eq!(
            app.world()
                .get::<EditableText>(input)
                .unwrap()
                .value()
                .to_string(),
            "-1"
        );
        assert!(app.world().get::<Checked>(stop).is_some());
        app.world_mut().trigger(Activate { entity: reject });
        state.answer_trade_offer(0, true);
        assert_eq!(
            app.world()
                .resource::<GameSession>()
                .game
                .pending_trade_offer(),
            state.pending_trade_offer()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_activation_cannot_answer_an_unseen_offer() -> anyhow::Result<()> {
        let mut state = fixture_state();
        assert!(matches!(state.begin_trade_phase(), TradeProgress::Offer(_)));
        let mut app = crate::ui::test_support::retail_app(AppState::OfferSheet)?;
        crate::ui::insert_game_session_world(app.world_mut(), state.clone());
        app.add_plugins(OfferSheetPlugin);
        app.update();
        let reject = control(&mut app, fourcc!("reje"));
        let quantity = control(&mut app, fourcc!("purc"));
        let stop = control(&mut app, fourcc!("nomo"));
        app.world_mut()
            .entity_mut(quantity)
            .insert(EditableText::new("0"));
        app.world_mut().entity_mut(stop).insert(Checked);
        let pending = |world: &World| world.resource::<GameSession>().game.pending_trade_offer();
        let initial = pending(app.world()).unwrap();
        state.answer_trade_offer(0, true);
        app.world_mut().trigger(Activate { entity: reject });
        let next = state
            .pending_trade_offer()
            .expect("fixture has a second commodity");
        assert_ne!(initial.commodity, next.commodity);
        app.world_mut().trigger(Activate { entity: reject });
        assert_eq!(pending(app.world()), Some(next));
        // AI sellers may make further offers. Compare each pair of activations
        // to exactly one core reply, including the final one that closes the sheet.
        while let Some(offer) = state.pending_trade_offer() {
            app.update();
            assert_eq!(
                app.world()
                    .get::<EditableText>(quantity)
                    .unwrap()
                    .value()
                    .to_string(),
                offer.amount.to_string()
            );
            assert!(app.world().get::<Checked>(stop).is_none());
            state.answer_trade_offer(0, false);
            app.world_mut().trigger(Activate { entity: reject });
            app.world_mut().trigger(Activate { entity: reject });
            assert_eq!(pending(app.world()), state.pending_trade_offer());
        }
        Ok(())
    }
}
