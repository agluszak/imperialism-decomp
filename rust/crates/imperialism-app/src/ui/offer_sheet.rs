use super::deal_book::{DealBookView, bind_offer_book};
use super::game_shell::bind_game_status_display;
use super::hover_help::bind_hover_help_texts;
use super::input::{ScreenAction, bind_screen_action, screen_control_accepts_input};
use super::linger::spawn_text_notice;
use super::retail::RetailUiAssets;
use super::retail::resources::ResourceKindRetailResources;
use super::session::{Briefings, TurnResponse, next_prompt};
use super::widgets::RetailPictureSwap;
use super::{format_currency, generated};
use crate::AppState;
use bevy::input_focus::AutoFocus;
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::prelude::*;
use bevy::text::{EditableText, EditableTextFilter, TextCursorStyle};
use bevy::ui::{Checked, InteractionDisabled};
use bevy::ui_widgets::{SelectAllOnFocus, TextInput, checkbox_self_update};
use imperialism_model::*;
use imperialism_simulation::*;

const OFFER_STRING_GROUP: u16 = 0x2740;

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
        );
    }
}

fn spawn_offer_sheet(mut commands: Commands) {
    let root = commands.spawn_scene(generated::flagview_8500()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::OfferSheet));
}

fn bind_offer_sheet(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Flagview8500), Added<generated::Flagview8500>>,
    images: Query<&ImageNode>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    deal_books: Query<&DealBook>,
    aid: Query<&AidAllocation>,
    credits: Query<&Credit>,
    budgets: Query<&BudgetPool>,
    military_budgets: Query<&MilitaryBudget>,
) {
    let (root, scene) = *scene;
    bind_offer_book(
        &mut commands,
        root,
        scene,
        &mut assets,
        &turn,
        &market,
        &technology,
        &nations,
        &names,
        &deal_books,
        &aid,
        &credits,
        &budgets,
        &military_budgets,
    );
    bind_screen_action(
        &mut commands,
        scene.quer,
        |_: On<ScreenAction>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::OfferSheet);
        },
    );
    bind_hover_help_texts(
        &mut commands,
        [
            (scene.quer, assets.ui_string(0x2730, 3)),
            (scene.form, assets.ui_string(0x2764, 0x12)),
            (scene.mpic, assets.ui_string(OFFER_STRING_GROUP, 1)),
            (scene.done, assets.ui_string(OFFER_STRING_GROUP, 5)),
            (scene.reje, assets.ui_string(OFFER_STRING_GROUP, 6)),
            (scene.acce, assets.ui_string(OFFER_STRING_GROUP, 7)),
        ],
    );
    // HoverHelpBar + recovered curs / offe/purT/unit/noof/purc/mCap/info styles
    // come from codegen / Windows deltas (including STR# 0x2740 index 10 on info).
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    for (control, offset) in [(scene.purt, 0xe), (scene.unit, 0xf)] {
        commands
            .entity(control)
            .insert(Text::new(assets.ui_string(OFFER_STRING_GROUP, offset)));
    }
    let minister = scene.form;
    commands.entity(minister).remove::<InteractionDisabled>();
    bind_screen_action(
        &mut commands,
        minister,
        (|_: On<ScreenAction>, mut briefings: ResMut<Briefings>| briefings.0.cycle_trade_advice())
            .pipe(render_advice),
    );
    let accept = scene.acce;
    let reject = scene.reje;
    let purc = scene.purc;
    let stop_buying = scene.nomo;
    commands.entity(accept).remove::<InteractionDisabled>();
    commands.entity(reject).remove::<InteractionDisabled>();
    bind_offer_answer(&mut commands, accept, true);
    bind_offer_answer(&mut commands, reject, false);
    super::window::bind_modal_keys(&mut commands, root, Some(accept), Some(reject));
    // TToggleButton::Select shows the recovered picture only when selected.
    // Keep the unchecked hit area available to Bevy picking.
    let mark = images.get(stop_buying).expect("bound stop-buying mark");
    commands
        .entity(stop_buying)
        .remove::<InteractionDisabled>()
        .insert(RetailPictureSwap {
            idle: bevy::image::TRANSPARENT_IMAGE_HANDLE,
            active: mark.image.clone(),
        })
        .observe(checkbox_self_update.run_if(screen_control_accepts_input(stop_buying)));
    commands.entity(purc).remove::<Text>().insert((
        TextInput,
        TabIndex(0),
        SelectAllOnFocus,
        AutoFocus,
        TextCursorStyle::default(),
        EditableTextFilter::new(|character| character.is_ascii_digit() || character == '-'),
    ));
}

fn render_advice(
    scene: Single<&generated::Flagview8500>,
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    (names, statuses, trade_policies): (
        Query<&CountryName>,
        Query<&CountryStatus>,
        Query<&TradePolicies>,
    ),
    (holdings, needs, ledgers): (
        Query<&Holdings>,
        Query<&TransportNeeds>,
        Query<&TradeLedger>,
    ),
    (pending_actions, city_orders): (Query<&PendingActions>, Query<&CityOrders>),
    (production, stockpiles, workforces, city_phases): (
        Query<&Production>,
        Query<&Stockpile>,
        Query<&Workforce>,
        Query<&CityPhase>,
    ),
    continuation: Res<TurnContinuation>,
    briefings: Res<Briefings>,
    assets: Res<crate::RetailAssetsResource>,
    mut advice: Query<(&mut Text, &mut TextLayout)>,
) {
    let (mut text, mut layout) = advice.get_mut(scene.info).expect("bound trade advice");
    let level = briefings.0.trade_advice_detail_level();
    if level == 0 {
        text.0 = assets.get_string(OFFER_STRING_GROUP, 9);
        layout.justify = Justify::Center;
        return;
    }
    let offer = pending_trade_offer(&continuation).expect("trade advice requires an offer");
    let name = |nation| {
        nations
            .get(nation, &names)
            .map(|name| name.0.as_str())
            .unwrap_or_default()
    };
    let advice = trade_advice(
        offer,
        &diplomacy,
        &nations,
        &statuses,
        &holdings,
        &needs,
        &ledgers,
        &pending_actions,
        &city_orders,
        &production,
        &stockpiles,
        &workforces,
        &city_phases,
    );
    let partner = MajorNationId::from_nation(offer.seller)
        .is_none()
        .then(|| MinorNationId::new(offer.seller.get()))
        .and_then(|seller| {
            favorite_trade_partner(
                seller,
                &turn,
                &diplomacy,
                &nations,
                &statuses,
                &trade_policies,
            )
        });
    text.0 = trade_advice_text(&assets, level, offer, advice, partner, name);
    layout.justify = Justify::Left;
}

fn render_offer_sheet(
    scene: Single<&generated::Flagview8500>,
    book: Single<&mut DealBookView>,
    mut commands: Commands,
    mut amounts: Query<&mut EditableText>,
    mut texts: Query<&mut Text>,
    mut images: Query<&mut ImageNode>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    capacities: Query<&NationCapacities>,
    continuation: Res<TurnContinuation>,
) {
    // Enter and Escape can answer an offer while its book is open.
    // Always show the editor when presenting the next offer.
    book.into_inner().set_if_neq(DealBookView::Home);

    let offer =
        pending_trade_offer(&continuation).expect("Offer Sheet requires a core trade continuation");
    let seller = nations
        .get(offer.seller, &names)
        .map(|name| name.0.as_str())
        .unwrap_or_default();
    let commodity = assets.string(offer.commodity.resource().name_string());
    let amount = offer.amount.to_string();
    let price = format_currency(i32::from(offer.price));
    texts.get_mut(scene.offe).expect("bound offer text").0 = assets.fill_brackets(
        &assets.get_string(OFFER_STRING_GROUP, 0xc),
        &[seller, &amount, &commodity, &price],
    );
    texts.get_mut(scene.noof).expect("bound no-offer label").0 =
        assets.fill_brackets(&assets.get_string(OFFER_STRING_GROUP, 0xf), &[&commodity]);

    texts
        .get_mut(scene.mcap)
        .expect("bound merchant capacity")
        .0 = nations
        .read(turn.active_major_nation(), &capacities)
        .available_merchant
        .to_string();
    *amounts.get_mut(scene.purc).expect("bound offer quantity") = EditableText {
        max_characters: Some(6),
        allow_newlines: false,
        ..EditableText::new(purchase_limit(offer).to_string())
    };
    images.get_mut(scene.icon).expect("bound offer icon").image =
        assets.keyed_picture(offer.commodity.resource().material_picture(), 0x10);
    commands.entity(scene.nomo).remove::<Checked>();
}

fn trade_advice_text<'a>(
    assets: &crate::RetailAssetsResource,
    level: i16,
    offer: PendingTradeOffer,
    advice: TradeAdvice,
    partner: Option<MajorNationId>,
    name: impl Fn(NationId) -> &'a str,
) -> String {
    let seller = name(offer.seller);
    let commodity = &*assets.string(offer.commodity.resource().name_string());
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
        return message;
    }
    let mut message = if MajorNationId::from_nation(offer.seller).is_some() {
        clause(8, &[seller])
    } else if partner.map(MajorNationId::nation) == Some(offer.buyer) {
        clause(14, &[seller])
    } else {
        let partner = partner
            .map(|partner| name(partner.nation()))
            .unwrap_or_default();
        clause(9, &[seller, partner])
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
    message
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
    let answer = move |_: On<ScreenAction>,
                       scene: Single<&generated::Flagview8500>,
                       amounts: Query<&EditableText>,
                       stop_buying: Query<Has<Checked>>,
                       continuation: Res<TurnContinuation>,
                       turn: TurnResponse,
                       assets: Res<crate::RetailAssetsResource>,
                       mut commands: Commands| {
        let Some(offer) = pending_trade_offer(&continuation) else {
            return;
        };
        let amount = if accept {
            let input = amounts.get(scene.purc).expect("bound offer quantity");
            let Some(amount) = purchase_quantity(&input.value().to_string(), purchase_limit(offer))
            else {
                let body = if offer.amount > offer.price {
                    assets.fill_brackets(
                        &assets.get_string(OFFER_STRING_GROUP, 0x11),
                        &[&purchase_limit(offer).to_string()],
                    )
                } else {
                    assets.get_string(OFFER_STRING_GROUP, 0x10)
                };
                spawn_text_notice(&mut commands, AppState::OfferSheet, None, body);
                return;
            };
            amount
        } else {
            0
        };
        let stop_buying = stop_buying
            .get(scene.nomo)
            .expect("bound stop-buying checkbox");
        turn.answer(TurnAnswer::Trade {
            quantity: amount,
            stop_buying,
        });
    };
    bind_screen_action(commands, button, answer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{self, OPTIONS, beginning_of_game_parts, player_trade_order};
    use bevy::ui_widgets::{Activate, CheckboxPlugin, ToggleChecked, ValueChange};
    use indexmap::IndexMap;

    fn offer_sheet_app() -> anyhow::Result<(App, GameSnapshot)> {
        let mut parts = beginning_of_game_parts();
        let buyer =
            MajorNationId::from_nation(parts.turn.active_nation).expect("active nation is a major");
        let seller = MajorNationId::new(if buyer.get() == 0 { 1 } else { 0 });
        let majors = MajorNationTable::from_fn(|nation| {
            let mut major = parts.nations.major(nation).clone();
            major.city.output_counts.ship_order_count_by_type[ShipType::Trader] = 2;
            major.city.output_counts.ship_order_count_by_type[ShipType::Paddlewheeler] = 1;
            major.city.output_counts.ship_order_count_by_type[ShipType::Freighter] = 1;
            major.city.stockpile[ResourceKind::Clothing] = 10;
            major.city.stockpile[ResourceKind::Furniture] = 10;
            major.city.stockpile[ResourceKind::Timber] = 12;
            major.common.treasury.0 = 20_000;
            if nation == buyer {
                major.economy.ledger.remembered_trade_offers_by_resource[ResourceKind::Clothing] =
                    -1;
                major.economy.ledger.remembered_trade_offers_by_resource[ResourceKind::Furniture] =
                    -1;
                major.economy.ledger.remembered_trade_offers_by_resource[ResourceKind::Timber] = 5;
            }
            if nation == seller {
                major.economy.ledger.remembered_trade_offers_by_resource[ResourceKind::Clothing] =
                    4;
                major.economy.ledger.remembered_trade_offers_by_resource[ResourceKind::Furniture] =
                    2;
            }
            major
        });
        parts.nations = NationRecords::new(majors, IndexMap::new());
        let state = &mut parts.with_loaded_stacks().start();
        assert!(matches!(begin_trade_phase(state), TradeProgress::Offer(_)));
        let state = GameSnapshot::capture(state);
        let mut app = crate::ui::test_support::retail_app(AppState::OfferSheet)?;
        crate::ui::insert_game_session_world(app.world_mut(), state.clone());
        app.add_plugins((CheckboxPlugin, OfferSheetPlugin, crate::ui::DealBookPlugin));
        app.update();
        Ok((app, state))
    }

    fn sheet(app: &mut App) -> generated::Flagview8500 {
        test_support::scene(app.world_mut())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn browse_trade_book_and_return_to_an_edited_offer() -> anyhow::Result<()> {
        use bevy::input::{
            ButtonState,
            keyboard::{Key, KeyboardInput},
        };
        use bevy::input_focus::FocusedInput;

        let (mut app, state) = offer_sheet_app()?;
        let window = app.world_mut().spawn(Window::default()).id();
        let generated::Flagview8500 {
            shee: sheet,
            book,
            tabs,
            done,
            purc: amount,
            nomo: stop,
            titl: title,
            tsol: sold,
            tbou: bought,
            ..
        } = sheet(&mut app);
        let world = app.world_mut();
        assert_eq!(world.get::<Visibility>(book), Some(&Visibility::Hidden));
        assert_eq!(
            world.get::<ImageNode>(stop).unwrap().image,
            bevy::image::TRANSPARENT_IMAGE_HANDLE
        );
        world.entity_mut(amount).insert(EditableText::new("1"));
        world.trigger(ValueChange {
            source: stop,
            value: true,
            is_final: true,
        });
        let select = |world: &mut World, row: f32| {
            let y = (25. * row + 12.) / 423. - 0.5;
            world.trigger(crate::ui::test_support::primary_click(
                tabs,
                Vec2::new(0.0, y),
            ));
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
        assert_eq!(
            world.get::<ImageNode>(stop).unwrap().image,
            world.get::<RetailPictureSwap>(stop).unwrap().active
        );
        assert_eq!(GameSnapshot::capture(world), state);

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
        let state = &mut state.start();
        answer(
            TurnAnswer::Trade {
                quantity: 0,
                stop_buying: true,
            },
            OPTIONS,
            state,
        )
        .unwrap();
        let world = app.world();
        assert_eq!(GameSnapshot::capture(world), GameSnapshot::capture(state));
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
    fn stop_buying_checkbox_toggles_the_mark_and_clears_the_bid_on_purchase() -> anyhow::Result<()>
    {
        let (mut app, state) = offer_sheet_app()?;
        let stop = sheet(&mut app).nomo;
        let accept = sheet(&mut app).acce;
        let world = app.world_mut();
        let mark_visible = |world: &World| {
            world.get::<ImageNode>(stop).unwrap().image != bevy::image::TRANSPARENT_IMAGE_HANDLE
        };
        assert!(!mark_visible(world));
        for checked in [true, false, true] {
            world.trigger(ToggleChecked { entity: stop });
            world.flush();
            assert_eq!(world.get::<Checked>(stop).is_some(), checked);
            assert_eq!(mark_visible(world), checked);
        }
        let offer = pending_trade_offer(&state.continuation).unwrap();
        let buyer = MajorNationId::from_nation(offer.buyer).unwrap();
        assert_eq!(
            player_trade_order(buyer, offer.commodity, world),
            PlayerTradeOrder::Buy
        );
        world.trigger(Activate { entity: accept });
        world.trigger(Activate { entity: accept });
        world.flush();
        let answer = TurnAnswer::Trade {
            quantity: purchase_limit(offer),
            stop_buying: true,
        };
        let state = &mut state.start();
        imperialism_simulation::answer(answer, OPTIONS, state).unwrap();
        let game = GameSnapshot::capture(world);
        assert_eq!(
            player_trade_order(buyer, offer.commodity, world),
            PlayerTradeOrder::None
        );
        assert_eq!(game, GameSnapshot::capture(state));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn minister_cycles_advice_without_touching_the_purchase() -> anyhow::Result<()> {
        let (mut app, state) = offer_sheet_app()?;
        let scene = sheet(&mut app);
        let (info, amount, stop) = (scene.info, scene.purc, scene.nomo);
        let input = app.world().entity(amount);
        assert!(input.contains::<TextInput>());
        assert!(input.contains::<TabIndex>());
        assert!(!input.contains::<Text>());
        for (entity, label) in [(scene.purt, "Purchase"), (scene.unit, "units")] {
            assert_eq!(app.world().get::<Text>(entity).unwrap().0, label);
        }
        let minister = sheet(&mut app).form;
        assert!(app.world().get::<InteractionDisabled>(minister).is_none());
        let initial = app.world().get::<Text>(info).unwrap().0.clone();
        assert!(initial.starts_with("Purchase ") && !initial.contains('['));
        app.world_mut()
            .entity_mut(amount)
            .insert(EditableText::new("1"));
        app.world_mut().trigger(ToggleChecked { entity: stop });
        test_support::touch_game(app.world_mut());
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
        assert_eq!(GameSnapshot::capture(app.world()), state);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn invalid_quantity_owns_input_until_dismissed_and_preserves_the_edit() -> anyhow::Result<()> {
        let (mut app, state) = offer_sheet_app()?;
        let accept = sheet(&mut app).acce;
        let reject = sheet(&mut app).reje;
        let minister = sheet(&mut app).form;
        let help = sheet(&mut app).quer;
        let input = sheet(&mut app).purc;
        let stop = sheet(&mut app).nomo;
        let level = app
            .world()
            .resource::<Briefings>()
            .0
            .trade_advice_detail_level();
        app.world_mut()
            .entity_mut(input)
            .insert(EditableText::new("-1"));
        app.world_mut().trigger(ToggleChecked { entity: stop });
        for entity in [accept, accept, reject, minister, help] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        let modal = app
            .world_mut()
            .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
            .single(app.world())?;
        let notice = test_support::scene::<generated::Linger2020>(app.world_mut());
        let (dismiss, cancel) = (notice.okay, notice.cncl);
        assert_eq!(
            app.world().get::<Visibility>(cancel),
            Some(&Visibility::Hidden)
        );
        assert!(app.world().get::<InteractionDisabled>(cancel).is_some());
        app.world_mut().trigger(ToggleChecked { entity: stop });
        for entity in [accept, reject, minister, help, dismiss] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert!(app.world().get_entity(modal).is_err());
        assert_eq!(GameSnapshot::capture(app.world()), state);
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
        app.world_mut().flush();
        let state = &mut state.start();
        answer(
            TurnAnswer::Trade {
                quantity: 0,
                stop_buying: true,
            },
            OPTIONS,
            state,
        )
        .unwrap();
        assert_eq!(
            GameSnapshot::capture(app.world()),
            GameSnapshot::capture(state)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_activation_cannot_answer_an_unseen_offer() -> anyhow::Result<()> {
        let (mut app, state) = offer_sheet_app()?;
        let reject = sheet(&mut app).reje;
        let quantity = sheet(&mut app).purc;
        let stop = sheet(&mut app).nomo;
        app.world_mut()
            .entity_mut(quantity)
            .insert(EditableText::new("0"));
        let initial = pending_trade_offer(&state.continuation).unwrap();
        app.world_mut().trigger(ValueChange {
            source: stop,
            value: true,
            is_final: true,
        });
        let state = &mut state.start();
        answer(
            TurnAnswer::Trade {
                quantity: 0,
                stop_buying: true,
            },
            OPTIONS,
            state,
        )
        .unwrap();
        app.world_mut().trigger(Activate { entity: reject });
        let next = pending_trade_offer(state.resource()).expect("fixture has a second commodity");
        assert_ne!(initial.commodity, next.commodity);
        app.world_mut().trigger(Activate { entity: reject });
        app.world_mut().flush();
        assert_eq!(
            GameSnapshot::capture(app.world()),
            GameSnapshot::capture(state)
        );
        // AI sellers may make further offers. Compare each pair of activations
        // to exactly one core reply, including the final one that closes the sheet.
        while let Some(offer) = pending_trade_offer(state.resource()) {
            app.update();
            assert_eq!(
                app.world()
                    .get::<EditableText>(quantity)
                    .unwrap()
                    .value()
                    .to_string(),
                purchase_limit(offer).to_string()
            );
            assert!(app.world().get::<Checked>(stop).is_none());
            answer(
                TurnAnswer::Trade {
                    quantity: 0,
                    stop_buying: false,
                },
                OPTIONS,
                state,
            )
            .unwrap();
            app.world_mut().trigger(Activate { entity: reject });
            app.world_mut().trigger(Activate { entity: reject });
            app.world_mut().flush();
            assert_eq!(
                GameSnapshot::capture(app.world()),
                GameSnapshot::capture(state)
            );
        }
        Ok(())
    }
}
