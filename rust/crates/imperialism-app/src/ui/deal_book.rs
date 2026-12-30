use super::GameSession;
use super::RetailUiAssets;
use super::format_currency;
use super::game_shell::bind_game_status_display;
use super::generated;
use super::hover_help::HoverHelpText;
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailTextAssets, RetailTree, absolute_node};
use super::session::{TurnResponse, screen_accepts_input, screen_control_accepts_input};
use super::widgets::{PageIndex, set_control_visible};
use super::window::set_window_position;
use crate::AppState;
use crate::media::{ButtonClickSound, RetailAudioAssets};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::{Activate, Button as UiButton};
use imperialism_core::*;
use imperialism_formats::*;

const HISTORY_BACKGROUND: PictureId = PictureId::new(0x2260);
const CATEGORY_BACKGROUND: PictureId = PictureId::new(0x2263);
const OFFER_BACKGROUND: PictureId = PictureId::new(0x2152);
const OFFER_BOOK_BACKGROUND: PictureId = PictureId::new(0x226f);
const OFFER_TAB_STRIP_BASE: PictureId = PictureId::new(0x2264);
const TAB_STRIP_BASE: PictureId = PictureId::new(0x2266);
const FLAG_ATLAS: PictureId = PictureId::new(0x21fb);
const PAGE_LEFT: f32 = 65.0;
const PAGE_RIGHT: f32 = 314.0;
const PAGE_TOP: f32 = 89.0;
const PAGE_WIDTH: f32 = 240.0;
const LINE_HEIGHT: f32 = 30.0;
const TAB_ROW_HEIGHT: f32 = 25.0;
const TAB_STRIP_WIDTH: f32 = 31.0;
// The 425-pixel bitmaps are stretched to the generated 423-pixel control.
// Picking uses control coordinates and texture crops use source pixels.
const TAB_STRIP_HEIGHT: f32 = 423.0;
const TAB_BITMAP_HEIGHT: f32 = 425.0;
const ICON_WIDTH: f32 = 32.0;
const ICON_HEIGHT: f32 = 24.0;
const TEXT_INSET: f32 = 40.0;

#[derive(Component, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DealBookView {
    Home,
    Category(TradeCommodity),
}

#[derive(Component)]
struct DealBookRoot;

/// The report returns to its cached history. The offer desk returns to the
/// still-live editor, preserving the quantity and stop-buying mark.
#[derive(Clone, Copy)]
enum BookHome {
    Report([Entity; 2]),
    Offer {
        sheet: Entity,
        book: Entity,
        minister: Entity,
    },
}

#[derive(Component)]
struct DealBookControls {
    home: BookHome,
    category: [Entity; 2],
    background: Entity,
    bookmark: Entity,
    title_left: Entity,
    title_right: Entity,
    page_previous: Entity,
    page_next: Entity,
    tabs: Entity,
    highlight: Entity,
}

impl DealBookControls {
    fn hosts(&self, view: DealBookView) -> Option<[Entity; 2]> {
        match (view, self.home) {
            (DealBookView::Home, BookHome::Report(history)) => Some(history),
            (DealBookView::Home, BookHome::Offer { .. }) => None,
            (DealBookView::Category(_), _) => Some(self.category),
        }
    }

    fn hide_corners(&self, visibility: &mut Query<&mut Visibility>) {
        // A direct activation may follow in the same frame. Retire the
        // old spread's corners immediately, before binding the new pages.
        for button in [self.page_previous, self.page_next] {
            set_visible(visibility, button, false);
        }
    }
}

fn last_page(hosts: [Entity; 2], children: &Query<&Children>) -> usize {
    let [sold, bought] = hosts.map(|host| children.get(host).map_or(0, |pages| pages.len()));
    sold.max(bought).saturating_sub(1)
}

pub(crate) struct DealBookPlugin;

impl Plugin for DealBookPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::DealBook),
            (spawn_deal_book, bind_deal_book).chain(),
        )
        .add_systems(
            Update,
            (bind_section, show_page, hover_deal_book_tabs)
                .chain()
                .run_if(in_state(AppState::DealBook).or_else(in_state(AppState::OfferSheet))),
        );
    }
}

fn spawn_deal_book(mut commands: Commands) {
    let root = commands.spawn_scene(generated::flagview_8800()).id();
    commands
        .entity(root)
        .insert((DealBookRoot, DespawnOnExit(AppState::DealBook)));
}

fn bind_deal_book(
    mut commands: Commands,
    root: Single<Entity, Added<DealBookRoot>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let root = *root;
    let end = tree.find(root, fourcc!("end "));
    commands
        .entity(root)
        .insert(super::game_shell::GameNavigation::Report { end: Some(end) });
    commands
        .entity(end)
        .insert(HoverHelpText(assets.get_string(0x2730, 0xd)))
        .remove::<InteractionDisabled>()
        .observe(on_deal_book_close.run_if(screen_accepts_input()));
    commands
        .entity(tree.find(root, fourcc!("quer")))
        .insert(HoverHelpText(assets.get_string(0x2730, 2)))
        .remove::<InteractionDisabled>()
        .observe(
            (|_: On<Activate>, mut commands: Commands| {
                super::map_help::spawn(&mut commands, AppState::DealBook);
            })
            .run_if(screen_accepts_input()),
        );
    bind_game_status_display(&mut commands, &assets, root, &tree);
    let history = [fourcc!("sold"), fourcc!("boug")].map(|tag| tree.find(root, tag));
    bind_book(
        &mut commands,
        root,
        &tree,
        &mut assets,
        &session,
        BookHome::Report(history),
    );
}

pub(super) fn bind_offer_book(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
    session: &GameSession,
) {
    let book = tree.find(root, fourcc!("book"));
    // The generated category hosts are already positioned relative to this book.
    commands
        .entity(book)
        .entry::<Node>()
        .and_modify(|mut node| {
            node.left = px(58);
        });
    commands
        .entity(tree.find(root, fourcc!("list")))
        .insert(HoverHelpText(assets.ui_string(0x2740, 1)));
    bind_book(
        commands,
        root,
        tree,
        assets,
        session,
        BookHome::Offer {
            sheet: tree.find(root, fourcc!("shee")),
            book,
            minister: tree.find(root, fourcc!("ForM")),
        },
    );
}

fn bind_book(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
    session: &GameSession,
    home: BookHome,
) {
    let advanced = session.game.technology().advanced_production_unlocked();
    let (base, back) = match home {
        BookHome::Report(_) => (TAB_STRIP_BASE, fourcc!("mark")),
        BookHome::Offer { .. } => (OFFER_TAB_STRIP_BASE, fourcc!("done")),
    };
    let tab_base = base.offset(i16::from(advanced));
    // Mac titL is family 0 / 18pt. The generator only emits shipped fonts (modes 1-3),
    // and TDealBookPicture::Startup does not restyle titL on Windows.
    let (title_font, title_layout, title_line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(0, 0, 18, 1));
    let title_left = tree.find(root, fourcc!("titL"));
    commands.entity(title_left).insert((
        title_font,
        title_layout,
        title_line_height,
        TextColor(Color::BLACK),
    ));

    let tabs = tree.find(root, fourcc!("tabs"));
    // Let Bevy crop the highlighted band from the shared filled strip.
    // Moving the pointer never needs to repaint or upload a bitmap.
    let highlight = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(0),
                width: px(TAB_STRIP_WIDTH),
                ..default()
            },
            ImageNode::new(assets.picture(tab_base)),
            Visibility::Hidden,
            Pickable::IGNORE,
            ChildOf(tabs),
        ))
        .id();
    commands
        .entity(tabs)
        .insert((
            ImageNode::new(assets.picture(tab_base.offset(4))),
            RelativeCursorPosition::default(),
        ))
        .observe(on_deal_book_tabs_click.run_if(screen_accepts_input()));
    let bookmark = tree.find(root, back);
    commands
        .entity(bookmark)
        .observe(on_book_back.run_if(screen_accepts_input()));
    if matches!(home, BookHome::Offer { .. }) {
        commands
            .entity(bookmark)
            .insert(ButtonClickSound(SoundId::new(0x13ef)));
    }
    let page_previous = tree.find(root, fourcc!("lcor"));
    let page_next = tree.find(root, fourcc!("rcor"));
    bind_page_button(commands, page_previous, false);
    bind_page_button(commands, page_next, true);
    let background = tree.find(root, fourcc!("main"));
    let category = [fourcc!("tsol"), fourcc!("tbou")].map(|tag| tree.find(root, tag));
    // The report's category hosts start offscreen. Position both spreads
    // once and switch their visibility when a section is selected.
    let history = match home {
        BookHome::Report(history) => Some(history),
        BookHome::Offer { .. } => None,
    };
    for hosts in history.into_iter().chain([category]) {
        for (host, left) in hosts.into_iter().zip([PAGE_LEFT, PAGE_RIGHT]) {
            commands
                .entity(host)
                .entry::<Node>()
                .and_modify(move |mut node| {
                    if history.is_some() {
                        node.left = px(left);
                        node.top = px(PAGE_TOP);
                    }
                    node.overflow = Overflow::clip();
                });
        }
    }

    if let Some(hosts) = history {
        let state = &session.game;
        spawn_pages(
            commands,
            hosts,
            state
                .deal_book_history(session.active_major_nation())
                .into_pages(),
            |commands, host, _, rows| spawn_history_rows(commands, assets, state, host, rows),
        );
    }
    commands.entity(root).insert((
        DealBookView::Home,
        PageIndex::default(),
        DealBookControls {
            home,
            category,
            background,
            bookmark,
            title_left,
            title_right: tree.find(root, fourcc!("rtil")),
            page_previous,
            page_next,
            tabs,
            highlight,
        },
    ));
}

fn bind_page_button(commands: &mut Commands, button: Entity, forward: bool) {
    let turn =
        move |_: On<Activate>,
              children: Query<&Children>,
              book: Single<(&DealBookControls, &DealBookView, &mut PageIndex)>| {
            let (screen, view, mut page) = book.into_inner();
            let Some(hosts) = screen.hosts(*view) else {
                return;
            };
            // A second activation can arrive before the corners are redrawn.
            if forward && page.0 < last_page(hosts, &children) {
                page.0 += 1;
            } else if !forward && page.0 > 0 {
                page.0 -= 1;
            }
        };
    commands
        .entity(button)
        .insert((UiButton, Visibility::Hidden, InteractionDisabled))
        .observe(turn.run_if(screen_control_accepts_input(button)));
}

fn on_deal_book_close(_activate: On<Activate>, turn: TurnResponse) {
    turn.close_report(GameState::close_turn_deal_book);
}

fn on_book_back(
    _activate: On<Activate>,
    book: Single<(&DealBookControls, &mut DealBookView)>,
    mut visibility: Query<&mut Visibility>,
) {
    let (screen, mut view) = book.into_inner();
    if view.set_if_neq(DealBookView::Home) {
        screen.hide_corners(&mut visibility);
    }
}

fn on_deal_book_tabs_click(
    mut click: On<PointerClick>,
    mut commands: Commands,
    mut audio: RetailAudioAssets,
    session: Res<GameSession>,
    book: Single<(&DealBookControls, &mut DealBookView, &mut PageIndex)>,
    mut visibility: Query<&mut Visibility>,
) {
    let Some(hit) = click.hit.position else {
        return;
    };
    let advanced = session.game.technology().advanced_production_unlocked();
    let Some(commodity) = tab_commodity(hit.y, advanced) else {
        return;
    };
    click.propagate(false);
    let (screen, mut view, mut page) = book.into_inner();
    let opening = matches!(screen.home, BookHome::Offer { .. }) && *view == DealBookView::Home;
    audio.play(
        &mut commands,
        SoundId::new(if opening { 0x13ee } else { 0x13f0 }),
    );
    if view.set_if_neq(DealBookView::Category(commodity)) {
        screen.hide_corners(&mut visibility);
    } else if page.0 != 0 {
        page.0 = 0;
    }
}

fn tab_commodity(normalized_y: f32, advanced: bool) -> Option<TradeCommodity> {
    let y = (normalized_y + 0.5) * TAB_STRIP_HEIGHT;
    if !(0.0..TAB_STRIP_HEIGHT).contains(&y) {
        return None;
    }
    deal_book_tab_commodity(advanced, (y / TAB_ROW_HEIGHT) as u8)
}

fn tab_band(row: u8) -> Rect {
    let top = f32::from(row) * TAB_ROW_HEIGHT;
    Rect::new(0.0, top, TAB_STRIP_WIDTH, top + TAB_ROW_HEIGHT)
}

fn hover_deal_book_tabs(
    session: Res<GameSession>,
    screen: Single<(&DealBookControls, Ref<DealBookView>)>,
    cursors: Query<Ref<RelativeCursorPosition>>,
    mut highlights: Query<(&mut Node, &mut Visibility, &mut ImageNode)>,
) {
    let (screen, view) = screen.into_inner();
    let cursor = cursors.get(screen.tabs).expect("bound deal book tabs");
    if !view.is_changed() && !cursor.is_changed() {
        return;
    }
    let advanced = session.game.technology().advanced_production_unlocked();
    let shown = cursor
        .normalized
        .filter(|_| cursor.cursor_over())
        .and_then(|point| tab_commodity(point.y, advanced))
        .or(match *view {
            DealBookView::Home => None,
            DealBookView::Category(commodity) => Some(commodity),
        })
        .and_then(|commodity| deal_book_tab_index(advanced, commodity));
    let (mut node, mut visible, mut image) =
        highlights.get_mut(screen.highlight).expect("tab highlight");
    let Some(row) = shown else {
        visible.set_if_neq(Visibility::Hidden);
        return;
    };
    let rect = tab_band(row);
    visible.set_if_neq(Visibility::Inherited);
    if image.rect != Some(rect) {
        image.rect = Some(rect);
        node.top = px(rect.min.y * TAB_STRIP_HEIGHT / TAB_BITMAP_HEIGHT);
        node.height = px(rect.height() * TAB_STRIP_HEIGHT / TAB_BITMAP_HEIGHT);
    }
}

fn bind_section(
    mut commands: Commands,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
    screen: Single<(&DealBookControls, &DealBookView, &mut PageIndex), Changed<DealBookView>>,
    mut texts: Query<&mut Text>,
    mut pictures: Query<&mut ImageNode>,
    mut visibilities: Query<&mut Visibility>,
) {
    let (screen, view, mut page) = screen.into_inner();
    // Even when the last spread was on its first page, show_page needs
    // to project the new spread after its children have been spawned.
    page.0 = 0;
    let state = &session.game;
    let at_home = *view == DealBookView::Home;
    // Only the active commodity needs a spread. Keep the report history
    // and offer editor alive under their own hosts.
    for host in screen.category {
        set_visible(&mut visibilities, host, !at_home);
        commands.entity(host).despawn_children();
    }
    let category_background = match screen.home {
        BookHome::Report(history) => {
            for host in history {
                set_visible(&mut visibilities, host, at_home);
            }
            CATEGORY_BACKGROUND
        }
        BookHome::Offer {
            sheet,
            book,
            minister,
        } => {
            // TOfferDeskPicture::SwitchToBook moves the sheet offscreen.
            // Its Enter/Escape actions remain available while reading the book.
            let position = if at_home {
                IVec2::new(45, 128)
            } else {
                IVec2::splat(2000)
            };
            commands
                .entity(sheet)
                .entry::<Node>()
                .and_modify(move |mut node| {
                    set_window_position(&mut node, position);
                });
            set_visible(&mut visibilities, minister, at_home);
            set_visible(&mut visibilities, book, !at_home);
            commands.entity(screen.tabs).insert(HoverHelpText(
                assets.ui_string(0x2740, if at_home { 2 } else { 4 }),
            ));
            let base = if at_home {
                OFFER_TAB_STRIP_BASE
            } else {
                TAB_STRIP_BASE
            };
            let advanced = state.technology().advanced_production_unlocked();
            let strip = base.offset(i16::from(advanced));
            pictures.get_mut(screen.tabs).expect("offer tabs").image =
                assets.picture(strip.offset(4));
            pictures
                .get_mut(screen.highlight)
                .expect("offer tab highlight")
                .image = assets.picture(strip);
            if at_home {
                pictures
                    .get_mut(screen.background)
                    .expect("offer sheet background")
                    .image = assets.picture(OFFER_BACKGROUND);
                commands.entity(screen.bookmark).insert(InteractionDisabled);
                return;
            }
            OFFER_BOOK_BACKGROUND
        }
    };
    let (background, left, right) = match *view {
        DealBookView::Home => {
            commands.entity(screen.bookmark).insert(InteractionDisabled);
            (
                HISTORY_BACKGROUND,
                assets.ui_string(0x2740, 0x19),
                assets.ui_string(0x2740, 0x1a),
            )
        }
        DealBookView::Category(commodity) => {
            commands
                .entity(screen.bookmark)
                .remove::<InteractionDisabled>();
            spawn_pages(
                &mut commands,
                screen.category,
                state
                    .deal_book_category(session.active_major_nation(), commodity)
                    .into_pages(),
                |commands, host, sold, rows| {
                    spawn_category_rows(commands, &mut assets, state, host, sold, rows)
                },
            );
            let template = assets.get_string(0x2741, 3);
            let name = assets.string(commodity.resource().name_string());
            (
                category_background,
                assets.fill_brackets(&template, &[&name]),
                assets.turn_date(state.turn().economic_turn, " "),
            )
        }
    };
    pictures
        .get_mut(screen.background)
        .expect("book background")
        .image = assets.picture(background);
    for (entity, value) in [(screen.title_left, left), (screen.title_right, right)] {
        texts
            .get_mut(entity)
            .expect("bound title")
            .set_if_neq(Text::new(value));
    }
}

fn spawn_pages<Row>(
    commands: &mut Commands,
    [sold, bought]: [Entity; 2],
    pages: DealBookPages<Row>,
    mut spawn_rows: impl FnMut(&mut Commands, Entity, bool, &[Row]),
) {
    for (host, side) in [(sold, pages.sold), (bought, pages.bought)] {
        for rows in side {
            let page = commands
                .spawn((
                    Node {
                        position_type: PositionType::Absolute,
                        width: percent(100),
                        height: percent(100),
                        ..default()
                    },
                    Pickable::IGNORE,
                    ChildOf(host),
                ))
                .id();
            spawn_rows(commands, page, host == sold, &rows);
        }
    }
}

fn show_page(
    mut commands: Commands,
    screen: Single<(&DealBookControls, &DealBookView, &PageIndex), Changed<PageIndex>>,
    children: Query<&Children>,
    mut visibilities: Query<&mut Visibility>,
) {
    let (screen, view, page) = *screen;
    let page = page.0;
    let Some(hosts) = screen.hosts(*view) else {
        return;
    };
    for host in hosts {
        let pages = children.get(host).expect("deal book pages");
        set_visible(&mut visibilities, host, page < pages.len());
        for (index, entity) in pages.iter().enumerate() {
            set_visible(&mut visibilities, entity, index == page);
        }
    }
    set_control_visible(&mut commands, screen.page_previous, page > 0);
    set_control_visible(
        &mut commands,
        screen.page_next,
        page < last_page(hosts, &children),
    );
}

fn spawn_history_rows(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    state: &GameState,
    host: Entity,
    rows: &[DealBookHistoryRow],
) {
    let mut y = 0.0;
    for row in rows {
        match row {
            DealBookHistoryRow::CommodityHeader {
                commodity,
                market_price,
            } => {
                spawn_commodity_header(
                    commands,
                    assets,
                    host,
                    y,
                    commodity.resource(),
                    *market_price,
                );
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::Deal(deal) => {
                spawn_text_at(
                    commands,
                    assets,
                    host,
                    TEXT_INSET,
                    y,
                    PAGE_WIDTH - TEXT_INSET,
                    false,
                    format_deal_line(assets, state, *deal),
                );
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::AidHeading => {
                spawn_text_at(
                    commands,
                    assets,
                    host,
                    0.0,
                    y,
                    PAGE_WIDTH,
                    true,
                    assets.get_string(0x2741, 7),
                );
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::AidHeader {
                resource,
                market_price,
            } => {
                spawn_commodity_header(commands, assets, host, y, *resource, *market_price);
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::AidLine(line) => {
                let name = nation_name(state, line.nation);
                spawn_text_at(
                    commands,
                    assets,
                    host,
                    0.0,
                    y,
                    PAGE_WIDTH,
                    false,
                    format!("{name}: {}", format_currency(line.amount)),
                );
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::Totals(totals) => {
                spawn_totals(commands, assets, host, y, *totals);
                y += totals.height() as f32;
            }
        }
    }
}

fn spawn_category_rows(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    state: &GameState,
    host: Entity,
    sold: bool,
    rows: &[DealBookCategoryRow],
) {
    let mut y = 0.0;
    for row in rows {
        match row {
            DealBookCategoryRow::Header => {
                spawn_text_at(
                    commands,
                    assets,
                    host,
                    0.0,
                    y,
                    PAGE_WIDTH,
                    true,
                    assets.get_string(0x2741, if sold { 1 } else { 2 }),
                );
            }
            DealBookCategoryRow::FallbackHeader => {
                spawn_text_at(
                    commands,
                    assets,
                    host,
                    0.0,
                    y,
                    PAGE_WIDTH,
                    true,
                    assets.get_string(0x2741, 4),
                );
            }
            DealBookCategoryRow::Offer(offer) => {
                spawn_offer_row(commands, assets, state, host, y, offer);
            }
            DealBookCategoryRow::Bid(bid) => {
                spawn_bid_row(commands, assets, state, host, y, *bid);
            }
        }
        y += LINE_HEIGHT;
    }
}

fn spawn_commodity_header(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    host: Entity,
    y: f32,
    resource: ResourceKind,
    market_price: i32,
) {
    let name = assets.string(resource.name_string());
    spawn_icon(
        commands,
        assets.keyed_picture(resource.material_picture(), 0x10),
        None,
        host,
        0.0,
        y,
    );
    spawn_text_at(
        commands,
        assets,
        host,
        TEXT_INSET,
        y,
        PAGE_WIDTH - TEXT_INSET,
        true,
        format!("{name} {}", format_currency(market_price)),
    );
}

fn spawn_offer_row(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    state: &GameState,
    host: Entity,
    y: f32,
    offer: &DealBookOfferRow,
) {
    let name = nation_name(state, offer.nation);
    let text = if offer.amount == 1 {
        assets.fill_brackets(&assets.get_string(0x2740, 7), &[&name])
    } else {
        assets.fill_brackets(
            &assets.get_string(0x2740, 8),
            &[&name, &offer.amount.to_string()],
        )
    };
    spawn_text_at(commands, assets, host, 0.0, y, PAGE_WIDTH, false, text);
    for (index, bidder) in offer.bidder_nations.iter().enumerate() {
        let left = index as f32 * ICON_WIDTH;
        spawn_icon(
            commands,
            assets.keyed_picture(FLAG_ATLAS, 0x10),
            Some(flag_rect(*bidder)),
            host,
            left,
            y,
        );
    }
}

fn spawn_bid_row(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    state: &GameState,
    host: Entity,
    y: f32,
    bid: DealBookBidRow,
) {
    spawn_icon(
        commands,
        assets.keyed_picture(FLAG_ATLAS, 0x10),
        Some(flag_rect(bid.nation)),
        host,
        0.0,
        y,
    );
    spawn_text_at(
        commands,
        assets,
        host,
        TEXT_INSET,
        y,
        PAGE_WIDTH - TEXT_INSET,
        false,
        nation_name(state, bid.nation),
    );
}

fn spawn_totals(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    host: Entity,
    y: f32,
    totals: DealBookTotals,
) {
    spawn_text_at(
        commands,
        assets,
        host,
        8.0,
        y + 4.0,
        PAGE_WIDTH - 16.0,
        true,
        assets.get_string(0x2740, 0x17),
    );
    for (offset, index, value, shift) in [
        (30.0, 0x18, totals.budget_pool_base, false),
        (42.0, 0x19, totals.budget_pool_delta, true),
        (54.0, 0x1d, -totals.military_expenses, true),
        (66.0, 0x1a, totals.aid_total, false),
    ] {
        spawn_totals_line(commands, assets, host, y + offset, index, value, shift);
    }
    let mut value_y = 66.0;
    if totals.pressure_counter > 0 {
        value_y = 78.0;
        let template = assets.get_string(0x2740, 0x1c);
        spawn_text_at(
            commands,
            assets,
            host,
            8.0,
            y + value_y,
            116.0,
            false,
            assets.fill_brackets(&template, &[&totals.escalation_counter.to_string()]),
        );
        spawn_text_at(
            commands,
            assets,
            host,
            totals_value_x(-totals.pending_commitment_cost),
            y + value_y,
            100.0,
            false,
            format_currency(-totals.pending_commitment_cost),
        );
    }
    let remaining_y = value_y + 14.0;
    commands.spawn((
        absolute_node(8, y + remaining_y, PAGE_WIDTH - 16.0, 1),
        BackgroundColor(Color::BLACK),
        Pickable::IGNORE,
        ChildOf(host),
    ));
    spawn_text_at(
        commands,
        assets,
        host,
        totals_value_x(totals.remaining),
        y + remaining_y + 12.0,
        100.0,
        false,
        format_currency(totals.remaining),
    );
    let balance_y = remaining_y + 24.0;
    spawn_text_at(
        commands,
        assets,
        host,
        8.0,
        y + balance_y,
        116.0,
        false,
        assets.fill_brackets(&assets.get_string(0x2740, 0x1b), &[""]),
    );
    spawn_text_at(
        commands,
        assets,
        host,
        128.0,
        y + balance_y,
        100.0,
        false,
        format_currency(totals.diplomacy_budget_base / 100),
    );
}

fn spawn_totals_line(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    host: Entity,
    y: f32,
    string_index: u16,
    value: i32,
    shift_negative: bool,
) {
    spawn_text_at(
        commands,
        assets,
        host,
        8.0,
        y,
        116.0,
        false,
        assets.get_string(0x2740, string_index),
    );
    let x = if shift_negative {
        totals_value_x(value)
    } else {
        128.0
    };
    spawn_text_at(
        commands,
        assets,
        host,
        x,
        y,
        100.0,
        false,
        format_currency(value),
    );
}

fn totals_value_x(value: i32) -> f32 {
    if value < 0 { 124.0 } else { 128.0 }
}

fn spawn_icon(
    commands: &mut Commands,
    image: Handle<Image>,
    rect: Option<Rect>,
    host: Entity,
    left: f32,
    top: f32,
) {
    commands.spawn((
        absolute_node(left, top, ICON_WIDTH, ICON_HEIGHT),
        ImageNode {
            image,
            rect,
            ..default()
        },
        Pickable::IGNORE,
        ChildOf(host),
    ));
}

fn spawn_text_at(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    host: Entity,
    left: f32,
    top: f32,
    width: f32,
    heading: bool,
    value: String,
) {
    let preset = RetailTextStylePreset::built(if heading { 14 } else { 10 }, -1);
    let (font, mut layout, line_height, _) = assets.text_style(preset);
    if heading && left == 0.0 && width == PAGE_WIDTH {
        layout = TextLayout::justify(Justify::Center);
    }
    commands.spawn((
        absolute_node(left, top, width, LINE_HEIGHT),
        Text::new(value),
        font,
        layout,
        line_height,
        // TDealLine installs palette entry zero for body and heading text.
        TextColor(Color::BLACK),
        Pickable::IGNORE,
        ChildOf(host),
    ));
}

fn format_deal_line(
    assets: &RetailTextAssets,
    state: &GameState,
    deal: DealBookDealLine,
) -> String {
    let counterparty = nation_name(state, deal.counterparty);
    let commodity = assets.string(deal.commodity.resource().name_string());
    if deal.amount != 0 {
        let amount = deal.amount.to_string();
        if deal.unit_price != deal.market_price {
            let template = assets.get_string(
                0x2740,
                if deal.kind == DealBookEntryKind::Offer {
                    0x12
                } else {
                    0x13
                },
            );
            assets.fill_brackets(
                &template,
                &[
                    &amount,
                    &commodity,
                    &counterparty,
                    &format_currency(deal.unit_price),
                ],
            )
        } else {
            let template = assets.get_string(
                0x2740,
                if deal.kind == DealBookEntryKind::Offer {
                    0x14
                } else {
                    0x15
                },
            );
            assets.fill_brackets(&template, &[&amount, &commodity, &counterparty])
        }
    } else if deal.uses_navy_status_text() {
        let mut text = assets.fill_brackets(&assets.get_string(0x2740, 0x1f), &[&counterparty]);
        let status = match deal.unit_price {
            -123_456 => 0x21,
            -123_457 => 0x20,
            _ => 0x23,
        };
        text.push(' ');
        text.push_str(&assets.get_string(0x2740, status));
        text
    } else {
        assets.fill_brackets(
            &assets.get_string(0x2740, 0x16),
            &[&counterparty, &commodity],
        )
    }
}

fn nation_name(state: &GameState, nation: NationId) -> String {
    state
        .nations()
        .display_name(nation)
        .unwrap_or("")
        .to_owned()
}

fn flag_rect(nation: NationId) -> Rect {
    let left = f32::from(nation.get()) * ICON_WIDTH;
    Rect::new(left, 0.0, left + ICON_WIDTH, ICON_HEIGHT)
}

fn set_visible(visibilities: &mut Query<&mut Visibility>, entity: Entity, visible: bool) {
    visibilities
        .get_mut(entity)
        .expect("bound deal book control")
        .set_if_neq(if visible {
            Visibility::Inherited
        } else {
            Visibility::Hidden
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy::ecs::system::RunSystemOnce;

    fn controls(history: [Entity; 2], previous: Entity, next: Entity) -> DealBookControls {
        DealBookControls {
            home: BookHome::Report(history),
            category: [Entity::PLACEHOLDER; 2],
            background: Entity::PLACEHOLDER,
            bookmark: Entity::PLACEHOLDER,
            title_left: Entity::PLACEHOLDER,
            title_right: Entity::PLACEHOLDER,
            page_previous: previous,
            page_next: next,
            tabs: Entity::PLACEHOLDER,
            highlight: Entity::PLACEHOLDER,
        }
    }

    #[test]
    fn shorter_side_hides_its_rows_and_shows_them_again_without_reconstruction() {
        let mut world = World::new();
        let sold = world.spawn(Visibility::Inherited).id();
        let bought = world.spawn(Visibility::Hidden).id();
        let previous = world.spawn(Visibility::Hidden).id();
        let next = world.spawn(Visibility::Hidden).id();
        let root = world
            .spawn((
                DealBookView::Home,
                PageIndex(1),
                controls([sold, bought], previous, next),
            ))
            .id();
        spawn_pages(
            &mut world.commands(),
            [sold, bought],
            DealBookPages {
                sold: vec![vec![1]],
                bought: vec![vec![2], vec![3]],
            },
            |commands, host, _, rows| {
                commands.spawn((Text::new(rows[0].to_string()), ChildOf(host)));
            },
        );
        world.flush();
        world.run_system_once(show_page).unwrap();
        let sold_page = world.get::<Children>(sold).unwrap()[0];
        let bought_pages = world.get::<Children>(bought).unwrap();
        let (first, last) = (bought_pages[0], bought_pages[1]);
        let visible = |world: &World, entity| {
            *world.get::<Visibility>(entity).unwrap() == Visibility::Inherited
        };
        assert!(!visible(&world, sold));
        assert!(!visible(&world, sold_page));
        assert!(visible(&world, bought));
        assert!(!visible(&world, first));
        assert!(visible(&world, last));
        assert!(visible(&world, previous));
        assert!(!visible(&world, next));
        let row = world.get::<Children>(last).unwrap()[0];
        assert_eq!(world.get::<Text>(row).unwrap().0, "3");

        world.get_mut::<PageIndex>(root).unwrap().0 = 0;
        world.run_system_once(show_page).unwrap();
        assert!(visible(&world, sold));
        assert!(visible(&world, sold_page));
        assert!(visible(&world, first));
        assert!(!visible(&world, last));
        assert!(!visible(&world, previous));
        assert!(visible(&world, next));
    }

    #[test]
    fn page_corners_respect_disabled_state_and_bound_repeated_activations_without_a_session() {
        let mut app = crate::ui::test_support::scene_app();
        let world = app.world_mut();
        world.init_resource::<NextState<AppState>>();
        let spread = world.spawn_empty().id();
        world.spawn(ChildOf(spread));
        world.spawn(ChildOf(spread));
        let previous = world.spawn(Node::default()).id();
        let next = world.spawn(Node::default()).id();
        // The history has a third page, so an old next click could advance
        // into it while waiting for the new projection.
        let sold = world.spawn_empty().id();
        for _ in 0..3 {
            world.spawn(ChildOf(sold));
        }
        let root = world
            .spawn((
                DealBookView::Category(TradeCommodity::Wool),
                PageIndex::default(),
                DealBookControls {
                    category: [spread, Entity::PLACEHOLDER],
                    ..controls([sold, Entity::PLACEHOLDER], previous, next)
                },
            ))
            .id();
        let history = world.spawn_empty().observe(on_book_back).id();
        bind_page_button(&mut world.commands(), previous, false);
        bind_page_button(&mut world.commands(), next, true);
        world.flush();
        world.entity_mut(next).insert(Visibility::Inherited);
        app.update();
        let world = app.world_mut();

        world.trigger(Activate { entity: next });
        assert_eq!(world.get::<PageIndex>(root).unwrap().0, 0);
        world.entity_mut(next).remove::<InteractionDisabled>();
        world.trigger(Activate { entity: next });
        world.trigger(Activate { entity: next });
        assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
        world.trigger(Activate { entity: previous });
        assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
        world.entity_mut(previous).remove::<InteractionDisabled>();
        // Direct activation also has to respect hidden corners.
        world.trigger(Activate { entity: previous });
        assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
        world.entity_mut(previous).insert(Visibility::Inherited);
        app.update();
        let world = app.world_mut();
        world.trigger(Activate { entity: previous });
        world.trigger(Activate { entity: previous });
        assert_eq!(world.get::<PageIndex>(root).unwrap().0, 0);

        world.trigger(Activate { entity: next });
        world.trigger(Activate { entity: history });
        world.trigger(Activate { entity: next });
        assert_eq!(world.get::<DealBookView>(root), Some(&DealBookView::Home));
        assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
        assert_eq!(world.get::<Visibility>(next), Some(&Visibility::Hidden));
    }

    #[test]
    fn last_tab_crops_the_filled_bitmap_and_locked_commodities_are_not_selectable() {
        assert_eq!(tab_band(1), Rect::new(0.0, 25.0, 31.0, 50.0));
        assert_eq!(tab_band(16), Rect::new(0.0, 400.0, 31.0, 425.0));
        let y = 412.0 / TAB_STRIP_HEIGHT - 0.5;
        assert_eq!(tab_commodity(y, true), Some(TradeCommodity::Oil));
        assert_eq!(tab_commodity(y, false), None);
        assert_eq!(tab_commodity(-0.51, true), None);
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn history_and_tab_images_survive_paging_hover_and_category_changes() -> anyhow::Result<()> {
        use crate::ui::{insert_game_session_world, test_support};
        let mut parts = test_support::beginning_of_game_parts();
        let majors = MajorNationTable::from_fn(|nation| {
            let mut major = parts.nations.major(nation).clone();
            major.economy.deal_book[TradeCommodity::Cotton] = (1..=12)
                .map(|amount| TradeDealBookEntry {
                    kind: DealBookEntryKind::Accept,
                    nation: NationId::new(1),
                    amount,
                    unit_price: 100,
                })
                .collect();
            major
        });
        parts.nations = Nations::new(majors, indexmap::IndexMap::new());
        let mut app = test_support::retail_app(AppState::DealBook)?;
        insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.world_mut().register_component::<Window>();
        app.add_plugins(DealBookPlugin);
        app.update();
        let (root, screen, view) = app
            .world_mut()
            .query::<(Entity, &DealBookControls, &DealBookView)>()
            .single(app.world())?;
        let category = screen.category[0];
        let (sold, next, history, tabs, highlight) = (
            screen.hosts(*view).unwrap()[0],
            screen.page_next,
            screen.bookmark,
            screen.tabs,
            screen.highlight,
        );
        let pages = app.world().get::<Children>(sold).unwrap();
        assert_eq!(pages.len(), 2);
        let (first, last) = (pages[0], pages[1]);
        let row = app.world().get::<Children>(first).unwrap()[0];
        let visible = |app: &App, entity| {
            *app.world().get::<Visibility>(entity).unwrap() == Visibility::Inherited
        };
        let overlay = |app: &App| app.world().get::<ImageNode>(highlight).unwrap().rect;
        let image = app
            .world()
            .get::<ImageNode>(highlight)
            .unwrap()
            .image
            .clone();
        let pixels = app.world().resource::<Assets<Image>>().get(&image).unwrap();
        assert_eq!((pixels.width(), pixels.height()), (31, 425));
        assert!(visible(&app, first));
        assert!(!visible(&app, highlight));
        let section_tick = |app: &App| {
            app.world()
                .entity(root)
                .get_ref::<DealBookView>()
                .unwrap()
                .last_changed()
        };
        let original = section_tick(&app);
        app.world_mut().trigger(Activate { entity: next });
        app.update();
        assert_eq!(section_tick(&app), original);
        assert!(visible(&app, last));
        assert!(!visible(&app, first));
        app.world_mut()
            .entity_mut(tabs)
            .insert(RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(Vec2::new(0., 30.0 / TAB_STRIP_HEIGHT - 0.5)),
            });
        app.update();
        assert!(visible(&app, highlight));
        assert_eq!(overlay(&app), Some(tab_band(1)));

        // The click hit, rather than the previous hover, selects the tab.
        app.world_mut()
            .trigger(test_support::primary_click(tabs, Vec2::new(0.0, -0.49)));
        app.world_mut()
            .entity_mut(tabs)
            .insert(RelativeCursorPosition::default());
        app.update();
        assert_eq!(
            app.world().get::<DealBookView>(root),
            Some(&DealBookView::Category(TradeCommodity::Clothing))
        );
        assert_eq!(overlay(&app), Some(tab_band(0)));
        assert_eq!(
            app.world().get::<ImageNode>(highlight).unwrap().image,
            image
        );
        assert!(!visible(&app, sold));
        let category_page = app.world().get::<Children>(category).unwrap()[0];
        assert!(visible(&app, category_page));
        let original = section_tick(&app);
        app.world_mut()
            .trigger(test_support::primary_click(tabs, Vec2::new(0.0, -0.49)));
        app.update();
        assert_eq!(section_tick(&app), original);
        assert_eq!(
            app.world().get::<Children>(category).unwrap()[0],
            category_page
        );
        app.world_mut().trigger(Activate { entity: history });
        app.update();
        assert!(app.world().get_entity(category_page).is_err());
        assert!(visible(&app, sold));
        assert!(visible(&app, first));
        assert!(!visible(&app, last));
        assert!(!visible(&app, highlight));
        assert_eq!(app.world().get::<Children>(first).unwrap()[0], row);
        Ok(())
    }
}
