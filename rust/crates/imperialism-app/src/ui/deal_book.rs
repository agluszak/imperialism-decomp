use super::GameSession;
use super::RetailUiAssets;
use super::format_currency;
use super::game_shell::bind_game_status_display;
use super::generated;
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailTextAssets, RetailTree};
use super::session::{TurnNavigation, screen_accepts_input};
use crate::AppState;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::{Activate, Button as UiButton};
use imperialism_core::*;
use imperialism_formats::*;

const HISTORY_BACKGROUND: PictureId = PictureId::new(0x2260);
const CATEGORY_BACKGROUND: PictureId = PictureId::new(0x2263);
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DealBookMode {
    History,
    Category(TradeCommodity),
}

#[derive(Component)]
struct DealBookRoot;

#[derive(Component)]
struct DealBookView {
    mode: DealBookMode,
    // None until the new section is bound. Stale page corner activations
    // must not use the previous section's bounds during a tab switch.
    page: Option<usize>,
    history: [Entity; 2],
    category: [Entity; 2],
}

impl DealBookView {
    fn hosts(&self) -> [Entity; 2] {
        match self.mode {
            DealBookMode::History => self.history,
            DealBookMode::Category(_) => self.category,
        }
    }

    fn last_page(&self, children: &Query<&Children>) -> usize {
        let [sold, bought] = self
            .hosts()
            .map(|host| children.get(host).map_or(0, |pages| pages.len()));
        sold.max(bought).saturating_sub(1)
    }
}

#[derive(Component)]
struct DealBookControls {
    background: Entity,
    bookmark: Entity,
    title_left: Entity,
    title_right: Entity,
    page_previous: Entity,
    page_next: Entity,
    tabs: Entity,
    highlight: Entity,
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
                .run_if(in_state(AppState::DealBook)),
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
    let tab_base = if session.game.technology().advanced_production_unlocked() {
        TAB_STRIP_BASE.offset(1)
    } else {
        TAB_STRIP_BASE
    };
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
    let end = tree.find(root, fourcc!("end "));
    commands
        .entity(root)
        .insert(super::game_shell::GameNavigation::Report { end: Some(end) });
    commands
        .entity(end)
        .remove::<InteractionDisabled>()
        .observe(on_deal_book_close.run_if(screen_accepts_input()));
    commands
        .entity(tree.find(root, fourcc!("quer")))
        .remove::<InteractionDisabled>()
        .observe(
            (|_: On<Activate>, mut commands: Commands| {
                super::map_help::spawn(&mut commands, AppState::DealBook);
            })
            .run_if(screen_accepts_input()),
        );
    bind_game_status_display(&mut commands, &assets, root, &tree);
    let history = tree.find(root, fourcc!("mark"));
    commands
        .entity(history)
        .observe(on_deal_book_history.run_if(screen_accepts_input()));
    // `mark` is a generated `TPictureButton`: picture 8812 is its hilite bitmap with
    // `RetailPressedOverlay`. TDealBookPicture enables its input only in category mode.
    let page_previous = tree.find(root, fourcc!("lcor"));
    let page_next = tree.find(root, fourcc!("rcor"));
    bind_page_button(&mut commands, page_previous, false);
    bind_page_button(&mut commands, page_next, true);
    let background = tree.find(root, fourcc!("main"));
    let history_hosts = [fourcc!("sold"), fourcc!("boug")].map(|tag| tree.find(root, tag));
    let category = [fourcc!("tsol"), fourcc!("tbou")].map(|tag| tree.find(root, tag));
    // The recovered category hosts start offscreen. Position both spreads
    // once and switch their visibility when a section is selected.
    for hosts in [history_hosts, category] {
        for (host, left) in hosts.into_iter().zip([PAGE_LEFT, PAGE_RIGHT]) {
            commands
                .entity(host)
                .entry::<Node>()
                .and_modify(move |mut node| {
                    node.left = px(left);
                    node.top = px(PAGE_TOP);
                    node.overflow = Overflow::clip();
                });
        }
    }

    commands.entity(root).insert((
        DealBookView {
            mode: DealBookMode::History,
            page: None,
            history: history_hosts,
            category,
        },
        DealBookControls {
            background,
            bookmark: history,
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
    let turn = move |activate: On<Activate>,
                     enabled: Query<(), Without<InteractionDisabled>>,
                     children: Query<&Children>,
                     mut view: Single<&mut DealBookView>| {
        let Some(page) = view.page else { return };
        if !enabled.contains(activate.entity) {
            return;
        }
        // A second activation can arrive before the corners are redrawn.
        if forward && page < view.last_page(&children) {
            view.page = Some(page + 1);
        } else if !forward && page > 0 {
            view.page = Some(page - 1);
        }
    };
    commands
        .entity(button)
        .insert((UiButton, Visibility::Hidden, InteractionDisabled))
        .observe(turn.run_if(screen_accepts_input()));
}

fn on_deal_book_close(
    _activate: On<Activate>,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    if let Some(destination) = session.optional_report_return() {
        navigation.next.set(destination);
        return;
    }
    let stop = session.game.close_turn_deal_book();
    navigation.apply(&mut session.game, stop);
}

fn on_deal_book_history(_activate: On<Activate>, mut view: Single<&mut DealBookView>) {
    if view.mode != DealBookMode::History {
        view.mode = DealBookMode::History;
        view.page = None;
    }
}

fn on_deal_book_tabs_click(
    mut click: On<PointerClick>,
    session: Res<GameSession>,
    mut view: Single<&mut DealBookView>,
) {
    let Some(hit) = click.hit.position else {
        return;
    };
    let advanced = session.game.technology().advanced_production_unlocked();
    let Some(commodity) = tab_commodity(hit.y, advanced) else {
        return;
    };
    click.propagate(false);
    let mode = DealBookMode::Category(commodity);
    if mode != view.mode {
        view.mode = mode;
        view.page = None;
    } else if view.page.is_some_and(|page| page != 0) {
        view.page = Some(0);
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
        .or(match view.mode {
            DealBookMode::History => None,
            DealBookMode::Category(commodity) => Some(commodity),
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
    screen: Single<(&DealBookControls, &mut DealBookView), Changed<DealBookView>>,
    children: Query<&Children>,
    mut texts: Query<&mut Text>,
    mut pictures: Query<&mut ImageNode>,
    mut visibilities: Query<&mut Visibility>,
) {
    let (screen, mut view) = screen.into_inner();
    if view.page.is_some() {
        return;
    }
    let state = &session.game;
    let nation = session.active_major_nation();
    let history = view.mode == DealBookMode::History;
    for (hosts, visible) in [(view.history, history), (view.category, !history)] {
        for host in hosts {
            set_visible(&mut visibilities, host, visible);
        }
    }
    // Only the active commodity needs a spread. Keep the shared history
    // under its own hosts for the lifetime of the read-only book.
    for host in view.category {
        commands.entity(host).despawn_children();
    }
    let (background, left, right) = match view.mode {
        DealBookMode::History => {
            commands.entity(screen.bookmark).insert(InteractionDisabled);
            if !children.contains(view.history[0]) {
                spawn_pages(
                    &mut commands,
                    view.history,
                    state.deal_book_history(nation).into_pages(),
                    |commands, host, _, rows| {
                        spawn_history_rows(commands, &mut assets, state, host, rows)
                    },
                );
            }
            (
                HISTORY_BACKGROUND,
                assets.ui_string(0x2740, 0x19),
                assets.ui_string(0x2740, 0x1a),
            )
        }
        DealBookMode::Category(commodity) => {
            commands
                .entity(screen.bookmark)
                .remove::<InteractionDisabled>();
            spawn_pages(
                &mut commands,
                view.category,
                state.deal_book_category(nation, commodity).into_pages(),
                |commands, host, sold, rows| {
                    spawn_category_rows(commands, &mut assets, state, host, sold, rows)
                },
            );
            let template = assets.get_string(0x2741, 3);
            let name = assets.string(commodity.resource().name_string());
            (
                CATEGORY_BACKGROUND,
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
    view.page = Some(0);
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
    screen: Single<(&DealBookControls, &DealBookView), Changed<DealBookView>>,
    children: Query<&Children>,
    mut visibilities: Query<&mut Visibility>,
) {
    let (screen, view) = *screen;
    let Some(page) = view.page else { return };
    for host in view.hosts() {
        let pages = children.get(host).expect("deal book pages");
        set_visible(&mut visibilities, host, page < pages.len());
        for (index, entity) in pages.iter().enumerate() {
            set_visible(&mut visibilities, entity, index == page);
        }
    }
    set_page_button(
        &mut commands,
        &mut visibilities,
        screen.page_previous,
        page > 0,
    );
    set_page_button(
        &mut commands,
        &mut visibilities,
        screen.page_next,
        page < view.last_page(&children),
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
        Node {
            position_type: PositionType::Absolute,
            left: Val::Px(8.0),
            top: Val::Px(y + remaining_y),
            width: Val::Px(PAGE_WIDTH - 16.0),
            height: Val::Px(1.0),
            ..default()
        },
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
        Node {
            position_type: PositionType::Absolute,
            left: Val::Px(left),
            top: Val::Px(top),
            width: Val::Px(ICON_WIDTH),
            height: Val::Px(ICON_HEIGHT),
            ..default()
        },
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
        Node {
            position_type: PositionType::Absolute,
            left: Val::Px(left),
            top: Val::Px(top),
            width: Val::Px(width),
            height: Val::Px(LINE_HEIGHT),
            ..default()
        },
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

fn set_page_button(
    commands: &mut Commands,
    visibilities: &mut Query<&mut Visibility>,
    entity: Entity,
    enabled: bool,
) {
    set_visible(visibilities, entity, enabled);
    if enabled {
        commands.entity(entity).remove::<InteractionDisabled>();
    } else {
        commands.entity(entity).insert(InteractionDisabled);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use bevy::ecs::system::RunSystemOnce;

    #[test]
    fn shorter_side_hides_its_rows_and_shows_them_again_without_reconstruction() {
        let mut world = World::new();
        let sold = world.spawn(Visibility::Inherited).id();
        let bought = world.spawn(Visibility::Hidden).id();
        let previous = world.spawn(Visibility::Hidden).id();
        let next = world.spawn(Visibility::Hidden).id();
        let root = world
            .spawn((
                DealBookView {
                    mode: DealBookMode::History,
                    page: Some(1),
                    history: [sold, bought],
                    category: [Entity::PLACEHOLDER; 2],
                },
                DealBookControls {
                    background: Entity::PLACEHOLDER,
                    bookmark: Entity::PLACEHOLDER,
                    title_left: Entity::PLACEHOLDER,
                    title_right: Entity::PLACEHOLDER,
                    page_previous: previous,
                    page_next: next,
                    tabs: Entity::PLACEHOLDER,
                    highlight: Entity::PLACEHOLDER,
                },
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

        world.get_mut::<DealBookView>(root).unwrap().page = Some(0);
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
        let mut world = World::new();
        world.init_resource::<NextState<AppState>>();
        let spread = world.spawn_empty().id();
        world.spawn(ChildOf(spread));
        world.spawn(ChildOf(spread));
        let root = world
            .spawn(DealBookView {
                mode: DealBookMode::Category(TradeCommodity::Wool),
                page: Some(0),
                history: [Entity::PLACEHOLDER; 2],
                category: [spread, Entity::PLACEHOLDER],
            })
            .id();
        let previous = world.spawn_empty().id();
        let next = world.spawn_empty().id();
        let history = world.spawn_empty().observe(on_deal_book_history).id();
        bind_page_button(&mut world.commands(), previous, false);
        bind_page_button(&mut world.commands(), next, true);
        world.flush();

        world.trigger(Activate { entity: next });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, Some(0));
        world.entity_mut(next).remove::<InteractionDisabled>();
        world.trigger(Activate { entity: next });
        world.trigger(Activate { entity: next });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, Some(1));
        world.trigger(Activate { entity: previous });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, Some(1));
        world.entity_mut(previous).remove::<InteractionDisabled>();
        world.trigger(Activate { entity: previous });
        world.trigger(Activate { entity: previous });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, Some(0));

        world.trigger(Activate { entity: next });
        world.trigger(Activate { entity: history });
        world.trigger(Activate { entity: next });
        let view = world.get::<DealBookView>(root).unwrap();
        assert_eq!(view.mode, DealBookMode::History);
        assert_eq!(view.page, None);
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
        use bevy::camera::NormalizedRenderTarget;
        use bevy::picking::backend::HitData;
        use bevy::picking::pointer::{Location, PointerId};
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
        let mut views = app
            .world_mut()
            .query::<(&DealBookControls, &DealBookView)>();
        let (screen, view) = views.single(app.world())?;
        let (sold, next, history, tabs, highlight) = (
            view.history[0],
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
        app.world_mut().trigger(Activate { entity: next });
        app.update();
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
        app.world_mut().trigger(PointerClick {
            entity: tabs,
            pointer: Pointer::new(
                PointerId::Mouse,
                Location {
                    target: NormalizedRenderTarget::None {
                        width: 640,
                        height: 480,
                    },
                    position: Vec2::ZERO,
                },
            ),
            button: PointerButton::Primary,
            hit: HitData::new(
                Entity::PLACEHOLDER,
                0.0,
                Some(Vec3::new(0.0, -0.49, 0.0)),
                None,
            ),
            duration: std::time::Duration::ZERO,
            count: 1,
        });
        app.world_mut()
            .entity_mut(tabs)
            .insert(RelativeCursorPosition::default());
        app.update();
        assert_eq!(
            views.single(app.world())?.1.mode,
            DealBookMode::Category(TradeCommodity::Clothing)
        );
        assert_eq!(overlay(&app), Some(tab_band(0)));
        assert_eq!(
            app.world().get::<ImageNode>(highlight).unwrap().image,
            image
        );
        assert!(!visible(&app, sold));
        let category = views.single(app.world())?.1.category[0];
        let category_page = app.world().get::<Children>(category).unwrap()[0];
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
