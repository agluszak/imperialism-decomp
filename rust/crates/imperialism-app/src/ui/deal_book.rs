use super::GameSession;
use super::RetailUiAssets;
use super::format_currency;
use super::game_shell::bind_game_status_display;
use super::generated;
use super::retail::RetailTree;
use super::retail_raster::IndexedRasterExt;
use super::retail_resources::ResourceKindRetailResources;
use super::session::TurnNavigation;
use crate::{AppState, RetailAssetsResource};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::text::LineHeight;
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
const PAGE_OFFSCREEN: f32 = 1000.0;
const PAGE_WIDTH: f32 = 240.0;
const LINE_HEIGHT: f32 = 30.0;
const TAB_ROW_HEIGHT: f32 = 25.0;
const TAB_STRIP_HEIGHT: f32 = 423.0;
const ICON_WIDTH: f32 = 32.0;
const ICON_HEIGHT: f32 = 24.0;
const TEXT_INSET: f32 = 40.0;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum DealBookMode {
    #[default]
    History,
    Category(TradeCommodity),
}

#[derive(Component)]
struct DealBookTabVisual {
    empty: IndexedPicture,
    filled: IndexedPicture,
    shown_row: Option<u8>,
}

#[derive(Clone)]
struct DealBookPictures {
    history: Handle<Image>,
    category: Handle<Image>,
    flags: Handle<Image>,
    commodities: ResourceTable<Handle<Image>>,
}

#[derive(Clone)]
struct DealBookFonts {
    body: TextFont,
    body_layout: TextLayout,
    body_line_height: LineHeight,
    heading: TextFont,
    heading_layout: TextLayout,
    heading_line_height: LineHeight,
    heading_center: TextLayout,
    body_color: Color,
    heading_color: Color,
}

#[derive(Component)]
struct DealBookRoot;

#[derive(Component, Default)]
struct DealBookView {
    mode: DealBookMode,
    page: usize,
    last_page: usize,
}

#[derive(Component)]
struct DealBookScreen {
    background: Entity,
    history: Entity,
    title_left: Entity,
    title_right: Entity,
    sold: Entity,
    bought: Entity,
    sold_by_category: Entity,
    bought_by_category: Entity,
    page_previous: Entity,
    page_next: Entity,
    tabs: Entity,
    pictures: DealBookPictures,
    fonts: DealBookFonts,
    advanced_production_unlocked: bool,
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
            (hover_deal_book_tabs, sync_deal_book)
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
    let advanced_production_unlocked = session.game.technology().advanced_production_unlocked();
    let tab_base = if advanced_production_unlocked {
        TAB_STRIP_BASE.offset(1)
    } else {
        TAB_STRIP_BASE
    };
    let empty_tabs = assets.indexed_picture(tab_base.offset(4));
    let filled_tabs = assets.indexed_picture(tab_base);
    let pictures = DealBookPictures {
        history: assets.picture(HISTORY_BACKGROUND),
        category: assets.picture(CATEGORY_BACKGROUND),
        flags: assets.keyed_picture(FLAG_ATLAS, 0x10),
        commodities: ResourceTable::from_array(std::array::from_fn(|index| {
            let kind = ResourceKind::from_index(index as u8).expect("resource table index");
            assets.keyed_picture(kind.material_picture(), 0x10)
        })),
    };
    let (body, body_layout, body_line_height, _) =
        assets.text_style(RetailTextStylePreset::built(10, -1));
    let (heading, heading_layout, heading_line_height, _) =
        assets.text_style(RetailTextStylePreset::built(14, -1));
    let fonts = DealBookFonts {
        body,
        body_layout,
        body_line_height,
        heading,
        heading_layout,
        heading_line_height,
        heading_center: TextLayout::justify(Justify::Center),
        // TDealLine initializes the QuickDraw fill color to palette 0 after
        // installing its descriptor; its visible glyphs are black.
        body_color: Color::BLACK,
        heading_color: Color::BLACK,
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
    let palette = *assets.default_dib_palette();
    let tab_image = assets
        .add_image(paint_deal_tab_control(&empty_tabs, &filled_tabs, None).to_image(&palette));
    commands
        .entity(tabs)
        .insert((
            DealBookTabVisual {
                empty: empty_tabs,
                filled: filled_tabs,
                shown_row: None,
            },
            ImageNode::new(tab_image),
            RelativeCursorPosition::default(),
        ))
        .observe(on_deal_book_tabs_click);
    let end = tree.find(root, fourcc!("end "));
    commands
        .entity(root)
        .insert(super::game_shell::GameNavigation::Report { end: Some(end) });
    commands
        .entity(end)
        .remove::<InteractionDisabled>()
        .observe(on_deal_book_close);
    commands
        .entity(tree.find(root, fourcc!("quer")))
        .remove::<InteractionDisabled>()
        .observe(|_: On<Activate>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::DealBook);
        });
    bind_game_status_display(&mut commands, &assets, root, &tree);
    let history = tree.find(root, fourcc!("mark"));
    commands.entity(history).observe(on_deal_book_history);
    // `mark` is a generated `TPictureButton`: picture 8812 is its hilite bitmap with
    // `RetailPressedOverlay`. TDealBookPicture enables its input only in category mode.
    let page_previous = tree.find(root, fourcc!("lcor"));
    let page_next = tree.find(root, fourcc!("rcor"));
    bind_page_button(&mut commands, page_previous, false);
    bind_page_button(&mut commands, page_next, true);
    let background = tree.find(root, fourcc!("main"));
    let sold = tree.find(root, fourcc!("sold"));
    let bought = tree.find(root, fourcc!("boug"));
    let sold_by_category = tree.find(root, fourcc!("tsol"));
    let bought_by_category = tree.find(root, fourcc!("tbou"));
    let title_right = tree.find(root, fourcc!("rtil"));

    commands.entity(root).insert((
        DealBookView::default(),
        DealBookScreen {
            background,
            history,
            title_left,
            title_right,
            sold,
            bought,
            sold_by_category,
            bought_by_category,
            page_previous,
            page_next,
            tabs,
            pictures,
            fonts,
            advanced_production_unlocked,
        },
    ));
}

fn bind_page_button(commands: &mut Commands, button: Entity, forward: bool) {
    commands
        .entity(button)
        .insert((UiButton, Visibility::Hidden, InteractionDisabled))
        .observe(
            move |activate: On<Activate>,
                  enabled: Query<(), Without<InteractionDisabled>>,
                  mut views: Query<&mut DealBookView>| {
                let Ok(mut view) = views.single_mut() else {
                    return;
                };
                if !enabled.contains(activate.entity) {
                    return;
                }
                // A second activation can arrive before the corners are redrawn.
                if forward && view.page < view.last_page {
                    view.page += 1;
                } else if !forward && view.page > 0 {
                    view.page -= 1;
                }
            },
        );
}

fn on_deal_book_close(
    _activate: On<Activate>,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    if navigation.is_leaving_screen() {
        return;
    }
    if let Some(destination) = session.optional_report_return() {
        navigation.next.set(destination);
        return;
    }
    let stop = session.game.close_turn_deal_book();
    navigation.apply(&mut session.game, stop);
}

fn on_deal_book_history(_activate: On<Activate>, mut views: Query<&mut DealBookView>) {
    if let Ok(mut view) = views.single_mut()
        && view.mode != DealBookMode::History
    {
        *view = DealBookView::default();
    }
}

fn on_deal_book_tabs_click(
    mut click: On<PointerClick>,
    cursors: Query<&RelativeCursorPosition>,
    mut screens: Query<(&DealBookScreen, &mut DealBookView)>,
) {
    let Ok((screen, mut view)) = screens.single_mut() else {
        return;
    };
    let Ok(cursor) = cursors.get(click.entity) else {
        return;
    };
    let Some(commodity) = tab_row(cursor, screen.advanced_production_unlocked) else {
        return;
    };
    click.propagate(false);
    *view = DealBookView {
        mode: DealBookMode::Category(commodity),
        ..default()
    };
}

fn paint_deal_tab_control(
    empty: &IndexedPicture,
    filled: &IndexedPicture,
    selected_row: Option<u8>,
) -> IndexedPicture {
    let mut picture = empty.clone();
    let Some(row) = selected_row else {
        return picture;
    };
    let top = i32::from(row) * TAB_ROW_HEIGHT as i32;
    let width = picture.width as i32;
    let height = picture.height as i32;
    if top >= height {
        return picture;
    }
    let bottom = (top + TAB_ROW_HEIGHT as i32).min(height);
    picture.copy_rect(
        filled,
        IRect::new(0, top, width, bottom),
        IVec2::new(0, top),
    );
    picture
}

fn hover_deal_book_tabs(
    retail: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    screen: Option<Single<(&DealBookScreen, &DealBookView)>>,
    mut tabs: Query<(&RelativeCursorPosition, &mut DealBookTabVisual, &ImageNode)>,
) {
    let Some(screen) = screen else {
        return;
    };
    let (screen, view) = *screen;
    let Ok((cursor, mut visual, image_node)) = tabs.get_mut(screen.tabs) else {
        return;
    };
    let shown = tab_row(cursor, screen.advanced_production_unlocked)
        .or(match view.mode {
            DealBookMode::History => None,
            DealBookMode::Category(commodity) => Some(commodity),
        })
        .and_then(|commodity| deal_book_tab_index(screen.advanced_production_unlocked, commodity));
    if visual.shown_row == shown {
        return;
    }
    visual.shown_row = shown;
    if let Some(mut image) = images.get_mut(&image_node.image) {
        *image = paint_deal_tab_control(&visual.empty, &visual.filled, shown)
            .to_image(retail.assets().default_dib_palette());
    }
}

fn tab_row(
    cursor: &RelativeCursorPosition,
    advanced_production_unlocked: bool,
) -> Option<TradeCommodity> {
    let normalized = cursor.normalized.filter(|_| cursor.cursor_over())?;
    let y = (normalized.y + 0.5) * TAB_STRIP_HEIGHT;
    if y < 0.0 {
        return None;
    }
    let row = (y / TAB_ROW_HEIGHT).floor() as i32;
    let count = i32::from(deal_book_tab_count(advanced_production_unlocked));
    (row >= 0 && row < count)
        .then(|| u8::try_from(row).expect("retail deal-book tab row fits in u8"))
        .and_then(|row| deal_book_tab_commodity(advanced_production_unlocked, row))
}

fn sync_deal_book(
    mut commands: Commands,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
    mut screens: Query<(&DealBookScreen, &mut DealBookView), Changed<DealBookView>>,
    children: Query<&Children>,
    mut nodes: Query<&mut Node>,
    mut texts: Query<&mut Text>,
    mut pictures: Query<&mut ImageNode>,
    mut visibilities: Query<&mut Visibility>,
) {
    let Ok((screen, mut view)) = screens.single_mut() else {
        return;
    };
    let history = [screen.sold, screen.bought];
    let category = [screen.sold_by_category, screen.bought_by_category];
    let (active, hidden) = match view.mode {
        DealBookMode::History => (history, category),
        DealBookMode::Category(_) => (category, history),
    };
    place_page(&mut nodes, active[0], PAGE_LEFT, PAGE_TOP);
    place_page(&mut nodes, active[1], PAGE_RIGHT, PAGE_TOP);
    for host in hidden {
        place_page(&mut nodes, host, PAGE_OFFSCREEN, PAGE_OFFSCREEN);
    }

    let state = &session.game;
    let nation = session.active_major_nation();
    let last_page = match view.mode {
        DealBookMode::History => {
            set_picture(
                &mut pictures,
                screen.background,
                screen.pictures.history.clone(),
            );
            commands.entity(screen.history).insert(InteractionDisabled);
            set_text(
                &mut texts,
                screen.title_left,
                assets.ui_string(0x2740, 0x19),
            );
            set_text(
                &mut texts,
                screen.title_right,
                assets.ui_string(0x2740, 0x1a),
            );
            project_pages(
                &mut commands,
                &children,
                &mut visibilities,
                active,
                state.deal_book_history(nation).into_pages(),
                view.page,
                |commands, host, rows| {
                    spawn_history_rows(commands, &mut assets, state, screen, host, rows)
                },
            )
        }
        DealBookMode::Category(commodity) => {
            set_picture(
                &mut pictures,
                screen.background,
                screen.pictures.category.clone(),
            );
            commands
                .entity(screen.history)
                .remove::<InteractionDisabled>();
            let template = assets.get_string(0x2741, 3);
            let name = assets.string(commodity.resource().name_string());
            set_text(
                &mut texts,
                screen.title_left,
                assets.fill_brackets(&template, &[&name]),
            );
            set_text(
                &mut texts,
                screen.title_right,
                assets.turn_date(state.turn().economic_turn, " "),
            );
            project_pages(
                &mut commands,
                &children,
                &mut visibilities,
                active,
                state.deal_book_category(nation, commodity).into_pages(),
                view.page,
                |commands, host, rows| {
                    spawn_category_rows(commands, &mut assets, state, screen, host, rows)
                },
            )
        }
    };
    if view.last_page != last_page {
        view.last_page = last_page;
        view.page = view.page.min(last_page);
    }
    set_page_button(
        &mut commands,
        &mut visibilities,
        screen.page_previous,
        view.page > 0,
    );
    set_page_button(
        &mut commands,
        &mut visibilities,
        screen.page_next,
        view.page < last_page,
    );
}

fn project_pages<Row>(
    commands: &mut Commands,
    children: &Query<&Children>,
    visibilities: &mut Query<&mut Visibility>,
    [sold, bought]: [Entity; 2],
    pages: DealBookPages<Row>,
    requested: usize,
    mut spawn_rows: impl FnMut(&mut Commands, Entity, &[Row]),
) -> usize {
    let last = pages.last_page_index();
    let page = requested.min(last);
    for (host, side) in [(sold, pages.sold), (bought, pages.bought)] {
        clear_host(commands, host, children);
        let rows = side.get(page);
        set_visible(visibilities, host, rows.is_some());
        if let Some(rows) = rows {
            spawn_rows(commands, host, rows);
        }
    }
    last
}

fn spawn_history_rows(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    state: &GameState,
    screen: &DealBookScreen,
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
                    screen,
                    host,
                    y,
                    commodity.resource(),
                    *market_price,
                );
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::Deal(deal) => {
                spawn_text_row(
                    commands,
                    screen,
                    host,
                    y,
                    TEXT_INSET,
                    PAGE_WIDTH - TEXT_INSET,
                    false,
                    format_deal_line(assets, state, *deal),
                );
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::AidHeading => {
                spawn_text_row(
                    commands,
                    screen,
                    host,
                    y,
                    0.0,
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
                spawn_commodity_header(commands, assets, screen, host, y, *resource, *market_price);
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::AidLine(line) => {
                let name = nation_name(state, line.nation);
                spawn_text_row(
                    commands,
                    screen,
                    host,
                    y,
                    0.0,
                    PAGE_WIDTH,
                    false,
                    format!("{name}: {}", format_currency(line.amount)),
                );
                y += LINE_HEIGHT;
            }
            DealBookHistoryRow::Totals(totals) => {
                spawn_totals(commands, assets, screen, host, y, *totals);
                y += totals.height() as f32;
            }
        }
    }
}

fn spawn_category_rows(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    state: &GameState,
    screen: &DealBookScreen,
    host: Entity,
    rows: &[DealBookCategoryRow],
) {
    let mut y = 0.0;
    for row in rows {
        match row {
            DealBookCategoryRow::Header => {
                spawn_text_row(
                    commands,
                    screen,
                    host,
                    y,
                    0.0,
                    PAGE_WIDTH,
                    true,
                    assets.get_string(
                        0x2741,
                        if host == screen.sold_by_category {
                            1
                        } else {
                            2
                        },
                    ),
                );
            }
            DealBookCategoryRow::FallbackHeader => {
                spawn_text_row(
                    commands,
                    screen,
                    host,
                    y,
                    0.0,
                    PAGE_WIDTH,
                    true,
                    assets.get_string(0x2741, 4),
                );
            }
            DealBookCategoryRow::Offer(offer) => {
                spawn_offer_row(commands, assets, state, screen, host, y, offer);
            }
            DealBookCategoryRow::Bid(bid) => {
                spawn_bid_row(commands, state, screen, host, y, *bid);
            }
        }
        y += LINE_HEIGHT;
    }
}

fn spawn_commodity_header(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    screen: &DealBookScreen,
    host: Entity,
    y: f32,
    resource: ResourceKind,
    market_price: i32,
) {
    let name = assets.string(resource.name_string());
    spawn_icon(
        commands,
        screen.pictures.commodities[resource].clone(),
        None,
        host,
        0.0,
        y,
    );
    spawn_text_row(
        commands,
        screen,
        host,
        y,
        TEXT_INSET,
        PAGE_WIDTH - TEXT_INSET,
        true,
        format!("{name} {}", format_currency(market_price)),
    );
}

fn spawn_offer_row(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    state: &GameState,
    screen: &DealBookScreen,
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
    spawn_text_row(commands, screen, host, y, 0.0, PAGE_WIDTH, false, text);
    for (index, bidder) in offer.bidder_nations.iter().take(7).enumerate() {
        let left = index as f32 * ICON_WIDTH;
        spawn_icon(
            commands,
            screen.pictures.flags.clone(),
            Some(flag_rect(*bidder)),
            host,
            left,
            y,
        );
    }
}

fn spawn_bid_row(
    commands: &mut Commands,
    state: &GameState,
    screen: &DealBookScreen,
    host: Entity,
    y: f32,
    bid: DealBookBidRow,
) {
    spawn_icon(
        commands,
        screen.pictures.flags.clone(),
        Some(flag_rect(bid.nation)),
        host,
        0.0,
        y,
    );
    spawn_text_row(
        commands,
        screen,
        host,
        y,
        TEXT_INSET,
        PAGE_WIDTH - TEXT_INSET,
        false,
        nation_name(state, bid.nation),
    );
}

fn spawn_totals(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    screen: &DealBookScreen,
    host: Entity,
    y: f32,
    totals: DealBookTotals,
) {
    spawn_text_at(
        commands,
        screen,
        host,
        8.0,
        y + 4.0,
        PAGE_WIDTH - 16.0,
        true,
        assets.get_string(0x2740, 0x17),
    );
    spawn_totals_line(
        commands,
        assets,
        screen,
        host,
        y + 30.0,
        0x18,
        totals.budget_pool_base,
        false,
    );
    spawn_totals_line(
        commands,
        assets,
        screen,
        host,
        y + 42.0,
        0x19,
        totals.budget_pool_delta,
        true,
    );
    spawn_totals_line(
        commands,
        assets,
        screen,
        host,
        y + 54.0,
        0x1d,
        -totals.military_expenses,
        true,
    );
    spawn_totals_line(
        commands,
        assets,
        screen,
        host,
        y + 66.0,
        0x1a,
        totals.aid_total,
        false,
    );
    let mut value_y = 66.0;
    if totals.pressure_counter > 0 {
        value_y = 78.0;
        let template = assets.get_string(0x2740, 0x1c);
        spawn_text_at(
            commands,
            screen,
            host,
            8.0,
            y + value_y,
            116.0,
            false,
            assets.fill_brackets(&template, &[&totals.escalation_counter.to_string()]),
        );
        spawn_text_at(
            commands,
            screen,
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
        screen,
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
        screen,
        host,
        8.0,
        y + balance_y,
        116.0,
        false,
        assets.fill_brackets(&assets.get_string(0x2740, 0x1b), &[""]),
    );
    spawn_text_at(
        commands,
        screen,
        host,
        128.0,
        y + balance_y,
        100.0,
        false,
        format_currency(totals.diplomacy_budget_base / 100),
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_totals_line(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    screen: &DealBookScreen,
    host: Entity,
    y: f32,
    string_index: i16,
    value: i32,
    shift_negative: bool,
) {
    spawn_text_at(
        commands,
        screen,
        host,
        8.0,
        y,
        116.0,
        false,
        assets.get_string(0x2740, string_index as u16),
    );
    let x = if shift_negative {
        totals_value_x(value)
    } else {
        128.0
    };
    spawn_text_at(
        commands,
        screen,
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

#[allow(clippy::too_many_arguments)]
fn spawn_text_row(
    commands: &mut Commands,
    screen: &DealBookScreen,
    host: Entity,
    y: f32,
    left: f32,
    width: f32,
    heading: bool,
    value: String,
) {
    spawn_text_at(commands, screen, host, left, y, width, heading, value);
}

#[allow(clippy::too_many_arguments)]
fn spawn_text_at(
    commands: &mut Commands,
    screen: &DealBookScreen,
    host: Entity,
    left: f32,
    top: f32,
    width: f32,
    heading: bool,
    value: String,
) {
    let (font, layout, line_height) = if heading {
        (
            screen.fonts.heading.clone(),
            if left == 0.0 && width == PAGE_WIDTH {
                screen.fonts.heading_center
            } else {
                screen.fonts.heading_layout
            },
            screen.fonts.heading_line_height,
        )
    } else {
        (
            screen.fonts.body.clone(),
            screen.fonts.body_layout,
            screen.fonts.body_line_height,
        )
    };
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
        TextColor(if heading {
            screen.fonts.heading_color
        } else {
            screen.fonts.body_color
        }),
        Pickable::IGNORE,
        ChildOf(host),
    ));
}

fn format_deal_line(
    assets: &mut RetailUiAssets,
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

fn place_page(nodes: &mut Query<&mut Node>, entity: Entity, left: f32, top: f32) {
    let Ok(mut node) = nodes.get_mut(entity) else {
        return;
    };
    node.left = Val::Px(left);
    node.top = Val::Px(top);
    node.overflow = Overflow::clip();
}

fn set_text(texts: &mut Query<&mut Text>, entity: Entity, value: String) {
    if let Ok(mut text) = texts.get_mut(entity) {
        *text = Text::new(value);
    }
}

fn set_picture(pictures: &mut Query<&mut ImageNode>, entity: Entity, image: Handle<Image>) {
    if let Ok(mut picture) = pictures.get_mut(entity) {
        picture.image = image;
    }
}

fn set_visible(visibilities: &mut Query<&mut Visibility>, entity: Entity, visible: bool) {
    if let Ok(mut visibility) = visibilities.get_mut(entity) {
        *visibility = if visible {
            Visibility::Inherited
        } else {
            Visibility::Hidden
        };
    }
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

fn clear_host(commands: &mut Commands, host: Entity, children: &Query<&Children>) {
    let Ok(children) = children.get(host) else {
        return;
    };
    for child in children.iter() {
        commands.entity(child).despawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::retail_raster::indexed_picture;

    #[test]
    fn shorter_side_loses_its_previous_rows_when_only_the_other_side_has_a_page() {
        use bevy::ecs::system::RunSystemOnce;

        let mut world = World::new();
        let sold = world.spawn(Visibility::Inherited).id();
        let bought = world.spawn(Visibility::Hidden).id();
        let old_row = world.spawn(ChildOf(sold)).id();
        let last = world
            .run_system_once(
                move |mut commands: Commands,
                      children: Query<&Children>,
                      mut visibilities: Query<&mut Visibility>| {
                    project_pages(
                        &mut commands,
                        &children,
                        &mut visibilities,
                        [sold, bought],
                        DealBookPages {
                            sold: vec![vec![1]],
                            bought: vec![vec![2], vec![3]],
                        },
                        1,
                        |commands, host, rows| {
                            assert_eq!((host, rows), (bought, &[3][..]));
                            commands.spawn(ChildOf(host));
                        },
                    )
                },
            )
            .unwrap();
        assert_eq!(last, 1);
        assert!(world.get_entity(old_row).is_err());
        assert_eq!(world.get::<Visibility>(sold), Some(&Visibility::Hidden));
        assert_eq!(
            world.get::<Visibility>(bought),
            Some(&Visibility::Inherited)
        );
        assert_eq!(world.get::<Children>(bought).unwrap().len(), 1);
    }

    #[test]
    fn page_corners_respect_disabled_state_and_bound_repeated_activations_without_a_session() {
        let mut world = World::new();
        let root = world
            .spawn(DealBookView {
                mode: DealBookMode::Category(TradeCommodity::Wool),
                page: 0,
                last_page: 1,
            })
            .id();
        let previous = world.spawn_empty().id();
        let next = world.spawn_empty().id();
        let history = world.spawn_empty().observe(on_deal_book_history).id();
        bind_page_button(&mut world.commands(), previous, false);
        bind_page_button(&mut world.commands(), next, true);
        world.flush();

        world.trigger(Activate { entity: next });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, 0);
        world.entity_mut(next).remove::<InteractionDisabled>();
        world.trigger(Activate { entity: next });
        world.trigger(Activate { entity: next });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, 1);
        world.trigger(Activate { entity: previous });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, 1);
        world.entity_mut(previous).remove::<InteractionDisabled>();
        world.trigger(Activate { entity: previous });
        world.trigger(Activate { entity: previous });
        assert_eq!(world.get::<DealBookView>(root).unwrap().page, 0);

        // A tab change invalidates both bounds before the next projection.
        world.trigger(Activate { entity: next });
        world.trigger(Activate { entity: history });
        world.trigger(Activate { entity: next });
        let view = world.get::<DealBookView>(root).unwrap();
        assert_eq!(view.mode, DealBookMode::History);
        assert_eq!((view.page, view.last_page), (0, 0));
    }

    #[test]
    fn deal_tab_control_draw_overlays_the_filled_band_at_the_selected_row() {
        let empty = indexed_picture(31, 75, 1);
        let filled = indexed_picture(31, 75, 2);
        let none = paint_deal_tab_control(&empty, &filled, None);
        assert_eq!(none.pixels, empty.pixels);
        let selected = paint_deal_tab_control(&empty, &filled, Some(1));
        let width = 31usize;
        let row = TAB_ROW_HEIGHT as usize;
        assert!(
            selected.pixels[..width * row]
                .iter()
                .all(|&pixel| pixel == 1)
        );
        assert!(
            selected.pixels[width * row..width * 2 * row]
                .iter()
                .all(|&pixel| pixel == 2)
        );
        assert!(
            selected.pixels[width * 2 * row..]
                .iter()
                .all(|&pixel| pixel == 1)
        );
    }
}
