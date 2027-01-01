use super::game_shell::{bind_game_status_display, bind_report_navigation};
use super::hover_help::HoverHelpText;
use super::input::{ScreenAction, bind_screen_action, screen_accepts_input};
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailTextAssets, absolute_node};
use super::session::TurnResponse;
use super::widgets::{PageIndex, set_control_visible};
use super::window::set_window_position;
use super::{RetailUiAssets, format_currency, generated};
use crate::AppState;
use crate::media::{ButtonClickSound, RetailAudioAssets};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{InteractionDisabled, RelativeCursorPosition};
#[cfg(test)]
use bevy::ui_widgets::Activate;
use bevy::ui_widgets::Button as UiButton;
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;

mod pages;
#[cfg(test)]
mod tests;

use pages::{spawn_category_rows, spawn_history_rows, spawn_pages};

const HISTORY_BACKGROUND: PictureId = PictureId::new(0x2260);
const CATEGORY_BACKGROUND: PictureId = PictureId::new(0x2263);
const OFFER_BACKGROUND: PictureId = PictureId::new(0x2152);
const OFFER_BOOK_BACKGROUND: PictureId = PictureId::new(0x226f);
const OFFER_TAB_STRIP_BASE: PictureId = PictureId::new(0x2264);
const TAB_STRIP_BASE: PictureId = PictureId::new(0x2266);
const PAGE_LEFT: f32 = 65.0;
const PAGE_RIGHT: f32 = 314.0;
const PAGE_TOP: f32 = 89.0;
const TAB_ROW_HEIGHT: f32 = 25.0;
const TAB_STRIP_WIDTH: f32 = 31.0;
// The 425-pixel bitmaps are stretched to the generated 423-pixel control.
// Picking uses control coordinates and texture crops use source pixels.
const TAB_STRIP_HEIGHT: f32 = 423.0;
const TAB_BITMAP_HEIGHT: f32 = 425.0;

#[derive(Component, Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum DealBookView {
    Home,
    Category(TradeCommodity),
}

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
}

/// The highlighted band of the tab strip.
#[derive(Component)]
struct TabHighlight;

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
        .insert(DespawnOnExit(AppState::DealBook));
}

fn bind_deal_book(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Flagview8800), Added<generated::Flagview8800>>,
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
    let end = scene.end;
    commands
        .entity(end)
        .insert(HoverHelpText(assets.get_string(0x2730, 0xd)))
        .remove::<InteractionDisabled>();
    let help = scene.quer;
    commands
        .entity(help)
        .insert(HoverHelpText(assets.get_string(0x2730, 2)))
        .remove::<InteractionDisabled>();
    bind_report_navigation(&mut commands, root, end, help, on_deal_book_close);
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    let controls = DealBookControls {
        home: BookHome::Report([scene.sold, scene.boug]),
        category: [scene.tsol, scene.tbou],
        background: scene.main,
        bookmark: scene.mark,
        title_left: scene.titl,
        title_right: scene.rtil,
        page_previous: scene.lcor,
        page_next: scene.rcor,
        tabs: scene.tabs,
    };
    bind_book(
        &mut commands,
        root,
        controls,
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
}

pub(super) fn bind_offer_book(
    commands: &mut Commands,
    root: Entity,
    scene: &generated::Flagview8500,
    assets: &mut RetailUiAssets,
    turn: &TurnState,
    market: &TradeMarket,
    technology: &TechnologyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    deal_books: &Query<&DealBook>,
    aid: &Query<&AidAllocation>,
    credits: &Query<&Credit>,
    budgets: &Query<&BudgetPool>,
    military_budgets: &Query<&MilitaryBudget>,
) {
    let book = scene.book;
    // The generated category hosts are already positioned relative to this book.
    commands
        .entity(book)
        .entry::<Node>()
        .and_modify(|mut node| {
            node.left = px(58);
        });
    commands
        .entity(scene.list)
        .insert(HoverHelpText(assets.ui_string(0x2740, 1)));
    let controls = DealBookControls {
        home: BookHome::Offer {
            sheet: scene.shee,
            book,
            minister: scene.form,
        },
        category: [scene.tsol, scene.tbou],
        background: scene.main,
        bookmark: scene.done,
        title_left: scene.titl,
        title_right: scene.rtil,
        page_previous: scene.lcor,
        page_next: scene.rcor,
        tabs: scene.tabs,
    };
    bind_book(
        commands,
        root,
        controls,
        assets,
        turn,
        market,
        technology,
        nations,
        names,
        deal_books,
        aid,
        credits,
        budgets,
        military_budgets,
    );
}

fn bind_book(
    commands: &mut Commands,
    root: Entity,
    controls: DealBookControls,
    assets: &mut RetailUiAssets,
    turn: &TurnState,
    market: &TradeMarket,
    technology: &TechnologyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    deal_books: &Query<&DealBook>,
    aid: &Query<&AidAllocation>,
    credits: &Query<&Credit>,
    budgets: &Query<&BudgetPool>,
    military_budgets: &Query<&MilitaryBudget>,
) {
    let advanced = technology.advanced_production_unlocked();
    let (base, history) = match controls.home {
        BookHome::Report(history) => (TAB_STRIP_BASE, Some(history)),
        BookHome::Offer { .. } => (OFFER_TAB_STRIP_BASE, None),
    };
    let tab_base = base.offset(i16::from(advanced));
    // Mac titL is family 0 / 18pt. The generator only emits shipped fonts (modes 1-3),
    // and TDealBookPicture::Startup does not restyle titL on Windows.
    let (title_font, title_layout, title_line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(0, 0, 18, 1));
    commands.entity(controls.title_left).insert((
        title_font,
        title_layout,
        title_line_height,
        TextColor(Color::BLACK),
    ));

    // Let Bevy crop the highlighted band from the shared filled strip.
    // Moving the pointer never needs to repaint or upload a bitmap.
    commands.spawn((
        TabHighlight,
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            width: px(TAB_STRIP_WIDTH),
            ..default()
        },
        ImageNode::new(assets.picture(tab_base)),
        Visibility::Hidden,
        Pickable::IGNORE,
        ChildOf(controls.tabs),
    ));
    commands
        .entity(controls.tabs)
        .insert((
            ImageNode::new(assets.picture(tab_base.offset(4))),
            RelativeCursorPosition::default(),
        ))
        .observe(on_deal_book_tabs_click.run_if(screen_accepts_input()))
        .observe(open_deal_book_section.run_if(screen_accepts_input()));
    bind_screen_action(commands, controls.bookmark, on_book_back);
    if history.is_none() {
        commands
            .entity(controls.bookmark)
            .insert(ButtonClickSound(SoundId::new(0x13ef)));
    }
    bind_page_button(commands, controls.page_previous, false);
    bind_page_button(commands, controls.page_next, true);
    // The report's category hosts start offscreen. Position both spreads
    // once and switch their visibility when a section is selected.
    for hosts in history.into_iter().chain([controls.category]) {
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
        spawn_pages(
            commands,
            hosts,
            deal_book_history(
                turn.active_major_nation(),
                market,
                nations,
                deal_books,
                aid,
                credits,
                budgets,
                military_budgets,
            )
            .into_pages(),
            |commands, host, _, rows| {
                spawn_history_rows(commands, assets, host, rows, nations, names)
            },
        );
    }
    commands
        .entity(root)
        .insert((DealBookView::Home, PageIndex::default(), controls));
}

fn bind_page_button(commands: &mut Commands, button: Entity, forward: bool) {
    let turn =
        move |_: On<ScreenAction>,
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
        .insert((UiButton, Visibility::Hidden, InteractionDisabled));
    bind_screen_action(commands, button, turn);
}

fn on_deal_book_close(_activate: On<ScreenAction>, turn: TurnResponse) {
    turn.close_report(TurnAnswer::CloseDealBook);
}

fn on_book_back(
    _activate: On<ScreenAction>,
    book: Single<(&DealBookControls, &mut DealBookView)>,
    mut visibility: Query<&mut Visibility>,
) {
    let (screen, mut view) = book.into_inner();
    if view.set_if_neq(DealBookView::Home) {
        screen.hide_corners(&mut visibility);
    }
}

/// A press on one commodity of the tab strip.
#[derive(EntityEvent)]
struct OpenDealBookSection {
    entity: Entity,
    commodity: TradeCommodity,
}

fn on_deal_book_tabs_click(
    mut click: On<PointerClick>,
    mut commands: Commands,
    technology: Res<TechnologyState>,
) {
    let Some(hit) = click.hit.position else {
        return;
    };
    let advanced = technology.advanced_production_unlocked();
    let Some(commodity) = tab_commodity(hit.y, advanced) else {
        return;
    };
    click.propagate(false);
    commands.trigger(OpenDealBookSection {
        entity: click.entity,
        commodity,
    });
}

fn open_deal_book_section(
    press: On<OpenDealBookSection>,
    mut commands: Commands,
    mut audio: RetailAudioAssets,
    book: Single<(&DealBookControls, &mut DealBookView, &mut PageIndex)>,
    mut visibility: Query<&mut Visibility>,
) {
    let (screen, mut view, mut page) = book.into_inner();
    let opening = matches!(screen.home, BookHome::Offer { .. }) && *view == DealBookView::Home;
    audio.play(
        &mut commands,
        SoundId::new(if opening { 0x13ee } else { 0x13f0 }),
    );
    if view.set_if_neq(DealBookView::Category(press.commodity)) {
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
    technology: Res<TechnologyState>,
    screen: Single<(&DealBookControls, Ref<DealBookView>)>,
    cursors: Query<Ref<RelativeCursorPosition>>,
    highlight: Single<(&mut Node, &mut Visibility, &mut ImageNode), With<TabHighlight>>,
) {
    let (screen, view) = screen.into_inner();
    let cursor = cursors.get(screen.tabs).expect("bound deal book tabs");
    if !view.is_changed() && !cursor.is_changed() {
        return;
    }
    let advanced = technology.advanced_production_unlocked();
    let shown = cursor
        .normalized
        .filter(|_| cursor.cursor_over())
        .and_then(|point| tab_commodity(point.y, advanced))
        .or(match *view {
            DealBookView::Home => None,
            DealBookView::Category(commodity) => Some(commodity),
        })
        .and_then(|commodity| deal_book_tab_index(advanced, commodity));
    let (mut node, mut visible, mut image) = highlight.into_inner();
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
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    deal_books: Query<&DealBook>,
    continuation: Res<TurnContinuation>,
    screen: Single<(&DealBookControls, &DealBookView, &mut PageIndex), Changed<DealBookView>>,
    highlight: Single<Entity, With<TabHighlight>>,
    mut texts: Query<&mut Text>,
    mut pictures: Query<&mut ImageNode>,
    mut visibilities: Query<&mut Visibility>,
) {
    let (screen, view, mut page) = screen.into_inner();
    // Even when the last spread was on its first page, show_page needs
    // to project the new spread after its children have been spawned.
    page.0 = 0;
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
            let advanced = technology.advanced_production_unlocked();
            let strip = base.offset(i16::from(advanced));
            pictures.get_mut(screen.tabs).expect("offer tabs").image =
                assets.picture(strip.offset(4));
            pictures
                .get_mut(*highlight)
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
                deal_book_category(
                    turn.active_major_nation(),
                    commodity,
                    &market,
                    &nations,
                    &deal_books,
                    &continuation,
                )
                .into_pages(),
                |commands, host, sold, rows| {
                    spawn_category_rows(commands, &mut assets, host, sold, rows, &nations, &names)
                },
            );
            let template = assets.get_string(0x2741, 3);
            let name = assets.string(commodity.resource().name_string());
            (
                category_background,
                assets.fill_brackets(&template, &[&name]),
                assets.turn_date(turn.economic_turn, " "),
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
