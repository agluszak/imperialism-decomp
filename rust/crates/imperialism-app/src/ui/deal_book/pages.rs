use super::*;

const FLAG_ATLAS: PictureId = PictureId::new(0x21fb);
const PAGE_WIDTH: f32 = 240.0;
const LINE_HEIGHT: f32 = 30.0;
const ICON_WIDTH: f32 = 32.0;
const ICON_HEIGHT: f32 = 24.0;
const TEXT_INSET: f32 = 40.0;

pub(super) fn spawn_pages<Row>(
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

pub(super) fn spawn_history_rows(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    host: Entity,
    rows: &[DealBookHistoryRow],
    nations: &NationEntities,
    names: &Query<&CountryName>,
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
                    format_deal_line(assets, *deal, nations, names),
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
                let name = nation_name(line.nation, nations, names);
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

pub(super) fn spawn_category_rows(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    host: Entity,
    sold: bool,
    rows: &[DealBookCategoryRow],
    nations: &NationEntities,
    names: &Query<&CountryName>,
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
                spawn_offer_row(commands, assets, host, y, offer, nations, names);
            }
            DealBookCategoryRow::Bid(bid) => {
                spawn_bid_row(commands, assets, host, y, *bid, nations, names);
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
    host: Entity,
    y: f32,
    offer: &DealBookOfferRow,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) {
    let name = nation_name(offer.nation, nations, names);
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
    host: Entity,
    y: f32,
    bid: DealBookBidRow,
    nations: &NationEntities,
    names: &Query<&CountryName>,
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
        nation_name(bid.nation, nations, names),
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
    deal: DealBookDealLine,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> String {
    let counterparty = nation_name(deal.counterparty, nations, names);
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

fn nation_name(nation: NationId, nations: &NationEntities, names: &Query<&CountryName>) -> String {
    nations
        .get(nation, names)
        .map(|name| name.0.as_str())
        .unwrap_or("")
        .to_owned()
}

fn flag_rect(nation: NationId) -> Rect {
    let left = f32::from(nation.get()) * ICON_WIDTH;
    Rect::new(left, 0.0, left + ICON_WIDTH, ICON_HEIGHT)
}
