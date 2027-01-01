use super::*;

const DETAIL_ROW_WIDTH: i32 = 236;
const DETAIL_ROW_HEIGHT: i32 = 49;
pub(super) const DETAIL_ROWS_PER_PAGE: usize = 6;
const ARMY_CHECKBOX_ATLAS: i16 = 0xdb8;
const MERC_CHECKBOX_ATLAS: i16 = 0xdbb;
const EXPERIENCE_STRIP: i16 = 800;
/// Retail's blit selects palette index `0x10` as transparent; `0x24` is the blitter flags.
pub(super) const KEYED_TRANSPARENT: u8 = 0x10;
const COMMODITY_ICON_BASE: i16 = 700;
const COMMODITY_ICON_WIDTH: i32 = 32;
const COMMODITY_ICON_HEIGHT: i32 = 23;
const MERCHANT_ATLAS_SLOTS: [i16; 14] = [0, 0, 1, 0, 0, 2, 3, 0, 0, 0, 4, 0, 0, 0];

struct DetailArt {
    army_atlas: Handle<Image>,
    navy_atlas: Handle<Image>,
    merc_atlas: Handle<Image>,
    experience_strip: Handle<Image>,
}

pub(super) fn on_battle_report_detail(
    _activate: On<ScreenAction>,
    mut commands: Commands,
    turn: Res<TurnState>,
    battle_reports: Res<BattleReports>,
    view: Single<&BattleReportView>,
) {
    // The info button may still reflect the prior selection until Update.
    if !view.has_details(&turn, &battle_reports) {
        return;
    }
    // The book stays on the engagement for which it was opened.
    open_dialog(
        &mut commands,
        AppState::BattleReport,
        generated::diplo_1352(),
        bind_detail,
        |root| (root, view.selected),
    );
}

fn bind_detail(
    In((root, selected)): In<(Entity, usize)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Diplo1352>,
    mut assets: crate::ui::RetailUiAssets,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    battle_reports: Res<BattleReports>,
) {
    let scene = scenes.of(root);
    let report = &battle_reports[selected];
    let page_panel = scene.page;
    let pagf_panel = scene.pagf;
    let okay = scene.okay;
    bind_dialog_choice(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);

    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(14, 1));
    let text_color = assets.palette_color(0x28);
    let shadow_color = assets.palette_color(0xd2);
    for (side, name, flag, base) in [
        (BattleReportSideSlot::Left, scene.natl, scene.flgl, 0x1147),
        (BattleReportSideSlot::Right, scene.natr, scene.flgr, 0x114e),
    ] {
        let picture = PictureId::new(base + i16::from(report.sides[side].nation.get()));
        commands
            .entity(flag)
            .insert(ImageNode::new(assets.picture(picture)));
        commands.entity(name).insert((
            Text::new(captured_caption(&report.sides[side]).name.clone()),
            font.clone(),
            layout,
            line_height,
            TextColor(text_color),
            TextShadow {
                offset: Vec2::new(1.0, 1.0),
                color: shadow_color,
            },
        ));
    }
    let mut atlas = |id| assets.keyed_picture(PictureId::new(id), KEYED_TRANSPARENT);
    let art = DetailArt {
        army_atlas: atlas(ARMY_CHECKBOX_ATLAS),
        navy_atlas: atlas(SHIP_ROSTER_ATLAS.get()),
        merc_atlas: atlas(MERC_CHECKBOX_ATLAS),
        experience_strip: atlas(EXPERIENCE_STRIP),
    };
    for (panel, side) in [
        (page_panel, BattleReportSideSlot::Left),
        (pagf_panel, BattleReportSideSlot::Right),
    ] {
        for (index, row) in report.sides[side].children.iter().enumerate() {
            spawn_detail_row(
                &mut commands,
                &mut assets,
                &art,
                panel,
                index,
                row,
                &nations,
                &names,
            );
        }
    }
    bind_paged_rows(
        &mut commands,
        root,
        [scene.lcor, scene.rcor],
        [page_panel, pagf_panel],
        DETAIL_ROWS_PER_PAGE,
    );
}

fn spawn_detail_row(
    commands: &mut Commands,
    assets: &mut crate::ui::RetailUiAssets,
    detail: &DetailArt,
    panel: Entity,
    index: usize,
    row: &BattleReportUnit,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) {
    commands
        .spawn((
            absolute_node(
                0,
                (index % DETAIL_ROWS_PER_PAGE) as i32 * DETAIL_ROW_HEIGHT,
                DETAIL_ROW_WIDTH,
                DETAIL_ROW_HEIGHT,
            ),
            Pickable::IGNORE,
            ChildOf(panel),
        ))
        .with_children(|parent| match row.detail_identity {
            BATTLE_REPORT_ARMY_IDENTITY => spawn_army_detail_row(parent, assets, detail, row),
            BATTLE_REPORT_NAVY_IDENTITY => spawn_navy_detail_row(parent, assets, detail, row),
            BATTLE_REPORT_MERC_IDENTITY => spawn_merchant_detail_row(parent, assets, detail, row),
            BATTLE_REPORT_ITEM_IDENTITY => spawn_item_detail_row(parent, assets, row, None),
            BATTLE_REPORT_RUPT_IDENTITY => {
                let owner = nations
                    .get(NationId::new(row.strength_bucket as u8), names)
                    .map_or("", |nation| nation.0.as_str());
                spawn_item_detail_row(parent, assets, row, Some(owner));
            }
            _ => spawn_detail_label(
                parent,
                assets,
                (0, 0x12),
                row.name.clone(),
                RetailTextStylePreset::built(10, 0),
                TextColor(assets.palette_color(0xd2)),
            ),
        });
}

fn spawn_detail_label(
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    (left, top): (i32, i32),
    label: String,
    style: RetailTextStylePreset,
    color: TextColor,
) {
    let (font, layout, line_height, _) = assets.text_style(style);
    parent.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(left),
            top: px(top),
            ..default()
        },
        Text::new(label),
        font,
        layout,
        line_height,
        color,
        Pickable::IGNORE,
    ));
}

fn spawn_detail_image(
    parent: &mut ChildSpawnerCommands,
    image: &Handle<Image>,
    (left, top): (i32, i32),
    (x, y, width, height): (i32, i32, i32, i32),
) {
    parent.spawn((
        absolute_node(left, top, width, height),
        ImageNode::new(image.clone()).with_rect(Rect::new(
            x as f32,
            y as f32,
            (x + width) as f32,
            (y + height) as f32,
        )),
        Pickable::IGNORE,
    ));
}

pub(super) fn stock_bar_source(bucket: i32) -> (i32, i32, i32, i32) {
    let y = match bucket {
        ..5 => 26,
        5..=14 => 18,
        _ => 10,
    };
    (0, y, bucket.min(20) * 4, 7)
}

fn spawn_army_detail_row(
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    detail: &DetailArt,
    row: &BattleReportUnit,
) {
    let resource = match row.kind {
        BattleReportUnitKind::Military(kind) => i32::from(kind.retail()),
        _ => 0,
    };
    // SetState(1): ON frame sits 64px after the OFF base (resource << 7).
    let offset = (resource << 7) + 64;
    spawn_detail_image(parent, &detail.army_atlas, (0, 0), (offset, 0, 64, 49));
    spawn_detail_label(
        parent,
        assets,
        (0x40, 0x10),
        row.name.clone(),
        RetailTextStylePreset::built(12, -1),
        // Windows COLORREF 0x1c474b is 0x00BBGGRR → R=0x4b, G=0x47, B=0x1c.
        TextColor(Color::srgb_u8(0x4b, 0x47, 0x1c)),
    );
    let level = row.stock_or_required;
    if level < 1 {
        spawn_detail_label(
            parent,
            assets,
            (0x43, 0x1f),
            assets.get_string(0x273c, if level == -86 { 0x20 } else { 0x1f }),
            RetailTextStylePreset::explicit(1, 0, 12, -1),
            TextColor::default(),
        );
    } else {
        spawn_detail_image(
            parent,
            &detail.experience_strip,
            (0x43, 0x1f),
            stock_bar_source(i32::from(level) / 25 + 1),
        );
    }
    let xp = row.strength_bucket;
    let mut bar_width = i32::from(xp) * 0xb;
    if xp % 100 > 0x31 {
        bar_width += 5;
    }
    if bar_width != 0 {
        spawn_detail_image(
            parent,
            &detail.experience_strip,
            (0x94, 0x1f),
            (0, 0, bar_width, 10),
        );
    }
}

fn spawn_navy_detail_row(
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    detail: &DetailArt,
    row: &BattleReportUnit,
) {
    let ship = match row.kind {
        BattleReportUnitKind::Ship(ship) => ship,
        _ => ShipType::NoShip,
    };
    let offset = i32::from(ship.roster_ship_offset(true));
    spawn_detail_image(parent, &detail.navy_atlas, (0, 0), (offset, 0, 80, 45));
    spawn_detail_label(
        parent,
        assets,
        (0x50, 0x12),
        format!("{} {}", navy_type_name(assets, ship), row.name),
        // InitializeUiTextStyleDescriptor(2, 0xc, 0x2b6a, 3) → family 3, italic, 12pt.
        RetailTextStylePreset::explicit(3, 2, 12, -1),
        TextColor(assets.palette_color(0x5c)),
    );
    let level = row.stock_or_required;
    if level > 0 {
        let divisor = i32::from(ship_capabilities(ship).stock_capacity).max(1);
        spawn_detail_image(
            parent,
            &detail.experience_strip,
            (0x52, 0x1e),
            stock_bar_source(i32::from(level) * 20 / divisor + 1),
        );
    } else {
        spawn_detail_label(
            parent,
            assets,
            (0x52, 0x1e),
            assets.get_string(0x273c, 0x1b),
            RetailTextStylePreset::explicit(1, 0, 12, -1),
            TextColor::default(),
        );
    }
}

fn navy_type_name(assets: &RetailAssetsResource, ship: ShipType) -> String {
    // TNavyBoyView slots 3,4,7,8,9,11,12,13 from group 0x2760; 12 and 13 share index 6.
    let index = match ship.retail() {
        3 => Some(0),
        4 => Some(1),
        7 => Some(2),
        8 => Some(3),
        9 => Some(4),
        11 => Some(5),
        12 | 13 => Some(6),
        _ => None,
    };
    index
        .map(|index| assets.get_string(0x2760, index as u16))
        .unwrap_or_default()
}

fn spawn_merchant_detail_row(
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    detail: &DetailArt,
    row: &BattleReportUnit,
) {
    let resource = match row.kind {
        BattleReportUnitKind::Resource(kind) => usize::from(kind.retail()),
        BattleReportUnitKind::Ship(ship) => usize::from(ship.retail()),
        _ => 0,
    };
    // SetState(0): OFF / base frame only (no +80 ON offset).
    let offset = i32::from(MERCHANT_ATLAS_SLOTS.get(resource).copied().unwrap_or(0)) * 0x50;
    spawn_detail_image(parent, &detail.merc_atlas, (0, 0), (offset, 0, 80, 45));
    // FormatLocalizedCommodityCountLabelByIndex(count=-1): singular group, no number prefix.
    spawn_detail_label(
        parent,
        assets,
        (0x50, 0x10),
        assets.get_string(0x2716, resource as u16),
        RetailTextStylePreset::explicit(3, 0, 12, -1),
        TextColor(assets.palette_color(0x5c)),
    );
    let (status, palette) = if row.stock_or_required != 0 {
        // Theme 0x2b69 → palette 0xcb.
        (0x1c, 0xcb)
    } else {
        // Theme 0x2b67 → palette 0.
        (0x1b, 0)
    };
    spawn_detail_label(
        parent,
        assets,
        (0x50, 0x1e),
        assets.get_string(0x273c, status),
        RetailTextStylePreset::built(12, -1),
        TextColor(assets.palette_color(palette)),
    );
}

/// Shared `TItemBoyView` / `TRuptBoyView` row: header + commodity icon strip.
/// When `state` is `Some`, uses the interruptus template with the nation from
/// `strength_bucket`.
fn spawn_item_detail_row(
    parent: &mut ChildSpawnerCommands,
    assets: &mut crate::ui::RetailUiAssets,
    row: &BattleReportUnit,
    owner: Option<&str>,
) {
    let count = row.stock_or_required;
    let resource_type = i16::from(row.kind.retail());
    let kind_name = assets.get_string(0x2711, resource_type as u16);
    let count_text = count.to_string();
    let header = if let Some(owner) = owner {
        assets.fill_brackets(
            &assets.get_string(0x273c, 0x1e),
            &[&count_text, &kind_name, owner],
        )
    } else {
        assets.fill_brackets(&assets.get_string(0x273c, 0x1d), &[&count_text, &kind_name])
    };
    spawn_detail_label(
        parent,
        assets,
        (0x1a, 0x0c),
        header,
        RetailTextStylePreset::built(10, -1),
        TextColor(assets.palette_color(0x5c)),
    );
    if count <= 0 {
        return;
    }
    let spacing = COMMODITY_ICON_WIDTH.min((DETAIL_ROW_WIDTH - 0x3a) / i32::from(count));
    let icon = assets.keyed_picture(
        PictureId::new(COMMODITY_ICON_BASE + resource_type),
        KEYED_TRANSPARENT,
    );
    for index in 0..i32::from(count) {
        let left = 0x1a + spacing * index;
        spawn_detail_image(
            parent,
            &icon,
            (left, 0x19),
            (0, 0, COMMODITY_ICON_WIDTH, COMMODITY_ICON_HEIGHT),
        );
    }
}
