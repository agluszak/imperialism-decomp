use super::*;
use crate::ui::generated;
use crate::ui::retail::raster::IndexedRasterExt;
use crate::ui::widgets::RetailPictureSwap;

fn shipyard_rows(scene: &generated::Shipyard9207) -> ShipOrderTable<RecruitmentRow> {
    ShipOrderTable::from_array([
        RecruitmentRow::from((scene.but0, scene.clu0)),
        RecruitmentRow::from((scene.but1, scene.clu1)),
        RecruitmentRow::from((scene.but2, scene.clu2)),
        RecruitmentRow::from((scene.but3, scene.clu3)),
        RecruitmentRow::from((scene.but4, scene.clu4)),
        RecruitmentRow::from((scene.but5, scene.clu5)),
        RecruitmentRow::from((scene.but6, scene.clu6)),
        RecruitmentRow::from((scene.but7, scene.clu7)),
    ])
}

// Recovered TShipyardView row overlay offsets (left nudge for queue icon placement).
const SHIPYARD_OVERLAY_LEFT: ShipOrderTable<i32> =
    ShipOrderTable::from_array([4, 4, 3, 2, 4, 4, 3, 2]);

// Recovered TShipyardView stat caption origins (two columns x three rows).
const SHIPYARD_STAT_ORIGINS: [(i32, i32); 6] = [
    (28, 86),
    (28, 102),
    (28, 118),
    (120, 86),
    (120, 102),
    (120, 118),
];

const SHIPYARD_MATERIALS: [ResourceKind; 6] = [
    ResourceKind::Fabric,
    ResourceKind::Lumber,
    ResourceKind::Arms,
    ResourceKind::Steel,
    ResourceKind::Coal,
    ResourceKind::Fuel,
];

/// Icons remain indexed; recovered numeric labels use the normal UI text path.
#[derive(Component)]
pub(in crate::ui::city) struct ShipyardUi {
    selected: ShipOrderSlot,
    materials: [[Entity; 2]; SHIPYARD_MATERIALS.len()],
    stats: [Entity; SHIPYARD_STAT_ORIGINS.len()],
}

pub(in crate::ui::city) fn bind_shipyard(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Shipyard9207>,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let scene = scenes.of(root);
    let labels = [scene.titl, scene.fix0, scene.fix1];
    bind_recruitment_labels(&mut commands, &assets, labels, 0x2736, 0xe);
    let nation = session.active_major_nation();
    let city = &session.game().nations().major(nation).city;
    let queue_icons = assets.indexed_picture(PictureId::new(9807));
    for (slot, row) in shipyard_rows(scene) {
        let ship_type = city.orders.ships[slot].ship_type;
        let available = ship_type != ShipType::NoShip;
        bind_recruitment_order_row(
            &mut commands,
            root,
            row,
            CityOrderId::Ship(slot),
            available,
            move |view: Mut<ShipyardUi>| {
                view.map_unchanged(|v| &mut v.selected).set_if_neq(slot);
            },
        );
        if available {
            let pictures = shipyard_queue_pictures(&mut assets, &queue_icons, slot, ship_type);
            commands.entity(row.button).insert(pictures);
        }
    }
    for control in [scene.snam, scene.desc] {
        commands.entity(control).insert(Text::new(""));
    }
    let dlog = scene.dlog;
    let details_base = assets.indexed_picture(PictureId::new(9800));
    let details_image = assets.add_image(details_base.to_image(assets.default_dib_palette()));
    commands.entity(dlog).insert(ImageNode::new(details_image));
    let materials = std::array::from_fn(|column| {
        let left = 0x3a + column as i32 * 0x28;
        [0xb2, 0xe6].map(|baseline| detail_label(&mut commands, &assets, dlog, left, baseline, ""))
    });
    let stats = std::array::from_fn(|index| {
        let (left, baseline) = SHIPYARD_STAT_ORIGINS[index];
        let caption = assets.get_string(0x2736, 0x10 + index as u16);
        detail_label(&mut commands, &assets, dlog, left, baseline, caption);
        detail_label(&mut commands, &assets, dlog, left + 0x3c, baseline, "")
    });
    commands.entity(root).insert(ShipyardUi {
        selected: ShipOrderSlot::MerchantEarlyPrimary,
        materials,
        stats,
    });
}

fn shipyard_queue_pictures(
    assets: &mut RetailUiAssets,
    queue_icons: &IndexedPicture,
    slot: ShipOrderSlot,
    ship_type: ShipType,
) -> RetailPictureSwap {
    let palette = *assets.default_dib_palette();
    let source_left = i32::from(ship_type.retail() - 1) * 0x50;
    let source = IRect::new(source_left, 0, source_left + 0x50, 0x2d);
    let mut compose = |picture_id: PictureId| {
        let mut picture = assets.indexed_picture(picture_id);
        picture.blit_keyed(
            queue_icons,
            source,
            IVec2::new(SHIPYARD_OVERLAY_LEFT[slot], 0x0c),
            0x10,
        );
        assets.add_image(picture.to_image(&palette))
    };
    let idle_id = PictureId::new(9808).offset(i16::from(slot as u8) * 2);
    RetailPictureSwap {
        idle: compose(idle_id),
        active: compose(idle_id.offset(1)),
    }
}

pub(in crate::ui::city) fn render_shipyard(
    dialog: Single<(&generated::Shipyard9207, Ref<ShipyardUi>)>,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
    mut ui: CityUi,
) {
    let (scene, view) = dialog.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    for (slot, row) in shipyard_rows(scene) {
        row.render(
            &mut ui,
            slot == view.selected,
            session
                .game()
                .city_order_quantity(nation, CityOrderId::Ship(slot)),
        );
    }
    let major = session.game().nations().major(nation);
    let city = &major.city;
    let ship_type = city.orders.ships[view.selected].ship_type;
    if ship_type == ShipType::NoShip {
        return;
    }
    let costs = ship_order_costs(ship_type);
    let materials = SHIPYARD_MATERIALS
        .into_iter()
        .filter(|&resource| costs[resource] != 0);
    let mut columns = materials.clone();
    for [required_label, available_label] in view.materials {
        let resource = columns.next();
        if view.is_changed() {
            ui.visible(required_label, resource.is_some());
            ui.visible(available_label, resource.is_some());
        }
        let Some(resource) = resource else { continue };
        let required = costs[resource];
        let available = city.stockpile[resource];
        if view.is_changed() {
            ui.text(required_label, required.to_string());
        }
        ui.text(available_label, available.to_string());
        ui.color(
            available_label,
            assets.palette_color(if available < required { 0xcb } else { 0xd2 }),
        );
    }
    // Editing an order can affect any stock level but never the ship design.
    if !view.is_changed() {
        return;
    }
    ui.text(scene.snam, assets.string(ship_type.name_string()));
    ui.text(scene.desc, assets.string(ship_type.description_string()));
    ui.image(scene.spic, assets.picture(ship_type.detail_picture()));
    let mut picture = assets.indexed_picture(PictureId::new(9800));
    for (column, resource) in materials.enumerate() {
        let left = 0x1a + column as i32 * 0x28;
        let material = assets.indexed_picture(resource.material_picture());
        picture.blit_keyed_at(&material, IVec2::new(left, 0x98), 0x10);
        picture.blit_keyed_at(&material, IVec2::new(left, 0xcc), 0x10);
    }
    let capabilities = ship_capabilities(ship_type);
    let values = [
        capabilities.resolve_weight,
        capabilities.calculation_weight,
        capabilities.task_force_weight,
        capabilities.stock_capacity,
        capabilities.navy_priority_weight,
        capabilities.resource_weight,
    ];
    for (entity, value) in view.stats.into_iter().zip(values) {
        ui.text(entity, value.to_string());
    }
    let image = ui.images.get(scene.dlog).expect("details");
    assets.redraw(&image.image, &picture, None);
}
