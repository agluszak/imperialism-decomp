use super::*;
use crate::ui::retail::RetailPictureSwap;
use crate::ui::retail_raster::IndexedRasterExt;

// Recovered TShipyardView row overlay offsets (left nudge for queue icon placement).
const SHIPYARD_ROW_CONTROLS: [(FourCc, FourCc, i32); 8] = [
    (fourcc!("clu0"), fourcc!("but0"), 4),
    (fourcc!("clu1"), fourcc!("but1"), 4),
    (fourcc!("clu2"), fourcc!("but2"), 3),
    (fourcc!("clu3"), fourcc!("but3"), 2),
    (fourcc!("clu4"), fourcc!("but4"), 4),
    (fourcc!("clu5"), fourcc!("but5"), 4),
    (fourcc!("clu6"), fourcc!("but6"), 3),
    (fourcc!("clu7"), fourcc!("but7"), 2),
];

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
    rows: ShipOrderTable<SelectionRow>,
    ship_name: Entity,
    description: Entity,
    picture: Entity,
    details: Entity,
    materials: [[Entity; 2]; SHIPYARD_MATERIALS.len()],
    stats: [Entity; SHIPYARD_STAT_ORIGINS.len()],
}

pub(in crate::ui::city) fn bind_shipyard(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    root: Entity,
    tree: &RetailTree,
    state: &GameState,
) {
    let nation = MajorNationId::from_nation(state.turn().active_nation).expect("major nation");
    let city = &state.nations().major(nation).city;
    let queue_icons = assets.indexed_picture(PictureId::new(9807));
    let rows = ShipOrderTable::from_array(SHIPYARD_ROW_CONTROLS).map(
        |slot, (order_tag, button_tag, overlay_left)| {
            let ship_type = city.orders.ships[slot].ship_type;
            let available = ship_type != ShipType::NoShip;
            let bound = bind_recruitment_order_row(
                commands,
                root,
                tree,
                CityOrderId::Ship(slot),
                order_tag,
            );
            let button = tree.find(root, button_tag);
            bound.set_available(commands, available);
            commands.entity(button).insert(if available {
                Visibility::Visible
            } else {
                Visibility::Hidden
            });
            if available {
                let (idle, active) =
                    shipyard_queue_pictures(assets, &queue_icons, slot, ship_type, overlay_left);
                commands.entity(button).insert((
                    RetailPictureSwap {
                        idle: idle.clone(),
                        active,
                    },
                    ImageNode::new(idle),
                ));
                commands.entity(button).remove::<InteractionDisabled>();
            } else {
                commands.entity(button).insert(InteractionDisabled);
            }
            bind_row_selection(
                commands,
                tree,
                root,
                bound.row,
                button,
                move |view: Mut<ShipyardUi>| {
                    view.map_unchanged(|v| &mut v.selected).set_if_neq(slot);
                },
            );
            commands.entity(bound.quantity).insert(InteractionDisabled);
            SelectionRow(button, bound.quantity)
        },
    );
    let mut bind_text = |tag| {
        let entity = tree.find(root, tag);
        commands.entity(entity).insert(Text::new(""));
        entity
    };
    let ship_name = bind_text(fourcc!("snam"));
    let description = bind_text(fourcc!("desc"));
    let picture = tree.find(root, fourcc!("spic"));
    let dlog = tree.find(root, fourcc!("DLOG"));
    let details_base = assets.indexed_picture(PictureId::new(9800));
    let details_image = assets.add_image(details_base.to_image(assets.default_dib_palette()));
    commands.entity(dlog).insert(ImageNode::new(details_image));
    let materials = std::array::from_fn(|column| {
        let left = 0x3a + column as i32 * 0x28;
        [0xb2, 0xe6].map(|baseline| detail_label(commands, assets, dlog, left, baseline, ""))
    });
    let stats = std::array::from_fn(|index| {
        let (left, baseline) = SHIPYARD_STAT_ORIGINS[index];
        let caption = assets.get_string(0x2736, 0x10 + index as u16);
        detail_label(commands, assets, dlog, left, baseline, caption);
        detail_label(commands, assets, dlog, left + 0x3c, baseline, "")
    });
    commands.entity(root).insert(ShipyardUi {
        selected: ShipOrderSlot::MerchantEarlyPrimary,
        rows,
        ship_name,
        description,
        picture,
        details: dlog,
        materials,
        stats,
    });
}

fn shipyard_queue_pictures(
    assets: &mut RetailUiAssets,
    queue_icons: &IndexedPicture,
    slot: ShipOrderSlot,
    ship_type: ShipType,
    overlay_left: i32,
) -> (Handle<Image>, Handle<Image>) {
    let palette = *assets.default_dib_palette();
    let source_left = i32::from(ship_type.retail() - 1) * 0x50;
    let source = IRect::new(source_left, 0, source_left + 0x50, 0x2d);
    let mut compose = |picture_id: PictureId| {
        let mut picture = assets.indexed_picture(picture_id);
        picture.blit_keyed(queue_icons, source, IVec2::new(overlay_left, 0x0c), 0x10);
        assets.add_image(picture.to_image(&palette))
    };
    let idle_id = PictureId::new(9808).offset(i16::from(slot as u8) * 2);
    (compose(idle_id), compose(idle_id.offset(1)))
}

pub(in crate::ui::city) fn render_shipyard(
    view: Single<Ref<ShipyardUi>>,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
    mut ui: CityUi,
) {
    let view = view.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    for (slot, row) in &view.rows {
        sync_recruitment_row(
            &mut ui,
            *row,
            slot == view.selected,
            session
                .game
                .city_order_quantity(nation, CityOrderId::Ship(slot))
                .to_string(),
        );
    }
    let major = session.game.nations().major(nation);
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
    ui.text(view.ship_name, assets.string(ship_type.name_string()));
    ui.text(
        view.description,
        assets.string(ship_type.description_string()),
    );
    ui.image(view.picture, assets.picture(ship_type.detail_picture()));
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
    let image = ui.images.get(view.details).expect("details");
    assets.replace_image(&image.image, picture.to_image(assets.default_dib_palette()));
}
