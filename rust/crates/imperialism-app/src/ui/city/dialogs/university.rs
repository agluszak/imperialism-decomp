use super::*;
use crate::ui::retail::raster::IndexedRasterExt;

const UNIVERSITY_ROWS: [(CivilianUnitKind, FourCc, FourCc); 7] = [
    (CivilianUnitKind::Miner, fourcc!("clu0"), fourcc!("civ0")),
    (
        CivilianUnitKind::Prospector,
        fourcc!("clu1"),
        fourcc!("civ1"),
    ),
    (CivilianUnitKind::Farmer, fourcc!("clu2"), fourcc!("civ2")),
    (CivilianUnitKind::Forester, fourcc!("clu3"), fourcc!("civ3")),
    (CivilianUnitKind::Engineer, fourcc!("clu4"), fourcc!("civ4")),
    (CivilianUnitKind::Rancher, fourcc!("clu5"), fourcc!("civ5")),
    (CivilianUnitKind::Driller, fourcc!("clu8"), fourcc!("civ8")),
];

#[derive(Component)]
pub(in crate::ui::city) struct UniversityUi {
    selected: CivilianUnitKind,
    rows: [(CivilianUnitKind, SelectionRow); 7],
    unit: Entity,
    description: Entity,
    costs: [Entity; 3],
    available: [Entity; 3],
    tier_labels: [Entity; 3],
    details: Entity,
    yields: [[Entity; 3]; 4],
}

pub(in crate::ui::city) fn bind_university(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    root: Entity,
    tree: &RetailTree,
    state: &GameState,
) {
    bind_recruitment_labels(commands, assets, root, tree, 0x2723, 0xa);
    let nation = MajorNationId::from_nation(state.turn().active_nation).expect("major nation");
    let available = state.technology().university_by_nation[nation].available;
    let rows = UNIVERSITY_ROWS.map(|(kind, order_tag, button_tag)| {
        let row = bind_recruitment_order_row(
            commands,
            root,
            tree,
            CityOrderId::CivilianRecruit(kind),
            (order_tag, button_tag),
            available[kind],
            move |view: Mut<UniversityUi>| {
                view.map_unchanged(|v| &mut v.selected).set_if_neq(kind);
            },
        );
        (kind, row)
    });
    let dlog = tree.find(root, fourcc!("DLOG"));
    let details_base = assets.indexed_picture(PictureId::new(9900));
    commands.entity(dlog).insert(ImageNode::new(
        assets.add_image(details_base.to_image(assets.default_dib_palette())),
    ));
    let mut bind_text = |tag| {
        let entity = tree.find(root, tag);
        commands.entity(entity).insert(Text::new(""));
        entity
    };
    let unit = bind_text(fourcc!("unit"));
    let description = bind_text(fourcc!("desc"));
    let costs = [
        bind_text(fourcc!("cexp")),
        bind_text(fourcc!("cpap")),
        bind_text(fourcc!("cash")),
    ];
    let available = [
        bind_text(fourcc!("aexp")),
        bind_text(fourcc!("apap")),
        bind_text(fourcc!("trea")),
    ];
    let tier_labels = [
        tree.find(root, fourcc!("fix2")),
        tree.find(root, fourcc!("fix3")),
        tree.find(root, fourcc!("fix4")),
    ];
    for (entity, index) in tier_labels.into_iter().zip(0x0e..=0x10) {
        commands.entity(entity).insert((
            Text::new(assets.ui_string(0x2723, index)),
            Visibility::Hidden,
        ));
    }
    let yields = std::array::from_fn(|row| {
        std::array::from_fn(|column| {
            detail_label(
                commands,
                assets,
                dlog,
                column as i32 * 40 + 79,
                row as i32 * 25 + 289,
                "",
            )
        })
    });
    commands.entity(root).insert(UniversityUi {
        selected: CivilianUnitKind::Miner,
        rows,
        unit,
        description,
        costs,
        available,
        tier_labels,
        details: dlog,
        yields,
    });
}

pub(in crate::ui::city) fn render_university(
    view: Single<Ref<UniversityUi>>,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
    mut ui: CityUi,
) {
    let view = view.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let normal_color = assets.palette_color(0xd2);
    let warning_color = assets.palette_color(0xcb);
    let nation = session.active_major_nation();
    for &(kind, row) in &view.rows {
        row.render(
            &mut ui,
            kind == view.selected,
            session
                .game
                .city_order_quantity(nation, CityOrderId::CivilianRecruit(kind)),
        );
    }
    let kind = view.selected;
    let major = session.game.nations().major(nation);
    let city = &major.city;
    let spec = civilian_recruitment_spec(kind);
    let production = city.population.production_labor();
    let workforce_available = production.high.min(city.population.strength() / 4);
    let available = [
        workforce_available.to_string(),
        city.stockpile[spec.primary.resource].to_string(),
        format_currency(major.common.treasury),
    ];
    for (entity, value) in view.available.into_iter().zip(available) {
        ui.text(entity, value);
    }
    let insufficiencies = [
        workforce_available < 1,
        city.stockpile[spec.primary.resource] < spec.primary.per_unit(),
        major.common.treasury < i32::from(spec.cash_per_unit),
    ];
    for (entity, insufficient) in view.available.iter().zip(&insufficiencies) {
        ui.color(
            *entity,
            if *insufficient {
                warning_color
            } else {
                normal_color
            },
        );
    }
    // The available labor, paper and cash are live. Technology levels and
    // recruitment recipes are fixed while managing the city.
    if !view.is_changed() {
        return;
    }
    let costs = [
        1.to_string(),
        spec.primary.per_unit().to_string(),
        format_currency(i32::from(spec.cash_per_unit)),
    ];
    for (entity, value) in view.costs.into_iter().zip(costs) {
        ui.text(entity, value);
    }
    let specialties = CIVILIAN_RESOURCE_SPECIALTIES[kind];
    let levels = &session.game.technology().university_by_nation[nation].requirement_levels;
    let maximum = specialties
        .iter()
        .flatten()
        .map(|resource| levels[*resource])
        .max()
        .unwrap_or(UniversityRequirementLevel::None);
    ui.text(view.unit, assets.string(kind.name_string()));
    ui.text(view.description, assets.string(kind.description_string()));
    for (entity, index) in view.tier_labels.iter().zip(0..3) {
        ui.visible(*entity, (index as u8) < maximum.retail());
    }
    let mut picture = assets.indexed_picture(PictureId::new(9900));
    let preview = assets.indexed_picture(kind.university_preview_picture());
    picture.blit_keyed_at(&preview, IVec2::new(0x7c, 0x5c), 0x10);
    let icons = assets.indexed_picture(PictureId::new(750));
    let mut running_max = UniversityRequirementLevel::None;
    for (row_index, resource) in specialties.into_iter().enumerate() {
        if let Some(resource) = resource {
            running_max = running_max.max(levels[resource]);
        }
        for (entity, level) in view.yields[row_index].into_iter().zip(1..=3) {
            if let Some(resource) = resource.filter(|_| level <= running_max.retail()) {
                ui.visible(entity, true);
                ui.text(
                    entity,
                    resource_development_yield(resource, level).to_string(),
                );
            } else {
                ui.visible(entity, false);
            }
        }
        let Some(resource) = resource else { continue };
        let source_left = i32::from(resource.retail()) * 20;
        picture.blit_keyed(
            &icons,
            IRect::new(source_left, 0, source_left + 20, 24),
            IVec2::new(25, 274 + row_index as i32 * 25),
            0x10,
        );
    }
    let image = ui.images.get(view.details).expect("details");
    assets.replace_image(&image.image, picture.to_image(assets.default_dib_palette()));
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn unavailable_recruit_cannot_replace_the_active_selection() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};
    use bevy::ecs::system::RunSystemOnce;

    let mut app = test_support::retail_app(AppState::City)?;
    insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
    app.add_plugins(CityPlugin);
    app.update();
    let root = open_city_dialog(
        &mut app.world_mut().commands(),
        CityFacilitySlot::University,
    );
    app.world_mut().flush();
    app.update();
    let (active, unavailable, plus) = app
        .world_mut()
        .run_system_once(move |tree: RetailTree| {
            (
                tree.find(root, fourcc!("civ1")),
                tree.find(root, fourcc!("civ8")),
                tree.find(tree.find(root, fourcc!("clu8")), fourcc!("plus")),
            )
        })
        .unwrap();
    assert_eq!(
        app.world().get::<Visibility>(unavailable),
        Some(&Visibility::Hidden)
    );
    for source in [active, unavailable] {
        app.world_mut().trigger(ValueChange {
            source,
            value: true,
            is_final: true,
        });
    }
    app.world_mut().trigger(Activate { entity: plus });
    app.update();
    let view = app.world().get::<UniversityUi>(root).unwrap();
    assert_eq!(view.selected, CivilianUnitKind::Prospector);
    assert!(app.world().get::<Checked>(active).is_some());
    assert!(app.world().get::<Checked>(unavailable).is_none());
    Ok(())
}
