use super::*;
use crate::ui::generated;
use crate::ui::retail::raster::IndexedRasterExt;

fn university_rows(scene: &generated::Univ9210) -> [(CivilianUnitKind, RecruitmentRow); 7] {
    [
        (CivilianUnitKind::Miner, (scene.civ0, scene.clu0)),
        (CivilianUnitKind::Prospector, (scene.civ1, scene.clu1)),
        (CivilianUnitKind::Farmer, (scene.civ2, scene.clu2)),
        (CivilianUnitKind::Forester, (scene.civ3, scene.clu3)),
        (CivilianUnitKind::Engineer, (scene.civ4, scene.clu4)),
        (CivilianUnitKind::Rancher, (scene.civ5, scene.clu5)),
        (CivilianUnitKind::Driller, (scene.civ8, scene.clu8)),
    ]
    .map(|(kind, controls)| (kind, controls.into()))
}

#[derive(Component)]
pub(in crate::ui::city) struct UniversityUi {
    selected: CivilianUnitKind,
    yields: [[Entity; 3]; 4],
}

pub(in crate::ui::city) fn bind_university(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Univ9210>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
) {
    let scene = scenes.of(root);
    let labels = [scene.titl, scene.fix0, scene.fix1];
    bind_recruitment_labels(&mut commands, &assets, labels, 0x2723, 0xa);
    let nation = turn.active_major_nation();
    let available = technology.university_by_nation[nation].available;
    for (kind, row) in university_rows(scene) {
        bind_recruitment_order_row(
            &mut commands,
            root,
            row,
            CityOrderId::CivilianRecruit(kind),
            available[kind],
            move |view: Mut<UniversityUi>| {
                view.map_unchanged(|v| &mut v.selected).set_if_neq(kind);
            },
        );
    }
    let dlog = scene.dlog;
    let details_base = assets.indexed_picture(PictureId::new(9900));
    commands.entity(dlog).insert(ImageNode::new(
        assets.add_image(details_base.to_image(assets.default_dib_palette())),
    ));
    for control in [
        scene.unit, scene.desc, scene.cexp, scene.cpap, scene.cash, scene.aexp, scene.apap,
        scene.trea,
    ] {
        commands.entity(control).insert(Text::new(""));
    }
    for (entity, index) in [scene.fix2, scene.fix3, scene.fix4]
        .into_iter()
        .zip(0x0e..=0x10)
    {
        commands.entity(entity).insert((
            Text::new(assets.ui_string(0x2723, index)),
            Visibility::Hidden,
        ));
    }
    let yields = std::array::from_fn(|row| {
        std::array::from_fn(|column| {
            detail_label(
                &mut commands,
                &assets,
                dlog,
                column as i32 * 40 + 79,
                row as i32 * 25 + 289,
                "",
            )
        })
    });
    commands.entity(root).insert(UniversityUi {
        selected: CivilianUnitKind::Miner,
        yields,
    });
}

pub(in crate::ui::city) fn render_university(
    dialog: Single<(&generated::Univ9210, Ref<UniversityUi>)>,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    city_orders: Query<&CityOrders>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
    mut assets: RetailUiAssets,
    mut ui: CityUi,
) {
    let (scene, view) = dialog.into_inner();
    let normal_color = assets.palette_color(0xd2);
    let warning_color = assets.palette_color(0xcb);
    let nation = turn.active_major_nation();
    for (kind, row) in university_rows(scene) {
        row.render(
            &mut ui,
            kind == view.selected,
            city_order_quantity(
                nation,
                CityOrderId::CivilianRecruit(kind),
                &nations,
                &city_orders,
            ),
        );
    }
    let kind = view.selected;

    let spec = civilian_recruitment_spec(kind);
    let workforce_available = nations
        .city(nation, &workforces)
        .available_workers(spec.workforce);
    let available = [
        workforce_available.to_string(),
        nations.city(nation, &stockpiles)[spec.primary.resource].to_string(),
        format_currency(nations.read(nation, &treasuries).0),
    ];
    let available_labels = [scene.aexp, scene.apap, scene.trea];
    for (entity, value) in available_labels.into_iter().zip(available) {
        ui.text(entity, value);
    }
    let insufficiencies = [
        workforce_available < 1,
        nations.city(nation, &stockpiles)[spec.primary.resource] < spec.primary.per_unit(),
        nations.read(nation, &treasuries).0 < i32::from(spec.cash_per_unit),
    ];
    for (entity, insufficient) in available_labels.iter().zip(&insufficiencies) {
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
    for (entity, value) in [scene.cexp, scene.cpap, scene.cash].into_iter().zip(costs) {
        ui.text(entity, value);
    }
    let specialties = CIVILIAN_RESOURCE_SPECIALTIES[kind];
    let levels = &technology.university_by_nation[nation].requirement_levels;
    let maximum = specialties
        .iter()
        .flatten()
        .map(|resource| levels[*resource])
        .max()
        .unwrap_or(UniversityRequirementLevel::None);
    ui.text(scene.unit, assets.string(kind.name_string()));
    ui.text(scene.desc, assets.string(kind.description_string()));
    for (entity, index) in [scene.fix2, scene.fix3, scene.fix4].into_iter().zip(0..3) {
        ui.visible(entity, (index as u8) < maximum.retail());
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
    let image = ui.images.get(scene.dlog).expect("details");
    assets.redraw(&image.image, &picture, None);
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn unavailable_recruit_cannot_replace_the_active_selection() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};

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
    let scene = test_support::scene::<generated::Univ9210>(app.world_mut());
    let (active, unavailable, plus) = (scene.civ1, scene.civ8, scene.clu8.plus);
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
