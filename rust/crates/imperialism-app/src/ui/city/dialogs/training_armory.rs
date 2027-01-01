use super::*;
use crate::ui::generated;
use crate::ui::widgets::RetailPictureSwap;

#[derive(Component)]
pub(in crate::ui::city) struct ArmoryUi {
    selected: MilitaryRecruitmentCategory,
}

fn armory_rows(scene: &generated::Armory9208) -> MilitaryRecruitOrderTable<RecruitmentRow> {
    MilitaryRecruitOrderTable::from_array([
        RecruitmentRow::from((scene.civ0, scene.clu0)),
        RecruitmentRow::from((scene.civ1, scene.clu1)),
        RecruitmentRow::from((scene.civ2, scene.clu2)),
        RecruitmentRow::from((scene.civ3, scene.clu3)),
        RecruitmentRow::from((scene.civ4, scene.clu4)),
        RecruitmentRow::from((scene.civ5, scene.clu5)),
        RecruitmentRow::from((scene.civ6, scene.clu6)),
        RecruitmentRow::from((scene.civ7, scene.clu7)),
    ])
}

/// TArmoryView::SetUnit scales firepower and action points for display.
fn armory_ratings(unit: MilitaryUnitKind) -> [i32; 3] {
    [
        (unit.base_attack_power() * 0.1) as i32,
        unit.base_action_points() / 10,
        unit.base_firing_range(),
    ]
}

const ARMORY_STATIC: [bool; 30] = [
    true, true, true, true, false, false, false, false, true, true, true, true, false, false,
    false, false, true, true, true, true, true, false, false, false, true, true, true, false,
    false, false,
];

const ARMORY_TITLE_TEXT_STYLE: RetailTextStylePreset = RetailTextStylePreset::explicit(1, 0, 24, 1);
const ARMORY_UNIT_TEXT_STYLE: RetailTextStylePreset = RetailTextStylePreset::explicit(1, 0, 12, 1);
const ARMORY_DETAIL_TEXT_STYLE: RetailTextStylePreset =
    RetailTextStylePreset::explicit(3, 0, 10, 0);

const fn armory_picture_variant(unit: MilitaryUnitKind) -> i16 {
    match unit {
        MilitaryUnitKind::Sappers => 8,
        MilitaryUnitKind::CombatEngineers => 0x10,
        MilitaryUnitKind::Saboteurs => 0x18,
        _ => unit as i16,
    }
}

const fn armory_row_picture(unit: MilitaryUnitKind) -> PictureId {
    PictureId::new(0x1d60).offset(2 * armory_picture_variant(unit))
}

pub(in crate::ui::city) fn bind_training(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Citydlog9209>,
    assets: RetailUiAssets,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    eligible: Query<&DiplomacyEligible>,
    credits: Query<&Credit>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
) {
    let scene = scenes.of(root);
    bind_dialog_name(
        &mut commands,
        &assets,
        scene.name,
        CityFacilitySlot::TradeSchool,
    );
    for (entity, level) in [
        (scene.cos1, TrainingLevel::Medium),
        (scene.cos2, TrainingLevel::High),
    ] {
        commands.entity(entity).insert((
            Text::new(format_currency(level.cash_cost())),
            Pickable::IGNORE,
        ));
    }
    for (control, index) in [
        (scene.equ1, 0x18),
        (scene.equ2, 0x19),
        (scene.equ3, 0x1a),
        (scene.equ4, 0x1e),
        (scene.equ5, 0x1f),
    ] {
        commands
            .entity(control)
            .insert(HoverHelpText(city_text(&assets, index)));
    }
    for (level, row) in TrainingOrderTable::from_array([scene.trai, scene.prof]) {
        bind_order_bar(
            &mut commands,
            row,
            CityOrderId::Training(level),
            &turn,
            &nations,
            &treasuries,
            &eligible,
            &credits,
            &city_orders,
            &production,
            &stockpiles,
            &workforces,
        );
    }
    for control in [
        scene.pap1, scene.pap2, scene.mon1, scene.mon2, scene.untv, scene.trav,
    ] {
        bind_input_marker(&mut commands, &assets, control);
    }
}

pub(in crate::ui::city) fn bind_armory(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Armory9208>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    city_orders: Query<&CityOrders>,
) {
    let scene = scenes.of(root);
    let nation = turn.active_major_nation();

    let normal_color = assets.palette_color(0xd2);
    let (title_font, _, title_line_height, _) = assets.text_style(ARMORY_TITLE_TEXT_STYLE);
    let (unit_font, _, unit_line_height, _) = assets.text_style(ARMORY_UNIT_TEXT_STYLE);
    let (detail_font, _, detail_line_height, _) = assets.text_style(ARMORY_DETAIL_TEXT_STYLE);
    let title = assets.ui_string(0x271c, 0x20);
    commands.entity(scene.titl).insert((
        Text::new(title),
        title_font,
        title_line_height,
        TextColor(normal_color),
    ));
    for (category, row) in armory_rows(scene) {
        bind_recruitment_order_row(
            &mut commands,
            root,
            row,
            CityOrderId::MilitaryRecruit(category),
            true,
            move |view: Mut<ArmoryUi>| {
                view.map_unchanged(|v| &mut v.selected).set_if_neq(category);
            },
        );
        let unit = nations.city(nation, &city_orders).military_recruitment[category].unit_kind;
        commands
            .entity(row.button)
            .insert(RetailPictureSwap::consecutive(
                &mut assets,
                armory_row_picture(unit),
            ));
    }
    commands.entity(scene.unit).insert((
        Text::new(""),
        unit_font,
        unit_line_height,
        TextColor(normal_color),
    ));
    for control in [
        scene.cos0, scene.cos1, scene.cos2, scene.cos3, scene.ava0, scene.ava1, scene.ava2,
        scene.ava3, scene.sta0, scene.sta1, scene.sta2, scene.sta3, scene.desc,
    ] {
        commands.entity(control).insert((
            Text::new(""),
            detail_font.clone(),
            detail_line_height,
            TextColor(normal_color),
        ));
    }
    for (entity, string_index) in [
        (scene.cost, 0x1e),
        (scene.avai, 0x1f),
        (scene.lab0, 1),
        (scene.lab1, 2),
        (scene.lab2, 3),
        (scene.lab3, 4),
    ] {
        commands.entity(entity).insert((
            Text::new(assets.ui_string(0x271c, string_index)),
            detail_font.clone(),
            detail_line_height,
            TextColor(normal_color),
        ));
    }
    commands.entity(root).insert(ArmoryUi {
        selected: MilitaryRecruitmentCategory::LightInfantry,
    });
}

pub(in crate::ui::city) fn render_training(
    scene: Single<&generated::Citydlog9209>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    credits: Query<&Credit>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
    mut ui: CityUi,
) {
    let nation = turn.active_major_nation();

    let budget = nations
        .read(nation, &credits)
        .available_diplomacy_budget(nations.read(nation, &treasuries).0);
    for (level, paper, cash, workers) in [
        (TrainingLevel::Medium, scene.pap1, scene.mon1, scene.untv),
        (TrainingLevel::High, scene.pap2, scene.mon2, scene.trav),
    ] {
        ui.visible(
            paper,
            nations.city(nation, &stockpiles)[ResourceKind::Paper] >= level.paper_cost(),
        );
        ui.visible(cash, budget >= level.cash_cost());
        ui.visible(
            workers,
            nations
                .city(nation, &workforces)
                .available_workers(level.input_band())
                != 0,
        );
    }
}

pub(in crate::ui::city) fn render_armory(
    dialog: Single<(&generated::Armory9208, Ref<ArmoryUi>)>,
    turn: Res<TurnState>,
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
    for (category, row) in armory_rows(scene) {
        row.render(
            &mut ui,
            category == view.selected,
            city_order_quantity(
                nation,
                CityOrderId::MilitaryRecruit(category),
                &nations,
                &city_orders,
            ),
        );
    }

    let order = &nations.city(nation, &city_orders).military_recruitment[view.selected];
    let spec = military_recruitment_spec(order.unit_kind).expect("recruit recipe");
    let secondary = spec.secondary;
    let workforce_available = nations
        .city(nation, &workforces)
        .available_workers(spec.workforce);
    let primary_available = nations.city(nation, &stockpiles)[spec.primary.resource];
    let secondary_available =
        secondary.map(|item| nations.city(nation, &stockpiles)[item.resource]);
    let available = [
        workforce_available.to_string(),
        primary_available.to_string(),
        secondary_available
            .map(|v| v.to_string())
            .unwrap_or_default(),
        format_currency(nations.read(nation, &treasuries).0),
    ];
    // TArmoryView::UpdateFields compares both stock counts to the primary cost.
    let warnings = [
        workforce_available == 0,
        primary_available < spec.primary.per_unit(),
        secondary_available.is_some_and(|available| available < spec.primary.per_unit()),
        nations.read(nation, &treasuries).0 < i32::from(spec.cash_per_unit),
    ];
    for ((entity, value), warning) in [scene.ava0, scene.ava1, scene.ava2, scene.ava3]
        .into_iter()
        .zip(available)
        .zip(warnings)
    {
        ui.text(entity, value);
        ui.color(entity, if warning { warning_color } else { normal_color });
    }
    if !view.is_changed() {
        return;
    }
    let unit_index = usize::from(order.unit_kind.retail());
    let unit_name = assets.string(order.unit_kind.name_string());
    let description = assets.string(order.unit_kind.description_string());
    let static_text = assets.ui_string(
        0x271c,
        if ARMORY_STATIC[unit_index] {
            0x22
        } else {
            0x21
        },
    );
    ui.text(scene.unit, unit_name);
    ui.text(scene.desc, description);
    let costs = [
        1.to_string(),
        spec.primary.per_unit().to_string(),
        secondary
            .map(|item| item.per_unit().to_string())
            .unwrap_or_default(),
        format_currency(i32::from(spec.cash_per_unit)),
    ];
    for (entity, cost) in [scene.cos0, scene.cos1, scene.cos2, scene.cos3]
        .into_iter()
        .zip(costs)
    {
        ui.text(entity, cost);
    }
    let [firepower, movement, range] = armory_ratings(order.unit_kind);
    let stats = [
        firepower.to_string(),
        movement.to_string(),
        range.to_string(),
        static_text,
    ];
    for (entity, value) in [scene.sta0, scene.sta1, scene.sta2, scene.sta3]
        .into_iter()
        .zip(stats)
    {
        ui.text(entity, value);
    }
    ui.image(
        scene.plaq,
        assets.picture(order.unit_kind.armory_placard_picture()),
    );
    ui.visible(scene.cos2, secondary.is_some());
    ui.visible(scene.ava2, secondary.is_some());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::beginning_of_game;
    use enum_map::Enum;

    #[test]
    fn armory_ratings_match_every_recovered_unit_row() {
        // TArmoryView::SetUnit, including fractional ratings truncated in the display.
        let expected = [
            [5, 4, 5],
            [5, 6, 5],
            [10, 4, 5],
            [12, 4, 5],
            [7, 11, 3],
            [15, 9, 3],
            [10, 5, 9],
            [16, 3, 11],
            [7, 4, 8],
            [10, 6, 8],
            [15, 4, 8],
            [17, 4, 8],
            [10, 11, 5],
            [20, 9, 5],
            [17, 6, 12],
            [30, 3, 14],
            [10, 5, 10],
            [15, 7, 10],
            [22, 5, 10],
            [25, 4, 10],
            [22, 11, 10],
            [45, 9, 12],
            [25, 8, 15],
            [50, 3, 17],
            [0, 4, 5],
            [0, 4, 8],
            [0, 5, 10],
            [0, 9, 0],
            [0, 9, 0],
            [0, 9, 0],
        ];
        assert_eq!(expected.len(), MilitaryUnitKind::LENGTH);
        for (index, row) in expected.into_iter().enumerate() {
            let unit = MilitaryUnitKind::from_usize(index);
            assert_eq!(armory_ratings(unit), row, "{unit:?}");
        }
    }

    #[test]
    fn beginning_armory_rows_use_the_retail_unit_picture_sequence() {
        let state = beginning_of_game();
        let nation = MajorNationId::from_nation(state.turn.active_nation).unwrap();
        let city = &state.nations.major(nation).city;
        let pictures: Vec<_> = (0..enum_map::enum_len::<MilitaryRecruitmentCategory>())
            .map(MilitaryRecruitmentCategory::from_usize)
            .map(|category| {
                armory_row_picture(city.orders.military_recruitment[category].unit_kind).get()
            })
            .collect();

        assert_eq!(pictures, [7522, 7524, 7526, 7528, 7530, 7532, 7534, 7536]);
        assert_eq!(
            armory_row_picture(MilitaryUnitKind::CombatEngineers).get(),
            7552
        );
        assert_eq!(armory_row_picture(MilitaryUnitKind::Saboteurs).get(), 7568);
    }
}
