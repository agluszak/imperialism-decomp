use super::*;
use crate::ui::retail::AmountBarParts;
use crate::ui::retail::RetailPictureSwap;

#[derive(Component)]
pub(in crate::ui::city) struct TrainingUi {
    orders: TrainingOrderTable<AmountBarView>,
    paper_one: Entity,
    paper_two: Entity,
    money_one: Entity,
    money_two: Entity,
    untrained_available: Entity,
    trained_available: Entity,
}

#[derive(Component)]
pub(in crate::ui::city) struct ArmoryUi {
    selected: MilitaryRecruitmentCategory,
    rows: MilitaryRecruitOrderTable<SelectionRow>,
    unit: Entity,
    costs: [Entity; 4],
    available: [Entity; 4],
    stats: [Entity; 4],
    description: Entity,
    placard: Entity,
}

const ARMORY_ROW_CONTROLS: [(FourCc, FourCc); 8] = [
    (fourcc!("clu0"), fourcc!("civ0")),
    (fourcc!("clu1"), fourcc!("civ1")),
    (fourcc!("clu2"), fourcc!("civ2")),
    (fourcc!("clu3"), fourcc!("civ3")),
    (fourcc!("clu4"), fourcc!("civ4")),
    (fourcc!("clu5"), fourcc!("civ5")),
    (fourcc!("clu6"), fourcc!("civ6")),
    (fourcc!("clu7"), fourcc!("civ7")),
];

const TRAINING_ORDER_TAGS: [FourCc; 2] = [fourcc!("trai"), fourcc!("prof")];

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

const fn armory_row_pictures(unit: MilitaryUnitKind) -> [PictureId; 2] {
    let base = PictureId::new(0x1d60).offset(2 * armory_picture_variant(unit));
    [base, base.offset(1)]
}

pub(in crate::ui::city) fn bind_training(
    commands: &mut Commands,
    assets: &RetailUiAssets,
    root: Entity,
    tree: &RetailTree,
    amount_bars: &Query<&AmountBarParts>,
) {
    let building_name = city_building_name(assets, CityFacilitySlot::TradeSchool);
    let name = tree.find(root, fourcc!("name"));
    commands.entity(name).insert(Text::new(building_name));
    for (tag, text) in [(fourcc!("cos1"), "$100"), (fourcc!("cos2"), "$1,000")] {
        let entity = tree.find(root, tag);
        commands.entity(entity).insert(Text::new(text));
    }
    let orders = TrainingOrderTable::from_array(TRAINING_ORDER_TAGS).map(|level, tag| {
        bind_industry_order_row(
            commands,
            root,
            tree,
            amount_bars,
            CityOrderId::Training(level),
            tag,
            1,
        )
        .bar
        .expect("training amount bar")
    });
    commands.entity(root).insert(TrainingUi {
        orders,
        paper_one: tree.find(root, fourcc!("pap1")),
        paper_two: tree.find(root, fourcc!("pap2")),
        money_one: tree.find(root, fourcc!("mon1")),
        money_two: tree.find(root, fourcc!("mon2")),
        untrained_available: tree.find(root, fourcc!("untV")),
        trained_available: tree.find(root, fourcc!("traV")),
    });
}

pub(in crate::ui::city) fn bind_armory(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    root: Entity,
    tree: &RetailTree,
    state: &GameState,
) {
    let nation = MajorNationId::from_nation(state.turn().active_nation).expect("major nation");
    let city = &state.nations().major(nation).city;
    let normal_color = assets.palette_color(0xd2);
    let (title_font, _, title_line_height, _) = assets.text_style(ARMORY_TITLE_TEXT_STYLE);
    let (unit_font, _, unit_line_height, _) = assets.text_style(ARMORY_UNIT_TEXT_STYLE);
    let (detail_font, _, detail_line_height, _) = assets.text_style(ARMORY_DETAIL_TEXT_STYLE);
    let title = assets.ui_string(0x271c, 0x20);
    commands.entity(tree.find(root, fourcc!("titl"))).insert((
        Text::new(title),
        title_font,
        title_line_height,
        TextColor(normal_color),
    ));
    let rows = MilitaryRecruitOrderTable::from_array(ARMORY_ROW_CONTROLS).map(
        |category, (order_tag, button_tag)| {
            let bound = bind_recruitment_order_row(
                commands,
                root,
                tree,
                CityOrderId::MilitaryRecruit(category),
                order_tag,
            );
            let button = tree.find(root, button_tag);
            let unit = city.orders.military_recruitment[category].unit_kind;
            let [idle_id, selected_id] = armory_row_pictures(unit);
            let idle = assets.picture(idle_id);
            let selected = assets.picture(selected_id);
            commands.entity(button).insert((
                ImageNode::new(idle.clone()),
                RetailPictureSwap {
                    idle,
                    active: selected,
                },
            ));
            bind_row_selection(
                commands,
                tree,
                root,
                bound.row,
                button,
                move |view: Mut<ArmoryUi>| {
                    view.map_unchanged(|v| &mut v.selected).set_if_neq(category);
                },
            );
            commands.entity(bound.quantity).insert(InteractionDisabled);
            SelectionRow(button, bound.quantity)
        },
    );
    let mut bind_detail = |tag, font, line_height| {
        let entity = tree.find(root, tag);
        commands
            .entity(entity)
            .insert((Text::new(""), font, line_height, TextColor(normal_color)));
        entity
    };
    let unit = bind_detail(fourcc!("unit"), unit_font, unit_line_height);
    let costs = [
        fourcc!("cos0"),
        fourcc!("cos1"),
        fourcc!("cos2"),
        fourcc!("cos3"),
    ]
    .map(|tag| bind_detail(tag, detail_font.clone(), detail_line_height));
    let available = [
        fourcc!("ava0"),
        fourcc!("ava1"),
        fourcc!("ava2"),
        fourcc!("ava3"),
    ]
    .map(|tag| bind_detail(tag, detail_font.clone(), detail_line_height));
    let stats = [
        fourcc!("sta0"),
        fourcc!("sta1"),
        fourcc!("sta2"),
        fourcc!("sta3"),
    ]
    .map(|tag| bind_detail(tag, detail_font.clone(), detail_line_height));
    let description = bind_detail(fourcc!("desc"), detail_font.clone(), detail_line_height);
    let placard = tree.find(root, fourcc!("plaq"));
    for (tag, string_index) in [
        (fourcc!("cost"), 0x1e),
        (fourcc!("avai"), 0x1f),
        (fourcc!("lab0"), 1),
        (fourcc!("lab1"), 2),
        (fourcc!("lab2"), 3),
        (fourcc!("lab3"), 4),
    ] {
        let entity = tree.find(root, tag);
        commands.entity(entity).insert((
            Text::new(assets.ui_string(0x271c, string_index)),
            detail_font.clone(),
            detail_line_height,
            TextColor(normal_color),
        ));
    }
    commands.entity(root).insert(ArmoryUi {
        selected: MilitaryRecruitmentCategory::LightInfantry,
        rows,
        unit,
        costs,
        available,
        stats,
        description,
        placard,
    });
}

pub(in crate::ui::city) fn render_training(
    view: Single<Ref<TrainingUi>>,
    session: Res<GameSession>,
    mut ui: CityUi,
) {
    let view = view.into_inner();
    if !view.is_changed() && !session.is_changed() {
        return;
    }
    let nation = session.active_major_nation();
    let major = session.game.nations().major(nation);
    let city = &major.city;
    let production = city.population.production_labor();
    let strength = city.population.strength();
    let budget = major
        .economy
        .available_diplomacy_budget(major.common.treasury);
    for (level, bar) in &view.orders {
        let order = CityOrderId::Training(level);
        ui.amount_bar(
            *bar,
            session.game.city_order_quantity(nation, order),
            amount_bar_range(&session.game, nation, order),
            session.game.city_order_limit(nation, order).maximum,
        );
    }
    ui.visible(view.paper_one, city.stockpile[ResourceKind::Paper] >= 1);
    ui.visible(view.paper_two, city.stockpile[ResourceKind::Paper] >= 2);
    ui.visible(view.money_one, budget >= 100);
    ui.visible(view.money_two, budget >= 1_000);
    ui.visible(view.untrained_available, production.low.min(strength) != 0);
    ui.visible(
        view.trained_available,
        production.medium.min(strength / 2) != 0,
    );
}

pub(in crate::ui::city) fn render_armory(
    view: Single<Ref<ArmoryUi>>,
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
    for (category, row) in &view.rows {
        sync_recruitment_row(
            &mut ui,
            *row,
            category == view.selected,
            session
                .game
                .city_order_quantity(nation, CityOrderId::MilitaryRecruit(category))
                .to_string(),
        );
    }
    let major = session.game.nations().major(nation);
    let city = &major.city;
    let order = &city.orders.military_recruitment[view.selected];
    let spec = military_recruitment_spec(order.unit_kind).expect("recruit recipe");
    let production = city.population.production_labor();
    let strength = city.population.strength();
    let (workforce, strength_divisor) = match spec.workforce {
        SkillBand::Low => (production.low, 1),
        SkillBand::Medium => (production.medium, 2),
        SkillBand::High => (production.high, 4),
    };
    let secondary = spec.secondary;
    let workforce_available = workforce.min(strength / strength_divisor);
    let primary_available = city.stockpile[spec.primary.resource];
    let secondary_available = secondary.map(|item| city.stockpile[item.resource]);
    let available = [
        workforce_available.to_string(),
        primary_available.to_string(),
        secondary_available
            .map(|v| v.to_string())
            .unwrap_or_default(),
        format_currency(major.common.treasury),
    ];
    // TArmoryView::UpdateFields compares both stock counts to the primary cost.
    let warnings = [
        workforce_available == 0,
        primary_available < spec.primary.per_unit(),
        secondary_available.is_some_and(|available| available < spec.primary.per_unit()),
        major.common.treasury < i32::from(spec.cash_per_unit),
    ];
    for ((entity, value), warning) in view.available.into_iter().zip(available).zip(warnings) {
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
    ui.text(view.unit, unit_name);
    ui.text(view.description, description);
    let costs = [
        1.to_string(),
        spec.primary.per_unit().to_string(),
        secondary
            .map(|item| item.per_unit().to_string())
            .unwrap_or_default(),
        format_currency(i32::from(spec.cash_per_unit)),
    ];
    for (entity, cost) in view.costs.into_iter().zip(costs) {
        ui.text(entity, cost);
    }
    let [firepower, movement, range] = armory_ratings(order.unit_kind);
    let stats = [
        firepower.to_string(),
        movement.to_string(),
        range.to_string(),
        static_text,
    ];
    for (entity, value) in view.stats.into_iter().zip(stats) {
        ui.text(entity, value);
    }
    ui.image(
        view.placard,
        assets.picture(order.unit_kind.armory_placard_picture()),
    );
    ui.visible(view.costs[2], secondary.is_some());
    ui.visible(view.available[2], secondary.is_some());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::beginning_of_game;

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
        let nation = MajorNationId::from_nation(state.turn().active_nation).unwrap();
        let city = &state.nations().major(nation).city;
        let pictures: Vec<_> = (0..enum_map::enum_len::<MilitaryRecruitmentCategory>())
            .map(MilitaryRecruitmentCategory::from_usize)
            .map(|category| {
                armory_row_pictures(city.orders.military_recruitment[category].unit_kind)[0].get()
            })
            .collect();

        assert_eq!(pictures, [7522, 7524, 7526, 7528, 7530, 7532, 7534, 7536]);
        assert_eq!(
            armory_row_pictures(MilitaryUnitKind::CombatEngineers)[0].get(),
            7552
        );
        assert_eq!(
            armory_row_pictures(MilitaryUnitKind::Saboteurs)[0].get(),
            7568
        );
    }
}
