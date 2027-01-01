use super::*;
use crate::ui::generated::OrderRow;
use crate::ui::input::{ScreenAction, bind_screen_action};

/// The controls every capacity-center dialog has. The seven dialogs differ in
/// their products and inputs.
#[derive(Component)]
pub(in crate::ui::city) struct IndustryControls {
    name: Entity,
    equation: Entity,
    capacity: Entity,
    labor: Entity,
    expand: Entity,
    expanding: Entity,
    connective: Option<Entity>,
    orders: Vec<(ManufacturedItem, OrderRow)>,
    stocks: Vec<(ResourceKind, Entity)>,
}

impl IndustryControls {
    /// The stock of an input that covers one unit of the least demanding product.
    fn minimum_stock(&self, resource: ResourceKind) -> i16 {
        self.orders
            .iter()
            .filter_map(|(item, _)| match item.inputs() {
                ItemInputs::Double(input) => (input == resource).then_some(2),
                ItemInputs::Both(a, b) | ItemInputs::Either(a, b) => {
                    (a == resource || b == resource).then_some(1)
                }
            })
            .min()
            .expect("industry dialog shows an input of its products")
    }
}

pub(in crate::ui::city) trait IndustryScene: Component + Copy {
    const FACILITY: ExpandableFacility;

    fn controls(&self) -> IndustryControls;
}

impl IndustryScene for generated::Citydlog9200 {
    const FACILITY: ExpandableFacility = ExpandableFacility::TextileMill;

    fn controls(&self) -> IndustryControls {
        IndustryControls {
            name: self.name,
            equation: self.equa,
            capacity: self.capt,
            labor: self.labv,
            expand: self.expa,
            expanding: self.flag,
            connective: Some(self.or),
            orders: vec![(ManufacturedItem::Fabric, self.fabr)],
            stocks: vec![
                (ResourceKind::Cotton, self.cott),
                (ResourceKind::Wool, self.wool),
            ],
        }
    }
}

impl IndustryScene for generated::Citydlog9201 {
    const FACILITY: ExpandableFacility = ExpandableFacility::ClothingFactory;

    fn controls(&self) -> IndustryControls {
        IndustryControls {
            name: self.name,
            equation: self.equa,
            capacity: self.capt,
            labor: self.labv,
            expand: self.expa,
            expanding: self.flag,
            connective: None,
            orders: vec![(ManufacturedItem::Clothing, self.clot)],
            stocks: vec![(ResourceKind::Fabric, self.fabr)],
        }
    }
}

impl IndustryScene for generated::Citydlog9202 {
    const FACILITY: ExpandableFacility = ExpandableFacility::SteelMill;

    fn controls(&self) -> IndustryControls {
        IndustryControls {
            name: self.name,
            equation: self.equa,
            capacity: self.capt,
            labor: self.labv,
            expand: self.expa,
            expanding: self.flag,
            connective: None,
            orders: vec![(ManufacturedItem::Steel, self.stee)],
            stocks: vec![
                (ResourceKind::Coal, self.coal),
                (ResourceKind::Iron, self.iron),
            ],
        }
    }
}

impl IndustryScene for generated::Citydlog9203 {
    const FACILITY: ExpandableFacility = ExpandableFacility::Metalworks;

    fn controls(&self) -> IndustryControls {
        IndustryControls {
            name: self.name,
            equation: self.equa,
            capacity: self.capt,
            labor: self.labv,
            expand: self.expa,
            expanding: self.flag,
            connective: Some(self.or),
            orders: vec![
                (ManufacturedItem::Hardware, self.hard),
                (ManufacturedItem::Arms, self.arma),
            ],
            stocks: vec![(ResourceKind::Steel, self.stee)],
        }
    }
}

impl IndustryScene for generated::Citydlog9204 {
    const FACILITY: ExpandableFacility = ExpandableFacility::LumberMill;

    fn controls(&self) -> IndustryControls {
        IndustryControls {
            name: self.name,
            equation: self.equa,
            capacity: self.capt,
            labor: self.labv,
            expand: self.expa,
            expanding: self.flag,
            connective: Some(self.or),
            orders: vec![
                (ManufacturedItem::Lumber, self.lumb),
                (ManufacturedItem::Paper, self.pape),
            ],
            stocks: vec![(ResourceKind::Timber, self.timb)],
        }
    }
}

impl IndustryScene for generated::Citydlog9205 {
    const FACILITY: ExpandableFacility = ExpandableFacility::FurnitureFactory;

    fn controls(&self) -> IndustryControls {
        IndustryControls {
            name: self.name,
            equation: self.equa,
            capacity: self.capt,
            labor: self.labv,
            expand: self.expa,
            expanding: self.flag,
            connective: None,
            orders: vec![(ManufacturedItem::Furniture, self.furn)],
            stocks: vec![(ResourceKind::Lumber, self.lumb)],
        }
    }
}

impl IndustryScene for generated::Citydlog9206 {
    const FACILITY: ExpandableFacility = ExpandableFacility::OilRefinery;

    fn controls(&self) -> IndustryControls {
        IndustryControls {
            name: self.name,
            equation: self.equa,
            capacity: self.capt,
            labor: self.labv,
            expand: self.expa,
            expanding: self.flag,
            connective: None,
            orders: vec![(ManufacturedItem::Fuel, self.fuel)],
            stocks: vec![(ResourceKind::Oil, self.oil)],
        }
    }
}

pub(in crate::ui::city) fn bind_industry<T: IndustryScene>(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<T>,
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
    let controls = scenes.of(root).controls();
    let slot = T::FACILITY.slot();
    bind_dialog_name(&mut commands, &assets, controls.name, slot);
    bind_equation(&mut commands, &assets, controls.equation, slot);
    for (control, index) in [(controls.expand, 0x12), (controls.expanding, 0x13)] {
        commands
            .entity(control)
            .insert(HoverHelpText(city_text(&assets, index)));
    }
    if let Some(connective) = controls.connective {
        bind_connective(&mut commands, &assets, connective);
    }
    bind_input_marker(&mut commands, &assets, controls.labor);
    for &(_, control) in &controls.stocks {
        bind_input_marker(&mut commands, &assets, control);
    }
    for &(item, row) in &controls.orders {
        bind_order_bar(
            &mut commands,
            row,
            CityOrderId::Item(item),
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
    bind_screen_action(
        &mut commands,
        controls.expand,
        move |_: On<ScreenAction>, mut commands: Commands| {
            BuildingChangeDialog::Expansion(T::FACILITY).open(&mut commands);
        },
    );
    commands.entity(root).insert(controls);
}

pub(in crate::ui::city) fn render_industry(
    dialogs: Query<(&CityBuildingDialog, &IndustryControls)>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
    assets: Res<RetailAssetsResource>,
    mut ui: CityUi,
) {
    let nation = turn.active_major_nation();
    for (dialog, view) in &dialogs {
        let slot = dialog.slot;

        let capacity_template = city_text(&assets, 0x10);
        ui.text(
            view.capacity,
            format_retail_number(
                &assets,
                &capacity_template,
                nations.city(nation, &production).production_orders[slot],
            ),
        );
        ui.visible(
            view.labor,
            nations.city(nation, &workforces).strength() >= 2,
        );
        for &(resource, entity) in &view.stocks {
            let minimum = view.minimum_stock(resource);
            ui.visible(
                entity,
                nations.city(nation, &stockpiles)[resource] < minimum,
            );
        }
        ui.visible(
            view.expanding,
            city_is_expanding(nations.city(nation, &city_orders), slot),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn industry_dialogs_show_the_products_and_inputs_of_their_facility() -> anyhow::Result<()> {
        fn check<T: IndustryScene>(world: &World, expected: &[(ResourceKind, i16)]) {
            let mut scenes = world.try_query::<&T>().unwrap();
            let controls = scenes.single(world).unwrap().controls();
            let products = ManufacturedItem::ALL
                .into_iter()
                .filter(|item| item.facility() == T::FACILITY.slot());
            assert!(products.eq(controls.orders.iter().map(|(item, _)| *item)));
            let stocks: Vec<_> = controls
                .stocks
                .iter()
                .map(|&(resource, _)| (resource, controls.minimum_stock(resource)))
                .collect();
            assert_eq!(stocks, expected);
        }

        let mut app = test_support::retail_app(crate::AppState::City)?;
        for facility in ExpandableFacility::ALL {
            open_city_dialog(&mut app.world_mut().commands(), facility.slot());
        }
        app.world_mut().flush();
        let world = app.world();
        use ResourceKind::*;
        check::<generated::Citydlog9200>(world, &[(Cotton, 1), (Wool, 1)]);
        check::<generated::Citydlog9201>(world, &[(Fabric, 2)]);
        check::<generated::Citydlog9202>(world, &[(Coal, 1), (Iron, 1)]);
        check::<generated::Citydlog9203>(world, &[(Steel, 2)]);
        check::<generated::Citydlog9204>(world, &[(Timber, 2)]);
        check::<generated::Citydlog9205>(world, &[(Lumber, 2)]);
        check::<generated::Citydlog9206>(world, &[(Oil, 2)]);
        Ok(())
    }
}
