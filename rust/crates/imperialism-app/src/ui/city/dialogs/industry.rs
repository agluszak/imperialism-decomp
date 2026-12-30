use super::*;
use crate::ui::session::{ScreenAction, bind_screen_action};
use std::collections::BTreeMap;

fn industry_items(slot: CityFacilitySlot) -> Vec<ManufacturedItem> {
    ManufacturedItem::ALL
        .into_iter()
        .filter(|item| item.facility() == slot)
        .collect()
}

fn industry_input_requirements(items: &[ManufacturedItem]) -> Vec<(ResourceKind, i16)> {
    let mut requirements: BTreeMap<ResourceKind, i16> = BTreeMap::new();
    for item in items {
        match item.inputs() {
            ItemInputs::Double(resource) => {
                requirements
                    .entry(resource)
                    .and_modify(|minimum| *minimum = (*minimum).min(2))
                    .or_insert(2);
            }
            ItemInputs::Both(a, b) | ItemInputs::Either(a, b) => {
                for resource in [a, b] {
                    requirements
                        .entry(resource)
                        .and_modify(|minimum| *minimum = (*minimum).min(1))
                        .or_insert(1);
                }
            }
        }
    }
    requirements.into_iter().collect()
}

#[derive(Component)]
pub(in crate::ui::city) struct IndustryUi {
    capacity: Entity,
    labor: Entity,
    stocks: Vec<(Entity, ResourceKind, i16)>,
    expansion: Entity,
}

pub(in crate::ui::city) fn bind_industry(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    facility: ExpandableFacility,
) {
    let slot = facility.slot();
    let items = industry_items(slot);
    let input_requirements = industry_input_requirements(&items);

    let capacity = tree.find(root, fourcc!("capT"));
    let labor = tree.find(root, fourcc!("labV"));
    commands.entity(labor).insert(Text::new("X"));
    let stocks = input_requirements
        .into_iter()
        .map(|(resource, minimum)| {
            let tag = resource_control_tag(resource);
            (tree.find(root, tag), resource, minimum)
        })
        .collect();
    for item in items {
        bind_order_bar(
            commands,
            root,
            tree,
            CityOrderId::Item(item),
            resource_control_tag(item.resource()),
        );
    }
    bind_screen_action(
        commands,
        tree.find(root, fourcc!("expa")),
        move |_: On<ScreenAction>, mut commands: Commands| {
            BuildingChangeDialog::Expansion(facility).open(&mut commands);
        },
    );
    commands.entity(root).insert(IndustryUi {
        capacity,
        labor,
        stocks,
        expansion: tree.find(root, fourcc!("flag")),
    });
}

pub(in crate::ui::city) fn render_industry(
    dialogs: Query<(&CityBuildingDialog, Ref<IndustryUi>)>,
    session: Res<GameSession>,
    assets: Res<RetailAssetsResource>,
    mut ui: CityUi,
) {
    let nation = session.active_major_nation();
    for (dialog, view) in &dialogs {
        if !session.is_changed() && !view.is_added() {
            continue;
        }
        let slot = dialog.slot;
        let city = &session.game.nations().major(nation).city;
        let capacity_template = city_text(&assets, 0x10);
        ui.text(
            view.capacity,
            format_retail_number(&assets, &capacity_template, city.production_orders[slot]),
        );
        ui.visible(view.labor, city.population.strength() >= 2);
        for &(entity, resource, minimum) in &view.stocks {
            ui.visible(entity, city.stockpile[resource] < minimum);
        }
        ui.visible(view.expansion, city_is_expanding(city, slot));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn industry_order_tags_match_retail_controls() {
        assert_eq!(
            industry_items(CityFacilitySlot::TextileMill)
                .into_iter()
                .map(|item| resource_control_tag(item.resource()))
                .collect::<Vec<_>>(),
            vec![fourcc!("fabr")]
        );
        assert_eq!(
            industry_items(CityFacilitySlot::Metalworks)
                .into_iter()
                .map(|item| resource_control_tag(item.resource()))
                .collect::<Vec<_>>(),
            vec![fourcc!("hard"), fourcc!("arma")]
        );
        assert_eq!(
            industry_items(CityFacilitySlot::LumberMill)
                .into_iter()
                .map(|item| resource_control_tag(item.resource()))
                .collect::<Vec<_>>(),
            vec![fourcc!("lumb"), fourcc!("pape")]
        );
    }

    #[test]
    fn industry_stock_indicators_follow_input_resources() {
        let textile = industry_items(CityFacilitySlot::TextileMill);
        assert_eq!(
            industry_input_requirements(&textile)
                .into_iter()
                .map(|(resource, minimum)| (resource_control_tag(resource), minimum))
                .collect::<Vec<_>>(),
            vec![(fourcc!("cott"), 1), (fourcc!("wool"), 1)]
        );

        let metalworks = industry_items(CityFacilitySlot::Metalworks);
        assert_eq!(
            industry_input_requirements(&metalworks)
                .into_iter()
                .map(|(resource, minimum)| (resource_control_tag(resource), minimum))
                .collect::<Vec<_>>(),
            vec![(fourcc!("stee"), 2)]
        );
    }
}
