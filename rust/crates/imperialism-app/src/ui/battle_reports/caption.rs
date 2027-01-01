use super::*;

pub(super) fn generate_battle_report_caption(
    assets: &RetailAssetsResource,
    report: &BattleReport,
    slot: BattleReportSideSlot,
    ocean: &Ocean,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> BattleReportCaption {
    let side = &report.sides[slot];
    let nation_name = nations
        .get(side.nation, names)
        .map(|nation| nation.0.as_str())
        .unwrap_or("");
    match report.kind {
        BattleReportKind::Land(..) => {
            let template_index = 0x10 + u16::from(slot.retail());
            BattleReportCaption {
                name: assets
                    .fill_brackets(&assets.get_string(0x273d, template_index), &[nation_name]),
                overlay: generated_land_overlay(assets, side),
            }
        }
        BattleReportKind::MerchantInterception(_) if slot == BattleReportSideSlot::Right => {
            BattleReportCaption {
                name: nation_name.to_owned(),
                overlay: generated_merchant_overlay(assets, side, nations, names),
            }
        }
        BattleReportKind::SeaBattle(zone) | BattleReportKind::MerchantInterception(zone) => {
            let zone_name = battle_report_zone_name(zone, ocean);
            BattleReportCaption {
                name: nation_name.to_owned(),
                overlay: generated_sea_overlay(assets, side, nation_name, zone_name),
            }
        }
    }
}

pub(super) fn land_overlay_counts(
    side: &BattleReportSide,
) -> impl Iterator<Item = (MilitaryUnitKind, usize, usize)> {
    let mut counts = MilitaryUnitTable::<(usize, usize)>::default();
    for child in &side.children {
        if let BattleReportUnitKind::Military(kind) = child.kind {
            let (total, inactive) = &mut counts[kind];
            *total += 1;
            *inactive += usize::from(child.stock_or_required <= 0);
        }
    }
    counts
        .into_iter()
        .filter_map(|(kind, (total, inactive))| (total != 0).then_some((kind, total, inactive)))
}

fn generated_land_overlay(assets: &RetailAssetsResource, side: &BattleReportSide) -> String {
    land_overlay_counts(side)
        .map(|(kind, total, inactive)| {
            let unit_name = assets.get_string(0x2717, u16::from(kind.retail()));
            if inactive == 0 {
                format!("{total} {unit_name}")
            } else {
                let label = assets.get_string(0x273d, 0xb);
                format!("{total} {unit_name} ({inactive} {label})")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// TNavyMgr::ResolveNavalInteractions builds the convoy half of the report
/// from the original deal, then lists any merchant and cargo losses separately.
fn generated_merchant_overlay(
    assets: &RetailAssetsResource,
    side: &BattleReportSide,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> String {
    let Some((deal, losses)) = side.children.split_first() else {
        return String::new();
    };
    let partner = u8::try_from(deal.strength_bucket)
        .ok()
        .and_then(NationId::try_new)
        .and_then(|nation| nations.get(nation, names).map(|name| name.0.as_str()))
        .unwrap_or_default();
    let commodity = assets.get_string(0x2711, u16::from(deal.kind.retail()));
    let mut text = assets.fill_brackets(
        &assets.get_string(0x273c, 0),
        &[&deal.stock_or_required.to_string(), &commodity, partner],
    );
    let mut counts = ShipTypeTable::<usize>::default();
    let mut captured = false;
    let mut cargo = None;
    for loss in losses {
        match (loss.detail_identity, loss.kind) {
            (BATTLE_REPORT_MERC_IDENTITY, BattleReportUnitKind::Ship(kind)) => {
                counts[kind] += 1;
                captured = loss.stock_or_required != 0;
            }
            (BATTLE_REPORT_ITEM_IDENTITY, _) => cargo = Some(loss.stock_or_required),
            _ => {}
        }
    }
    let ships = counts
        .into_iter()
        .filter(|&(_, count)| count > 0)
        .map(|(kind, count)| {
            let group = if count == 1 { 0x2716 } else { 0x271a };
            let name = assets.get_string(group, u16::from(kind.retail()));
            format!("{count} {name}")
        })
        .collect::<Vec<_>>();
    if !ships.is_empty() {
        let action = assets.get_string(0x273c, if captured { 1 } else { 2 });
        text.push_str(&format!("\n{action} {}", ships.join(", ")));
    }
    if let Some(amount) = cargo {
        let action = assets.get_string(0x273c, 3);
        text.push_str(&format!("\n{action} {amount} {commodity}"));
    }
    text
}

fn generated_sea_overlay(
    assets: &RetailAssetsResource,
    side: &BattleReportSide,
    nation_name: &str,
    zone_name: &str,
) -> String {
    let child_count = side.children.len();
    let template = assets.ui_string(0x2762, u16::from(child_count != 1) + 0x11);
    let order_kind = assets.ui_string(
        0x2762,
        side.task_force_order
            .map(sea_overlay_order_string_index)
            .unwrap_or(0x13),
    );
    assets.fill_brackets(
        &template,
        &[
            nation_name,
            zone_name,
            &child_count.to_string(),
            &order_kind,
        ],
    )
}

/// String-table index for a sea-side task-force order in group `0x2762`.
pub(super) fn sea_overlay_order_string_index(order: TaskForceOrder) -> u16 {
    0x13 + order as u16
}
