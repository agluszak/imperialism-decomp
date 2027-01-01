//! Strategic army/navy report and roster projections (`TArmyInfoView`, `TGarrisonView`,
//! `TSuperArmyRoster`, `InspectTaskForceDialog` / `NavalIntelligenceDialog`,
//! `TNavyRoster` / `TSuperNavyRoster`).

use crate::army_orders::stationed_units;
use crate::combat_moves::{StationedUnits, normalized_province_owner, stationed_chain_ids};
use crate::components::{Owner, Strength, UnitName};
use crate::military::remove_military_units_where;
use crate::navy::Finest;
use crate::technology::{upgrade_military_unit, upgrade_type};
use crate::*;
use bevy_ecs::prelude::*;

/// `TArmyInfoView::StuffValues` for a province's stationed units.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArmyReportModel {
    pub province: ProvinceId,
    pub city_name: String,
    pub owned_by_viewer: bool,
    pub composition: Vec<(ArmyUnitCategory, i32)>,
}

/// One `TArmyUnitLine` in `TGarrisonView`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GarrisonRow {
    pub unit: MilitaryUnitId,
    pub kind: MilitaryUnitKind,
    pub militia: bool,
    pub upgrade: Option<GarrisonUpgrade>,
    pub strength: i16,
    pub experience: i16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GarrisonUpgrade {
    pub arms: i16,
    pub cash: i16,
    pub fuel: i16,
}

/// `TGarrisonView::StuffValues`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GarrisonModel {
    pub province: ProvinceId,
    pub city_name: String,
    pub units: Vec<GarrisonRow>,
}

/// One `TMiniArmyLine` in `TSuperArmyRoster`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArmyRosterRow {
    pub unit: MilitaryUnitId,
    pub name: String,
    pub province: ProvinceId,
    pub city_name: String,
    pub strength: i16,
    pub upgrade: Option<GarrisonUpgrade>,
}

/// `TSuperArmyRoster::PopulateArmyOrderPageEntries`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArmyRosterModel {
    pub units: Vec<ArmyRosterRow>,
}

/// Friendly inspect vs foreign intelligence (`InspectTaskForceDialog` / `NavalIntelligenceDialog`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FleetReportKind {
    Friendly(Entity),
    Intelligence { zone: OceanZoneId, nation: NationId },
    Invasion { zone: OceanZoneId, force: Entity },
}

/// Admiral/ship attribution used by fleet reports and intelligence source lines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FleetAuthority {
    pub admiral: Option<String>,
    pub ship: Option<String>,
}

/// `TMapUberPicture::InspectTaskForceDialog`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FriendlyFleetReport {
    pub force: Entity,
    pub zone: OceanZoneId,
    pub zone_name: String,
    pub authority: FleetAuthority,
    pub composition: Vec<(ShipType, i32)>,
    pub order: TaskForceOrder,
    pub target_name: Option<String>,
    pub aggression: NavalAggression,
}

/// `TMapUberPicture::NavalIntelligenceDialog`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnemyFleetReport {
    pub nation: NationId,
    pub nation_name: String,
    pub zone: OceanZoneId,
    pub zone_name: String,
    pub source: EnemyFleetSource,
    pub composition: Vec<(ShipType, i32)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnemyFleetSource {
    Observation(FleetAuthority),
    Invasion { target_city: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FleetReportModel {
    Friendly(FriendlyFleetReport),
    Intelligence(EnemyFleetReport),
}

/// Nation-wide `TSuperNavyRoster` vs a single `TNavyRoster` task-force page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyRosterKind {
    Nation,
    TaskForce(Entity),
}

/// One `TMiniShipLine` / `TShipLine`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NavyRosterRow {
    pub ship: Entity,
    pub order: TaskForceOrder,
    pub name: String,
    pub ship_type: ShipType,
    pub zone_name: String,
    pub selected: bool,
    pub strength: i16,
    pub admiral: Option<String>,
}

impl MilitaryUnitState {
    fn marked_for_dismissal(&self, nation: NationId, province: ProvinceId) -> bool {
        self.owner_nation() == nation
            && self.stationed_province() == Some(province)
            && self.order.code == MilitaryOrderCode::Dismiss
    }
}

/// Stationed-unit category counts for MapView 3100.
pub fn army_report_model(
    province: ProvinceId,
    turn: &TurnState,
    map: &MapMgr,
    nations: &Nations,
    military_units: &MilitaryUnits,
) -> ArmyReportModel {
    let mut counts = ArmyCategoryTable::<i32>::default();
    for unit in stationed_units(province, military_units) {
        counts[unit.unit_type().tactical_category()] += 1;
    }
    let composition = ArmyUnitCategory::all()
        .filter_map(|category| {
            let count = counts[category];
            (count != 0).then_some((category, count))
        })
        .collect();
    ArmyReportModel {
        province,
        city_name: province_display_name(province, map),
        owned_by_viewer: normalized_province_owner(province, map, nations)
            == Some(turn.active_nation),
        composition,
    }
}

fn army_upgrade_cost(
    unit: &MilitaryUnitState,
    technology: &TechnologyState,
) -> Option<GarrisonUpgrade> {
    let owner = MajorNationId::from_nation(unit.owner_nation())?;
    let candidate = upgrade_type(owner, unit.unit_type(), technology)?;
    let (arms, cash, fuel) = crate::technology::upgrade_resource_costs(candidate);
    Some(GarrisonUpgrade { arms, cash, fuel })
}

/// Stationed units excluding those already on a redeploy order.
pub fn garrison_model(
    province: ProvinceId,
    map: &MapMgr,
    technology: &TechnologyState,
    military_units: &MilitaryUnits,
) -> GarrisonModel {
    let units = stationed_chain_ids(military_units, province)
        .into_iter()
        .filter_map(|id| {
            let unit = &military_units[&id];
            let order = unit.order.code;
            if order == MilitaryOrderCode::Redeploy {
                return None;
            }
            Some(GarrisonRow {
                unit: id,
                kind: unit.unit_type(),
                militia: unit.unit_type().tactical_category() == ArmyUnitCategory::Garrison,
                strength: unit.strength(),
                experience: unit.experience(),
                upgrade: army_upgrade_cost(unit, technology),
            })
        })
        .collect();
    GarrisonModel {
        province,
        city_name: province_display_name(province, map),
        units,
    }
}

/// Every unit stationed in a province owned by the active nation.
pub fn army_roster_model(
    turn: &TurnState,
    map: &MapMgr,
    technology: &TechnologyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
) -> ArmyRosterModel {
    let nation = turn.active_nation;
    let stationed = StationedUnits::from_units(military_units);
    let mut units = Vec::new();
    for province in ProvinceId::all() {
        let chain = stationed.in_province(province);
        if chain.is_empty() || normalized_province_owner(province, map, nations) != Some(nation) {
            continue;
        }
        for &id in chain {
            let unit = &military_units[&id];
            units.push(ArmyRosterRow {
                unit: id,
                name: unit.name().to_owned(),
                province,
                city_name: province_display_name(province, map),
                strength: unit.strength(),
                upgrade: army_upgrade_cost(unit, technology),
            });
        }
    }
    ArmyRosterModel { units }
}

type FleetOrders = (
    &'static Owner,
    &'static SeaZone,
    &'static TaskForceOrder,
    &'static TaskForceTarget,
    &'static NavalAggression,
    &'static Flagship,
    Option<&'static FleetMembers>,
);

/// Friendly task-force inspect or foreign-zone intelligence.
pub fn fleet_report_model(
    In(kind): In<FleetReportKind>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<Nations>,
    roster: Res<FleetRoster>,
    forces: Query<FleetOrders>,
    ships: Query<(Entity, &Owner, &SeaZone), With<ShipId>>,
    ship_types: Query<&ShipType>,
    names: Query<(&UnitName, Option<&LedBy>)>,
    finest: Finest,
) -> Option<FleetReportModel> {
    let observed = |zone: OceanZoneId, nation: NationId| {
        ships
            .iter_many(roster.ships().rev())
            .flatten()
            .filter(|(_, owner, location)| location.0 == zone && owner.0 == nation)
            .map(|(ship, ..)| ship)
            .collect::<Vec<_>>()
    };
    let composition = |ships: Vec<Entity>| {
        let mut counts = ShipTypeTable::<i32>::default();
        for &ship_type in ship_types.iter_many(ships).flatten() {
            counts[ship_type] += 1;
        }
        (0..ShipType::LENGTH)
            .filter_map(|index| {
                let kind = ShipType::from_index(index as u8)?;
                let count = counts[kind];
                (count != 0).then_some((kind, count))
            })
            .collect()
    };
    let name = |ship| names.get(ship).ok().map(|(name, _)| name.0.clone());
    let authority = |flagship: Option<Entity>| FleetAuthority {
        admiral: flagship
            .and_then(|ship| names.get(ship).ok()?.1?.iter().next())
            .and_then(name),
        ship: flagship.and_then(name),
    };
    let intelligence = |zone, nation, source, ships| {
        FleetReportModel::Intelligence(EnemyFleetReport {
            nation,
            nation_name: nations.display_name(nation).unwrap_or("").to_owned(),
            zone,
            zone_name: zone_display_name(zone, &ocean).to_owned(),
            source,
            composition: composition(ships),
        })
    };
    let members = |members: Option<&FleetMembers>| {
        members
            .into_iter()
            .flat_map(FleetMembers::iter)
            .collect::<Vec<_>>()
    };
    match kind {
        FleetReportKind::Friendly(force) => {
            let (_, zone, &order, &target, &aggression, flagship, ships) =
                forces.get(force).ok()?;
            let target_name = match (order, target) {
                (
                    TaskForceOrder::Sail | TaskForceOrder::Blockade,
                    TaskForceTarget::Zone(target),
                ) => Some(zone_display_name(target, &ocean).to_owned()),
                (TaskForceOrder::Patrol, _) => Some(zone_display_name(zone.0, &ocean).to_owned()),
                (TaskForceOrder::Marines, TaskForceTarget::Province(province)) => {
                    Some(province_display_name(province, &map))
                }
                _ => None,
            };
            Some(FleetReportModel::Friendly(FriendlyFleetReport {
                force,
                zone: zone.0,
                zone_name: zone_display_name(zone.0, &ocean).to_owned(),
                authority: authority(flagship.0),
                composition: composition(members(ships)),
                order,
                target_name,
                aggression,
            }))
        }
        FleetReportKind::Intelligence { zone, nation } => {
            // TZone::GetNavalAuthority compares the current leader to each
            // incoming candidate. The last equal ship in the list wins.
            let observer = observed(zone, turn.active_nation)
                .into_iter()
                .max_by_key(|&ship| finest.rank(ship));
            Some(intelligence(
                zone,
                nation,
                EnemyFleetSource::Observation(authority(observer)),
                observed(zone, nation),
            ))
        }
        FleetReportKind::Invasion { zone, force } => {
            let (owner, _, _, &target, _, _, ships) = forces.get(force).ok()?;
            let TaskForceTarget::Province(target) = target else {
                return None;
            };
            let source = EnemyFleetSource::Invasion {
                target_city: province_display_name(target, &map),
            };
            Some(intelligence(zone, owner.0, source, members(ships)))
        }
    }
}

type ListedShip = (
    Entity,
    &'static Owner,
    &'static SeaZone,
    &'static ShipType,
    &'static UnitName,
    &'static Strength,
    &'static JoinsOrder,
    Option<&'static MemberOf>,
    Option<&'static LedBy>,
);

/// Nation-wide navy book or the selected task force's ship list.
pub fn navy_roster_rows(
    In(kind): In<NavyRosterKind>,
    turn: Res<TurnState>,
    ocean: Res<Ocean>,
    roster: Res<FleetRoster>,
    forces: Query<(&TaskForceOrder, Option<&FleetMembers>)>,
    ships: Query<ListedShip>,
    admirals: Query<&UnitName, With<AdmiralId>>,
) -> Vec<NavyRosterRow> {
    let listed: Vec<Entity> = match kind {
        NavyRosterKind::Nation => {
            let mut listed: Vec<_> = ships
                .iter_many(roster.ships().rev())
                .flatten()
                .filter(|(_, owner, ..)| owner.0 == turn.active_nation)
                .map(|(ship, _, zone, ..)| (zone.0, ship))
                .collect();
            listed.sort_by_key(|&(zone, _)| std::cmp::Reverse(zone));
            listed.into_iter().map(|(_, ship)| ship).collect()
        }
        NavyRosterKind::TaskForce(force) => forces
            .get(force)
            .ok()
            .and_then(|(_, members)| members)
            .into_iter()
            .flat_map(FleetMembers::iter)
            .collect(),
    };
    ships
        .iter_many(listed)
        .flatten()
        .map(
            |(ship, _, zone, &ship_type, name, strength, joins, member, led_by)| NavyRosterRow {
                ship,
                order: member
                    .and_then(|member| forces.get(member.get()).ok())
                    .map_or(TaskForceOrder::None, |(&order, _)| order),
                name: name.0.clone(),
                ship_type,
                zone_name: zone_display_name(zone.0, &ocean).to_owned(),
                selected: kind != NavyRosterKind::Nation && joins.0,
                strength: strength.0,
                admiral: led_by
                    .and_then(|admirals| admirals.iter().next())
                    .and_then(|admiral| admirals.get(admiral).ok())
                    .map(|name| name.0.clone()),
            },
        )
        .collect()
}

fn garrison_unit<'a>(
    id: MilitaryUnitId,
    turn: &'a TurnState,
    military_units: &'a MilitaryUnits,
) -> Option<&'a MilitaryUnitState> {
    military_units.get(&id).filter(|unit| {
        unit.owner_nation() == turn.active_nation
            && unit.stationed_province().is_some()
            && unit.order.code != MilitaryOrderCode::Redeploy
    })
}

/// TArmyUnitView::DoEvent. Ctrl marks a unit for dismissal. An ordinary
/// click on that unit restores it to idle before the garrison closes.
pub fn toggle_garrison_unit_ready(
    id: MilitaryUnitId,
    dismiss: bool,
    turn: &TurnState,
    military_units: &mut MilitaryUnits,
) -> Result<(), OrderRefused> {
    let Some(unit) = garrison_unit(id, turn, military_units) else {
        return Err(OrderRefused);
    };
    if unit.unit_type().tactical_category() == ArmyUnitCategory::Garrison {
        return Err(OrderRefused);
    }
    let next = if dismiss {
        MilitaryOrderCode::Dismiss
    } else if unit.order.code == MilitaryOrderCode::Idle {
        MilitaryOrderCode::Latr
    } else {
        MilitaryOrderCode::Idle
    };
    if unit.order.code == next {
        return Err(OrderRefused);
    }
    military_units[&id].order.set(next, None);
    Ok(())
}

pub fn rename_garrison_unit(
    id: MilitaryUnitId,
    name: &str,
    turn: &TurnState,
    military_units: &mut MilitaryUnits,
) -> Result<(), OrderRefused> {
    if garrison_unit(id, turn, military_units).is_none() {
        return Err(OrderRefused);
    }
    military_units[&id].name = name.chars().take(24).collect();
    Ok(())
}

/// TMiniArmyView includes units with pending redeployment orders.
pub fn upgrade_army_roster_unit(
    id: MilitaryUnitId,
    turn: &TurnState,
    map: &MapMgr,
    technology: &TechnologyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnits,
) -> Result<(), OrderRefused> {
    let Some(unit) = military_units.get(&id) else {
        return Err(OrderRefused);
    };
    let Some(province) = unit.stationed_province() else {
        return Err(OrderRefused);
    };
    let Some(nation) = MajorNationId::from_nation(turn.active_nation) else {
        return Err(OrderRefused);
    };
    if unit.owner_nation() != nation.nation()
        || normalized_province_owner(province, map, nations) != Some(nation.nation())
    {
        return Err(OrderRefused);
    }
    upgrade_military_unit(nation, id, technology, nations, military_units)
        .then_some(())
        .ok_or(OrderRefused)
}

pub fn upgrade_garrison_unit(
    id: MilitaryUnitId,
    turn: &TurnState,
    technology: &TechnologyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnits,
) -> Result<(), OrderRefused> {
    let Some(nation) = garrison_unit(id, turn, military_units)
        .and_then(|unit| MajorNationId::from_nation(unit.owner_nation()))
    else {
        return Err(OrderRefused);
    };
    upgrade_military_unit(nation, id, technology, nations, military_units)
        .then_some(())
        .ok_or(OrderRefused)
}

pub fn garrison_dismissals<'a>(
    province: ProvinceId,
    turn: &'a TurnState,
    military_units: &'a MilitaryUnits,
) -> impl Iterator<Item = &'a MilitaryUnitState> {
    military_units
        .values()
        .filter(move |unit| unit.marked_for_dismissal(turn.active_nation, province))
}

/// TGarrisonView::Close removes marked troops from the roster and their missions.
pub fn dismiss_garrison_units(
    province: ProvinceId,
    turn: &TurnState,
    military_units: &mut MilitaryUnits,
    missions: &mut Missions,
) {
    let nation = turn.active_nation;
    remove_military_units_where(
        |_, unit| unit.marked_for_dismissal(nation, province),
        military_units,
        missions,
    );
}

fn province_display_name(province: ProvinceId, map: &MapMgr) -> String {
    map.provinces[province].name.clone()
}

fn zone_display_name(zone: OceanZoneId, ocean: &Ocean) -> &str {
    ocean
        .zones
        .get(usize::from(zone.get()))
        .map(|zone| zone.zone().display_name.as_str())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use indexmap::IndexMap;

    fn place_unit(
        state: &mut GameSnapshot,
        kind: MilitaryUnitKind,
        province: ProvinceId,
        order: MilitaryOrderCode,
        name: &str,
    ) -> MilitaryUnitId {
        let id = MilitaryUnitId::new(state.military_units.len() as i32 + 1);
        let nation = state.turn.active_nation;
        state.military_units.insert(
            id,
            MilitaryUnitState::new(
                nation,
                kind,
                Some(province),
                MilitaryOrder::at(order, None),
                nation,
                0,
                true,
                name.to_owned(),
                0x1f4,
                MilitaryEra::First,
                0,
                0,
            ),
        );
        id
    }

    fn own(state: &mut GameSnapshot, province: ProvinceId) {
        let nation = state.turn.active_nation;
        state.map.provinces[province].set_owner(Some(nation));
        state.map.provinces[province].name = format!("City{}", province.get());
    }

    fn add_zone(state: &mut GameSnapshot, name: &str) -> OceanZoneId {
        let id = OceanZoneId::new(state.ocean.zones.len() as u16);
        state.ocean.zones.push(ZoneKind::Zone(Zone {
            display_name: name.to_owned(),
            status_code: None,
            target_tile: None,
            seed_owner: None,
            active_tile: None,
            primary_neighbors: Vec::new(),
            secondary_neighbors: Vec::new(),
        }));
        id
    }

    fn add_ship(
        state: &mut GameSnapshot,
        ship_type: ShipType,
        location: OceanZoneId,
        nation: NationId,
        name: &str,
    ) -> ShipId {
        crate::test_support::add_ship(
            state,
            ShipRecord {
                ship_type,
                location,
                aggression: NavalAggression::Cautious,
                nation,
                name: name.to_owned(),
                strength: 900,
                experience: 0,
                selection: ShipSelection::Available,
            },
        )
    }

    fn fleet_report(kind: FleetReportKind, world: &mut World) -> FleetReportModel {
        world
            .run_system_cached_with(fleet_report_model, kind)
            .unwrap()
            .expect("the fleet exists")
    }

    #[test]
    fn army_report_lists_nonzero_categories_in_toolbar_order() {
        let mut state = game_state();
        let province = ProvinceId::new(3);
        own(&mut state, province);
        place_unit(
            &mut state,
            MilitaryUnitKind::Hussars,
            province,
            MilitaryOrderCode::Idle,
            "Hussars",
        );
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            province,
            MilitaryOrderCode::Idle,
            "1st",
        );
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            province,
            MilitaryOrderCode::Sleep,
            "2nd",
        );
        let report = army_report_model(
            province,
            &state.turn,
            &state.map,
            &state.nations,
            &state.military_units,
        );
        assert_eq!(report.city_name, "City3");
        assert!(report.owned_by_viewer);
        assert_eq!(
            report.composition,
            [
                (ArmyUnitCategory::LineInfantry, 2),
                (ArmyUnitCategory::LightCavalry, 1)
            ]
        );
    }

    #[test]
    fn garrison_skips_redeploying_units_and_marks_militia() {
        let mut state = game_state();
        let province = ProvinceId::new(4);
        own(&mut state, province);
        let idle = place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            province,
            MilitaryOrderCode::Idle,
            "Ready",
        );
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            province,
            MilitaryOrderCode::Redeploy,
            "Gone",
        );
        let militia = place_unit(
            &mut state,
            MilitaryUnitKind::Minutemen,
            province,
            MilitaryOrderCode::Idle,
            "Watch",
        );
        let model = garrison_model(
            province,
            &state.map,
            &state.technology,
            &state.military_units,
        );
        assert_eq!(
            model
                .units
                .iter()
                .map(|row| (
                    row.unit,
                    row.militia,
                    state.military_units.get(&row.unit).unwrap().order.code
                        == MilitaryOrderCode::Idle
                ))
                .collect::<Vec<_>>(),
            [(militia, true, true), (idle, false, true)]
        );
        assert!(
            toggle_garrison_unit_ready(idle, false, &state.turn, &mut state.military_units).is_ok()
        );
        assert_eq!(
            state.military_units.get(&idle).map(|unit| unit.order.code),
            Some(MilitaryOrderCode::Latr)
        );
        assert!(
            toggle_garrison_unit_ready(militia, false, &state.turn, &mut state.military_units)
                .is_err()
        );
        assert_eq!(
            state
                .military_units
                .get(&militia)
                .map(|unit| unit.order.code),
            Some(MilitaryOrderCode::Idle)
        );
    }

    #[test]
    fn garrison_dismissals_are_reversible_and_only_remove_marked_local_troops() {
        let mut game = game_state();
        let here = ProvinceId::new(1);
        let there = ProvinceId::new(2);
        let mut add = |kind, at, order| place_unit(&mut game, kind, at, order, "Test");
        let first = add(MilitaryUnitKind::Regulars, here, MilitaryOrderCode::Idle);
        let second = add(MilitaryUnitKind::Regulars, here, MilitaryOrderCode::Sleep);
        let militia = add(MilitaryUnitKind::Militia, here, MilitaryOrderCode::Idle);
        let out = add(
            MilitaryUnitKind::Regulars,
            here,
            MilitaryOrderCode::Redeploy,
        );
        let other = add(MilitaryUnitKind::Regulars, there, MilitaryOrderCode::Idle);
        let enemy = add(MilitaryUnitKind::Regulars, here, MilitaryOrderCode::Idle);
        game.military_units[&enemy].owner_nation = NationId::new(1);
        for id in [first, second, militia, out, other, enemy] {
            let _ = toggle_garrison_unit_ready(id, true, &game.turn, &mut game.military_units);
        }
        assert_eq!(
            garrison_dismissals(here, &game.turn, &game.military_units).count(),
            2
        );
        assert_eq!(
            game.military_units.get(&first).unwrap().order().code as i32,
            14
        );
        assert!(
            toggle_garrison_unit_ready(second, false, &game.turn, &mut game.military_units).is_ok()
        );
        assert_eq!(
            game.military_units.get(&second).unwrap().order().code,
            MilitaryOrderCode::Idle
        );
        dismiss_garrison_units(
            here,
            &game.turn,
            &mut game.military_units,
            &mut game.missions,
        );
        assert!(game.military_units.get(&first).is_none());
        assert_eq!(
            garrison_dismissals(here, &game.turn, &game.military_units).count(),
            0
        );
        assert_eq!(
            garrison_dismissals(there, &game.turn, &game.military_units).count(),
            1
        );
        for id in [second, militia, out, other, enemy] {
            assert!(game.military_units.get(&id).is_some());
        }
        assert_eq!(
            game.military_units.get(&militia).unwrap().order().code,
            MilitaryOrderCode::Idle
        );
        assert_eq!(
            game.military_units.get(&out).unwrap().order().code,
            MilitaryOrderCode::Redeploy
        );
        assert_eq!(
            game.military_units.get(&enemy).unwrap().order().code,
            MilitaryOrderCode::Idle
        );
    }

    #[test]
    fn garrison_upgrade_spends_the_displayed_cost_and_preserves_a_renamed_unit() {
        let mut game = game_state();
        let nation = MajorNationId::from_nation(game.turn.active_nation).unwrap();
        let province = ProvinceId::new(1);
        let id = place_unit(
            &mut game,
            MilitaryUnitKind::Scouts,
            province,
            MilitaryOrderCode::Idle,
            "Scouts",
        );
        assert!(
            rename_garrison_unit(
                id,
                "Armoured reconnaissance group",
                &game.turn,
                &mut game.military_units
            )
            .is_ok()
        );
        let name = game.military_units.get(&id).unwrap().name().to_owned();
        assert_eq!(name.chars().count(), 24);
        game.technology.military_unit_ability_active_by_nation[nation]
            [MilitaryUnitKind::MechanizedInfantry] = true;
        let price = garrison_model(province, &game.map, &game.technology, &game.military_units)
            .units[0]
            .upgrade
            .unwrap();
        assert!(price.arms > 0 && price.fuel > 0 && price.cash > 0);
        let power = game.nations.major_mut(nation);
        power.common.treasury = 5000;
        power.city.stockpile[ResourceKind::Arms] = price.arms;
        power.city.stockpile[ResourceKind::Fuel] = price.fuel - 1;
        let before = game.clone();
        assert!(
            upgrade_garrison_unit(
                id,
                &game.turn,
                &game.technology,
                &mut game.nations,
                &mut game.military_units
            )
            .is_err()
        );
        assert_eq!(game, before);
        game.nations.city_mut(nation).stockpile[ResourceKind::Fuel] = price.fuel;
        assert!(
            upgrade_garrison_unit(
                id,
                &game.turn,
                &game.technology,
                &mut game.nations,
                &mut game.military_units
            )
            .is_ok()
        );
        let unit = game.military_units.get(&id).unwrap();
        assert_eq!(unit.unit_type(), MilitaryUnitKind::MechanizedInfantry);
        assert_eq!(unit.name(), name);
        let power = game.nations.major(nation);
        assert_eq!(power.common.treasury, 5000 - i32::from(price.cash));
        assert_eq!(power.city.stockpile[ResourceKind::Arms], 0);
        assert_eq!(power.city.stockpile[ResourceKind::Fuel], 0);
        assert!(
            upgrade_garrison_unit(
                id,
                &game.turn,
                &game.technology,
                &mut game.nations,
                &mut game.military_units
            )
            .is_err()
        );
    }

    #[test]
    fn national_army_roster_upgrades_a_redeploying_unit_without_changing_its_order() {
        let mut game = game_state();
        let nation = MajorNationId::from_nation(game.turn.active_nation).unwrap();
        let home = ProvinceId::new(1);
        own(&mut game, home);
        let id = place_unit(
            &mut game,
            MilitaryUnitKind::Scouts,
            home,
            MilitaryOrderCode::Redeploy,
            "Scouts",
        );
        game.technology.military_unit_ability_active_by_nation[nation]
            [MilitaryUnitKind::MechanizedInfantry] = true;
        assert!(
            garrison_model(home, &game.map, &game.technology, &game.military_units)
                .units
                .is_empty()
        );
        assert!(
            upgrade_garrison_unit(
                id,
                &game.turn,
                &game.technology,
                &mut game.nations,
                &mut game.military_units
            )
            .is_err()
        );
        let cost = army_roster_model(
            &game.turn,
            &game.map,
            &game.technology,
            &game.nations,
            &game.military_units,
        )
        .units[0]
            .upgrade
            .unwrap();
        let power = game.nations.major_mut(nation);
        power.common.treasury = 5000;
        power.city.stockpile[ResourceKind::Arms] = cost.arms;
        power.city.stockpile[ResourceKind::Fuel] = cost.fuel;
        assert!(
            upgrade_army_roster_unit(
                id,
                &game.turn,
                &game.map,
                &game.technology,
                &mut game.nations,
                &mut game.military_units
            )
            .is_ok()
        );
        let upgraded = game.military_units.get(&id).unwrap();
        assert_eq!(upgraded.unit_type(), MilitaryUnitKind::MechanizedInfantry);
        assert_eq!(upgraded.order().code, MilitaryOrderCode::Redeploy);
        assert_eq!(
            game.nations.major(nation).common.treasury,
            5000 - i32::from(cost.cash)
        );
        assert!(
            army_roster_model(
                &game.turn,
                &game.map,
                &game.technology,
                &game.nations,
                &game.military_units
            )
            .units[0]
                .upgrade
                .is_none()
        );
    }

    #[test]
    fn army_roster_walks_owned_provinces_in_id_order() {
        let mut state = game_state();
        let first = ProvinceId::new(1);
        let second = ProvinceId::new(5);
        own(&mut state, second);
        own(&mut state, first);
        state.map.provinces[ProvinceId::new(2)].set_owner(Some(NationId::new(1)));
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            second,
            MilitaryOrderCode::Idle,
            "Later",
        );
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            first,
            MilitaryOrderCode::Idle,
            "First",
        );
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            ProvinceId::new(2),
            MilitaryOrderCode::Idle,
            "Foreign",
        );
        let roster = army_roster_model(
            &state.turn,
            &state.map,
            &state.technology,
            &state.nations,
            &state.military_units,
        );
        assert_eq!(
            roster
                .units
                .iter()
                .map(|row| (row.name.as_str(), row.province, row.city_name.as_str()))
                .collect::<Vec<_>>(),
            [("First", first, "City1"), ("Later", second, "City5")]
        );
    }

    #[test]
    fn garrison_and_roster_order_each_province_by_category_then_newest_first() {
        let mut state = game_state();
        let first = ProvinceId::new(1);
        let second = ProvinceId::new(5);
        own(&mut state, first);
        own(&mut state, second);
        let mut add = |province, kind, name| {
            place_unit(&mut state, kind, province, MilitaryOrderCode::Idle, name)
        };
        let cavalry = add(first, MilitaryUnitKind::Hussars, "Cavalry");
        let regulars = add(first, MilitaryUnitKind::Regulars, "Line");
        let other = add(second, MilitaryUnitKind::Regulars, "Other");
        let militia = add(first, MilitaryUnitKind::Minutemen, "Militia");
        let rifles = add(first, MilitaryUnitKind::RifleInfantry, "Rifles");
        let newer = add(second, MilitaryUnitKind::Regulars, "Newer");

        let garrison = |province| {
            garrison_model(
                province,
                &state.map,
                &state.technology,
                &state.military_units,
            )
            .units
            .into_iter()
            .map(|row| row.unit)
            .collect::<Vec<_>>()
        };
        assert_eq!(garrison(first), [militia, rifles, regulars, cavalry]);
        assert_eq!(garrison(second), [newer, other]);
        let roster = army_roster_model(
            &state.turn,
            &state.map,
            &state.technology,
            &state.nations,
            &state.military_units,
        );
        assert_eq!(
            roster.units.iter().map(|row| row.unit).collect::<Vec<_>>(),
            [militia, rifles, regulars, cavalry, newer, other]
        );
    }

    #[test]
    fn observing_authority_uses_experience_buckets_then_hull_strength() {
        let mut state = game_state();
        let zone = add_zone(&mut state, "Home Sea");
        let nation = state.turn.active_nation;
        let first = add_ship(&mut state, ShipType::Frigate, zone, nation, "First");
        let second = add_ship(&mut state, ShipType::Frigate, zone, nation, "Second");
        let leader = |game: &mut GameSnapshot| {
            let kind = FleetReportKind::Intelligence { zone, nation };
            let FleetReportModel::Intelligence(report) =
                game.run(|world| fleet_report(kind, world))
            else {
                panic!("expected an intelligence report");
            };
            let EnemyFleetSource::Observation(authority) = report.source else {
                panic!("expected an observation");
            };
            authority.ship.unwrap()
        };
        assert_eq!(leader(&mut state), "First");
        state.navy[first].strength -= 1;
        state.navy[first].experience = 99;
        assert_eq!(leader(&mut state), "Second");
        state.navy[first].experience = 100;
        assert_eq!(leader(&mut state), "First");
        state.navy[second].experience = 101;
        assert_eq!(leader(&mut state), "Second");
    }

    #[test]
    fn friendly_fleet_report_names_flagship_and_counts_types() {
        let mut state = game_state();
        let zone = add_zone(&mut state, "Home Sea");
        let target = add_zone(&mut state, "Far Sea");
        let nation = state.turn.active_nation;
        let frigate = add_ship(&mut state, ShipType::Frigate, zone, nation, "Valiant");
        let extra = add_ship(&mut state, ShipType::Frigate, zone, nation, "Second");
        add_ship(&mut state, ShipType::Raider, zone, nation, "Raider");
        state
            .navy
            .insert_admiral(
                state.object_ids.admiral(),
                AdmiralRecord {
                    nation,
                    name: "Nelson".into(),
                    experience: 150,
                    ship: Some(frigate),
                },
            )
            .unwrap();
        let force = state.object_ids.task_force();
        state
            .navy
            .insert_task_force(
                force,
                TaskForceRecord::from_parts(
                    NavalAggression::Aggressive,
                    TaskForceOrder::Sail,
                    TaskForceTarget::Zone(target),
                    zone,
                    nation,
                    false,
                    None,
                    [(frigate, true), (extra, false)].into_iter().collect(),
                ),
            )
            .unwrap();
        let FleetReportModel::Friendly(report) = state.run(|world| {
            let force = crate::test_support::force(force, world);
            fleet_report(FleetReportKind::Friendly(force), world)
        }) else {
            panic!("expected friendly report");
        };
        assert_eq!(report.zone_name, "Home Sea");
        assert_eq!(report.authority.admiral.as_deref(), Some("Nelson"));
        assert_eq!(report.authority.ship.as_deref(), Some("Valiant"));
        assert_eq!(report.composition, [(ShipType::Frigate, 2)]);
        assert_eq!(report.order, TaskForceOrder::Sail);
        assert_eq!(report.target_name.as_deref(), Some("Far Sea"));
        assert_eq!(report.aggression, NavalAggression::Aggressive);
    }

    #[test]
    fn navy_roster_nation_lists_owned_ships_newest_zone_first() {
        let mut state = game_state();
        let near = add_zone(&mut state, "Near");
        let far = add_zone(&mut state, "Far");
        let nation = state.turn.active_nation;
        add_ship(&mut state, ShipType::Frigate, near, nation, "Old");
        add_ship(&mut state, ShipType::Raider, far, nation, "New");
        add_ship(&mut state, ShipType::Frigate, near, nation, "Nearer");
        add_ship(
            &mut state,
            ShipType::Frigate,
            near,
            NationId::new(1),
            "Foreign",
        );
        let roster = state.run(|world| {
            world
                .run_system_cached_with(navy_roster_rows, NavyRosterKind::Nation)
                .unwrap()
        });
        assert_eq!(
            roster.iter().map(|row| &row.name[..]).collect::<Vec<_>>(),
            ["New", "Nearer", "Old"]
        );
    }

    #[test]
    fn navy_roster_task_force_keeps_selection_flags() {
        let mut state = game_state();
        let zone = add_zone(&mut state, "Home");
        let nation = state.turn.active_nation;
        let first = add_ship(&mut state, ShipType::Frigate, zone, nation, "A");
        let second = add_ship(&mut state, ShipType::Raider, zone, nation, "B");
        let force = state.object_ids.task_force();
        let mut ships = IndexMap::new();
        ships.insert(first, true);
        ships.insert(second, false);
        state
            .navy
            .insert_task_force(
                force,
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    TaskForceOrder::Patrol,
                    TaskForceTarget::None,
                    zone,
                    nation,
                    false,
                    None,
                    ships,
                ),
            )
            .unwrap();
        let roster = state.run(|world| {
            let force = crate::test_support::force(force, world);
            world
                .run_system_cached_with(navy_roster_rows, NavyRosterKind::TaskForce(force))
                .unwrap()
        });
        assert_eq!(
            roster
                .iter()
                .map(|row| (&row.name[..], row.selected))
                .collect::<Vec<_>>(),
            [("A", true), ("B", false)]
        );
    }
}
