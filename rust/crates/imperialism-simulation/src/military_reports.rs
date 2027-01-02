//! Strategic army/navy report and roster projections (`TArmyInfoView`, `TGarrisonView`,
//! `TSuperArmyRoster`, `InspectTaskForceDialog` / `NavalIntelligenceDialog`,
//! `TNavyRoster` / `TSuperNavyRoster`).

use crate::army::controller;
use crate::navy::Finest;
use crate::technology::upgrade_type;
use bevy_ecs::prelude::*;
use imperialism_model::*;
use std::cmp::Reverse;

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
    pub unit: Entity,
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
    pub unit: Entity,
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

pub struct NavyRosterModel {
    pub kind: NavyRosterKind,
    pub ships: Vec<NavyRosterRow>,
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

/// Stationed-unit category counts for MapView 3100.
pub fn army_report_model(
    In(province): In<ProvinceId>,
    turn: Res<TurnState>,
    provinces: Res<ProvinceEntities>,
    cities: Query<(&ProvinceName, &ProvinceOwner)>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    units: Query<(&MilitaryUnitKind, &StationedIn)>,
) -> ArmyReportModel {
    let city = provinces[province];
    let (name, owner) = cities.get(city).unwrap();
    let mut counts = ArmyCategoryTable::<i32>::default();
    for (kind, station) in &units {
        if station.0 == city {
            counts[kind.tactical_category()] += 1;
        }
    }
    let composition = ArmyUnitCategory::all()
        .filter_map(|category| {
            let count = counts[category];
            (count != 0).then_some((category, count))
        })
        .collect();
    ArmyReportModel {
        province,
        city_name: name.0.clone(),
        owned_by_viewer: owner.0.is_some_and(|id| {
            let status = nations
                .nation(id)
                .and_then(|entity| statuses.get(entity).ok());
            controller(id, status) == turn.active_nation
        }),
        composition,
    }
}

fn army_upgrade_cost(
    owner: Owner,
    kind: MilitaryUnitKind,
    technology: &TechnologyState,
) -> Option<GarrisonUpgrade> {
    let owner = MajorNationId::from_nation(owner.0)?;
    let candidate = upgrade_type(owner, kind, technology)?;
    let (arms, cash, fuel) = crate::technology::upgrade_resource_costs(candidate);
    Some(GarrisonUpgrade { arms, cash, fuel })
}

#[derive(bevy_ecs::query::QueryData)]
pub struct ListedUnit {
    unit: Entity,
    owner: &'static Owner,
    kind: &'static MilitaryUnitKind,
    name: &'static UnitName,
    strength: &'static Strength,
    experience: &'static Experience,
    order: &'static MilitaryOrder,
    station: &'static StationedIn,
    seniority: &'static Seniority,
}

impl ListedUnitItem<'_, '_> {
    fn rank(&self) -> (ArmyUnitCategory, Reverse<Seniority>, Entity) {
        (
            self.kind.tactical_category(),
            Reverse(*self.seniority),
            self.unit,
        )
    }
}

/// Stationed units excluding those already on a redeploy order.
pub fn garrison_model(
    In(province): In<ProvinceId>,
    provinces: Res<ProvinceEntities>,
    names: Query<&ProvinceName>,
    technology: Res<TechnologyState>,
    stationed: Query<ListedUnit>,
) -> GarrisonModel {
    let city = provinces[province];
    let mut rows: Vec<_> = stationed
        .iter()
        .filter(|row| row.station.0 == city && row.order.code != MilitaryOrderCode::Redeploy)
        .collect();
    rows.sort_unstable_by_key(ListedUnitItem::rank);
    let units = rows
        .into_iter()
        .map(|row| GarrisonRow {
            unit: row.unit,
            kind: *row.kind,
            militia: row.kind.tactical_category() == ArmyUnitCategory::Garrison,
            strength: row.strength.0,
            experience: row.experience.0,
            upgrade: army_upgrade_cost(*row.owner, *row.kind, &technology),
        })
        .collect();
    GarrisonModel {
        province,
        city_name: names.get(city).unwrap().0.clone(),
        units,
    }
}

/// Walk stationed troops once. A national roster uses province order, then
/// the same category and seniority order as the local garrison.
pub fn army_roster_model(
    In(nation): In<NationId>,
    cities: Query<(&ProvinceId, &ProvinceOwner, &ProvinceName)>,
    technology: Res<TechnologyState>,
    countries: Query<(&NationId, &CountryStatus)>,
    stationed: Query<ListedUnit>,
) -> ArmyRosterModel {
    let mut controlled = NationTable::from_fn(|owner| owner == nation);
    for (&id, status) in &countries {
        controlled[id] = controller(id, Some(status)) == nation;
    }
    let mut rows: Vec<_> = stationed
        .iter()
        .filter_map(|row| {
            let (&province, owner, name) = cities.get(row.station.0).ok()?;
            let owner = owner.0?;
            controlled[owner].then_some((province, name, row))
        })
        .collect();
    rows.sort_unstable_by_key(|(province, _, row)| (*province, row.rank()));
    let units = rows
        .into_iter()
        .map(|(province, city, row)| ArmyRosterRow {
            unit: row.unit,
            name: row.name.0.clone(),
            province,
            city_name: city.0.clone(),
            strength: row.strength.0,
            upgrade: army_upgrade_cost(*row.owner, *row.kind, &technology),
        })
        .collect();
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
    provinces: Res<ProvinceEntities>,
    province_names: Query<&ProvinceName>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    country_names: Query<&CountryName>,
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
            nation_name: nations
                .nation(nation)
                .and_then(|entity| country_names.get(entity).ok())
                .map(|name| name.0.clone())
                .unwrap_or_default(),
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
                    Some(province_names.get(provinces[province]).unwrap().0.clone())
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
                target_city: province_names.get(provinces[target]).unwrap().0.clone(),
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
pub fn navy_roster_model(
    In(kind): In<NavyRosterKind>,
    turn: Res<TurnState>,
    ocean: Res<Ocean>,
    roster: Res<FleetRoster>,
    forces: Query<(&TaskForceOrder, Option<&FleetMembers>)>,
    ships: Query<ListedShip>,
    admirals: Query<&UnitName, With<AdmiralId>>,
) -> NavyRosterModel {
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
    let ships = ships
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
        .collect();
    NavyRosterModel { kind, ships }
}

/// The names of the units that leave when the player closes the garrison.
pub fn garrison_dismissals<'a>(
    province: Entity,
    turn: &'a TurnState,
    units: impl Iterator<Item = (&'a Owner, &'a StationedIn, &'a MilitaryOrder, &'a UnitName)>,
) -> impl Iterator<Item = &'a str> {
    units
        .filter(move |(owner, station, order, _)| {
            owner.0 == turn.active_nation
                && station.0 == province
                && order.code == MilitaryOrderCode::Dismiss
        })
        .map(|(.., name)| name.0.as_str())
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
    use crate::test_support::{entity, game_state, unit_records};
    use crate::*;
    use imperialism_model::MilitaryOrderRecord;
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
            MilitaryUnitRecord {
                nation,
                unit_type: kind,
                stationed_province: Some(province),
                order: MilitaryOrderRecord::at(order, None),
                roster_id: 0,
                registered: true,
                name: name.to_owned(),
                strength: 0x1f4,
                era: MilitaryEra::First,
                experience: 0,
                battle_flags: 0,
            },
        );
        id
    }

    fn own(state: &mut GameSnapshot, province: ProvinceId) {
        let nation = state.turn.active_nation;
        state.provinces[province].owner = Some(nation);
        state.provinces[province].name = format!("City{}", province.get());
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

    fn garrison(world: &mut World, province: ProvinceId) -> Vec<GarrisonRow> {
        world
            .run_system_cached_with(garrison_model, province)
            .unwrap()
            .units
    }

    fn garrison_names(world: &mut World, province: ProvinceId) -> Vec<String> {
        let model = world
            .run_system_cached_with(garrison_model, province)
            .unwrap();
        let name = |row: &GarrisonRow| world.get::<UnitName>(row.unit).unwrap().0.clone();
        model.units.iter().map(name).collect()
    }

    fn roster(world: &mut World) -> ArmyRosterModel {
        let player = world.resource::<TurnState>().active_nation;
        world
            .run_system_cached_with(army_roster_model, player)
            .unwrap()
    }

    fn toggle(world: &mut World, id: MilitaryUnitId, dismiss: bool) {
        let unit = entity(id, world);
        world.trigger(ToggleReady { unit, dismiss });
    }

    fn upgrade(world: &mut World, id: MilitaryUnitId) {
        let unit = entity(id, world);
        world.trigger(UpgradeUnit { unit });
    }

    fn dismissals(world: &mut World, province: ProvinceId) -> usize {
        let entity = world.resource::<ProvinceEntities>()[province];
        let mut units = world.query::<(&Owner, &StationedIn, &MilitaryOrder, &UnitName)>();
        garrison_dismissals(entity, world.resource(), units.iter(world)).count()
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
        let world = &mut state.start();
        let report = world
            .run_system_cached_with(army_report_model, province)
            .unwrap();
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
        let state = &mut state.start();
        assert_eq!(garrison_names(state, province), ["Watch", "Ready"]);
        assert!(
            garrison(state, province)
                .iter()
                .map(|row| row.militia)
                .eq([true, false])
        );
        for id in [idle, militia] {
            toggle(state, id, false);
        }
        assert_eq!(
            [idle, militia].map(|id| unit_records(state)[&id].order.code),
            [MilitaryOrderCode::Latr, MilitaryOrderCode::Idle]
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
        game.military_units[&enemy].nation = NationId::new(1);
        let world = &mut game.start();
        for id in [first, second, militia, out, other, enemy] {
            toggle(world, id, true);
        }
        assert_eq!(dismissals(world, here), 2);
        assert_eq!(
            unit_records(world).get(&first).unwrap().order.code as i32,
            14
        );
        toggle(world, second, false);
        assert_eq!(
            unit_records(world).get(&second).unwrap().order.code,
            MilitaryOrderCode::Idle
        );
        {
            let province = world.resource::<ProvinceEntities>()[here];
            world.trigger(DismissMarked { province });
            world.flush();
        };
        assert!(unit_records(world).get(&first).is_none());
        assert_eq!(dismissals(world, here), 0);
        assert_eq!(dismissals(world, there), 1);
        for id in [second, militia, out, other, enemy] {
            assert!(unit_records(world).get(&id).is_some());
        }
        assert_eq!(
            unit_records(world).get(&militia).unwrap().order.code,
            MilitaryOrderCode::Idle
        );
        assert_eq!(
            unit_records(world).get(&out).unwrap().order.code,
            MilitaryOrderCode::Redeploy
        );
        assert_eq!(
            unit_records(world).get(&enemy).unwrap().order.code,
            MilitaryOrderCode::Idle
        );
    }

    #[test]
    fn garrison_upgrade_spends_the_displayed_cost_and_preserves_a_renamed_unit() {
        let mut game = game_state();
        let nation = MajorNationId::from_nation(game.turn.active_nation).unwrap();
        let province = ProvinceId::new(1);
        own(&mut game, province);
        let id = place_unit(
            &mut game,
            MilitaryUnitKind::Scouts,
            province,
            MilitaryOrderCode::Idle,
            "Scouts",
        );
        let world = &mut game.start();
        {
            let unit = entity(id, world);
            let name = "Armoured reconnaissance group".to_owned();
            world.trigger(RenameUnit { unit, name });
        };
        let name = unit_records(world).get(&id).unwrap().name.to_owned();
        assert_eq!(name.chars().count(), 24);
        world
            .resource_mut::<TechnologyState>()
            .military_unit_ability_active_by_nation[nation][MilitaryUnitKind::MechanizedInfantry] =
            true;
        let price = garrison(world, province)[0].upgrade.unwrap();
        assert!(price.arms > 0 && price.fuel > 0 && price.cash > 0);

        world.nation_mut::<Treasury>(nation).0 = 5000;
        world.nation_mut::<Stockpile>(nation)[ResourceKind::Arms] = price.arms;
        world.nation_mut::<Stockpile>(nation)[ResourceKind::Fuel] = price.fuel - 1;
        let before = GameSnapshot::capture(world);
        upgrade(world, id);
        assert_eq!(GameSnapshot::capture(world), before);
        world.nation_mut::<Stockpile>(nation)[ResourceKind::Fuel] = price.fuel;
        upgrade(world, id);
        let units = unit_records(world);
        let unit = units.get(&id).unwrap();
        assert_eq!(unit.unit_type, MilitaryUnitKind::MechanizedInfantry);
        assert_eq!(unit.name, name);

        assert_eq!(
            world.nation::<Treasury>(nation).0,
            5000 - i32::from(price.cash)
        );
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Arms], 0);
        assert_eq!(world.nation::<Stockpile>(nation)[ResourceKind::Fuel], 0);
        let upgraded = GameSnapshot::capture(world);
        upgrade(world, id);
        assert_eq!(GameSnapshot::capture(world), upgraded);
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
        let game = &mut game.start();
        assert!(garrison(game, home).is_empty());
        let before = GameSnapshot::capture(game);
        upgrade(game, id);
        assert_eq!(GameSnapshot::capture(game), before);
        let cost = roster(game).units[0].upgrade.unwrap();

        game.nation_mut::<Treasury>(nation).0 = 5000;
        game.nation_mut::<Stockpile>(nation)[ResourceKind::Arms] = cost.arms;
        game.nation_mut::<Stockpile>(nation)[ResourceKind::Fuel] = cost.fuel;
        upgrade(game, id);
        let units = unit_records(game);
        let upgraded = units.get(&id).unwrap();
        assert_eq!(upgraded.unit_type, MilitaryUnitKind::MechanizedInfantry);
        assert_eq!(upgraded.order.code, MilitaryOrderCode::Redeploy);
        assert_eq!(
            game.nation::<Treasury>(nation).0,
            5000 - i32::from(cost.cash)
        );
        assert!(roster(game).units[0].upgrade.is_none());
    }

    #[test]
    fn army_roster_walks_owned_provinces_in_id_order() {
        let mut state = game_state();
        let first = ProvinceId::new(1);
        let second = ProvinceId::new(5);
        own(&mut state, second);
        own(&mut state, first);
        state.provinces[ProvinceId::new(2)].owner = Some(NationId::new(1));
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
        let state = &mut state.start();
        let roster = roster(state);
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
        add(first, MilitaryUnitKind::Hussars, "Cavalry");
        add(first, MilitaryUnitKind::Regulars, "Line");
        add(second, MilitaryUnitKind::Regulars, "Other");
        add(first, MilitaryUnitKind::Minutemen, "Militia");
        add(first, MilitaryUnitKind::RifleInfantry, "Rifles");
        add(second, MilitaryUnitKind::Regulars, "Newer");

        let state = &mut state.start();
        assert_eq!(
            garrison_names(state, first),
            ["Militia", "Rifles", "Line", "Cavalry"]
        );
        assert_eq!(garrison_names(state, second), ["Newer", "Other"]);
        let roster = roster(state);
        assert_eq!(
            roster
                .units
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>(),
            ["Militia", "Rifles", "Line", "Cavalry", "Newer", "Other"]
        );
    }

    #[test]
    fn observing_authority_uses_experience_buckets_then_hull_strength() {
        let mut state = game_state();
        let zone = add_zone(&mut state, "Home Sea");
        let nation = state.turn.active_nation;
        let first = add_ship(&mut state, ShipType::Frigate, zone, nation, "First");
        let second = add_ship(&mut state, ShipType::Frigate, zone, nation, "Second");
        let world = &mut state.start();
        let [first, second] = [first, second].map(|id| crate::test_support::ship(id, world));
        let leader = |world: &mut World| {
            let kind = FleetReportKind::Intelligence { zone, nation };
            let FleetReportModel::Intelligence(report) = fleet_report(kind, world) else {
                panic!("expected an intelligence report");
            };
            let EnemyFleetSource::Observation(authority) = report.source else {
                panic!("expected an observation");
            };
            authority.ship.unwrap()
        };
        assert_eq!(leader(world), "First");
        world.get_mut::<Strength>(first).unwrap().0 -= 1;
        world.entity_mut(first).insert(Experience(99));
        assert_eq!(leader(world), "Second");
        world.entity_mut(first).insert(Experience(100));
        assert_eq!(leader(world), "First");
        world.entity_mut(second).insert(Experience(101));
        assert_eq!(leader(world), "Second");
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
        let world = &mut state.start();
        let force = crate::test_support::force(force, world);
        let FleetReportModel::Friendly(report) =
            fleet_report(FleetReportKind::Friendly(force), world)
        else {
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
        let world = &mut state.start();
        let roster = world
            .run_system_cached_with(navy_roster_model, NavyRosterKind::Nation)
            .unwrap()
            .ships;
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
        let world = &mut state.start();
        let roster = {
            let force = crate::test_support::force(force, world);
            world
                .run_system_cached_with(navy_roster_model, NavyRosterKind::TaskForce(force))
                .unwrap()
                .ships
        };
        assert_eq!(
            roster
                .iter()
                .map(|row| (&row.name[..], row.selected))
                .collect::<Vec<_>>(),
            [("A", true), ("B", false)]
        );
    }
}
