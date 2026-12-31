//! Strategic army/navy report and roster projections (`TArmyInfoView`, `TGarrisonView`,
//! `TSuperArmyRoster`, `InspectTaskForceDialog` / `NavalIntelligenceDialog`,
//! `TNavyRoster` / `TSuperNavyRoster`).

use crate::combat_moves::{StationedUnits, stationed_chain_ids};
use crate::*;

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
    Friendly(TaskForceId),
    Intelligence {
        zone: OceanZoneId,
        nation: NationId,
    },
    Invasion {
        zone: OceanZoneId,
        force: TaskForceId,
    },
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
    pub force: TaskForceId,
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
    TaskForce(TaskForceId),
}

/// One `TMiniShipLine` / `TShipLine`, borrowing live names for the roster.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NavyRosterRow<'a> {
    pub ship: ShipId,
    pub order: TaskForceOrder,
    pub name: &'a str,
    pub ship_type: ShipType,
    pub zone_name: &'a str,
    pub selected: bool,
    pub strength: i16,
    pub admiral: Option<&'a str>,
}

impl MilitaryUnitState {
    fn marked_for_dismissal(&self, nation: NationId, province: ProvinceId) -> bool {
        self.owner_nation() == nation
            && self.stationed_province() == Some(province)
            && self.order.code == MilitaryOrderCode::Dismiss
    }
}

impl GameState {
    /// Stationed-unit category counts for MapView 3100.
    pub fn army_report_model(&self, province: ProvinceId) -> ArmyReportModel {
        let mut counts = ArmyCategoryTable::<i32>::default();
        for unit in self.stationed_units(province) {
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
            city_name: self.province_display_name(province),
            owned_by_viewer: self.normalized_province_owner(province)
                == Some(self.turn.active_nation),
            composition,
        }
    }

    fn army_upgrade_cost(&self, unit: &MilitaryUnitState) -> Option<GarrisonUpgrade> {
        let owner = MajorNationId::from_nation(unit.owner_nation())?;
        let candidate = self.upgrade_type(owner, unit.unit_type())?;
        let (arms, cash, fuel) = crate::technology::upgrade_resource_costs(candidate);
        Some(GarrisonUpgrade { arms, cash, fuel })
    }

    /// Stationed units excluding those already on a redeploy order.
    pub fn garrison_model(&self, province: ProvinceId) -> GarrisonModel {
        let units = stationed_chain_ids(&self.military_units, province)
            .into_iter()
            .filter_map(|id| {
                let unit = &self.military_units[&id];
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
                    upgrade: self.army_upgrade_cost(unit),
                })
            })
            .collect();
        GarrisonModel {
            province,
            city_name: self.province_display_name(province),
            units,
        }
    }

    /// Every unit stationed in a province owned by the active nation.
    pub fn army_roster_model(&self) -> ArmyRosterModel {
        let nation = self.turn.active_nation;
        let stationed = StationedUnits::from_units(&self.military_units);
        let mut units = Vec::new();
        for province in ProvinceId::all() {
            let chain = stationed.in_province(province);
            if chain.is_empty() || self.normalized_province_owner(province) != Some(nation) {
                continue;
            }
            for &id in chain {
                let unit = &self.military_units[&id];
                units.push(ArmyRosterRow {
                    unit: id,
                    name: unit.name().to_owned(),
                    province,
                    city_name: self.province_display_name(province),
                    strength: unit.strength(),
                    upgrade: self.army_upgrade_cost(unit),
                });
            }
        }
        ArmyRosterModel { units }
    }

    /// Friendly task-force inspect or foreign-zone intelligence.
    pub fn fleet_report_model(&self, kind: FleetReportKind) -> Option<FleetReportModel> {
        match kind {
            FleetReportKind::Friendly(force) => self
                .friendly_fleet_report(force)
                .map(FleetReportModel::Friendly),
            FleetReportKind::Intelligence { zone, nation } => {
                let ships = self.ships_in_zone_for_nation(zone, nation);
                Some(self.enemy_fleet_report(
                    zone,
                    nation,
                    EnemyFleetSource::Observation(self.observing_authority(zone)),
                    ships,
                ))
            }
            FleetReportKind::Invasion { zone, force } => {
                let entry = self.task_force(force)?;
                let TaskForceTarget::Province(target) = entry.target else {
                    return None;
                };
                let source = EnemyFleetSource::Invasion {
                    target_city: self.province_display_name(target),
                };
                Some(self.enemy_fleet_report(
                    zone,
                    entry.nation,
                    source,
                    entry.ships().map(|(id, _)| id),
                ))
            }
        }
    }

    /// Nation-wide navy book or the selected task force's ship list.
    pub fn navy_roster_rows(&self, kind: NavyRosterKind) -> Vec<NavyRosterRow<'_>> {
        match kind {
            NavyRosterKind::Nation => self.nation_navy_roster_rows(),
            NavyRosterKind::TaskForce(force) => self.task_force_navy_roster_rows(force),
        }
    }

    fn garrison_unit(&self, id: MilitaryUnitId) -> Option<&MilitaryUnitState> {
        self.military_units.get(&id).filter(|unit| {
            unit.owner_nation() == self.turn.active_nation
                && unit.stationed_province().is_some()
                && unit.order.code != MilitaryOrderCode::Redeploy
        })
    }

    /// TArmyUnitView::DoEvent. Ctrl marks a unit for dismissal. An ordinary
    /// click on that unit restores it to idle before the garrison closes.
    pub fn toggle_garrison_unit_ready(
        &mut self,
        id: MilitaryUnitId,
        dismiss: bool,
    ) -> Result<(), OrderRefused> {
        let Some(unit) = self.garrison_unit(id) else {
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
        self.military_units[&id].order.set(next, None);
        Ok(())
    }

    pub fn rename_garrison_unit(
        &mut self,
        id: MilitaryUnitId,
        name: &str,
    ) -> Result<(), OrderRefused> {
        if self.garrison_unit(id).is_none() {
            return Err(OrderRefused);
        }
        self.military_units[&id].name = name.chars().take(24).collect();
        Ok(())
    }

    /// TMiniArmyView includes units with pending redeployment orders.
    pub fn upgrade_army_roster_unit(&mut self, id: MilitaryUnitId) -> Result<(), OrderRefused> {
        let Some(unit) = self.military_unit(id) else {
            return Err(OrderRefused);
        };
        let Some(province) = unit.stationed_province() else {
            return Err(OrderRefused);
        };
        let Some(nation) = MajorNationId::from_nation(self.turn.active_nation) else {
            return Err(OrderRefused);
        };
        if unit.owner_nation() != nation.nation()
            || self.normalized_province_owner(province) != Some(nation.nation())
        {
            return Err(OrderRefused);
        }
        self.upgrade_military_unit(nation, id)
            .then_some(())
            .ok_or(OrderRefused)
    }

    /// TShipView::RenameShip accepts only the confirmed text of the 16-character
    /// MapView 3508 field. A stale dialog cannot rename a ship that left its force.
    pub fn rename_task_force_ship(
        &mut self,
        force: TaskForceId,
        ship: ShipId,
        name: &str,
    ) -> Result<(), OrderRefused> {
        let nation = self.turn.active_nation;
        if self
            .task_force(force)
            .is_some_and(|force| force.nation == nation && force.ship_selected(ship).is_some())
            && let Some(state) = self.navy.ship_mut(ship)
            && state.nation == nation
        {
            state.name = name.chars().take(16).collect();
            return Ok(());
        }
        Err(OrderRefused)
    }

    pub fn upgrade_garrison_unit(&mut self, id: MilitaryUnitId) -> Result<(), OrderRefused> {
        let Some(nation) = self
            .garrison_unit(id)
            .and_then(|unit| MajorNationId::from_nation(unit.owner_nation()))
        else {
            return Err(OrderRefused);
        };
        self.upgrade_military_unit(nation, id)
            .then_some(())
            .ok_or(OrderRefused)
    }

    pub fn garrison_dismissals(
        &self,
        province: ProvinceId,
    ) -> impl Iterator<Item = &MilitaryUnitState> {
        self.military_units
            .values()
            .filter(move |unit| unit.marked_for_dismissal(self.turn.active_nation, province))
    }

    /// TGarrisonView::Close removes marked troops from the roster and their missions.
    pub fn dismiss_garrison_units(&mut self, province: ProvinceId) {
        let nation = self.turn.active_nation;
        self.remove_military_units_where(|_, unit| unit.marked_for_dismissal(nation, province));
    }

    fn friendly_fleet_report(&self, force: TaskForceId) -> Option<FriendlyFleetReport> {
        let entry = self.task_force(force)?;
        let zone = entry.location;
        let order = entry.order;
        let aggression = entry.aggression;
        let target_name = match (order, entry.target) {
            (TaskForceOrder::Sail | TaskForceOrder::Blockade, TaskForceTarget::Zone(target)) => {
                Some(self.zone_display_name(target).to_owned())
            }
            (TaskForceOrder::Patrol, _) => Some(self.zone_display_name(zone).to_owned()),
            (TaskForceOrder::Marines, TaskForceTarget::Province(province)) => {
                Some(self.province_display_name(province))
            }
            _ => None,
        };
        let composition = self.ship_composition(entry.ships().map(|(id, _)| id));
        Some(FriendlyFleetReport {
            force,
            zone,
            zone_name: self.zone_display_name(zone).to_owned(),
            authority: self.flagship_authority(entry.flagship()),
            composition,
            order,
            target_name,
            aggression,
        })
    }

    fn enemy_fleet_report(
        &self,
        zone: OceanZoneId,
        nation: NationId,
        source: EnemyFleetSource,
        ships: impl Iterator<Item = ShipId>,
    ) -> FleetReportModel {
        FleetReportModel::Intelligence(EnemyFleetReport {
            nation,
            nation_name: self.nations.display_name(nation).unwrap_or("").to_owned(),
            zone,
            zone_name: self.zone_display_name(zone).to_owned(),
            source,
            composition: self.ship_composition(ships),
        })
    }

    fn nation_navy_roster_rows(&self) -> Vec<NavyRosterRow<'_>> {
        let nation = self.turn.active_nation;
        let mut rows = Vec::new();
        for zone in (0..self.ocean.zones.len())
            .rev()
            .map(|index| OceanZoneId::new(index as u16))
        {
            for (id, ship) in self.ships_in_retail_order() {
                if ship.location != zone || ship.nation != nation {
                    continue;
                }
                rows.push(self.navy_roster_row(id, ship, false));
            }
        }
        rows
    }

    fn task_force_navy_roster_rows(&self, force: TaskForceId) -> Vec<NavyRosterRow<'_>> {
        let Some(entry) = self.task_force(force) else {
            return Vec::new();
        };
        entry
            .ships()
            .filter_map(|(id, selected)| {
                let ship = self.ship(id)?;
                Some(self.navy_roster_row(id, ship, selected))
            })
            .collect()
    }

    fn navy_roster_row<'a>(
        &'a self,
        id: ShipId,
        ship: &'a ShipState,
        selected: bool,
    ) -> NavyRosterRow<'a> {
        NavyRosterRow {
            ship: id,
            order: self
                .navy
                .task_force_of_ship(id)
                .and_then(|force| self.task_force(force))
                .map_or(TaskForceOrder::None, |force| force.order),
            name: &ship.name,
            ship_type: ship.ship_type,
            zone_name: self.zone_display_name(ship.location),
            selected,
            strength: ship.strength,
            admiral: self
                .navy
                .admiral_assigned_to(id)
                .map(|(_, admiral)| admiral.name.as_str()),
        }
    }

    fn flagship_authority(&self, flagship: Option<ShipId>) -> FleetAuthority {
        let Some(ship) = flagship.and_then(|id| self.ship(id)) else {
            return FleetAuthority {
                admiral: None,
                ship: None,
            };
        };
        FleetAuthority {
            admiral: flagship.and_then(|id| {
                self.navy
                    .admiral_assigned_to(id)
                    .map(|(_, admiral)| admiral.name.clone())
            }),
            ship: Some(ship.name.clone()),
        }
    }

    fn observing_authority(&self, zone: OceanZoneId) -> FleetAuthority {
        // TZone::GetNavalAuthority compares the current leader to each
        // incoming candidate. The last equal ship in the list wins.
        let ship = self
            .ships_in_zone_for_nation(zone, self.turn.active_nation)
            .max_by_key(|&id| self.navy.ship_rank(id));
        self.flagship_authority(ship)
    }

    fn ship_composition(&self, ships: impl Iterator<Item = ShipId>) -> Vec<(ShipType, i32)> {
        let mut counts = ShipTypeTable::<i32>::default();
        for id in ships {
            if let Some(ship) = self.ship(id) {
                counts[ship.ship_type] += 1;
            }
        }
        (0..ShipType::LENGTH)
            .filter_map(|index| {
                let kind = ShipType::from_index(index as u8)?;
                let count = counts[kind];
                (count != 0).then_some((kind, count))
            })
            .collect()
    }

    fn province_display_name(&self, province: ProvinceId) -> String {
        self.map.provinces[province].name.clone()
    }

    fn zone_display_name(&self, zone: OceanZoneId) -> &str {
        self.ocean
            .zones
            .get(usize::from(zone.get()))
            .map(|zone| zone.zone().display_name.as_str())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use indexmap::IndexMap;

    fn place_unit(
        state: &mut GameState,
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

    fn own(state: &mut GameState, province: ProvinceId) {
        let nation = state.turn.active_nation;
        state.map.provinces[province].set_owner(Some(nation));
        state.map.provinces[province].name = format!("City{}", province.get());
    }

    fn add_zone(state: &mut GameState, name: &str) -> OceanZoneId {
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
        state: &mut GameState,
        ship_type: ShipType,
        location: OceanZoneId,
        nation: NationId,
        name: &str,
    ) -> ShipId {
        state.insert_ship(ShipState {
            ship_type,
            location,
            aggression: NavalAggression::Cautious,
            nation,
            name: name.to_owned(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        })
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
        let report = state.army_report_model(province);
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
        let model = state.garrison_model(province);
        assert_eq!(
            model
                .units
                .iter()
                .map(|row| (
                    row.unit,
                    row.militia,
                    state.military_unit(row.unit).unwrap().order.code == MilitaryOrderCode::Idle
                ))
                .collect::<Vec<_>>(),
            [(militia, true, true), (idle, false, true)]
        );
        assert!(state.toggle_garrison_unit_ready(idle, false).is_ok());
        assert_eq!(
            state.military_unit(idle).map(|unit| unit.order.code),
            Some(MilitaryOrderCode::Latr)
        );
        assert!(state.toggle_garrison_unit_ready(militia, false).is_err());
        assert_eq!(
            state.military_unit(militia).map(|unit| unit.order.code),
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
            let _ = game.toggle_garrison_unit_ready(id, true);
        }
        assert_eq!(game.garrison_dismissals(here).count(), 2);
        assert_eq!(game.military_unit(first).unwrap().order().code as i32, 14);
        assert!(game.toggle_garrison_unit_ready(second, false).is_ok());
        assert_eq!(
            game.military_unit(second).unwrap().order().code,
            MilitaryOrderCode::Idle
        );
        game.dismiss_garrison_units(here);
        assert!(game.military_unit(first).is_none());
        assert_eq!(game.garrison_dismissals(here).count(), 0);
        assert_eq!(game.garrison_dismissals(there).count(), 1);
        for id in [second, militia, out, other, enemy] {
            assert!(game.military_unit(id).is_some());
        }
        assert_eq!(
            game.military_unit(militia).unwrap().order().code,
            MilitaryOrderCode::Idle
        );
        assert_eq!(
            game.military_unit(out).unwrap().order().code,
            MilitaryOrderCode::Redeploy
        );
        assert_eq!(
            game.military_unit(enemy).unwrap().order().code,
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
            game.rename_garrison_unit(id, "Armoured reconnaissance group")
                .is_ok()
        );
        let name = game.military_unit(id).unwrap().name().to_owned();
        assert_eq!(name.chars().count(), 24);
        game.technology.military_unit_ability_active_by_nation[nation]
            [MilitaryUnitKind::MechanizedInfantry] = true;
        let price = game.garrison_model(province).units[0].upgrade.unwrap();
        assert!(price.arms > 0 && price.fuel > 0 && price.cash > 0);
        let power = game.nations.major_mut(nation);
        power.common.treasury = 5000;
        power.city.stockpile[ResourceKind::Arms] = price.arms;
        power.city.stockpile[ResourceKind::Fuel] = price.fuel - 1;
        let before = game.clone();
        assert!(game.upgrade_garrison_unit(id).is_err());
        assert_eq!(game, before);
        game.nations.city_mut(nation).stockpile[ResourceKind::Fuel] = price.fuel;
        assert!(game.upgrade_garrison_unit(id).is_ok());
        let unit = game.military_unit(id).unwrap();
        assert_eq!(unit.unit_type(), MilitaryUnitKind::MechanizedInfantry);
        assert_eq!(unit.name(), name);
        let power = game.nations.major(nation);
        assert_eq!(power.common.treasury, 5000 - i32::from(price.cash));
        assert_eq!(power.city.stockpile[ResourceKind::Arms], 0);
        assert_eq!(power.city.stockpile[ResourceKind::Fuel], 0);
        assert!(game.upgrade_garrison_unit(id).is_err());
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
        assert!(game.garrison_model(home).units.is_empty());
        assert!(game.upgrade_garrison_unit(id).is_err());
        let cost = game.army_roster_model().units[0].upgrade.unwrap();
        let power = game.nations.major_mut(nation);
        power.common.treasury = 5000;
        power.city.stockpile[ResourceKind::Arms] = cost.arms;
        power.city.stockpile[ResourceKind::Fuel] = cost.fuel;
        assert!(game.upgrade_army_roster_unit(id).is_ok());
        let upgraded = game.military_unit(id).unwrap();
        assert_eq!(upgraded.unit_type(), MilitaryUnitKind::MechanizedInfantry);
        assert_eq!(upgraded.order().code, MilitaryOrderCode::Redeploy);
        assert_eq!(
            game.nations.major(nation).common.treasury,
            5000 - i32::from(cost.cash)
        );
        assert!(game.army_roster_model().units[0].upgrade.is_none());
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
        let roster = state.army_roster_model();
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
            state
                .garrison_model(province)
                .units
                .into_iter()
                .map(|row| row.unit)
                .collect::<Vec<_>>()
        };
        assert_eq!(garrison(first), [militia, rifles, regulars, cavalry]);
        assert_eq!(garrison(second), [newer, other]);
        let roster = state.army_roster_model();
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
        let leader = |game: &GameState| game.observing_authority(zone).ship.unwrap();
        assert_eq!(leader(&state), "First");
        state.navy[first].strength -= 1;
        state.navy[first].experience = 99;
        assert_eq!(leader(&state), "Second");
        state.navy[first].experience = 100;
        assert_eq!(leader(&state), "First");
        state.navy[second].experience = 101;
        assert_eq!(leader(&state), "Second");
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
                AdmiralState {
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
                TaskForceState::from_parts(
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
        let FleetReportModel::Friendly(report) = state
            .fleet_report_model(FleetReportKind::Friendly(force))
            .expect("friendly force")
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
        let roster = state.navy_roster_rows(NavyRosterKind::Nation);
        assert_eq!(
            roster.iter().map(|row| row.name).collect::<Vec<_>>(),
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
                TaskForceState::from_parts(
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
        let roster = state.navy_roster_rows(NavyRosterKind::TaskForce(force));
        assert_eq!(
            roster
                .iter()
                .map(|row| (row.name, row.selected))
                .collect::<Vec<_>>(),
            [("A", true), ("B", false)]
        );

        let other = add_ship(&mut state, ShipType::Raider, zone, nation, "Other");
        assert!(state.rename_task_force_ship(force, other, "Stale").is_err());
        assert_eq!(state.ship(other).unwrap().name, "Other");
        assert!(
            state
                .rename_task_force_ship(force, first, "Étoile du matin des mers")
                .is_ok()
        );
        let roster = state.navy_roster_rows(NavyRosterKind::TaskForce(force));
        assert_eq!(roster[0].name, "Étoile du matin ");
        assert!(roster[0].selected);
        assert_eq!(roster[1].name, "B");
        assert!(!roster[1].selected);
        state.turn.active_nation = NationId::new(1);
        assert!(
            state
                .rename_task_force_ship(force, second, "Foreign")
                .is_err()
        );
        assert_eq!(state.ship(second).unwrap().name, "B");
    }
}
