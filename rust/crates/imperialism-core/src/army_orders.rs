//! Strategic army map orders (`TArmyMgr` interaction methods, not combat execution).

use crate::civilian_phase::has_reachable_sea_outside_beginning_turn_mask;
use crate::combat_moves::{normalized_province_owner, stationed_chain_ids};
use crate::diplomacy_phase::{at_war, event_eligible, status_of};
use crate::military::{invasion_capacity, province_has_port};
use crate::military_units::MilitaryUnitPartsItem;
use crate::technology::upgrade_type;
use crate::*;

const HEX_COL_DELTA: HexDirectionTable<i16> = HexDirectionTable::from_array([1, 2, 1, -1, -2, -1]);
const HEX_ROW_DELTA: HexDirectionTable<i16> = HexDirectionTable::from_array([-1, 0, 1, 1, 0, -1]);

/// Idle-unit modes applied by `TArmyToolbar::DoEvent` (`dfnd`/`latr`/`done`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum ArmyIdleOrderMode {
    /// `dfnd` → `SetOrdersForIdleUnitsOnPendingTile(2)` / `MilitaryOrderCode::Sleep`.
    Sleep = 2,
    /// `latr` → retail unitOrder 3.
    Latr = 3,
    /// `done` → retail unitOrder 4.
    Done = 4,
}

impl ArmyIdleOrderMode {
    pub const fn order(self) -> MilitaryOrderCode {
        match self {
            Self::Sleep => MilitaryOrderCode::Sleep,
            Self::Latr => MilitaryOrderCode::Latr,
            Self::Done => MilitaryOrderCode::Done,
        }
    }
}

/// Change the number of idle units in one tactical category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyAvailabilityChange {
    Increase,
    Decrease,
}

/// `TArmyMgr::ComputeMapCursorStateIndex` / `ComputeCivilianMapCursorStateIndex` results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum ArmyMapCursorState {
    None = 0,
    EmptyOrBlocked = 1,
    SelectProvince = 2,
    FriendlyAdjacent = 3,
    FriendlyNonAdjacent = 4,
    Hostile = 5,
    MarchOverlay = 6,
    SameProvinceCity = 7,
    SpyReport = 8,
}

impl ArmyMapCursorState {
    pub const fn retail(self) -> i32 {
        match self {
            Self::None => 0,
            Self::EmptyOrBlocked => 1,
            Self::SelectProvince => 2,
            Self::FriendlyAdjacent => 3,
            Self::FriendlyNonAdjacent => 4,
            Self::Hostile => 5,
            Self::MarchOverlay => 6,
            Self::SameProvinceCity => 7,
            Self::SpyReport => 8,
        }
    }

    pub fn from_retail(value: i32) -> Option<Self> {
        Some(match value {
            0 => Self::None,
            1 => Self::EmptyOrBlocked,
            2 => Self::SelectProvince,
            3 => Self::FriendlyAdjacent,
            4 => Self::FriendlyNonAdjacent,
            5 => Self::Hostile,
            6 => Self::MarchOverlay,
            7 => Self::SameProvinceCity,
            8 => Self::SpyReport,
            _ => return None,
        })
    }
}

/// `TArmyToolbar::SetProvince` category totals and available (idle) counts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ArmyToolbarCounts {
    pub totals: ArmyCategoryTable<i32>,
    pub available: ArmyCategoryTable<i32>,
    pub can_upgrade: bool,
}

/// Outcome of `SelectMovableUnitOnCurrentTileAndPlaySfx` / sea-lift validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyOrderIssue {
    Issued,
    NoMovableUnits,
    InsufficientMovementBudget {
        budget: i32,
        cost: i32,
    },
    NoPort,
    NoSeaAccess,
    InsufficientSealift {
        capacity: i32,
        cost: i32,
        reinforcement: i32,
    },
}

/// Units in a province, without sorting into tactical order.
pub fn stationed_units<'a>(
    province: ProvinceId,
    military_units: &'a MilitaryUnits,
) -> impl Iterator<Item = MilitaryUnit<'a>> {
    military_units
        .iter()
        .filter(move |unit| unit.stationed_province == Some(province))
}

fn stationed_units_mut<'a, 's>(
    province: ProvinceId,
    military_units: &'a mut MilitaryUnitsMut<'_, 's>,
) -> impl Iterator<Item = MilitaryUnitPartsItem<'a, 's>> {
    military_units
        .iter_mut()
        .filter(move |unit| unit.stationed_province.0 == Some(province))
}

/// `TArmyToolbar::SetProvince` category totals and available units.
pub fn army_toolbar_counts(
    province: ProvinceId,
    technology: &TechnologyState,
    military_units: &MilitaryUnits,
) -> ArmyToolbarCounts {
    let mut counts = ArmyToolbarCounts::default();
    for unit in stationed_units(province, military_units) {
        let category = unit.unit_type.tactical_category();
        match unit.order.code {
            MilitaryOrderCode::Idle => {
                counts.available[category] += 1;
                counts.totals[category] += 1;
            }
            MilitaryOrderCode::Sleep | MilitaryOrderCode::Latr | MilitaryOrderCode::Done => {
                counts.totals[category] += 1;
            }
            MilitaryOrderCode::Redeploy | MilitaryOrderCode::Dismiss => {}
        }
        if unit_can_upgrade(unit, technology) {
            counts.can_upgrade = true;
        }
    }
    counts
}

/// `TMilitaryUnit::CanUpgrade` (`UpgradeType() != -1`); costs are not part of eligibility.
pub fn unit_can_upgrade(unit: MilitaryUnit<'_>, technology: &TechnologyState) -> bool {
    MajorNationId::from_nation(unit.owner_nation)
        .is_some_and(|nation| upgrade_type(nation, unit.unit_type, technology).is_some())
}

/// `TArmyMgr::SetOrdersForIdleUnitsOnPendingTile`.
pub fn set_idle_unit_orders_on_province(
    province: ProvinceId,
    mode: ArmyIdleOrderMode,
    military_units: &mut MilitaryUnitsMut,
) {
    for mut unit in stationed_units_mut(province, military_units) {
        if unit.order.code == MilitaryOrderCode::Idle {
            unit.order.set(mode.order(), None);
        }
    }
}

/// `TArmyMgr::DeSelectUnitType` and `SelectUnitType` change the first
/// eligible unit in chain order and return the resulting idle count.
pub fn adjust_army_availability(
    province: ProvinceId,
    category: ArmyUnitCategory,
    change: ArmyAvailabilityChange,
    military_units: &mut MilitaryUnitsMut,
) -> i16 {
    use MilitaryOrderCode::{Done, Idle, Latr, Sleep};

    let mut changed = false;
    let mut idle = 0;
    for id in stationed_chain_ids(&military_units.as_readonly(), province) {
        let mut unit = military_units.unit_mut(id);
        if unit.unit_type.tactical_category() != category {
            continue;
        }
        if !changed {
            let next = match (change, unit.order.code) {
                (ArmyAvailabilityChange::Increase, Sleep | Latr | Done) => Some(Idle),
                (ArmyAvailabilityChange::Decrease, Idle) => Some(Done),
                _ => None,
            };
            if let Some(order) = next {
                unit.order.set(order, None);
                changed = true;
            }
        }
        idle += i16::from(unit.order.code == Idle);
    }
    idle
}

/// Unit mutations from `TArmyMgr::SetActiveProvinceSelection` when the province is real.
/// Clearing selection (`None`) does not touch units.
pub fn apply_army_province_selection(
    province: Option<ProvinceId>,
    military_units: &mut MilitaryUnitsMut,
) {
    let Some(province) = province else {
        return;
    };
    for mut unit in stationed_units_mut(province, military_units) {
        if matches!(
            unit.order.code,
            MilitaryOrderCode::Latr | MilitaryOrderCode::Done
        ) && unit.unit_type.tactical_category() != ArmyUnitCategory::Garrison
        {
            unit.order.set(MilitaryOrderCode::Idle, None);
        }
    }
}

/// `TArmyMgr::ResetCycle`.
pub fn reset_army_cycle(nation: NationId, military_units: &mut MilitaryUnitsMut) {
    for mut unit in military_units.iter_mut() {
        if unit.owner_nation.0 == nation && unit.order.code == MilitaryOrderCode::Latr {
            unit.order.set(MilitaryOrderCode::Idle, None);
        }
    }
}

/// `TArmyMgr::FindNextSelectableProvinceForNation`. Walks forward from `from` (or 0).
pub fn find_next_selectable_army_province(
    nation: NationId,
    from: Option<ProvinceId>,
    provinces: &Provinces,
    nations: &Nations,
    military_units: &MilitaryUnits,
) -> Option<ProvinceId> {
    // Roster order can differ from province order. Find the first eligible
    // province at or after the starting point in a single pass.
    military_units
        .iter()
        .filter(|unit| unit.is_idle_movable())
        .filter_map(|unit| unit.stationed_province)
        .filter(|&province| {
            from.is_none_or(|start| province >= start)
                && province_permits_army_selection(province, nation, provinces, nations)
        })
        .min()
}

/// `TArmyMgr::ClearNationArmyActionModesAndCycleSelection` unit walk.
pub(crate) fn clear_nation_army_action_modes(
    nation: NationId,
    nations: &Nations,
    military_units: &mut MilitaryUnitsMut,
) {
    let Some(owner) = nations.common(nation) else {
        return;
    };
    for mut unit in military_units.iter_mut() {
        if unit
            .stationed_province
            .0
            .is_some_and(|province| owner.owned_regions().contains(&province))
            && !unit.unit_type.is_militia_category()
            && unit.order.code != MilitaryOrderCode::Redeploy
        {
            unit.order.set(MilitaryOrderCode::Idle, None);
        }
    }
}

/// Classify army hover and clicks using the same rules. Retail calls the
/// selected classifier `ComputeCivilianMapCursorStateIndex` even for armies.
pub fn army_map_cursor_state(
    nation: NationId,
    pending: Option<ProvinceId>,
    tile: TileId,
    input_flags: i32,
    has_active_selection: bool,
    map: &MapMgr,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    civilian_units: &CivilianUnits,
) -> ArmyMapCursorState {
    if map[tile].per_tile_visited > 0 {
        return ArmyMapCursorState::MarchOverlay;
    }
    match pending {
        None => unselected_army_cursor(
            nation,
            tile,
            input_flags,
            has_active_selection,
            map,
            nations,
            civilian_units,
        ),
        Some(source) => selected_army_cursor(
            source,
            tile,
            map,
            provinces,
            diplomacy,
            nations,
            military_units,
        ),
    }
}

/// `TArmyMgr::HandleMapClickByComputedCursorState` and `HandleMapClickByCivilianCursorState`.
pub(crate) fn apply_army_map_action(
    pending: Option<ProvinceId>,
    tile: TileId,
    cursor: ArmyMapCursorState,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    navy: &Navy,
) -> StrategicMapClick {
    let nation = turn.active_nation;
    if cursor == ArmyMapCursorState::MarchOverlay {
        march_selected_armies(
            nation,
            tile,
            map,
            provinces,
            diplomacy,
            nations,
            military_units,
        );
        return StrategicMapClick::Marched;
    }
    let Some(target) = map[tile].province else {
        return StrategicMapClick::Ignored;
    };
    let issue = match (cursor, pending) {
        (ArmyMapCursorState::SelectProvince, _) => {
            apply_army_province_selection(Some(target), military_units);
            return StrategicMapClick::SelectProvince(target);
        }
        (ArmyMapCursorState::SpyReport, _) => {
            return StrategicMapClick::SpyReport(target);
        }
        (ArmyMapCursorState::SameProvinceCity, _) => {
            return StrategicMapClick::Garrison(target);
        }
        (ArmyMapCursorState::FriendlyAdjacent, Some(source)) => {
            issue_army_redeploy(source, target, map, provinces, military_units)
        }
        (ArmyMapCursorState::FriendlyNonAdjacent, Some(source)) => {
            commit_non_adjacent_friendly_move(
                nation,
                source,
                target,
                map,
                provinces,
                nations,
                military_units,
            )
        }
        (ArmyMapCursorState::Hostile, Some(source)) => issue_army_hostile_order(
            nation,
            source,
            target,
            turn,
            map,
            provinces,
            diplomacy,
            military_units,
            navy,
        ),
        _ => return StrategicMapClick::Ignored,
    };
    match issue {
        ArmyOrderIssue::Issued => StrategicMapClick::OrdersIssued,
        other => StrategicMapClick::ArmyOrderRejected(other),
    }
}

/// `TArmyMgr::SelectMovableUnitOnCurrentTileAndPlaySfx`.
pub fn issue_army_redeploy(
    from: ProvinceId,
    to: ProvinceId,
    map: &mut MapMgr,
    provinces: &Provinces,
    military_units: &mut MilitaryUnitsMut,
) -> ArmyOrderIssue {
    redeploy_movable_units(from, to, false, map, provinces, military_units)
}

fn unselected_army_cursor(
    nation: NationId,
    tile: TileId,
    input_flags: i32,
    has_active_selection: bool,
    map: &MapMgr,
    nations: &Nations,
    civilian_units: &CivilianUnits,
) -> ArmyMapCursorState {
    let rec = &map[tile];
    if input_flags != 2 && (has_active_selection || civilian_on_tile(tile, civilian_units)) {
        return ArmyMapCursorState::None;
    }
    if !rec.flags.contains(TileFlags::CITY_MARKER) {
        return ArmyMapCursorState::None;
    }
    if !event_eligible(nation, nations) {
        return ArmyMapCursorState::SpyReport;
    }
    let Some(owner) = rec.owner_nation.and_then(TileOwnerTag::nation) else {
        return ArmyMapCursorState::SpyReport;
    };
    if owner != nation && !status_of(owner, nations).is_colony_of(nation) {
        return ArmyMapCursorState::SpyReport;
    }
    ArmyMapCursorState::SelectProvince
}

fn selected_army_cursor(
    source: ProvinceId,
    tile: TileId,
    map: &MapMgr,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
) -> ArmyMapCursorState {
    let rec = &map[tile];
    let Some(target) = rec.province else {
        return ArmyMapCursorState::EmptyOrBlocked;
    };
    let city = rec.flags.contains(TileFlags::CITY_MARKER);
    if target == source {
        return if city {
            ArmyMapCursorState::SameProvinceCity
        } else {
            ArmyMapCursorState::None
        };
    }

    let owners = normalized_province_owner(source, provinces, nations)
        .zip(normalized_province_owner(target, provinces, nations));
    let friendly =
        owners.is_some_and(|(from, to)| from == to || status_of(to, nations).is_colony_of(from));
    if city {
        return if friendly {
            ArmyMapCursorState::SelectProvince
        } else {
            ArmyMapCursorState::SpyReport
        };
    }
    let Some((from, to)) = owners else {
        return ArmyMapCursorState::EmptyOrBlocked;
    };
    if !has_idle_movable_unit(source, military_units) {
        return ArmyMapCursorState::EmptyOrBlocked;
    }
    let adjacent = provinces.are_adjacent(source, target);
    if friendly {
        return if adjacent {
            ArmyMapCursorState::FriendlyAdjacent
        } else {
            ArmyMapCursorState::FriendlyNonAdjacent
        };
    }
    if at_war(from, to, diplomacy)
        && (adjacent
            || MajorNationId::from_nation(from)
                .is_some_and(|major| provinces.province(target).explored_by_majors[major]))
    {
        return ArmyMapCursorState::Hostile;
    }
    ArmyMapCursorState::EmptyOrBlocked
}

fn redeploy_movable_units(
    from: ProvinceId,
    to: ProvinceId,
    hostile_overlay: bool,
    map: &mut MapMgr,
    provinces: &Provinces,
    military_units: &mut MilitaryUnitsMut,
) -> ArmyOrderIssue {
    let mut found = false;
    for mut unit in stationed_units_mut(from, military_units) {
        if unit.view().is_idle_movable() {
            unit.order.set(MilitaryOrderCode::Redeploy, Some(to));
            found = true;
        }
    }
    if !found {
        return ArmyOrderIssue::NoMovableUnits;
    }
    mark_adjacent_hex_order_direction(from, to, hostile_overlay, map, provinces);
    ArmyOrderIssue::Issued
}

fn commit_non_adjacent_friendly_move(
    nation: NationId,
    from: ProvinceId,
    to: ProvinceId,
    map: &mut MapMgr,
    provinces: &Provinces,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
) -> ArmyOrderIssue {
    let cost = idle_movable_arms_cost(from, &military_units.as_readonly());
    if cost == 0 {
        return ArmyOrderIssue::NoMovableUnits;
    }
    let Some(major) = MajorNationId::from_nation(nation) else {
        return ArmyOrderIssue::NoMovableUnits;
    };
    let budget = nations.majors[&major].economy.army_movement_budget;
    if cost > budget {
        return ArmyOrderIssue::InsufficientMovementBudget { budget, cost };
    }
    let issued = issue_army_redeploy(from, to, map, provinces, military_units);
    if issued == ArmyOrderIssue::Issued {
        nations.majors[&major].economy.army_movement_budget -= cost;
    }
    issued
}

/// `TArmyMgr::ValidateOrderPlacementPrerequisitesForSelectedTile`.
pub fn issue_army_hostile_order(
    nation: NationId,
    from: ProvinceId,
    to: ProvinceId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    military_units: &mut MilitaryUnitsMut,
    navy: &Navy,
) -> ArmyOrderIssue {
    let cost = idle_movable_arms_cost(from, &military_units.as_readonly());
    if cost == 0 {
        return ArmyOrderIssue::NoMovableUnits;
    }
    if !provinces.are_adjacent(from, to) {
        if !province_has_port(from, map, provinces) {
            return ArmyOrderIssue::NoPort;
        }
        if !province_has_linked_sea_access(from, turn, map, provinces, diplomacy, navy) {
            return ArmyOrderIssue::NoSeaAccess;
        }
        let reinforcement =
            non_adjacent_redeploy_arms_to(nation, to, provinces, &military_units.as_readonly());
        let capacity = invasion_capacity(nation, to, navy);
        if cost + reinforcement > capacity {
            return ArmyOrderIssue::InsufficientSealift {
                capacity,
                cost,
                reinforcement,
            };
        }
    }
    redeploy_movable_units(from, to, true, map, provinces, military_units)
}

/// Confirm-dialog decline path of `TArmyMgr::MarchSelectedArmies`.
fn march_selected_armies(
    nation: NationId,
    tile: TileId,
    map: &mut MapMgr,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
) {
    let direction = (i32::from(map[tile].per_tile_visited) - 1).rem_euclid(6);
    let Some(direction) = HexDirection::from_retail(direction) else {
        return;
    };
    let Some(neighbor) = map.geometry().neighbor(tile, direction) else {
        return;
    };
    let Some(dest) = map[neighbor].province else {
        return;
    };
    let same_owner = provinces.province(dest).owner == Some(nation);
    let mut refund = 0_i32;
    for mut unit in military_units.iter_mut() {
        if unit.owner_nation.0 != nation || unit.order.target != Some(dest) {
            continue;
        }
        if same_owner
            && unit
                .stationed_province
                .0
                .is_some_and(|from| !provinces.are_adjacent(from, dest))
        {
            refund += unit.unit_type.arms_carried();
        }
        unit.order.set(MilitaryOrderCode::Idle, None);
    }
    if refund != 0
        && let Some(major) = MajorNationId::from_nation(nation)
    {
        nations.majors[&major].economy.army_movement_budget += refund;
    }
    let neighbors = map.geometry().neighbors(tile);
    for (i, neighbor) in neighbors.iter().copied().enumerate() {
        let Some(neighbor) = neighbor else {
            continue;
        };
        let flag = map[neighbor].per_tile_visited;
        if flag == 0 {
            continue;
        }
        if (i32::from(flag) - 1).rem_euclid(6) != ((i as i32) + 3).rem_euclid(6) {
            continue;
        }
        map[neighbor].per_tile_visited = 0;
    }
    mark_directional_overlays_for_nation_orders(
        nation,
        map,
        provinces,
        diplomacy,
        &military_units.as_readonly(),
    );
}

fn mark_directional_overlays_for_nation_orders(
    nation: NationId,
    map: &mut MapMgr,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    military_units: &MilitaryUnits,
) {
    for tile in TileId::all() {
        map[tile].per_tile_visited = 0;
    }
    let orders: Vec<(ProvinceId, ProvinceId, bool)> = military_units
        .iter()
        .filter(|unit| unit.owner_nation == nation)
        .filter_map(|unit| {
            let dest = unit.order.target?;
            let from = unit.stationed_province?;
            let dest_owner = provinces.province(dest).owner?;
            Some((
                from,
                dest,
                crate::diplomacy_phase::at_war(nation, dest_owner, diplomacy),
            ))
        })
        .collect();
    for (from, dest, at_war) in orders {
        mark_adjacent_hex_order_direction(from, dest, at_war, map, provinces);
    }
}

/// `TMapMgr::MarkAdjacentHexOrderDirectionAndSelectTile`.
fn mark_adjacent_hex_order_direction(
    from: ProvinceId,
    to: ProvinceId,
    hostile: bool,
    map: &mut MapMgr,
    provinces: &Provinces,
) {
    let Some(anchor) = provinces.province(to).city_tile else {
        return;
    };
    let Some(from_tile) = provinces.province(from).city_tile else {
        return;
    };
    let direction = direction_from_tiles(anchor, from_tile);
    let Some(overlay) = hex_area_tile(anchor, direction) else {
        return;
    };
    let mut code = ((direction as i8) + 3).rem_euclid(6) + 1;
    if hostile {
        code += 6;
    }
    map[overlay].per_tile_visited = code;
}

fn idle_movable_arms_cost(province: ProvinceId, military_units: &MilitaryUnits) -> i32 {
    stationed_units(province, military_units)
        .filter(|unit| unit.is_idle_movable())
        .map(|unit| unit.unit_type.arms_carried())
        .sum()
}

fn non_adjacent_redeploy_arms_to(
    nation: NationId,
    dest: ProvinceId,
    provinces: &Provinces,
    military_units: &MilitaryUnits,
) -> i32 {
    military_units
        .iter()
        .filter(|unit| {
            unit.owner_nation == nation
                && unit.order.code == MilitaryOrderCode::Redeploy
                && unit.order.target == Some(dest)
                && unit
                    .stationed_province
                    .is_some_and(|from| !provinces.are_adjacent(from, dest))
        })
        .map(|unit| unit.unit_type.arms_carried())
        .sum()
}

fn has_idle_movable_unit(province: ProvinceId, military_units: &MilitaryUnits) -> bool {
    stationed_units(province, military_units).any(|unit| unit.is_idle_movable())
}

fn province_permits_army_selection(
    province: ProvinceId,
    nation: NationId,
    provinces: &Provinces,
    nations: &Nations,
) -> bool {
    let Some(owner) = provinces.province(province).owner else {
        return false;
    };
    owner == nation || status_of(owner, nations).is_colony_of(nation)
}

fn province_has_linked_sea_access(
    province: ProvinceId,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    navy: &Navy,
) -> bool {
    provinces
        .province(province)
        .linked_tiles
        .iter()
        .any(|&tile| {
            map[tile].flags.contains(TileFlags::PORT)
                && map[tile]
                    .owner_nation
                    .and_then(TileOwnerTag::nation)
                    .is_some()
                && has_reachable_sea_outside_beginning_turn_mask(tile, turn, map, diplomacy, navy)
        })
}

fn civilian_on_tile(tile: TileId, civilian_units: &CivilianUnits) -> bool {
    civilian_units
        .values()
        .any(|unit| unit.location().tile() == Some(tile))
}

fn direction_from_tiles(source: TileId, dest: TileId) -> HexDirection {
    let source = i32::from(source.get());
    let dest = i32::from(dest.get());
    let row_from = source / i32::from(STRATEGIC_MAP_WIDTH);
    let col_from = source % i32::from(STRATEGIC_MAP_WIDTH);
    let diag_from = row_from % 2 + col_from * 2;
    let row_to = dest / i32::from(STRATEGIC_MAP_WIDTH);
    let col_to = dest % i32::from(STRATEGIC_MAP_WIDTH);
    let diag_to = row_to % 2 + col_to * 2;
    if diag_from < diag_to && diag_to < diag_from + 0xd7 {
        if row_to <= row_from {
            return if row_from <= row_to {
                HexDirection::East
            } else {
                HexDirection::NorthEast
            };
        }
        return HexDirection::SouthEast;
    }
    if (diag_from <= diag_to || diag_to + 0xd7 <= diag_from) && diag_to < diag_from + 0xd7 {
        return if row_to <= row_from {
            HexDirection::NorthWest
        } else {
            HexDirection::SouthWest
        };
    }
    if row_to <= row_from {
        if row_to < row_from {
            HexDirection::NorthWest
        } else {
            HexDirection::West
        }
    } else {
        HexDirection::SouthWest
    }
}

fn hex_area_tile(anchor: TileId, direction: HexDirection) -> Option<TileId> {
    let index = i32::from(anchor.get());
    let row = index / i32::from(STRATEGIC_MAP_WIDTH);
    let col = index % i32::from(STRATEGIC_MAP_WIDTH);
    let mut hex_x = row % 2 + col * 2 + i32::from(HEX_COL_DELTA[direction]);
    let mut hex_y = i32::from(HEX_ROW_DELTA[direction]) + row;
    if hex_x > 0xd7 {
        hex_x -= 0xd9;
    } else if hex_x < 0 {
        hex_x += 0xd8;
    }
    hex_y = hex_y.clamp(0, 0x3b);
    let final_index = hex_x / 2 + hex_y * i32::from(STRATEGIC_MAP_WIDTH);
    TileId::try_new(u16::try_from(final_index).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategic_map::resolve_strategic_click;
    use crate::test_support::game_state;
    use MilitaryOrderCode::{Done, Idle, Latr, Redeploy, Sleep};
    use bevy_ecs::prelude::Res;

    fn place_unit(
        state: &mut GameSnapshot,
        kind: MilitaryUnitKind,
        province: ProvinceId,
        order: MilitaryOrderCode,
    ) -> MilitaryUnitId {
        let id = MilitaryUnitId::new(state.military_units.len() as i32 + 1);
        let nation = state.turn.active_nation;
        state.military_units.insert(
            id,
            MilitaryUnitRecord {
                nation,
                unit_type: kind,
                stationed_province: Some(province),
                order: MilitaryOrder::at(order, None),
                owner_nation: nation,
                roster_id: 0,
                registered: true,
                name: String::new(),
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
    }

    fn set_province(
        state: &mut GameSnapshot,
        province: ProvinceId,
        owner: NationId,
        adjacency: &[ProvinceId],
        city_tile: Option<TileId>,
    ) {
        state.provinces[province] = crate::ProvinceRecord {
            owner: Some(owner),
            former_owner: Some(owner),
            adjacency: adjacency.to_vec(),
            adjacency_anchor_tiles: vec![TileId::new(0); adjacency.len()],
            city_tile,
            last_turn_tick: 0,
            ..Default::default()
        };
    }

    #[test]
    fn toolbar_counts_idle_and_ordered_units() {
        let mut state = game_state();
        let province = ProvinceId::new(3);
        own(&mut state, province);
        place_unit(&mut state, MilitaryUnitKind::Regulars, province, Idle);
        place_unit(&mut state, MilitaryUnitKind::Regulars, province, Sleep);
        place_unit(&mut state, MilitaryUnitKind::Minutemen, province, Idle);
        place_unit(&mut state, MilitaryUnitKind::Hussars, province, Redeploy);
        let counts = state.read(
            |technology: Res<TechnologyState>, military_units: MilitaryUnits| {
                army_toolbar_counts(province, &technology, &military_units)
            },
        );
        assert_eq!(counts.totals[ArmyUnitCategory::LineInfantry], 2);
        assert_eq!(counts.available[ArmyUnitCategory::LineInfantry], 1);
        assert_eq!(counts.totals[ArmyUnitCategory::Garrison], 1);
        assert_eq!(counts.available[ArmyUnitCategory::Garrison], 1);
        assert_eq!(counts.totals[ArmyUnitCategory::LightCavalry], 0);
    }

    #[test]
    fn idle_order_modes_skip_already_ordered_units() {
        let mut state = game_state();
        let province = ProvinceId::new(3);
        own(&mut state, province);
        place_unit(&mut state, MilitaryUnitKind::Regulars, province, Idle);
        place_unit(&mut state, MilitaryUnitKind::Regulars, province, Sleep);
        state.access(|mut military_units: MilitaryUnitsMut| {
            set_idle_unit_orders_on_province(province, ArmyIdleOrderMode::Latr, &mut military_units)
        });
        assert_eq!(state.military_units[0].order.code, Latr);
        assert_eq!(state.military_units[1].order.code, Sleep);
    }

    #[test]
    fn category_arrows_change_only_the_first_eligible_unit_in_chain_order() {
        let mut state = game_state();
        let province = ProvinceId::new(3);
        own(&mut state, province);
        let first = place_unit(&mut state, MilitaryUnitKind::Regulars, province, Idle);
        let second = place_unit(&mut state, MilitaryUnitKind::Regulars, province, Idle);
        let redeploying = place_unit(&mut state, MilitaryUnitKind::Regulars, province, Redeploy);
        let other = place_unit(&mut state, MilitaryUnitKind::Minutemen, province, Idle);
        let category = ArmyUnitCategory::LineInfantry;
        use ArmyAvailabilityChange::{Decrease, Increase};

        // Retail SelectUnitType and DeSelectUnitType, including both limits.
        let check =
            |state: &mut GameSnapshot, change, remaining: i16, orders: [MilitaryOrderCode; 2]| {
                assert_eq!(
                    state.access(
                        |mut military_units: MilitaryUnitsMut| adjust_army_availability(
                            province,
                            category,
                            change,
                            &mut military_units
                        )
                    ),
                    remaining
                );
                assert_eq!(
                    [first, second].map(|id| state.military_units[&id].order.code),
                    orders
                );
                assert_eq!(state.military_units[&redeploying].order.code, Redeploy);
                assert_eq!(state.military_units[&other].order.code, Idle);
                assert_eq!(
                    state
                        .read(
                            |technology: Res<TechnologyState>, military_units: MilitaryUnits| {
                                army_toolbar_counts(province, &technology, &military_units)
                            }
                        )
                        .available[category],
                    i32::from(remaining)
                );
                assert_eq!(
                    [first, second].map(|id| state.military_units[&id].order.target),
                    [None; 2]
                );
            };
        check(&mut state, Decrease, 1, [Idle, Done]);
        check(&mut state, Decrease, 0, [Done, Done]);
        check(&mut state, Decrease, 0, [Done, Done]);
        check(&mut state, Increase, 1, [Done, Idle]);
        check(&mut state, Increase, 2, [Idle, Idle]);
        check(&mut state, Increase, 2, [Idle, Idle]);

        state.military_units[&first].order.set(Sleep, None);
        state.military_units[&second].order.set(Latr, None);
        check(&mut state, Increase, 1, [Sleep, Idle]);
        check(&mut state, Increase, 2, [Idle, Idle]);
        check(&mut state, Increase, 2, [Idle, Idle]);
    }

    #[test]
    fn selecting_a_province_resets_latr_and_done_non_militia() {
        let mut state = game_state();
        let province = ProvinceId::new(3);
        own(&mut state, province);
        place_unit(&mut state, MilitaryUnitKind::Regulars, province, Latr);
        place_unit(&mut state, MilitaryUnitKind::Regulars, province, Done);
        place_unit(&mut state, MilitaryUnitKind::Minutemen, province, Done);
        place_unit(&mut state, MilitaryUnitKind::Regulars, province, Sleep);
        state.access(|mut military_units: MilitaryUnitsMut| {
            apply_army_province_selection(Some(province), &mut military_units)
        });
        assert_eq!(state.military_units[0].order.code, Idle);
        assert_eq!(state.military_units[1].order.code, Idle);
        assert_eq!(state.military_units[2].order.code, Done);
        assert_eq!(state.military_units[3].order.code, Sleep);
        state.access(|mut military_units: MilitaryUnitsMut| {
            apply_army_province_selection(None, &mut military_units)
        });
        assert_eq!(state.military_units[0].order.code, Idle);
    }

    #[test]
    fn find_next_selectable_walks_forward_without_wrapping() {
        let mut state = game_state();
        own(&mut state, ProvinceId::new(1));
        own(&mut state, ProvinceId::new(4));
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            ProvinceId::new(4),
            Idle,
        );
        place_unit(
            &mut state,
            MilitaryUnitKind::Minutemen,
            ProvinceId::new(1),
            Idle,
        );
        // The lower eligible province was inserted last.
        own(&mut state, ProvinceId::new(2));
        place_unit(
            &mut state,
            MilitaryUnitKind::Regulars,
            ProvinceId::new(2),
            Idle,
        );
        assert_eq!(
            {
                let arg0 = state.turn.active_nation;
                state.read(
                    |provinces: Provinces, nations: Res<Nations>, military_units: MilitaryUnits| {
                        find_next_selectable_army_province(
                            arg0,
                            None,
                            &provinces,
                            &nations,
                            &military_units,
                        )
                    },
                )
            },
            Some(ProvinceId::new(2))
        );
        assert_eq!(
            {
                let arg0 = state.turn.active_nation;
                state.read(
                    |provinces: Provinces, nations: Res<Nations>, military_units: MilitaryUnits| {
                        find_next_selectable_army_province(
                            arg0,
                            Some(ProvinceId::new(4)),
                            &provinces,
                            &nations,
                            &military_units,
                        )
                    },
                )
            },
            Some(ProvinceId::new(4))
        );
        state.access(|mut military_units: MilitaryUnitsMut| {
            set_idle_unit_orders_on_province(
                ProvinceId::new(4),
                ArmyIdleOrderMode::Sleep,
                &mut military_units,
            )
        });
        assert_eq!(
            {
                let arg0 = state.turn.active_nation;
                state.read(
                    |provinces: Provinces, nations: Res<Nations>, military_units: MilitaryUnits| {
                        find_next_selectable_army_province(
                            arg0,
                            Some(ProvinceId::new(4)),
                            &provinces,
                            &nations,
                            &military_units,
                        )
                    },
                )
            },
            None
        );
    }

    #[test]
    fn unselected_cursor_selects_own_city_and_blocks_without_marker() {
        let mut state = game_state();
        let nation = state.turn.active_nation;
        let tile = TileId::new(10);
        state.map[tile].flags.insert(TileFlags::CITY_MARKER);
        state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
        state.map[tile].province = Some(ProvinceId::new(3));
        own(&mut state, ProvinceId::new(3));
        assert_eq!(
            state.read(
                |map: Res<MapMgr>,
                 provinces: Provinces,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits,
                 civilian_units: Res<CivilianUnits>| army_map_cursor_state(
                    nation,
                    None,
                    tile,
                    0,
                    false,
                    &map,
                    &provinces,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &civilian_units
                )
            ),
            ArmyMapCursorState::SelectProvince
        );
        assert_eq!(
            state.read(
                |map: Res<MapMgr>,
                 provinces: Provinces,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits,
                 civilian_units: Res<CivilianUnits>| army_map_cursor_state(
                    nation,
                    None,
                    tile,
                    0,
                    true,
                    &map,
                    &provinces,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &civilian_units
                )
            ),
            ArmyMapCursorState::None
        );
        state.map[tile].flags.remove(TileFlags::CITY_MARKER);
        assert_eq!(
            state.read(
                |map: Res<MapMgr>,
                 provinces: Provinces,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits,
                 civilian_units: Res<CivilianUnits>| army_map_cursor_state(
                    nation,
                    None,
                    tile,
                    0,
                    false,
                    &map,
                    &provinces,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &civilian_units
                )
            ),
            ArmyMapCursorState::None
        );
    }

    #[test]
    fn foreign_city_opens_the_advertised_report_with_or_without_a_selected_army() {
        let mut state = game_state();
        let nation = state.turn.active_nation;
        let foreign = NationId::new(1);
        let source = ProvinceId::new(3);
        let target = ProvinceId::new(4);
        let tile = TileId::new(10);
        own(&mut state, source);
        set_province(&mut state, target, foreign, &[], Some(tile));
        state.map[tile].flags.insert(TileFlags::CITY_MARKER);
        state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(foreign));
        state.map[tile].province = Some(target);

        for pending in [None, Some(source)] {
            assert_eq!(
                state.read(
                    |map: Res<MapMgr>,
                     provinces: Provinces,
                     diplomacy: Res<DiplomacyState>,
                     nations: Res<Nations>,
                     military_units: MilitaryUnits,
                     civilian_units: Res<CivilianUnits>| army_map_cursor_state(
                        nation,
                        pending,
                        tile,
                        0,
                        pending.is_some(),
                        &map,
                        &provinces,
                        &diplomacy,
                        &nations,
                        &military_units,
                        &civilian_units
                    )
                ),
                ArmyMapCursorState::SpyReport
            );
            assert_eq!(
                state.run(|world| resolve_strategic_click(
                    pending.map_or(StrategicSelection::None, StrategicSelection::Army),
                    tile,
                    world
                )),
                StrategicMapClick::SpyReport(target)
            );
        }
    }

    #[test]
    fn friendly_adjacent_click_redeploys_idle_non_militia() {
        let mut state = game_state();
        let nation = state.turn.active_nation;
        let from = ProvinceId::new(3);
        let to = ProvinceId::new(4);
        set_province(&mut state, from, nation, &[to], Some(TileId::new(30)));
        set_province(&mut state, to, nation, &[], Some(TileId::new(31)));
        place_unit(&mut state, MilitaryUnitKind::Regulars, from, Idle);
        place_unit(&mut state, MilitaryUnitKind::Minutemen, from, Idle);
        let tile = TileId::new(40);
        state.map[tile].province = Some(to);
        let outcome =
            state.run(|world| resolve_strategic_click(StrategicSelection::Army(from), tile, world));
        assert_eq!(outcome, StrategicMapClick::OrdersIssued);
        assert_eq!(state.military_units[0].order.code, Redeploy);
        assert_eq!(state.military_units[0].order.target, Some(to));
        assert_eq!(state.military_units[1].order.code, Idle);
    }
}
