//! Strategic army map orders (`TArmyMgr` interaction methods, not combat execution).

use crate::civilian_phase::has_reachable_sea_outside_beginning_turn_mask;
use crate::combat_moves::normalized_province_owner;
use crate::military::province_has_port;
use crate::military_phase::nation_is_eligible_for_optional_phase as event_eligible;
use crate::technology::upgrade_type;
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;
use std::collections::HashSet;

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

/// `TArmyToolbar::SetProvince` category totals and available units.
pub fn army_toolbar_counts(
    province: Entity,
    technology: &TechnologyState,
    units: &StandingOrders,
) -> ArmyToolbarCounts {
    let mut counts = ArmyToolbarCounts::default();
    for (_, owner, &kind, _, order) in garrison(province, units) {
        let category = kind.tactical_category();
        match order.code {
            MilitaryOrderCode::Idle => {
                counts.available[category] += 1;
                counts.totals[category] += 1;
            }
            MilitaryOrderCode::Sleep | MilitaryOrderCode::Latr | MilitaryOrderCode::Done => {
                counts.totals[category] += 1;
            }
            MilitaryOrderCode::Redeploy | MilitaryOrderCode::Dismiss => {}
        }
        // `TMilitaryUnit::CanUpgrade` (`UpgradeType() != -1`) leaves out the cost.
        if MajorNationId::from_nation(owner.0)
            .is_some_and(|nation| upgrade_type(nation, kind, technology).is_some())
        {
            counts.can_upgrade = true;
        }
    }
    counts
}

fn garrison<'a>(
    province: Entity,
    units: &'a StandingOrders,
) -> impl Iterator<
    Item = (
        &'a Seniority,
        &'a Owner,
        &'a MilitaryUnitKind,
        &'a StationedIn,
        &'a MilitaryOrder,
    ),
> {
    units
        .iter()
        .filter(move |(_, _, _, station, _)| station.0 == province)
}

fn garrison_mut<'a>(
    province: Entity,
    units: &'a mut ArmyOrders,
) -> impl Iterator<Item = (MilitaryUnitKind, Mut<'a, MilitaryOrder>)> {
    units
        .iter_mut()
        .filter(move |(_, _, _, station, _)| station.0 == province)
        .map(|(_, _, &kind, _, order)| (kind, order))
}

/// `TArmyMgr::SetOrdersForIdleUnitsOnPendingTile`.
pub fn set_idle_unit_orders_on_province(
    province: Entity,
    mode: ArmyIdleOrderMode,
    units: &mut ArmyOrders,
) {
    for (_, mut order) in garrison_mut(province, units) {
        if order.code == MilitaryOrderCode::Idle {
            *order = MilitaryOrder::new(mode.order());
        }
    }
}

/// Unit mutations from `TArmyMgr::SetActiveProvinceSelection`.
pub fn apply_army_province_selection(province: Entity, units: &mut ArmyOrders) {
    for (kind, mut order) in garrison_mut(province, units) {
        if matches!(
            order.code,
            MilitaryOrderCode::Latr | MilitaryOrderCode::Done
        ) && kind.tactical_category() != ArmyUnitCategory::Garrison
        {
            *order = MilitaryOrder::default();
        }
    }
}

/// `TArmyMgr::ResetCycle`.
pub(crate) fn reset_army_cycle(nation: NationId, units: &mut ArmyOrders) {
    for (_, owner, _, _, mut order) in units {
        if owner.0 == nation && order.code == MilitaryOrderCode::Latr {
            *order = MilitaryOrder::default();
        }
    }
}

/// `TArmyMgr::FindNextSelectableProvinceForNation`. Walks forward from `from` (or 0).
pub fn find_next_selectable_army_province(
    nation: NationId,
    from: Option<ProvinceId>,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    units: &StandingOrders,
) -> Option<ProvinceId> {
    let waiting: HashSet<_> = units
        .iter()
        .filter(|(_, _, kind, _, order)| order.awaits(**kind))
        .map(|(_, _, _, station, _)| station.0)
        .collect();
    ProvinceId::all()
        .filter(|&province| from.is_none_or(|start| province >= start))
        .find(|&province| {
            waiting.contains(&provinces[province])
                && province_permits_army_selection(
                    province, nation, provinces, owners, nations, statuses,
                )
        })
}

/// `TArmyMgr::ClearNationArmyActionModesAndCycleSelection` unit walk.
pub(crate) fn clear_nation_army_action_modes(
    nation: NationId,
    provinces: &ProvinceEntities,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    units: &mut ArmyOrders,
) {
    if !nations.contains(nation) {
        return;
    }
    let owned: HashSet<_> = nations
        .read(nation, holdings)
        .0
        .iter()
        .map(|&province| provinces[province])
        .collect();
    for (_, _, kind, station, mut order) in units {
        if owned.contains(&station.0)
            && !kind.is_militia_category()
            && order.code != MilitaryOrderCode::Redeploy
        {
            order.set_if_neq(MilitaryOrder::default());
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
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    explored: &Query<&ExploredBy>,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    units: &StandingOrders,
    civilians: &StandingCivilians,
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
            statuses,
            civilians,
        ),
        Some(source) => selected_army_cursor(
            source, tile, map, provinces, owners, explored, diplomacy, nations, statuses, units,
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
    provinces: &ProvinceEntities,
    province_ids: &Query<&ProvinceId>,
    owners: &ProvinceOwners,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    military_budgets: &mut Query<&mut MilitaryBudget>,
    units: &mut ArmyOrders,
    landings: &Landings,
    patrols: &SeaPatrols,
) -> StrategicMapClick {
    let nation = turn.active_nation;
    if cursor == ArmyMapCursorState::MarchOverlay {
        march_selected_armies(
            nation,
            tile,
            map,
            provinces,
            province_ids,
            owners,
            diplomacy,
            nations,
            military_budgets,
            units,
        );
        return StrategicMapClick::Marched;
    }
    let Some(target) = map[tile].province else {
        return StrategicMapClick::Ignored;
    };
    let issue = match (cursor, pending) {
        (ArmyMapCursorState::SelectProvince, _) => {
            apply_army_province_selection(provinces[target], units);
            return StrategicMapClick::SelectProvince(target);
        }
        (ArmyMapCursorState::SpyReport, _) => {
            return StrategicMapClick::SpyReport(target);
        }
        (ArmyMapCursorState::SameProvinceCity, _) => {
            return StrategicMapClick::Garrison(target);
        }
        (ArmyMapCursorState::FriendlyAdjacent, Some(source)) => {
            issue_army_redeploy(source, target, map, provinces, units)
        }
        (ArmyMapCursorState::FriendlyNonAdjacent, Some(source)) => {
            commit_non_adjacent_friendly_move(
                nation,
                source,
                target,
                map,
                provinces,
                nations,
                military_budgets,
                units,
            )
        }
        (ArmyMapCursorState::Hostile, Some(source)) => issue_army_hostile_order(
            nation,
            source,
            target,
            turn,
            map,
            provinces,
            province_ids,
            diplomacy,
            units,
            landings,
            patrols,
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
    provinces: &ProvinceEntities,
    units: &mut ArmyOrders,
) -> ArmyOrderIssue {
    redeploy_movable_units(from, to, false, map, provinces, units)
}

fn unselected_army_cursor(
    nation: NationId,
    tile: TileId,
    input_flags: i32,
    has_active_selection: bool,
    map: &MapMgr,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    civilians: &StandingCivilians,
) -> ArmyMapCursorState {
    let rec = &map[tile];
    if input_flags != 2 && (has_active_selection || front_civilian(tile, civilians).is_some()) {
        return ArmyMapCursorState::None;
    }
    if !rec.flags.contains(TileFlags::CITY_MARKER) {
        return ArmyMapCursorState::None;
    }
    if !event_eligible(nation, nations.get(nation, statuses)) {
        return ArmyMapCursorState::SpyReport;
    }
    let Some(owner) = rec.owner_nation.and_then(TileOwnerTag::nation) else {
        return ArmyMapCursorState::SpyReport;
    };
    if owner != nation
        && !nations
            .get(owner, statuses)
            .copied()
            .unwrap_or_default()
            .is_colony_of(nation)
    {
        return ArmyMapCursorState::SpyReport;
    }
    ArmyMapCursorState::SelectProvince
}

fn selected_army_cursor(
    source: ProvinceId,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    explored: &Query<&ExploredBy>,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    units: &StandingOrders,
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

    let owners = normalized_province_owner(source, provinces, owners, nations, statuses).zip(
        normalized_province_owner(target, provinces, owners, nations, statuses),
    );
    let friendly = owners.is_some_and(|(from, to)| {
        from == to
            || nations
                .get(to, statuses)
                .copied()
                .unwrap_or_default()
                .is_colony_of(from)
    });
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
    if !has_idle_movable_unit(provinces[source], units) {
        return ArmyMapCursorState::EmptyOrBlocked;
    }
    let adjacent = map.provinces_are_adjacent(source, target);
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
                .is_some_and(|major| provinces.read(target, explored).0[major]))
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
    provinces: &ProvinceEntities,
    units: &mut ArmyOrders,
) -> ArmyOrderIssue {
    let mut found = false;
    for (kind, mut order) in garrison_mut(provinces[from], units) {
        if order.awaits(kind) {
            *order = MilitaryOrder::march(provinces[to]);
            found = true;
        }
    }
    if !found {
        return ArmyOrderIssue::NoMovableUnits;
    }
    mark_adjacent_hex_order_direction(from, to, hostile_overlay, map);
    ArmyOrderIssue::Issued
}

fn commit_non_adjacent_friendly_move(
    nation: NationId,
    from: ProvinceId,
    to: ProvinceId,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    nations: &NationEntities,
    military_budgets: &mut Query<&mut MilitaryBudget>,
    units: &mut ArmyOrders,
) -> ArmyOrderIssue {
    let cost = idle_movable_arms_cost(provinces[from], &units.as_readonly());
    if cost == 0 {
        return ArmyOrderIssue::NoMovableUnits;
    }
    let Some(major) = MajorNationId::from_nation(nation) else {
        return ArmyOrderIssue::NoMovableUnits;
    };
    let budget = nations.read(major, military_budgets).army_movement_budget;
    if cost > budget {
        return ArmyOrderIssue::InsufficientMovementBudget { budget, cost };
    }
    let issued = issue_army_redeploy(from, to, map, provinces, units);
    if issued == ArmyOrderIssue::Issued {
        nations.write(major, military_budgets).army_movement_budget -= cost;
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
    provinces: &ProvinceEntities,
    province_ids: &Query<&ProvinceId>,
    diplomacy: &DiplomacyState,
    units: &mut ArmyOrders,
    landings: &Landings,
    patrols: &SeaPatrols,
) -> ArmyOrderIssue {
    let cost = idle_movable_arms_cost(provinces[from], &units.as_readonly());
    if cost == 0 {
        return ArmyOrderIssue::NoMovableUnits;
    }
    if !map.provinces_are_adjacent(from, to) {
        if !province_has_port(from, map) {
            return ArmyOrderIssue::NoPort;
        }
        if !province_has_linked_sea_access(from, turn, map, diplomacy, patrols) {
            return ArmyOrderIssue::NoSeaAccess;
        }
        let reinforcement = non_adjacent_redeploy_arms_to(
            nation,
            to,
            map,
            provinces,
            province_ids,
            &units.as_readonly(),
        );
        let capacity = landings.capacity(nation, to);
        if cost + reinforcement > capacity {
            return ArmyOrderIssue::InsufficientSealift {
                capacity,
                cost,
                reinforcement,
            };
        }
    }
    redeploy_movable_units(from, to, true, map, provinces, units)
}

/// Confirm-dialog decline path of `TArmyMgr::MarchSelectedArmies`.
fn march_selected_armies(
    nation: NationId,
    tile: TileId,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    province_ids: &Query<&ProvinceId>,
    owners: &ProvinceOwners,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    military_budgets: &mut Query<&mut MilitaryBudget>,
    units: &mut ArmyOrders,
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
    let same_owner = provinces.read(dest, owners).0 == Some(nation);
    let mut refund = 0_i32;
    for (_, owner, kind, station, mut order) in &mut *units {
        if owner.0 != nation || order.target != Some(provinces[dest]) {
            continue;
        }
        if same_owner && !map.provinces_are_adjacent(province_id(station.0, province_ids), dest) {
            refund += kind.arms_carried();
        }
        *order = MilitaryOrder::default();
    }
    if refund != 0
        && let Some(major) = MajorNationId::from_nation(nation)
    {
        nations.write(major, military_budgets).army_movement_budget += refund;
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
        province_ids,
        owners,
        diplomacy,
        &units.as_readonly(),
    );
}

fn mark_directional_overlays_for_nation_orders(
    nation: NationId,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    province_ids: &Query<&ProvinceId>,
    owners: &ProvinceOwners,
    diplomacy: &DiplomacyState,
    units: &StandingOrders,
) {
    for tile in TileId::all() {
        map[tile].per_tile_visited = 0;
    }
    for (_, owner, _, station, order) in units.iter().sort::<&Seniority>() {
        if owner.0 == nation
            && let Some(dest) = order.target.map(|dest| province_id(dest, province_ids))
            && let Some(dest_owner) = provinces.read(dest, owners).0
        {
            let from = province_id(station.0, province_ids);
            let hostile = at_war(nation, dest_owner, diplomacy);
            mark_adjacent_hex_order_direction(from, dest, hostile, map);
        }
    }
}

/// `TMapMgr::MarkAdjacentHexOrderDirectionAndSelectTile`.
fn mark_adjacent_hex_order_direction(
    from: ProvinceId,
    to: ProvinceId,
    hostile: bool,
    map: &mut MapMgr,
) {
    let Some(anchor) = map.provinces[to].city_tile else {
        return;
    };
    let Some(from_tile) = map.provinces[from].city_tile else {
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

fn idle_movable_arms_cost(province: Entity, units: &StandingOrders) -> i32 {
    garrison(province, units)
        .filter(|(_, _, kind, _, order)| order.awaits(**kind))
        .map(|(_, _, kind, ..)| kind.arms_carried())
        .sum()
}

fn non_adjacent_redeploy_arms_to(
    nation: NationId,
    dest: ProvinceId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    province_ids: &Query<&ProvinceId>,
    units: &StandingOrders,
) -> i32 {
    units
        .iter()
        .filter(|(_, owner, _, station, order)| {
            owner.0 == nation
                && **order == MilitaryOrder::march(provinces[dest])
                && !map.provinces_are_adjacent(province_id(station.0, province_ids), dest)
        })
        .map(|(_, _, kind, ..)| kind.arms_carried())
        .sum()
}

fn has_idle_movable_unit(province: Entity, units: &StandingOrders) -> bool {
    garrison(province, units).any(|(_, _, &kind, _, order)| order.awaits(kind))
}

fn province_id(province: Entity, ids: &Query<&ProvinceId>) -> ProvinceId {
    *ids.get(province).expect("units stand in provinces")
}

fn province_permits_army_selection(
    province: ProvinceId,
    nation: NationId,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    let Some(owner) = provinces.read(province, owners).0 else {
        return false;
    };
    owner == nation
        || nations
            .get(owner, statuses)
            .copied()
            .unwrap_or_default()
            .is_colony_of(nation)
}

fn province_has_linked_sea_access(
    province: ProvinceId,
    turn: &TurnState,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    patrols: &SeaPatrols,
) -> bool {
    map.provinces[province].linked_tiles.iter().any(|&tile| {
        map[tile].flags.contains(TileFlags::PORT)
            && map[tile]
                .owner_nation
                .and_then(TileOwnerTag::nation)
                .is_some()
            && has_reachable_sea_outside_beginning_turn_mask(tile, turn, map, diplomacy, patrols)
    })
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
    use crate::test_support::{entity, game_state, unit_records};
    use MilitaryOrderCode::{Done, Idle, Latr, Redeploy, Sleep};
    use imperialism_model::MilitaryOrderRecord;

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
                order: MilitaryOrderRecord::at(order, None),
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
        state.map.provinces[province] = imperialism_model::ProvinceLand {
            former_owner: Some(owner),
            adjacency: adjacency.to_vec(),
            adjacency_anchor_tiles: vec![TileId::new(0); adjacency.len()],
            city_tile,
            ..imperialism_model::ProvinceLand::default()
        };
        state.provinces[province].owner = Some(owner);
    }

    fn toolbar_counts(world: &mut World, province: ProvinceId) -> ArmyToolbarCounts {
        world.access(
            |provinces: Res<ProvinceEntities>,
             technology: Res<TechnologyState>,
             units: StandingOrders| {
                army_toolbar_counts(provinces[province], &technology, &units)
            },
        )
    }

    fn set_idle_orders(world: &mut World, province: ProvinceId, mode: ArmyIdleOrderMode) {
        world.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
            set_idle_unit_orders_on_province(provinces[province], mode, &mut units);
        });
    }

    fn select(world: &mut World, province: ProvinceId) {
        world.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
            apply_army_province_selection(provinces[province], &mut units);
        });
    }

    fn next_selectable(world: &mut World, from: Option<ProvinceId>) -> Option<ProvinceId> {
        let nation = world.resource::<TurnState>().active_nation;
        world.access(
            |provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             units: StandingOrders| {
                find_next_selectable_army_province(
                    nation, from, &provinces, &owners, &nations, &statuses, &units,
                )
            },
        )
    }

    fn cursor(
        world: &mut World,
        pending: Option<ProvinceId>,
        tile: TileId,
        army_selected: bool,
    ) -> ArmyMapCursorState {
        let nation = world.resource::<TurnState>().active_nation;
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             explored: Query<&ExploredBy>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             units: StandingOrders,
             civilians: StandingCivilians| {
                army_map_cursor_state(
                    nation,
                    pending,
                    tile,
                    0,
                    army_selected,
                    &map,
                    &provinces,
                    &owners,
                    &explored,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &units,
                    &civilians,
                )
            },
        )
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
        let state = &mut state.start();
        let counts = toolbar_counts(state, province);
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
        let state = &mut state.start();
        set_idle_orders(state, province, ArmyIdleOrderMode::Latr);
        assert_eq!(unit_records(state)[0].order.code, Latr);
        assert_eq!(unit_records(state)[1].order.code, Sleep);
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
        let world = &mut state.start();
        let check = |world: &mut World, change, remaining: i16, orders: [MilitaryOrderCode; 2]| {
            {
                let province = world.resource::<ProvinceEntities>()[province];
                world.trigger(AdjustAvailability {
                    province,
                    category,
                    change,
                });
            };
            assert_eq!(
                [first, second].map(|id| unit_records(world)[&id].order.code),
                orders
            );
            assert_eq!(unit_records(world)[&redeploying].order.code, Redeploy);
            assert_eq!(unit_records(world)[&other].order.code, Idle);
            assert_eq!(
                toolbar_counts(world, province).available[category],
                i32::from(remaining)
            );
            assert_eq!(
                [first, second].map(|id| unit_records(world)[&id].order.target),
                [None; 2]
            );
        };
        check(world, Decrease, 1, [Idle, Done]);
        check(world, Decrease, 0, [Done, Done]);
        check(world, Decrease, 0, [Done, Done]);
        check(world, Increase, 1, [Done, Idle]);
        check(world, Increase, 2, [Idle, Idle]);
        check(world, Increase, 2, [Idle, Idle]);

        for (id, code) in [(first, Sleep), (second, Latr)] {
            let unit = entity(id, world);
            world.get_mut::<MilitaryOrder>(unit).unwrap().code = code;
        }
        check(world, Increase, 1, [Sleep, Idle]);
        check(world, Increase, 2, [Idle, Idle]);
        check(world, Increase, 2, [Idle, Idle]);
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
        let state = &mut state.start();
        select(state, province);
        assert_eq!(unit_records(state)[0].order.code, Idle);
        assert_eq!(unit_records(state)[1].order.code, Idle);
        assert_eq!(unit_records(state)[2].order.code, Done);
        assert_eq!(unit_records(state)[3].order.code, Sleep);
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
        let state = &mut state.start();
        assert_eq!(next_selectable(state, None), Some(ProvinceId::new(2)));
        assert_eq!(
            next_selectable(state, Some(ProvinceId::new(4))),
            Some(ProvinceId::new(4))
        );
        set_idle_orders(state, ProvinceId::new(4), ArmyIdleOrderMode::Sleep);
        assert_eq!(next_selectable(state, Some(ProvinceId::new(4))), None);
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
        let state = &mut state.start();
        assert_eq!(
            cursor(state, None, tile, false),
            ArmyMapCursorState::SelectProvince
        );
        assert_eq!(cursor(state, None, tile, true), ArmyMapCursorState::None);
        state.resource_mut::<MapMgr>()[tile]
            .flags
            .remove(TileFlags::CITY_MARKER);
        assert_eq!(cursor(state, None, tile, false), ArmyMapCursorState::None);
    }

    #[test]
    fn foreign_city_opens_the_advertised_report_with_or_without_a_selected_army() {
        let mut state = game_state();
        let foreign = NationId::new(1);
        let source = ProvinceId::new(3);
        let target = ProvinceId::new(4);
        let tile = TileId::new(10);
        own(&mut state, source);
        set_province(&mut state, target, foreign, &[], Some(tile));
        state.map[tile].flags.insert(TileFlags::CITY_MARKER);
        state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(foreign));
        state.map[tile].province = Some(target);

        let world = &mut state.start();
        for pending in [None, Some(source)] {
            assert_eq!(
                cursor(world, pending, tile, pending.is_some()),
                ArmyMapCursorState::SpyReport
            );
            assert_eq!(
                resolve_strategic_click(
                    pending.map_or(StrategicSelection::None, StrategicSelection::Army),
                    tile,
                    world
                ),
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
        let world = &mut state.start();
        let outcome = resolve_strategic_click(StrategicSelection::Army(from), tile, world);
        assert_eq!(outcome, StrategicMapClick::OrdersIssued);
        assert_eq!(unit_records(world)[0].order.code, Redeploy);
        assert_eq!(unit_records(world)[0].order.target, Some(to));
        assert_eq!(unit_records(world)[1].order.code, Idle);
    }
}
