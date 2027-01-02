//! Strategic army map orders (`TArmyMgr` interaction methods, not combat execution).

use crate::civilian_phase::has_reachable_sea_outside_beginning_turn_mask;
use crate::military::province_has_port;
use crate::military_phase::nation_is_eligible_for_optional_phase as event_eligible;
use crate::strategic_map::MapClickResolved;
use crate::technology::upgrade_type;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::system::SystemParam;
use imperialism_model::*;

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

/// The army page only projects the selected garrison. Redeploying and
/// dismissed units still count when checking which upgrades can be offered.
#[derive(SystemParam)]
pub struct ArmyToolbar<'w, 's> {
    technology: Res<'w, TechnologyState>,
    units: Query<
        'w,
        's,
        (
            &'static Owner,
            &'static MilitaryUnitKind,
            &'static StationedIn,
            &'static MilitaryOrder,
        ),
    >,
}

impl ArmyToolbar<'_, '_> {
    pub fn counts(&self, province: Entity) -> ArmyToolbarCounts {
        let mut counts = ArmyToolbarCounts::default();
        for (owner, &kind, station, order) in &self.units {
            if station.0 != province {
                continue;
            }
            let category = kind.tactical_category();
            if !matches!(
                order.code,
                MilitaryOrderCode::Redeploy | MilitaryOrderCode::Dismiss
            ) {
                counts.totals[category] += 1;
                counts.available[category] += i32::from(order.code == MilitaryOrderCode::Idle);
            }
            counts.can_upgrade |= MajorNationId::from_nation(owner.0)
                .is_some_and(|nation| upgrade_type(nation, kind, &self.technology).is_some());
        }
        counts
    }
}

/// Retail's army cycle visits the lowest eligible province at or after
/// the cursor. A garrison may stand in a colony of the active country.
#[derive(SystemParam)]
pub struct ArmyCycle<'w, 's> {
    provinces: Res<'w, ProvinceEntities>,
    territory: Query<'w, 's, (&'static ProvinceId, &'static ProvinceOwner)>,
    countries: Query<'w, 's, (&'static NationId, &'static CountryStatus, &'static Holdings)>,
    units: Query<
        'w,
        's,
        (
            &'static Seniority,
            &'static Owner,
            &'static MilitaryUnitKind,
            &'static StationedIn,
            &'static mut MilitaryOrder,
        ),
    >,
}

impl ArmyCycle<'_, '_> {
    /// SetSelectedProvince wakes deferred regulars but never sleeping units.
    pub fn activate(&mut self, province: ProvinceId) {
        let province = self.provinces[province];
        for (_, _, kind, station, mut order) in &mut self.units {
            if station.0 == province
                && matches!(
                    order.code,
                    MilitaryOrderCode::Latr | MilitaryOrderCode::Done
                )
                && kind.tactical_category() != ArmyUnitCategory::Garrison
            {
                *order = MilitaryOrder::default();
            }
        }
    }

    pub fn defer(&mut self, province: ProvinceId, mode: ArmyIdleOrderMode) {
        let province = self.provinces[province];
        for (_, _, _, station, mut order) in &mut self.units {
            if station.0 == province && order.code == MilitaryOrderCode::Idle {
                *order = MilitaryOrder::new(mode.order());
            }
        }
    }

    pub(crate) fn wake(&mut self, nation: NationId) {
        let Some((_, _, owned)) = self.countries.iter().find(|&(&id, ..)| id == nation) else {
            return;
        };
        let mut held = ProvinceTable::<bool>::default();
        for &id in &owned.0 {
            held[id] = true;
        }
        for (_, _, kind, station, mut order) in &mut self.units {
            let (&province, _) = self.territory.get(station.0).unwrap();
            if held[province]
                && !kind.is_militia_category()
                && order.code != MilitaryOrderCode::Redeploy
            {
                order.set_if_neq(MilitaryOrder::default());
            }
        }
    }

    pub fn next(&self, nation: NationId, from: Option<ProvinceId>) -> Option<ProvinceId> {
        let mut controlled = NationTable::<bool>::default();
        controlled[nation] = true;
        for (&id, status, _) in &self.countries {
            if status.is_colony_of(nation) {
                controlled[id] = true;
            }
        }
        self.units
            .iter()
            .filter_map(|(_, _, &kind, station, order)| {
                if !order.awaits(kind) {
                    return None;
                }
                let (&province, owner) = self.territory.get(station.0).unwrap();
                (from.is_none_or(|start| province >= start) && controlled[owner.0?])
                    .then_some(province)
            })
            .min()
    }

    pub(crate) fn resume(
        &mut self,
        nation: NationId,
        from: Option<ProvinceId>,
    ) -> Option<ProvinceId> {
        if from.is_none() {
            for (_, owner, _, _, mut order) in &mut self.units {
                if owner.0 == nation && order.code == MilitaryOrderCode::Latr {
                    *order = MilitaryOrder::default();
                }
            }
        }
        let province = self.next(nation, from)?;
        self.activate(province);
        Some(province)
    }
}

/// Hover and press classify the same live garrison and province owners.
#[derive(SystemParam)]
pub struct ArmyCursor<'w, 's> {
    map: Res<'w, MapMgr>,
    diplomacy: Res<'w, DiplomacyState>,
    provinces: Res<'w, ProvinceEntities>,
    territory: Query<'w, 's, (&'static ProvinceOwner, &'static ExploredBy)>,
    countries: Query<'w, 's, (&'static NationId, &'static CountryStatus)>,
    units: Query<
        'w,
        's,
        (
            &'static StationedIn,
            &'static MilitaryUnitKind,
            &'static MilitaryOrder,
        ),
    >,
}

impl ArmyCursor<'_, '_> {
    fn status(&self, nation: NationId) -> Option<&CountryStatus> {
        self.countries
            .iter()
            .find_map(|(&id, status)| (id == nation).then_some(status))
    }

    fn controller(&self, province: ProvinceId) -> Option<NationId> {
        let owner = self.territory.get(self.provinces[province]).unwrap().0.0?;
        Some(crate::army::controller(owner, self.status(owner)))
    }

    pub fn overlay(&self, nation: NationId, tile: TileId, occupied: bool) -> ArmyMapCursorState {
        use ArmyMapCursorState as Cursor;

        let rec = &self.map[tile];
        if rec.per_tile_visited > 0 {
            return Cursor::MarchOverlay;
        }
        if occupied || !rec.flags.contains(TileFlags::CITY_MARKER) {
            return Cursor::None;
        }
        let own = rec
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .is_some_and(|owner| {
                owner == nation
                    || self
                        .status(owner)
                        .is_some_and(|status| status.is_colony_of(nation))
            });
        if own && event_eligible(nation, self.status(nation)) {
            Cursor::SelectProvince
        } else {
            Cursor::SpyReport
        }
    }

    pub fn target(&self, source: ProvinceId, tile: TileId) -> ArmyMapCursorState {
        use ArmyMapCursorState as Cursor;

        let rec = &self.map[tile];
        let city = rec.flags.contains(TileFlags::CITY_MARKER);
        let Some(target) = rec.province else {
            return Cursor::EmptyOrBlocked;
        };
        if target == source {
            return if city {
                Cursor::SameProvinceCity
            } else {
                Cursor::None
            };
        }

        let Some((from, to)) = self.controller(source).zip(self.controller(target)) else {
            return if city {
                Cursor::SpyReport
            } else {
                Cursor::EmptyOrBlocked
            };
        };
        let friendly = from == to
            || self
                .status(to)
                .is_some_and(|status| status.is_colony_of(from));
        if city {
            return if friendly {
                Cursor::SelectProvince
            } else {
                Cursor::SpyReport
            };
        }
        if !self.units.iter().any(|(station, &kind, order)| {
            station.0 == self.provinces[source] && order.awaits(kind)
        }) {
            return Cursor::EmptyOrBlocked;
        }
        let adjacent = self.map.provinces_are_adjacent(source, target);
        if friendly {
            return if adjacent {
                Cursor::FriendlyAdjacent
            } else {
                Cursor::FriendlyNonAdjacent
            };
        }
        let (_, explored) = self.territory.get(self.provinces[target]).unwrap();
        if at_war(from, to, &self.diplomacy)
            && (adjacent || MajorNationId::from_nation(from).is_some_and(|major| explored.0[major]))
        {
            Cursor::Hostile
        } else {
            Cursor::EmptyOrBlocked
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MarchKind {
    Redeploy,
    Transport,
    Attack,
}

#[derive(Event)]
pub struct MoveArmy {
    pub from: ProvinceId,
    pub to: ProvinceId,
    pub kind: MarchKind,
    /// A map command also advances the selection on success.
    pub tile: Option<TileId>,
}

/// Price one garrison and any existing landings in a single pass. All
/// checks precede both the charge and the change to the troops' orders.
pub(crate) fn move_army(
    movement: On<MoveArmy>,
    turn: Res<TurnState>,
    mut map: ResMut<MapMgr>,
    diplomacy: Res<DiplomacyState>,
    provinces: Res<ProvinceEntities>,
    territory: Query<&ProvinceId>,
    mut units: Query<(&Owner, &MilitaryUnitKind, &StationedIn, &mut MilitaryOrder)>,
    mut budgets: Query<(&NationId, &mut MilitaryBudget)>,
    landings: Landings,
    patrols: SeaPatrols,
    mut commands: Commands,
) {
    use ArmyOrderIssue as Issue;
    use MarchKind::*;

    let MoveArmy {
        from,
        to,
        kind,
        tile,
    } = *movement;
    let nation = turn.active_nation;
    let target = provinces[to];
    let overseas = kind == Attack && !map.provinces_are_adjacent(from, to);
    let mut moving = Vec::new();
    let mut cost = 0;
    let mut reinforcement = 0;
    for (owner, &troops, station, order) in &mut units {
        if station.0 == provinces[from] && order.awaits(troops) {
            cost += troops.arms_carried();
            moving.push(order);
        } else if overseas && owner.0 == nation && *order == MilitaryOrder::march(target) {
            let &source = territory.get(station.0).unwrap();
            if !map.provinces_are_adjacent(source, to) {
                reinforcement += troops.arms_carried();
            }
        }
    }
    let mut report = |click| {
        if let Some(tile) = tile {
            commands.trigger(MapClickResolved {
                from: StrategicSelection::Army(from),
                tile,
                click,
            });
        }
    };
    let rejected = StrategicMapClick::ArmyOrderRejected;
    if moving.is_empty() || (cost == 0 && kind != Redeploy) {
        return report(rejected(Issue::NoMovableUnits));
    }
    if overseas {
        if !province_has_port(from, &map) {
            return report(rejected(Issue::NoPort));
        }
        let accessible = map.provinces[from].linked_tiles.iter().any(|&tile| {
            map[tile].flags.contains(TileFlags::PORT)
                && map[tile]
                    .owner_nation
                    .and_then(TileOwnerTag::nation)
                    .is_some()
                && has_reachable_sea_outside_beginning_turn_mask(
                    tile, &turn, &map, &diplomacy, &patrols,
                )
        });
        if !accessible {
            return report(rejected(Issue::NoSeaAccess));
        }
        let capacity = landings.capacity(nation, to);
        if cost + reinforcement > capacity {
            return report(rejected(Issue::InsufficientSealift {
                capacity,
                cost,
                reinforcement,
            }));
        }
    }
    if kind == Transport {
        let Some((_, mut transport)) = budgets.iter_mut().find(|&(&id, _)| id == nation) else {
            return report(rejected(Issue::NoMovableUnits));
        };
        let budget = transport.army_movement_budget;
        if cost > budget {
            return report(rejected(Issue::InsufficientMovementBudget { budget, cost }));
        }
        transport.army_movement_budget -= cost;
    }
    for mut order in moving {
        *order = MilitaryOrder::march(target);
    }
    mark_adjacent_hex_order_direction(from, to, kind == Attack, &mut map);
    report(StrategicMapClick::OrdersIssued);
}

#[derive(Event)]
pub(crate) struct ArmyMapOrder {
    pub from: StrategicSelection,
    pub tile: TileId,
    pub action: ArmyMapCursorState,
}

pub(crate) fn apply_army_order(
    order: On<ArmyMapOrder>,
    mut armies: ArmyCycle,
    map: Res<MapMgr>,
    mut commands: Commands,
) {
    use ArmyMapCursorState as Cursor;
    use StrategicMapClick as Click;
    let ArmyMapOrder { from, tile, action } = *order;
    let click = match (action, from.army(), map[tile].province) {
        (Cursor::MarchOverlay, pending, _) => {
            commands.trigger(CancelMarch { tile, pending });
            Click::Marched
        }
        (Cursor::SelectProvince, _, Some(province)) => {
            armies.activate(province);
            Click::SelectProvince(province)
        }
        (Cursor::SpyReport, _, Some(province)) => Click::SpyReport(province),
        (Cursor::SameProvinceCity, _, Some(province)) => Click::Garrison(province),
        (
            Cursor::FriendlyAdjacent | Cursor::FriendlyNonAdjacent | Cursor::Hostile,
            Some(source),
            Some(target),
        ) => {
            let kind = match action {
                Cursor::FriendlyAdjacent => MarchKind::Redeploy,
                Cursor::FriendlyNonAdjacent => MarchKind::Transport,
                _ => MarchKind::Attack,
            };
            commands.trigger(MoveArmy {
                from: source,
                to: target,
                kind,
                tile: Some(tile),
            });
            return;
        }
        _ => Click::Ignored,
    };
    commands.trigger(MapClickResolved { from, tile, click });
}

#[derive(Event)]
pub(crate) struct CancelMarch {
    tile: TileId,
    pending: Option<ProvinceId>,
}

/// MarchSelectedArmies cancels all marches into this destination, refunds
/// friendly long-distance moves, then redraws the surviving arrows in order.
pub(crate) fn cancel_march(
    click: On<CancelMarch>,
    turn: Res<TurnState>,
    mut map: ResMut<MapMgr>,
    diplomacy: Res<DiplomacyState>,
    mut budgets: Query<(&NationId, &mut MilitaryBudget)>,
    mut armies: ArmyCycle,
) {
    let tile = click.tile;
    let direction = (i32::from(map[tile].per_tile_visited) - 1).rem_euclid(6);
    let Some(dest) = HexDirection::from_retail(direction)
        .and_then(|direction| map.geometry().neighbor(tile, direction))
        .and_then(|neighbor| map[neighbor].province)
    else {
        return;
    };
    let nation = turn.active_nation;
    let target = armies.provinces[dest];
    let (_, owner) = armies.territory.get(target).unwrap();
    let mut refund = 0;
    for tile in map.tiles.iter_mut() {
        tile.per_tile_visited = 0;
    }
    for (_, unit_owner, kind, station, mut order) in armies.units.iter_mut().sort::<&Seniority>() {
        if unit_owner.0 != nation {
            continue;
        }
        let Some(to) = order.target else {
            continue;
        };
        let (&source, _) = armies.territory.get(station.0).unwrap();
        if to == target {
            if owner.0 == Some(nation) && !map.provinces_are_adjacent(source, dest) {
                refund += kind.arms_carried();
            }
            *order = MilitaryOrder::default();
        } else if let Ok((&province, ProvinceOwner(Some(other)))) = armies.territory.get(to) {
            mark_adjacent_hex_order_direction(
                source,
                province,
                at_war(nation, *other, &diplomacy),
                &mut map,
            );
        }
    }
    if refund != 0
        && let Some((_, mut budget)) = budgets.iter_mut().find(|&(&id, _)| id == nation)
    {
        budget.army_movement_budget += refund;
    }
    // MarchSelectedArmies reselects the pending garrison after ConfirmArrows.
    if let Some(selected) = click.pending {
        armies.activate(selected);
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
    use bevy_ecs::system::RunSystemOnce;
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
        world
            .run_system_once(
                move |provinces: Res<ProvinceEntities>, toolbar: ArmyToolbar| {
                    toolbar.counts(provinces[province])
                },
            )
            .unwrap()
    }

    fn set_idle_orders(world: &mut World, province: ProvinceId, mode: ArmyIdleOrderMode) {
        world
            .run_system_once(move |mut armies: ArmyCycle| armies.defer(province, mode))
            .unwrap();
    }

    fn select(world: &mut World, province: ProvinceId) {
        world
            .run_system_once(move |mut armies: ArmyCycle| armies.activate(province))
            .unwrap();
    }

    fn next_selectable(world: &mut World, from: Option<ProvinceId>) -> Option<ProvinceId> {
        world
            .run_system_once(move |turn: Res<TurnState>, armies: ArmyCycle| {
                armies.next(turn.active_nation, from)
            })
            .unwrap()
    }

    fn cursor(
        world: &mut World,
        pending: Option<ProvinceId>,
        tile: TileId,
        army_selected: bool,
    ) -> ArmyMapCursorState {
        world
            .run_system_once(
                move |turn: Res<TurnState>, cursor: ArmyCursor| match pending {
                    None => cursor.overlay(turn.active_nation, tile, army_selected),
                    Some(source) => cursor.target(source, tile),
                },
            )
            .unwrap()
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
                    world,
                    pending.map_or(StrategicSelection::None, StrategicSelection::Army),
                    tile,
                ),
                StrategicMapClick::SpyReport(target)
            );
        }
    }

    #[test]
    fn distant_march_checks_the_whole_garrison_and_refunds_on_arrow_click() {
        let mut state = game_state();
        let nation = state.turn.active_nation;
        let from = ProvinceId::new(3);
        let to = ProvinceId::new(4);
        let tile = TileId::new(32);
        let arrow = TileId::new(31);
        set_province(&mut state, from, nation, &[], Some(TileId::new(30)));
        set_province(&mut state, to, nation, &[], Some(tile));
        state.map[tile].province = Some(to);
        let regulars = MilitaryUnitKind::Regulars;
        let soldiers = [
            place_unit(&mut state, regulars, from, Idle),
            place_unit(&mut state, regulars, from, Idle),
        ];

        let deferred = place_unit(&mut state, regulars, to, Done);
        let world = &mut state.start();
        let deferred = entity(deferred, world);
        let selection = StrategicSelection::Army(from);
        let soldiers = soldiers.map(|unit| entity(unit, world));
        let budget = regulars.arms_carried();
        let cost = 2 * budget;
        let check = |world: &World, remaining, order| {
            assert_eq!(
                world.nation::<MilitaryBudget>(nation).army_movement_budget,
                remaining
            );
            for unit in soldiers {
                assert_eq!(*world.get::<MilitaryOrder>(unit).unwrap(), order);
            }
        };
        world
            .nation_mut::<MilitaryBudget>(nation)
            .army_movement_budget = budget;
        assert_eq!(
            resolve_strategic_click(world, selection, tile),
            StrategicMapClick::ArmyOrderRejected(ArmyOrderIssue::InsufficientMovementBudget {
                budget,
                cost
            })
        );
        check(world, budget, MilitaryOrder::default());
        assert_eq!(world.resource::<MapMgr>()[arrow].per_tile_visited, 0);

        world
            .nation_mut::<MilitaryBudget>(nation)
            .army_movement_budget = cost;
        assert_eq!(
            resolve_strategic_click(world, selection, tile),
            StrategicMapClick::OrdersIssued
        );
        check(
            world,
            0,
            MilitaryOrder::march(world.resource::<ProvinceEntities>()[to]),
        );
        assert_eq!(world.get::<MilitaryOrder>(deferred).unwrap().code, Done);
        assert_eq!(
            resolve_strategic_click(world, StrategicSelection::Army(to), arrow),
            StrategicMapClick::Marched
        );
        check(world, cost, MilitaryOrder::default());
        assert_eq!(world.get::<MilitaryOrder>(deferred).unwrap().code, Idle);
        assert_eq!(world.resource::<MapMgr>()[arrow].per_tile_visited, 0);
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
        let outcome = resolve_strategic_click(world, StrategicSelection::Army(from), tile);
        assert_eq!(outcome, StrategicMapClick::OrdersIssued);
        assert_eq!(unit_records(world)[0].order.code, Redeploy);
        assert_eq!(unit_records(world)[0].order.target, Some(to));
        assert_eq!(unit_records(world)[1].order.code, Idle);
    }
}
