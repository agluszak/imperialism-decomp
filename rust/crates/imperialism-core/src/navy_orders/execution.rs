mod interception;

use super::*;
use crate::military::NavalAggressionTable;
use serde::{Deserialize, Serialize};

/// Strategic fleets handed to retail's modal naval battle view.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingNavalBattle {
    pub attacker: TaskForceId,
    pub defender: TaskForceId,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum NavyPass {
    PatrolAgainstBlockade,
    BlockadeAgainstSail,
    Sail,
    SharedZone,
    SailAgainstMarines,
    MarinesAndRepair,
}

impl NavyPass {
    const fn next(self) -> Option<Self> {
        match self {
            Self::PatrolAgainstBlockade => Some(Self::BlockadeAgainstSail),
            Self::BlockadeAgainstSail => Some(Self::Sail),
            Self::Sail => Some(Self::SharedZone),
            Self::SharedZone => Some(Self::SailAgainstMarines),
            Self::SailAgainstMarines => Some(Self::MarinesAndRepair),
            Self::MarinesAndRepair => None,
        }
    }

    const fn is_action(self) -> bool {
        matches!(self, Self::Sail | Self::MarinesAndRepair)
    }
}

/// Exact `TNavyMgr::CarryOutOrders` semantic scan state following a modal encounter.
/// Indices address an immutable snapshot of stable force IDs, never the mutable
/// authoritative task-force vector.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyOrdersContinuation {
    pass: NavyPass,
    forces: Vec<TaskForceId>,
    outer: usize,
    inner: usize,
    pub battle: PendingNavalBattle,
    pub(crate) navy_battle: Option<Box<NavyBattle>>,
}

impl NavyOrdersContinuation {
    /// Player encounter waiting for the tactical navy battle, with the scan
    /// cursor past this pair so a later resume continues or finishes orders.
    pub fn player_encounter(attacker: TaskForceId, defender: TaskForceId) -> Self {
        Self {
            pass: NavyPass::MarinesAndRepair,
            forces: vec![attacker, defender],
            outer: usize::MAX,
            inner: 0,
            battle: PendingNavalBattle { attacker, defender },
            navy_battle: None,
        }
    }
}

impl GameState {
    pub fn pending_naval_battle(&self) -> Option<&PendingNavalBattle> {
        match &self.continuation {
            crate::turn_flow::TurnContinuation::NavalBattle(continuation) => {
                Some(&continuation.battle)
            }
            _ => None,
        }
    }

    /// Commit the completed encounter once, then resume the retained orders scan.
    pub(super) fn resume_after_naval_battle(&mut self) -> crate::TurnStop {
        let crate::turn_flow::TurnContinuation::NavalBattle(continuation) =
            std::mem::take(&mut self.continuation)
        else {
            panic!("naval-battle resume requires a navy-orders continuation");
        };
        continuation
            .navy_battle
            .as_ref()
            .expect("completed naval battle")
            .commit_outcome(self, &continuation.battle);
        if let Some(continuation) = self.resume_navy_orders(continuation) {
            self.continuation = crate::turn_flow::TurnContinuation::NavalBattle(continuation);
        }
        self.advance_turn()
    }

    pub(crate) fn give_navy_mission_orders(&mut self, mission: MissionId) {
        let entry = &mut self.missions[&mission];
        let nation = entry.nation;
        let Some(navy) = entry.data.navy_mut() else {
            return;
        };
        let selection = navy.state;
        let target = navy.target_zone;
        let mut destination = navy.destination();
        let ships: Vec<_> = navy.ships.keys().copied().collect();
        for selected in navy.ships.values_mut() {
            *selected = false;
        }
        if selection == NavyMissionSelection::AssembleAtPort
            && destination.is_none()
            && let Some(target) = target
        {
            destination = if matches!(entry.data, MissionData::ControlSeaZone(_)) {
                self.control_sea_port_zone(target, nation)
            } else {
                self.safest_nearby_zone(target, nation)
            };
            self.missions[&mission]
                .data
                .navy_mut()
                .expect("navy mission")
                .resolved_port_zone = destination;
        }
        let Some(destination) = destination else {
            return;
        };
        if ships.is_empty() {
            return;
        }
        self.consolidate_mission_ships_to(&ships, destination);
        let Some(force) = self.combine_force_at(mission, nation, &ships, destination) else {
            return;
        };
        match selection {
            NavyMissionSelection::ExecuteAtTarget => self.give_navy_action_orders(force, mission),
            NavyMissionSelection::EvadeAtTarget => {
                self.task_forces[&force].order = TaskForceOrder::Evade;
            }
            NavyMissionSelection::AssembleAtPort => {
                let force = &mut self.task_forces[&force];
                force.aggression = NavalAggression::Cautious;
                force.order = TaskForceOrder::Patrol;
            }
        }
    }

    /// `TControlSeaZoneMission::RefreshMissionPortZoneContextForNation` reuses the
    /// nation's first port when its cached primary context is this target.
    fn control_sea_port_zone(&self, target: OceanZoneId, nation: NationId) -> Option<OceanZoneId> {
        let home = self.first_port_zone_for_nation(nation)?;
        if self.zone(home).primary_neighbors.first().copied() == Some(target) {
            Some(home)
        } else {
            self.safest_nearby_zone(target, nation)
        }
    }

    pub(crate) fn assign_unassigned_ships_to_navy_missions(&mut self, nation: NationId) {
        let assigned: std::collections::HashSet<_> = self
            .missions
            .values()
            .filter_map(|mission| mission.data.navy())
            .flat_map(|navy| navy.ships.keys().copied())
            .collect();
        // Assigning a ship never changes which mission is first in the queue.
        if let Some(navy) = self
            .missions
            .values_mut()
            .filter(|mission| mission.nation == nation && !mission.held)
            .find_map(|mission| mission.data.navy_mut())
        {
            for (&id, ship) in &self.ships {
                if ship.nation == nation && !assigned.contains(&id) {
                    navy.ships.insert(id, false);
                }
            }
        }
    }

    /// Retail `TNavyMgr::ClearAllTransientOrders`: `RemoveStragglers` then clear
    /// selection bit 1. Sail/repair and empty task forces are freed; patrol and
    /// blockade forces remain.
    pub(crate) fn clear_all_transient_navy_orders(&mut self) {
        let mut remove = Vec::new();
        for (&id, force) in &self.task_forces {
            if self.task_force_is_straggler(force) {
                remove.push(id);
            }
        }
        for force in remove {
            self.free_task_force(force);
        }
        for ship in self.ships.values_mut() {
            if ship.selection == ShipSelection::Transient {
                ship.selection = ShipSelection::Available;
            }
        }
    }

    fn task_force_is_straggler(&self, force: &TaskForceState) -> bool {
        if force.ships.is_empty() {
            return true;
        }
        match force.order {
            TaskForceOrder::None
            | TaskForceOrder::Sail
            | TaskForceOrder::Transit
            | TaskForceOrder::Escort
            | TaskForceOrder::Repair => true,
            TaskForceOrder::Marines => match force.target {
                TaskForceTarget::Province(province) => {
                    let owner = self.map.provinces[province].owner();
                    !self.nation_pair_war_stamp_out_of_date(force.nation, owner)
                }
                _ => false,
            },
            _ => false,
        }
    }

    pub(crate) fn prepare_to_carry_out_navy_orders(&mut self) {
        for province in ProvinceId::all() {
            let explored = self.map.provinces[province]
                .explored_by_majors()
                .iter()
                .any(|flag| *flag);
            if explored {
                *self.map.provinces[province].explored_by_majors_mut() =
                    MajorNationTable::default();
            }
        }
        self.make_sure_all_ships_have_orders();
        for force in self.task_forces.values_mut() {
            force.defeated = false;
        }
    }

    /// Semantic `MakeSureAllShipsHaveOrders` normalization. Task forces are the
    /// authoritative navy-order records in core, so the retail rebuild becomes
    /// a rebuild of only ships which are not already in the committed queue.
    fn make_sure_all_ships_have_orders(&mut self) {
        for force in self.task_forces.keys().copied().collect::<Vec<_>>() {
            if self.task_forces[&force].order == TaskForceOrder::None {
                self.free_task_force(force);
            }
        }

        // `g_pMapActionContextListHead` is newest-first; context ordinals grow
        // at construction, so retail visits them in descending ordinal order.
        for zone_index in (0..self.ocean.zones.len()).rev() {
            let zone = OceanZoneId::new(
                u16::try_from(zone_index).expect("ocean context ordinal fits a zone id"),
            );
            let in_port = self.is_port_zone(zone);
            for nation in MajorNationId::all() {
                let ships = self.loose_ships_at(zone, nation.nation());
                if in_port {
                    let (damaged, ready): (Vec<_>, Vec<_>) = ships.partition(|id| {
                        let ship = &self.ships[id];
                        i32::from(ship.strength) < NAVY_DESCRIPTORS[ship.ship_type].stock_cap
                    });
                    self.commit_rebuilt_force(damaged, TaskForceOrder::Repair);
                    self.commit_rebuilt_force(ready, TaskForceOrder::Escort);
                } else {
                    let ships = ships.collect();
                    self.commit_rebuilt_force(ships, TaskForceOrder::Transit);
                }
            }
        }
    }

    fn commit_rebuilt_force(&mut self, ships: Vec<ShipId>, order: TaskForceOrder) {
        if let Some(force) = self.add_loose_ships(None, ships) {
            self.task_forces[&force].order = order;
        }
    }

    #[cfg(test)]
    pub(crate) fn carry_out_navy_orders(&mut self) -> Option<NavyOrdersContinuation> {
        self.carry_out_navy_orders_with_tactical_battles(true)
    }

    pub(crate) fn carry_out_navy_orders_without_tactical_battles(
        &mut self,
    ) -> Option<NavyOrdersContinuation> {
        self.carry_out_navy_orders_with_tactical_battles(false)
    }

    fn carry_out_navy_orders_with_tactical_battles(
        &mut self,
        allow_tactical_battles: bool,
    ) -> Option<NavyOrdersContinuation> {
        self.carry_out_navy_orders_from(
            NavyPass::PatrolAgainstBlockade,
            self.task_forces.keys().copied().collect(),
            0,
            0,
            allow_tactical_battles,
        )
    }

    pub(crate) fn resume_navy_orders(
        &mut self,
        continuation: NavyOrdersContinuation,
    ) -> Option<NavyOrdersContinuation> {
        self.carry_out_navy_orders_from(
            continuation.pass,
            continuation.forces,
            continuation.outer,
            continuation.inner,
            true,
        )
    }

    fn carry_out_navy_orders_from(
        &mut self,
        mut pass: NavyPass,
        mut forces: Vec<TaskForceId>,
        mut outer: usize,
        mut inner: usize,
        allow_tactical_battles: bool,
    ) -> Option<NavyOrdersContinuation> {
        loop {
            if pass.is_action() {
                self.execute_navy_order_pass(pass);
            } else {
                while outer < forces.len() {
                    while inner < forces.len() {
                        let outer_force = forces[outer];
                        let inner_force = forces[inner];
                        inner += 1;
                        let Some(outer_state) = self.task_force(outer_force) else {
                            continue;
                        };
                        if outer_state.defeated || !self.navy_outer_matches(pass, outer_force) {
                            continue;
                        }
                        if !self.navy_pair_matches(pass, outer_force, inner_force) {
                            continue;
                        }
                        let proceed = if pass == NavyPass::SailAgainstMarines {
                            self.navy_inline_spot(outer_force, inner_force)
                        } else {
                            self.navy_try_to_spot(outer_force, inner_force)
                        };
                        if proceed && self.navy_resolve_encounter(outer_force, inner_force) {
                            let active = self.turn.active_nation;
                            let player_involved = self
                                .task_force(outer_force)
                                .is_some_and(|force| force.nation == active)
                                || self
                                    .task_force(inner_force)
                                    .is_some_and(|f| f.nation == active);
                            if allow_tactical_battles && player_involved {
                                return Some(NavyOrdersContinuation {
                                    pass,
                                    forces,
                                    outer,
                                    inner,
                                    battle: PendingNavalBattle {
                                        attacker: outer_force,
                                        defender: inner_force,
                                    },
                                    navy_battle: None,
                                });
                            }
                            self.resolve_strategic_naval_battle(outer_force, inner_force);
                        }
                    }
                    outer += 1;
                    inner = 0;
                }
            }

            let Some(next) = pass.next() else {
                self.finish_carry_out_navy_orders();
                return None;
            };
            pass = next;
            forces = self.task_forces.keys().copied().collect();
            outer = 0;
            inner = 0;
        }
    }

    fn execute_navy_order_pass(&mut self, pass: NavyPass) {
        for id in self.task_forces.keys().copied().collect::<Vec<_>>() {
            if self.task_forces[&id].defeated {
                continue;
            }
            let selected = match pass {
                NavyPass::Sail => self.task_forces[&id].order == TaskForceOrder::Sail,
                NavyPass::MarinesAndRepair => matches!(
                    self.task_forces[&id].order,
                    TaskForceOrder::Marines | TaskForceOrder::Repair
                ),
                _ => false,
            };
            if !selected {
                continue;
            }
            match self.task_forces[&id].order {
                TaskForceOrder::Sail => {
                    if let TaskForceTarget::Zone(zone) = self.task_forces[&id].target {
                        let ships: Vec<ShipId> =
                            self.task_forces[&id].ships.keys().copied().collect();
                        for ship in ships {
                            if let Some(state) = self.ship_mut(ship) {
                                state.location = zone;
                            }
                        }
                    }
                }
                TaskForceOrder::Marines => {
                    if let TaskForceTarget::Province(province) = self.task_forces[&id].target
                        && let Some(major) =
                            MajorNationId::from_nation(self.task_forces[&id].nation)
                    {
                        self.map.provinces[province].explored_by_majors_mut()[major] = true;
                    }
                    self.task_forces
                        .get_mut(&id)
                        .expect("force remains queued")
                        .defeated = true;
                }
                TaskForceOrder::Repair => {
                    let ships: Vec<ShipId> = self.task_forces[&id].ships.keys().copied().collect();
                    for ship in ships {
                        let Some(state) = self.ship_mut(ship) else {
                            continue;
                        };
                        let cap = ship_stock_cap(state.ship_type);
                        state.strength = (state.strength + cap / 4).min(cap);
                    }
                    self.task_forces
                        .get_mut(&id)
                        .expect("force remains queued")
                        .defeated = true;
                }
                _ => {}
            }
        }
    }

    fn finish_carry_out_navy_orders(&mut self) {
        self.resolve_naval_interactions();
        self.clear_all_transient_navy_orders();
        self.update_naval_occupants();
    }

    /// `TZone::OccupyBy` handles a newly created ship before the next fleet rebuild.
    pub(crate) fn occupy_new_ship_zone(&mut self, id: ShipId) {
        let ship = &self.ships[&id];
        let (zone, nation) = (ship.location, ship.nation);
        let player = self.turn.active_nation;
        self.refresh_zone_focus(zone, player);
        let Some(area) = self.ocean.zones.get(usize::from(zone.get())) else {
            return;
        };
        let Some(center) = area.zone().target_tile else {
            return;
        };
        let mut occupants = 0u32;
        for (&other, ship) in &self.ships {
            if other != id && ship.location == zone {
                occupants |= 1 << ship.nation.get();
            }
        }
        if occupants & (1 << nation.get()) != 0 {
            return;
        }
        if nation == player {
            self.mark_foreign_fleets(center, occupants);
        } else if self.player_sees_zone(zone, occupants) {
            // The arrival path uses the player's slot, even for an incoming foreign fleet.
            self.place_fleet_marker(center, player.get());
        }
    }

    fn player_sees_zone(&self, zone: OceanZoneId, occupants: u32) -> bool {
        let player = self.turn.active_nation;
        occupants & (1 << player.get()) != 0
            || self
                .zone(zone)
                .secondary_neighbors
                .iter()
                .any(|&province| self.map.provinces[province].owner() == Some(player))
    }

    fn mark_foreign_fleets(&mut self, center: TileId, occupants: u32) {
        for offset in 1..MajorNationId::COUNT {
            let slot = (self.turn.active_nation.get() + offset) % MajorNationId::COUNT;
            if occupants & (1 << slot) != 0 {
                self.place_fleet_marker(center, slot);
            }
        }
    }

    fn place_fleet_marker(&mut self, center: TileId, slot: u8) {
        if let Some(tile) = self.fleet_marker_tile(center) {
            self.map[tile].action = TileAction::try_from_retail(7 + i16::from(slot));
            self.map[tile].invasion_force_index = None;
        }
    }

    /// `TOcean::UpdateOccupants` rebuilds fleet markers after movement and losses.
    pub(crate) fn update_naval_occupants(&mut self) {
        let player = self.turn.active_nation;
        let mut occupants = vec![0_u32; self.ocean.zones.len()];
        for ship in self.ships.values() {
            if let Some(mask) = occupants.get_mut(usize::from(ship.location.get())) {
                *mask |= 1 << ship.nation.get();
            }
        }
        for tile in &mut self.map.tiles[..] {
            match tile.action.map(TileAction::retail) {
                // Indexed invasion markers refer to individual orders, independent of zone visibility.
                Some(7..=13) if tile.invasion_force_index.is_none() => tile.action = None,
                Some(marker @ 14..=21) => tile.action = TileAction::try_from_retail(-marker),
                _ => {}
            }
        }
        for (index, mask) in occupants.into_iter().enumerate().rev() {
            let zone = OceanZoneId::new(index as u16);
            if self.player_sees_zone(zone, mask) {
                self.refresh_zone_focus(zone, player);
                if let Some(center) = self.zone(zone).target_tile {
                    self.mark_foreign_fleets(center, mask);
                }
            }
        }
    }

    /// `TZone::PickIngotTile` visits the center, then +1, -1, +2, -2, ...
    fn fleet_marker_tile(&self, center: TileId) -> Option<TileId> {
        (0..TileId::COUNT)
            .flat_map(|offset| {
                [
                    center.get().checked_sub(offset),
                    center.get().checked_add(offset + 1),
                ]
            })
            .flatten()
            .filter_map(TileId::try_new)
            .find(|&tile| {
                self.map[tile].action.is_none()
                    && self.map[tile]
                        .owner_nation
                        .and_then(TileOwnerTag::ocean_zone)
                        .is_some()
            })
    }

    fn navy_outer_matches(&self, pass: NavyPass, force: TaskForceId) -> bool {
        let Some(entry) = self.task_force(force) else {
            return false;
        };
        match pass {
            NavyPass::PatrolAgainstBlockade | NavyPass::SharedZone => matches!(
                entry.order,
                TaskForceOrder::Patrol | TaskForceOrder::Transit
            ),
            NavyPass::BlockadeAgainstSail => entry.order == TaskForceOrder::Blockade,
            NavyPass::SailAgainstMarines => entry.order == TaskForceOrder::Sail,
            _ => false,
        }
    }

    fn navy_pair_matches(&self, pass: NavyPass, outer: TaskForceId, inner: TaskForceId) -> bool {
        let (Some(entry), Some(other)) = (self.task_force(outer), self.task_force(inner)) else {
            return false;
        };
        if !self.nation_pair_war_stamp_out_of_date(other.nation, Some(entry.nation)) {
            return false;
        }
        match pass {
            NavyPass::PatrolAgainstBlockade => {
                other.location == entry.location && other.order == TaskForceOrder::Blockade
            }
            NavyPass::BlockadeAgainstSail => {
                other.order == TaskForceOrder::Sail
                    && (other.location
                        == match entry.target {
                            TaskForceTarget::Zone(zone) => zone,
                            _ => entry.location,
                        }
                        || other.target == entry.target)
            }
            NavyPass::SharedZone => {
                other.location == entry.location && other.order != TaskForceOrder::Blockade
            }
            NavyPass::SailAgainstMarines => {
                other.location == entry.location && other.order == TaskForceOrder::Marines
            }
            _ => false,
        }
    }

    fn navy_try_to_spot(&mut self, outer: TaskForceId, inner: TaskForceId) -> bool {
        let (Some(outer_force), Some(inner_force)) =
            (self.task_force(outer), self.task_force(inner))
        else {
            return false;
        };
        if outer_force.ships.is_empty() || inner_force.ships.is_empty() {
            return false;
        }
        if outer_force.order == TaskForceOrder::Blockade
            || matches!(
                inner_force.order,
                TaskForceOrder::Blockade | TaskForceOrder::Marines
            )
        {
            return true;
        }
        let threshold = self.task_force_deci_speed(outer) - self.task_force_deci_speed(inner)
            + 50
            + (outer_force.ships.len() + inner_force.ships.len()).saturating_sub(10) as i32;
        self.rng.next_crt_rand() % 100 < threshold
    }

    fn navy_inline_spot(&mut self, outer: TaskForceId, inner: TaskForceId) -> bool {
        let (Some(outer), Some(inner)) = (self.task_force(outer), self.task_force(inner)) else {
            return false;
        };
        if outer.ships.is_empty() || inner.ships.is_empty() {
            return false;
        }
        // Pass E always pairs against order 5, which retail force-attempts.
        true
    }

    fn task_force_deci_speed(&self, force: TaskForceId) -> i32 {
        let mut sum = 0;
        let mut count = 0;
        let Some(force) = self.task_force(force) else {
            return 0;
        };
        for (&ship, &selected) in &force.ships {
            if selected {
                sum +=
                    descriptor_weight(self.ship(ship).expect("task-force ship exists").ship_type);
                count += 1;
            }
        }
        if count == 0 { 0 } else { sum * 10 / count }
    }

    fn task_force_battle_strength(&self, force: TaskForceId) -> i32 {
        self.task_force(force)
            .expect("battle task force exists")
            .ships
            .iter()
            .map(|(&child, _)| {
                let ship = self.ship(child).expect("task-force ship exists");
                let descriptor = NAVY_DESCRIPTORS[ship.ship_type];
                let quality = i32::from(ship.experience / 100);
                let priority = (quality + descriptor.navy_priority_weight * 10 + 5) / 10;
                let resolve = (quality + descriptor.resolve_weight * 10 + 5) / 10;
                ((priority + descriptor.calculate_weight) * 100
                    + resolve
                    + i32::from(ship.strength))
                    / descriptor.task_force_weight
            })
            .sum()
    }

    fn navy_resolve_encounter(&mut self, outer: TaskForceId, inner: TaskForceId) -> bool {
        let (Some(outer_force), Some(inner_force)) =
            (self.task_force(outer), self.task_force(inner))
        else {
            return false;
        };
        let weight = NavalAggressionTable::from_array([200, 100, 50]);
        let this = self.task_force_battle_strength(outer) as i16 as i32;
        let other = self.task_force_battle_strength(inner) as i16 as i32;
        if this * 100 < weight[outer_force.aggression] * other {
            if other * 100 < weight[inner_force.aggression] * this || inner_force.defeated {
                return false;
            }
            let worst = self.slowest_selected_speed(outer_force).unwrap_or(0);
            if self.rng.next_crt_rand() % 100 < (worst + 5) * 10 - self.task_force_deci_speed(inner)
            {
                self.task_forces
                    .get_mut(&outer)
                    .expect("task force remains queued")
                    .defeated = true;
                return false;
            }
            return true;
        }
        if other * 100 < weight[inner_force.aggression] * this {
            let worst = self.slowest_selected_speed(inner_force).unwrap_or(0);
            if self.rng.next_crt_rand() % 100 < (worst + 5) * 10 - self.task_force_deci_speed(outer)
            {
                self.task_forces
                    .get_mut(&inner)
                    .expect("task force remains queued")
                    .defeated = true;
                return false;
            }
        }
        true
    }

    /// Retail `TNavyMgr::ResolveStrategicBattle` resolves AI and unattended player battles.
    fn resolve_strategic_naval_battle(&mut self, left_id: TaskForceId, right_id: TaskForceId) {
        let (Some(left), Some(right)) = (self.task_force(left_id), self.task_force(right_id))
        else {
            return;
        };
        // Capture orders before the battle loop mutates either force.
        let left_report_ships = left.ships.keys().copied().collect::<Vec<_>>();
        let right_report_ships = right.ships.keys().copied().collect::<Vec<_>>();
        let mut report = BattleReport {
            participant: None,
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::SeaBattle(left.location),
            sides: BattleReportSideTable::from_array([
                self.naval_report_side(left.nation, &left_report_ships, left.order),
                self.naval_report_side(right.nation, &right_report_ships, right.order),
            ]),
        };
        let left_start = left.ships.len();
        let right_start = right.ships.len();
        let max_tier = left
            .ships
            .iter()
            .chain(&right.ships)
            .map(|(&child, _)| {
                NAVY_DESCRIPTORS[self.ship(child).expect("task-force ship exists").ship_type]
                    .priority_tier
            })
            .max()
            .unwrap_or(1)
            .max(1);
        let thresholds = NavalAggressionTable::from_array([1.1_f32, 0.95, 0.8]);
        let left_threshold = thresholds[left.aggression];
        let right_threshold = thresholds[right.aggression];
        let mut tier = max_tier;
        let (left_lost, right_lost) = loop {
            let left_bucket = self.task_force_admiral_experience_bucket(left_id);
            let right_bucket = self.task_force_admiral_experience_bucket(right_id);
            let (left_best_tier, left_ratio) =
                self.best_naval_tier_ratio(left_id, right_id, max_tier, left_bucket, right_bucket);
            let (right_best_tier, right_ratio) =
                self.best_naval_tier_ratio(right_id, left_id, max_tier, right_bucket, left_bucket);
            let left_withdraws = left_ratio < left_threshold;
            let right_withdraws = right_ratio < right_threshold;
            let left_adjust = tier_adjust(left_best_tier, tier, left_withdraws);
            let right_adjust = tier_adjust(right_best_tier, tier, right_withdraws);
            let left_weight =
                (left_bucket + 10) * self.task_force_active_average_weight_x10(left_id);
            let right_weight =
                (right_bucket + 10) * self.task_force_active_average_weight_x10(right_id);
            let total = left_weight + right_weight;
            if self.rng.next_crt_rand() % total < left_weight {
                tier += left_adjust;
            }
            if self.rng.next_crt_rand() % total < right_weight {
                tier += right_adjust;
            }
            tier = tier.max(1);
            if tier > max_tier {
                // Retail's DoMilitary caller enters the first round with both
                // elimination flags clear. With both fleets afloat, only the
                // withdrawal thresholds decide the report (0x55b136).
                break (left_withdraws, right_withdraws);
            }

            let left_eligible = self.task_force_count_at_or_above_tier(left_id, tier);
            let right_eligible = self.task_force_count_at_or_above_tier(right_id, tier);
            let left_count = self.task_forces[&left_id].ships.len();
            let right_count = self.task_forces[&right_id].ships.len();
            // Both volleys use the opposing firepower at the chosen tier before losses.
            let left_power = self.task_force_firepower(left_id, tier, left_bucket);
            let right_power = self.task_force_firepower(right_id, tier, right_bucket);
            self.apply_naval_attrition(left_id, right_power, right_eligible.min(left_count));
            self.apply_naval_attrition(right_id, left_power, left_eligible.min(right_count));
            let [left_empty, right_empty] = [left_id, right_id].map(|id| {
                self.prune_sunk_force_ships(id);
                let force = &mut self.task_forces[&id];
                // Empty forces are defeated even when both sink in a draw.
                let empty = force.ships.is_empty();
                force.defeated |= empty;
                empty
            });
            if left_empty || right_empty {
                break (left_empty, right_empty);
            }
        };

        report.participant = match (left_lost, right_lost) {
            (true, false) => Some(BattleReportSideSlot::Right),
            (false, true) => Some(BattleReportSideSlot::Left),
            _ => None,
        };
        if let Some(winning_side) = report.participant {
            let (loser, winner, loser_start) = if winning_side == BattleReportSideSlot::Right {
                (left_id, right_id, left_start)
            } else {
                (right_id, left_id, right_start)
            };
            let remaining = self.task_forces[&loser].ships.len();
            let bump = ((loser_start - remaining) * 5 + remaining) as i16;
            self.award_naval_experience(winner, i32::from(bump));
            self.task_forces
                .get_mut(&loser)
                .expect("task force remains queued")
                .defeated = true;
        }
        self.refresh_naval_report_side(
            &mut report.sides[BattleReportSideSlot::Left],
            left_id,
            &left_report_ships,
        );
        self.refresh_naval_report_side(
            &mut report.sides[BattleReportSideSlot::Right],
            right_id,
            &right_report_ships,
        );
        self.battle_reports.push(report);
    }

    fn award_naval_experience(&mut self, force: TaskForceId, points: i32) {
        let force = &self.task_forces[&force];
        if force.ships.is_empty() {
            return;
        }
        if let Some(flagship) = force.flagship
            && let Some(admiral) = self
                .admirals
                .values_mut()
                .find(|admiral| admiral.ship == Some(flagship))
        {
            admiral.experience = admiral.experience.wrapping_add(points as i16).min(499);
        }
        let gain = (points * 3 / force.ships.len() as i32) as i16;
        for ship in force.ships.keys() {
            let ship = &mut self.ships[ship];
            ship.experience = ship.experience.wrapping_add(gain).min(499);
        }
    }

    fn naval_report_side(
        &self,
        nation: NationId,
        ships: &[ShipId],
        order: TaskForceOrder,
    ) -> BattleReportSide {
        BattleReportSide {
            nation,
            children: ships
                .iter()
                .map(|&ship_id| {
                    let ship = self.ship(ship_id).expect("battle-report ship exists");
                    BattleReportUnit {
                        kind: BattleReportUnitKind::Ship(ship.ship_type),
                        stock_or_required: ship.strength,
                        name: ship.name.clone(),
                        strength_bucket: ship.experience / 100,
                        detail_identity: BATTLE_REPORT_NAVY_IDENTITY,
                    }
                })
                .collect(),
            task_force_order: Some(order),
            caption: None,
        }
    }

    fn refresh_naval_report_side(
        &self,
        side: &mut BattleReportSide,
        force: TaskForceId,
        ships: &[ShipId],
    ) {
        for (row, &ship_id) in side.children.iter_mut().zip(ships) {
            let still_present = self
                .task_force(force)
                .is_some_and(|force| force.ships.contains_key(&ship_id));
            if still_present {
                let ship = self
                    .ship(ship_id)
                    .expect("surviving battle-report ship exists");
                row.stock_or_required = ship.strength;
                row.strength_bucket = ship.experience / 100;
            } else {
                row.stock_or_required = 0;
            }
            row.detail_identity = BATTLE_REPORT_NAVY_IDENTITY;
        }
    }

    fn task_force_admiral_experience_bucket(&self, force: TaskForceId) -> i32 {
        self.task_force(force)
            .expect("battle task force exists")
            .flagship
            .and_then(|flagship| {
                self.admirals
                    .values()
                    .find(|admiral| admiral.ship == Some(flagship))
            })
            .map_or(0, |admiral| i32::from(admiral.experience / 100))
    }

    fn task_force_firepower(&self, force: TaskForceId, tier: i32, admiral_bucket: i32) -> f32 {
        let power = self
            .task_force(force)
            .expect("battle task force exists")
            .ships
            .iter()
            .filter_map(|(&child, _)| {
                let ship = self.ship(child).expect("task-force ship exists");
                let descriptor = NAVY_DESCRIPTORS[ship.ship_type];
                (descriptor.priority_tier >= tier).then_some(
                    (i32::from(ship.experience / 100) + descriptor.resolve_weight * 10 + 5) / 10,
                )
            })
            .sum::<i32>();
        power as f32 * (1.0 + admiral_bucket as f32 * 0.1)
    }

    fn best_naval_tier_ratio(
        &self,
        force: TaskForceId,
        other: TaskForceId,
        max_tier: i32,
        bucket: i32,
        other_bucket: i32,
    ) -> (i32, f32) {
        let mut best_tier = 0;
        let mut best_ratio = 0.0_f32;
        for tier in 1..=max_tier {
            let power = self.task_force_firepower(force, tier, bucket);
            let other_power = self.task_force_firepower(other, tier, other_bucket);
            let ratio = power / other_power;
            if ratio > best_ratio {
                best_tier = tier;
                best_ratio = ratio;
            }
        }
        (best_tier, best_ratio)
    }

    fn task_force_active_average_weight_x10(&self, force: TaskForceId) -> i32 {
        let (sum, count) = self
            .task_force(force)
            .expect("battle task force exists")
            .ships
            .iter()
            .filter_map(|(&child, &selected)| selected.then_some(child))
            .fold((0, 0), |(sum, count), child| {
                (
                    sum + descriptor_weight(
                        self.ship(child).expect("task-force ship exists").ship_type,
                    ),
                    count + 1,
                )
            });
        if count == 0 { 0 } else { sum * 10 / count }
    }

    fn task_force_count_at_or_above_tier(&self, force: TaskForceId, tier: i32) -> usize {
        self.task_force(force)
            .expect("battle task force exists")
            .ships
            .iter()
            .filter(|(child, _)| {
                NAVY_DESCRIPTORS[self
                    .ship(**child)
                    .expect("task-force ship exists")
                    .ship_type]
                    .priority_tier
                    >= tier
            })
            .count()
    }

    fn apply_naval_attrition(&mut self, force: TaskForceId, incoming_power: f32, target: usize) {
        if target == 0 {
            return;
        }
        let ships = self
            .task_force(force)
            .expect("battle task force exists")
            .ships
            .clone();
        let current_count = ships.len();
        let power_per_ship = incoming_power / target as f32;
        let mut selected = 0;
        while selected < target {
            for (&child, _) in &ships {
                if selected == target {
                    break;
                }
                if current_count == target
                    || self.rng.next_crt_rand() % (current_count as i32) < target as i32
                {
                    selected += 1;
                    let roll =
                        self.rng.next_crt_rand() % 100 + self.rng.next_crt_rand() % 100 + 100;
                    let ship = self.ship_mut(child).expect("task-force ship exists");
                    let armor = NAVY_DESCRIPTORS[ship.ship_type].task_force_weight;
                    let damage = (0.5
                        + f64::from(armor)
                            * (f64::from(roll) * 0.005)
                            * f64::from(power_per_ship)
                            * 0.01) as i16;
                    ship.strength -= damage;
                }
            }
        }
    }

    pub(super) fn prune_sunk_force_ships(&mut self, force: TaskForceId) {
        let sunk = self
            .task_force(force)
            .expect("battle task force exists")
            .ships
            .iter()
            .filter_map(|(&child, _)| {
                self.ship(child)
                    .is_some_and(|ship| ship.strength < 1)
                    .then_some(child)
            })
            .collect::<Vec<_>>();
        for ship in sunk {
            self.remove_ship_completely(ship);
        }
        self.elect_task_force_flagship(force);
    }

    fn remove_ship_completely(&mut self, ship: ShipId) {
        if !self.ships.contains_key(&ship) {
            return;
        }
        if let Some(force) = self.task_force_of_ship(ship) {
            self.remove_ship_from_force(ship, force);
        }
        self.ships.shift_remove(&ship);
        for admiral in self.admirals.values_mut() {
            if admiral.ship == Some(ship) {
                admiral.ship = None;
            }
        }
        for mission in self.missions.values_mut() {
            remove_mission_ship_id(&mut mission.data, ship);
        }
    }

    pub(crate) fn retire_ship_and_reassign_admiral(&mut self, ship: ShipId) {
        let admiral = self
            .admirals
            .iter()
            .find_map(|(&id, admiral)| (admiral.ship == Some(ship)).then_some(id));
        self.remove_ship_completely(ship);
        let Some(admiral) = admiral else {
            return;
        };
        let nation = self.admirals[&admiral].nation;
        let assigned = self
            .admirals
            .values()
            .filter_map(|admiral| admiral.ship)
            .collect::<std::collections::HashSet<_>>();
        let replacement = self
            .ships_in_retail_order()
            .filter_map(|(id, ship)| {
                (ship.nation == nation && !assigned.contains(&id)).then_some(id)
            })
            .max_by_key(|&ship| self.flagship_rank(ship));
        if let Some(replacement) = replacement {
            let force = self.task_force_of_ship(replacement);
            self.admirals
                .get_mut(&admiral)
                .expect("reassigned admiral exists")
                .ship = Some(replacement);
            if let Some(force) = force {
                self.elect_task_force_flagship(force);
            }
        } else {
            self.admirals.shift_remove(&admiral);
        }
    }

    fn consolidate_mission_ships_to(&mut self, ships: &[ShipId], destination: OceanZoneId) {
        let mut pending = ships.to_vec();
        while let Some(ship) = pending.pop() {
            let Some(location) = self.ship(ship).map(|ship| ship.location) else {
                continue;
            };
            let force = self.demand_exclusive_task_force(ship);
            let mut companions = Vec::new();
            pending.retain(|other| {
                let same = self
                    .ship(*other)
                    .is_some_and(|state| state.location == location);
                if same {
                    companions.push(*other);
                    false
                } else {
                    true
                }
            });
            for companion in companions {
                self.reassign_ship_to_force(companion, force);
            }
            self.order_sail_towards(force, destination);
        }
    }

    fn combine_force_at(
        &mut self,
        mission: MissionId,
        nation: NationId,
        ships: &[ShipId],
        location: OceanZoneId,
    ) -> Option<TaskForceId> {
        if let Some(existing) = self.missions[&mission]
            .data
            .navy()
            .and_then(|navy| navy.task_force)
            && self
                .task_force(existing)
                .is_some_and(|force| force.location != location)
        {
            self.free_task_force(existing);
        }
        let mut force = self.missions[&mission]
            .data
            .navy()
            .and_then(|navy| navy.task_force);
        for &ship in ships {
            if !self
                .ship(ship)
                .is_some_and(|state| state.location == location)
            {
                continue;
            }
            if force.is_none() {
                force = Some(self.create_task_force(location, nation, ship));
            } else if let Some(force) = force {
                self.reassign_ship_to_force(ship, force);
            }
        }
        if let Some(navy) = self.missions[&mission].data.navy_mut() {
            navy.task_force = force;
        }
        force
    }

    fn give_navy_action_orders(&mut self, force: TaskForceId, mission: MissionId) {
        let mission = &self.missions[&mission];
        let nation = mission.nation;
        match &mission.data {
            MissionData::ControlSeaZone(_) => {
                self.task_forces[&force].aggression = NavalAggression::Balanced;
                let blockade =
                    self.control_sea_blockade_port(nation, self.task_forces[&force].location);
                let force = &mut self.task_forces[&force];
                if let Some(port) = blockade {
                    force.order = TaskForceOrder::Blockade;
                    force.target = TaskForceTarget::Zone(port);
                } else {
                    force.order = TaskForceOrder::Patrol;
                }
            }
            MissionData::BlockadePort { port_zone, .. } => {
                let force = &mut self.task_forces[&force];
                force.order = TaskForceOrder::Blockade;
                force.target = TaskForceTarget::Zone(*port_zone);
            }
            MissionData::Invade { attack, .. } => {
                let target_province = attack.target_province;
                let Some(owner) = self.map.provinces[target_province].owner() else {
                    return;
                };
                if self.war_stamp_stale(nation, owner) {
                    let force = &mut self.task_forces[&force];
                    force.order = TaskForceOrder::Marines;
                    force.target = TaskForceTarget::Province(target_province);
                    return;
                }
                if self.at_war(nation, owner) {
                    return;
                }
                if let Some(major) = MajorNationId::from_nation(nation)
                    && self.nations.majors[&major]
                        .economy
                        .diplomacy_policy_by_nation[owner]
                        != Some(DiplomacyPolicy::DeclareWar)
                {
                    self.post_policy(major, owner, DiplomacyPolicy::DeclareWar);
                }
            }
            _ => {}
        }
    }

    fn control_sea_blockade_port(
        &self,
        nation: NationId,
        location: OceanZoneId,
    ) -> Option<OceanZoneId> {
        let mut present_mask = 0_u8;
        for ship in self.ships.values() {
            if ship.location == location
                && let Some(major) = MajorNationId::from_nation(ship.nation)
            {
                present_mask |= 1 << major.get();
            }
        }
        let mut war_mask = 0_u8;
        let mut first_match = None;
        for other in MajorNationId::all() {
            if !self.war_stamp_stale(other.nation(), nation) {
                continue;
            }
            war_mask |= 1 << other.get();
            if let Some(port) = self.first_port_zone_for_nation(other.nation()) {
                let neighbor = self.zone(port).primary_neighbors.first().copied();
                if neighbor == Some(location) {
                    first_match = Some(port);
                }
            }
        }
        if present_mask & war_mask == 0 {
            first_match
        } else {
            None
        }
    }

    fn order_sail_towards(&mut self, force: TaskForceId, destination: OceanZoneId) {
        let Some(force_state) = self.task_force(force) else {
            return;
        };
        let location = force_state.location;
        let hops = self.slowest_selected_speed(force_state).unwrap_or(0);
        let distances = self.zone_hop_distances_from(destination);
        let mut current = location;
        for _ in 0..hops {
            let current_distance = distances[usize::from(current.get())];
            let mut stepped = false;
            for &neighbor in &self.zone(current).primary_neighbors {
                if distances[usize::from(neighbor.get())] < current_distance {
                    current = neighbor;
                    stepped = true;
                    break;
                }
            }
            if !stepped {
                break;
            }
        }
        let force_state = self
            .task_force_mut(force)
            .expect("task force remains present");
        force_state.target = TaskForceTarget::Zone(current);
        force_state.order = TaskForceOrder::Sail;
        self.prune_inactive_ships(force);
    }
}

fn tier_adjust(best_tier: i32, candidate: i32, withdraws: bool) -> i32 {
    if best_tier < candidate {
        -1
    } else if withdraws || best_tier > candidate {
        1
    } else {
        0
    }
}

fn remove_mission_ship_id(data: &mut MissionData, removed: ShipId) {
    let Some(navy) = data.navy_mut() else {
        return;
    };
    if navy.selected_ship == Some(removed) {
        navy.selected_ship = None;
    }
    navy.ships.shift_remove(&removed);
}

#[cfg(test)]
mod tests {
    use super::super::tests::{encounter_force, frigate, opposing_forces, zone};
    use super::*;
    use crate::test_support::game_state;

    const BUYER: MajorNationId = MajorNationId::new(0);
    const SELLER: MajorNationId = MajorNationId::new(1);
    const RAIDER: MajorNationId = MajorNationId::new(2);
    const GOODS: TradeCommodity = TradeCommodity::Lumber;

    fn convoy(seed: u32, target: MajorNationId) -> (GameState, ShipId, TaskForceId) {
        let mut state = game_state();
        state.rng.crt_rand = RetailCrtRng::from_state(seed);
        let sea = OceanZoneId::new(0);
        state.ocean.zones.push(ZoneKind::Zone(Zone::default()));
        for (nation, partner, kind) in [
            (BUYER, SELLER, DealBookEntryKind::Offer),
            (SELLER, BUYER, DealBookEntryKind::Accept),
        ] {
            let tile = TileId::new(u16::from(nation.get()) + 10);
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
            state.map[tile].former_owner_nation = state.map[tile].owner_nation;
            state.ocean.zones.push(ZoneKind::PortZone(PortZone {
                port_tile: tile,
                zone: zone(vec![sea]),
            }));
            let major = state.nations.major_mut(nation);
            major.city.ship_order_count_by_type[ShipType::Trader] = 2;
            major.economy.capacities.trade_offer = 4;
            major.economy.capacities.available_merchant = 0;
            major.economy.deal_book[GOODS].push(TradeDealBookEntry {
                kind,
                nation: partner.nation(),
                amount: 4,
                unit_price: 25,
            });
        }
        let (ship, force) =
            encounter_force(&mut state, RAIDER.nation(), sea, TaskForceOrder::Blockade);
        let port = state.first_port_zone_for_nation(target.nation()).unwrap();
        state.task_forces[&force].target = TaskForceTarget::Zone(port);
        for (a, b) in [(RAIDER, BUYER), (BUYER, RAIDER)] {
            state.diplomacy.relationships[a.nation()][b.nation()] = DiplomaticRelationship::War;
        }
        (state, ship, force)
    }

    #[test]
    fn blockade_turns_back_a_departing_convoy_and_cancels_both_deal_entries_once() {
        let (mut state, ship, _) = convoy(1, BUYER);
        let mut expected = state.rng;
        assert_eq!(expected.next_crt_rand() % 100, 41);
        assert_eq!(expected.next_crt_rand() % 100, 67);
        assert_eq!(state.carry_out_navy_orders_without_tactical_battles(), None);
        assert_eq!(state.rng, expected);
        let buyer = state.nations.major(BUYER);
        let seller = state.nations.major(SELLER);
        assert_eq!((buyer.common.treasury, seller.common.treasury), (1100, 900));
        assert_eq!(buyer.economy.budget_pool_delta, -100);
        assert_eq!(seller.economy.budget_pool_base, -100);
        assert_eq!(
            seller.economy.purchased_items_by_resource[GOODS.resource()],
            4
        );
        for (nation, status) in [(buyer, -123_459), (seller, -123_457)] {
            let line = nation.economy.deal_book[GOODS][0];
            assert_eq!((line.amount, line.unit_price), (0, status));
        }
        assert_eq!(state.ships[&ship].experience, 12);
        assert_eq!(state.battle_reports().len(), 1);
        let report = &state.battle_reports()[0];
        assert_eq!(
            report.kind,
            BattleReportKind::MerchantInterception(OceanZoneId::new(0))
        );
        assert_eq!(report.sides[BattleReportSideSlot::Right].children.len(), 1);
    }

    #[test]
    fn convoy_at_the_foreign_port_can_lose_ships_and_cargo_to_capture_or_sinking() {
        for (seed, captured) in [(22, true), (27, false)] {
            let (mut state, ship, force) = convoy(seed, SELLER);
            state.task_forces[&force].order = TaskForceOrder::Patrol;
            // Only the foreign port opens onto the patrol zone.
            state.ocean.zones.push(ZoneKind::Zone(Zone::default()));
            state.ocean.zones[1].zone_mut().primary_neighbors = vec![OceanZoneId::new(3)];
            let mut expected = state.rng;
            for _ in 0..4 {
                expected.next_crt_rand();
            }
            state.carry_out_navy_orders_without_tactical_battles();
            assert_eq!(state.rng, expected);
            let buyer = state.nations.major(BUYER);
            let raider = state.nations.major(RAIDER);
            assert_eq!(buyer.city.ship_order_count_by_type[ShipType::Trader], 0);
            assert_eq!(
                raider.city.ship_order_count_by_type[ShipType::Trader],
                if captured { 2 } else { 0 }
            );
            assert_eq!(
                buyer.economy.purchased_items_by_resource[GOODS.resource()],
                -4
            );
            assert_eq!(
                raider.economy.purchased_items_by_resource[GOODS.resource()],
                if captured { 4 } else { 0 }
            );
            assert_eq!(buyer.common.treasury, 1000);
            assert_eq!(buyer.economy.deal_book[GOODS][0].unit_price, -123_456);
            assert_eq!(state.ships[&ship].experience, 48);
            let report = &state.battle_reports()[0];
            let details = &report.sides[BattleReportSideSlot::Right].children;
            assert_eq!(details.len(), if captured { 4 } else { 3 });
            assert_eq!(details[0].detail_identity, BATTLE_REPORT_RUPT_IDENTITY);
            assert_eq!(details[0].strength_bucket, 1);
            for row in &details[1..3] {
                assert_eq!(row.kind, BattleReportUnitKind::Ship(ShipType::Trader));
                assert_eq!(row.stock_or_required, i16::from(captured));
            }
            if captured {
                assert_eq!(details[3].detail_identity, BATTLE_REPORT_ITEM_IDENTITY);
                assert_eq!(details[3].stock_or_required, 4);
            }
        }
    }

    #[test]
    fn escort_deterrence_precedes_cleanup_and_consumes_one_roll_per_healthy_ship_per_pass() {
        let (mut state, _, force) = convoy(2, BUYER);
        state.task_forces[&force].aggression = NavalAggression::Cautious;
        let home = state.first_port_zone_for_nation(BUYER.nation()).unwrap();
        let (_, escort) = encounter_force(&mut state, BUYER.nation(), home, TaskForceOrder::Escort);
        let mut expected = state.rng;
        for _ in 0..3 {
            expected.next_crt_rand();
        }
        state.carry_out_navy_orders_without_tactical_battles();
        assert_eq!(state.rng, expected);
        assert!(state.task_force(escort).is_none());
        assert_eq!(
            state.nations.major(BUYER).economy.deal_book[GOODS][0].amount,
            4
        );
        assert_eq!(state.battle_reports().len(), 1);
        let report = &state.battle_reports()[0];
        assert_eq!(
            report.kind,
            BattleReportKind::SeaBattle(OceanZoneId::new(0))
        );
        assert_eq!(report.participant, Some(BattleReportSideSlot::Right));
        assert_eq!(
            report.sides[BattleReportSideSlot::Right].task_force_order,
            Some(TaskForceOrder::Escort)
        );
    }

    #[test]
    fn winning_the_escort_battle_does_not_grant_the_raider_a_second_interception() {
        let (mut state, raider, _) = convoy(27, BUYER);
        let home = state.first_port_zone_for_nation(BUYER.nation()).unwrap();
        let (guard, _) = encounter_force(&mut state, BUYER.nation(), home, TaskForceOrder::Escort);
        // At 0x55842c retail resolves the fight strategically and clears
        // the candidate. This seed sinks the escort in three volleys.
        let mut expected = state.rng;
        for _ in 0..2 + 3 * 6 {
            // Escort and contact, then two tier and four damage rolls per volley.
            expected.next_crt_rand();
        }
        assert_eq!(state.carry_out_navy_orders_without_tactical_battles(), None);
        assert_eq!(state.rng, expected);
        assert_eq!(state.ships[&raider].strength, 158);
        let [report] = state.battle_reports() else {
            panic!("expected only the escort battle")
        };
        assert_eq!(
            report.kind,
            BattleReportKind::SeaBattle(OceanZoneId::new(0))
        );
        assert_eq!(report.participant, Some(BattleReportSideSlot::Left));
        assert_eq!(
            report.sides[BattleReportSideSlot::Right].task_force_order,
            Some(TaskForceOrder::Escort)
        );
        assert!(state.ship(guard).is_none());
        for nation in [BUYER, SELLER] {
            let party = state.nations.major(nation);
            assert_eq!(party.economy.deal_book[GOODS][0].amount, 4);
            assert_eq!(party.common.treasury, 1000);
        }
    }

    #[test]
    fn mixed_escorts_roll_in_toolbar_order_with_older_ships_first_within_a_slot() {
        let (mut state, _, raider) = convoy(1, BUYER);
        let port = state.first_port_zone_for_nation(BUYER.nation()).unwrap();
        let [frigate, line, ironclad, scout] = [
            ShipType::Frigate,
            ShipType::ShipOfTheLine,
            ShipType::AdvancedIronclad,
            ShipType::Raider,
        ]
        .map(|ship_type| {
            state.insert_ship(ShipState {
                ship_type,
                location: port,
                aggression: NavalAggression::Balanced,
                nation: BUYER.nation(),
                name: String::new(),
                strength: ship_stock_cap(ship_type),
                experience: 0,
                selection: ShipSelection::Available,
            })
        });
        state.prepare_to_carry_out_navy_orders();
        state.task_forces[&raider].defeated = true;
        state
            .nations
            .major_mut(BUYER)
            .economy
            .capacities
            .trade_offer = 8;
        let escort = state.task_force_of_ship(frigate).unwrap();
        let mut expected = state.rng;
        // The second pass rolls 69, 24, 78, 58 at a 50% chance.
        for _ in 0..8 {
            expected.next_crt_rand();
        }
        state.resolve_naval_interactions();
        assert_eq!(state.rng, expected);
        assert_eq!(
            state.task_forces[&escort].ships().collect::<Vec<_>>(),
            [
                (line, false),
                (ironclad, true),
                (frigate, false),
                (scout, false)
            ]
        );
    }

    #[test]
    fn a_new_war_cannot_interrupt_a_convoy_until_next_turn() {
        let (mut state, _, _) = convoy(1, BUYER);
        state.diplomacy.relationship_turns[RAIDER.nation()][BUYER.nation()] =
            Some(state.turn.economic_turn as i16);
        let before = state.rng;
        state.carry_out_navy_orders_without_tactical_battles();
        assert_eq!(state.rng, before);
        assert!(state.battle_reports().is_empty());
        state.turn.economic_turn += 1;
        state.carry_out_navy_orders_without_tactical_battles();
        assert_eq!(state.battle_reports().len(), 1);
    }

    #[test]
    fn foreign_ship_creation_uses_player_marker_until_the_fleet_rebuild() {
        let mut state = game_state();
        let sea = OceanZoneId::new(0);
        let center = TileId::new(300);
        let nearby = TileId::new(301);
        state.ocean.zones.push(ZoneKind::Zone(Zone {
            target_tile: Some(center),
            ..Zone::default()
        }));
        for tile in [center, nearby] {
            state.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(sea));
        }
        state.turn.active_nation = NationId::new(3);
        state.insert_named_ship(frigate(
            state.turn.active_nation,
            sea,
            NavalAggression::Cautious,
        ));
        let foreign = frigate(NationId::new(2), sea, NavalAggression::Cautious);
        state.insert_named_ship(foreign.clone());
        state.insert_named_ship(foreign);
        assert_eq!(state.map[center].action, TileAction::try_from_retail(10));
        assert_eq!(state.map[nearby].action, None);
        state.update_naval_occupants();
        assert_eq!(state.map[center].action, TileAction::try_from_retail(9));
    }

    #[test]
    fn fleet_markers_follow_visible_survivors_and_retire_with_their_orders() {
        let mut state = game_state();
        let sea = OceanZoneId::new(0);
        let center = TileId::new(300);
        let nearby = TileId::new(301);
        let invasion = TileId::new(302);
        state.map[invasion].action = TileAction::try_from_retail(10);
        state.map[invasion].invasion_force_index = Some(0);
        state.ocean.zones.push(ZoneKind::Zone(Zone {
            target_tile: Some(center),
            ..Zone::default()
        }));
        for tile in [center, nearby] {
            state.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(sea));
        }
        let player = state.turn.active_nation;
        let (ship, force) = encounter_force(&mut state, player, sea, TaskForceOrder::Patrol);
        state.task_forces[&force].order_marker = Some(center);
        state.map[center].action = TileAction::try_from_retail(5);
        let foreign = NationId::new(2);
        encounter_force(&mut state, foreign, sea, TaskForceOrder::Blockade);

        state.finish_carry_out_navy_orders();
        assert_eq!(state.map[center].action, TileAction::try_from_retail(5));
        assert_eq!(
            state.navy_map_action(nearby, None),
            NavyMapAction::Intelligence(foreign)
        );

        state.remove_ship_completely(ship);
        state.finish_carry_out_navy_orders();
        assert_eq!(state.map[center].action, None);
        assert_eq!(state.map[nearby].action, None);
        assert_eq!(state.map[invasion].action, TileAction::try_from_retail(10));
        assert_eq!(state.map[invasion].invasion_force_index, Some(0));
    }

    #[test]
    fn preparation_splits_unordered_port_ships_into_escort_then_repair() {
        let mut state = game_state();
        let nation = NationId::new(0);
        state.ocean.zones = vec![ZoneKind::PortZone(PortZone {
            zone: Zone::default(),
            port_tile: TileId::new(0),
        })];
        for (index, (ship_type, strength)) in [
            (ShipType::Frigate, 1),
            (ShipType::AdvancedIronclad, i16::MAX),
        ]
        .into_iter()
        .enumerate()
        {
            state.ships.insert(
                ShipId::new(index),
                ShipState {
                    ship_type,
                    location: OceanZoneId::new(0),
                    aggression: NavalAggression::Balanced,
                    nation,
                    name: String::new(),
                    strength,
                    experience: 0,
                    selection: ShipSelection::Available,
                },
            );
        }

        state.prepare_to_carry_out_navy_orders();

        assert_eq!(state.task_forces.len(), 2);
        let mut forces = state.task_forces_in_retail_order();
        let (_, escort) = forces.next().expect("escort force");
        let (_, repair) = forces.next().expect("repair force");
        assert_eq!(escort.order, TaskForceOrder::Escort);
        assert_eq!(
            escort.ships.first().map(|(ship, _)| *ship),
            Some(ShipId::new(1))
        );
        assert_eq!(repair.order, TaskForceOrder::Repair);
        assert_eq!(
            repair.ships.first().map(|(ship, _)| *ship),
            Some(ShipId::new(0))
        );
        assert_eq!(
            state.task_force_of_ship(ShipId::new(0)),
            Some(TaskForceId::new(1))
        );
        assert_eq!(
            state.task_force_of_ship(ShipId::new(1)),
            Some(TaskForceId::new(2))
        );
    }

    #[test]
    fn transferring_the_first_ship_of_a_mission_does_not_leave_a_sunk_flagship() {
        let mut state = game_state();
        let nation = NationId::new(0);
        let zone = OceanZoneId::new(0);
        let (ship, old) = encounter_force(&mut state, nation, zone, TaskForceOrder::Patrol);
        let (companion, _) = encounter_force(&mut state, nation, zone, TaskForceOrder::Escort);
        state.reassign_ship_to_force(companion, old);
        let new = state.create_task_force(zone, nation, ship);
        assert_eq!(state.task_force_of_ship(ship), Some(new));
        assert_eq!(state.task_forces[&old].flagship, Some(companion));
        state.remove_ship_completely(ship);
        assert!(state.task_force_of_ship(ship).is_none());
        assert_eq!(state.task_forces[&new].flagship, None);
        state.reassign_ship_to_force(companion, new);
        assert_eq!(state.task_forces[&new].flagship, Some(companion));
    }

    #[test]
    fn freeing_a_task_force_does_not_retarget_later_references_or_reuse_its_id() {
        let mut state = game_state();
        let nation = NationId::new(0);
        let (_, removed) = encounter_force(
            &mut state,
            nation,
            OceanZoneId::new(0),
            TaskForceOrder::Patrol,
        );
        let (survivor_ship, survivor) = encounter_force(
            &mut state,
            nation,
            OceanZoneId::new(1),
            TaskForceOrder::Patrol,
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionState {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(1)),
                    resolved_port_zone: None,
                    selected_ship: Some(survivor_ship),
                    task_force: Some(survivor),
                    state: NavyMissionSelection::ExecuteAtTarget,
                    required_equipage_bits: [0; 4],
                    ships: [(survivor_ship, false)].into_iter().collect(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );

        state.free_task_force(removed);

        assert!(state.task_forces.contains_key(&survivor));
        assert_eq!(state.task_force_of_ship(survivor_ship), Some(survivor));
        assert_eq!(
            state.missions[&mission]
                .data
                .navy()
                .expect("navy mission")
                .task_force,
            Some(survivor)
        );

        let ship = state.object_ids.ship();
        state.ships.insert(
            ship,
            frigate(nation, OceanZoneId::new(2), NavalAggression::Balanced),
        );
        let replacement = state.create_task_force(OceanZoneId::new(2), nation, ship);
        assert_ne!(replacement, removed);

        state.remove_mission(mission);
        assert!(state.ship(survivor_ship).is_some());
        assert_eq!(state.task_force_of_ship(survivor_ship), None);
        assert!(!state.task_forces.contains_key(&survivor));
        assert!(state.task_forces.contains_key(&replacement));
    }

    #[test]
    fn naval_encounters_resume_from_the_retained_pair_cursor() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        let [(_, first_attacker), (_, first_defender)] =
            opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let [(_, second_attacker), (_, second_defender)] =
            opposing_forces(&mut state, attacker, defender, OceanZoneId::new(1));

        let first = state.carry_out_navy_orders().expect("first encounter");
        assert_eq!(first.battle.attacker, first_attacker);
        assert_eq!(first.battle.defender, first_defender);
        let second = state.resume_navy_orders(first).expect("second encounter");
        assert_eq!(second.battle.attacker, second_attacker);
        assert_eq!(second.battle.defender, second_defender);
    }

    #[test]
    fn pending_encounter_initializes_the_recovered_headless_navy_battle_once() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.turn.active_nation = attacker;
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        let [
            (attacker_ship, attacker_force),
            (defender_ship, defender_force),
        ] = opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let continuation = state.carry_out_navy_orders().expect("player encounter");
        assert_eq!(continuation.battle.attacker, attacker_force);
        assert_eq!(continuation.battle.defender, defender_force);
        state.continuation = crate::turn_flow::TurnContinuation::NavalBattle(continuation);

        let mut expected_rng = state.rng;
        expected_rng.next_crt_rand();
        expected_rng.next_crt_rand();
        let rotation = (expected_rng.next_crt_rand() % 6) as usize;
        let battle = state.ensure_navy_battle();
        assert_eq!(
            battle.units().map(|unit| unit.ship).collect::<Vec<_>>(),
            vec![attacker_ship, defender_ship]
        );
        assert_eq!(battle.current_side(), crate::BattleSide::Attacker);
        assert_eq!(battle.stage(), crate::NavyBattleStage::Deploying);
        assert_eq!(
            battle.selected_unit().map(|unit| unit.ship),
            Some(attacker_ship)
        );
        let units: Vec<_> = battle.units().collect();
        assert_eq!(units[0].tile(), None);
        assert_eq!(
            units[1].tile(),
            None,
            "auto-deploy origin 0x29 is row 1 under tile/29, not defender rows 5..=6"
        );
        assert_eq!(battle.battlefield_column_count(), 16);
        assert_eq!(battle.move_cost_rotation_start(), rotation);
        for (offset, cost) in [15, 10, 20, 40, 20, 10].into_iter().enumerate() {
            assert_eq!(
                battle.move_costs_by_direction()[(rotation + offset) % 6],
                cost
            );
        }
        assert_eq!(state.rng, expected_rng);
        state.ensure_navy_battle();
        assert_eq!(
            state.rng, expected_rng,
            "idempotent initialization consumes no RNG"
        );

        let encoded = serde_json::to_vec(&state).expect("serialize navy battle");
        let restored: GameState =
            serde_json::from_slice(&encoded).expect("deserialize navy battle");
        assert_eq!(restored.navy_battle(), state.navy_battle());
    }

    #[test]
    fn serialized_naval_resume_survives_task_force_queue_mutation() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let [(_, expected_attacker), (_, expected_defender)] =
            opposing_forces(&mut state, attacker, defender, OceanZoneId::new(1));

        let first = state.carry_out_navy_orders().expect("first encounter");
        let encoded = serde_json::to_string(&first).expect("serialize continuation");
        let first: NavyOrdersContinuation =
            serde_json::from_str(&encoded).expect("deserialize continuation");

        let loose_ship = state.object_ids.ship();
        state.ships.insert(
            loose_ship,
            frigate(attacker, OceanZoneId::new(9), NavalAggression::Balanced),
        );
        let inserted = state.create_task_force(OceanZoneId::new(9), attacker, loose_ship);
        assert_eq!(state.task_forces.last().map(|(id, _)| *id), Some(inserted));

        let second = state.resume_navy_orders(first).expect("second encounter");
        assert_eq!(second.battle.attacker, expected_attacker);
        assert_eq!(second.battle.defender, expected_defender);
    }

    #[test]
    fn invalid_navy_pass_cannot_deserialize_as_completed_execution() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let continuation = state.carry_out_navy_orders().expect("encounter");
        let mut value = serde_json::to_value(continuation).expect("serialize continuation");
        value["pass"] = serde_json::Value::String("invalid".into());
        assert!(serde_json::from_value::<NavyOrdersContinuation>(value).is_err());
    }

    #[test]
    fn sinking_non_contiguous_ships_preserves_survivor_identity() {
        let mut state = game_state();
        let nation = NationId::new(1);
        let (first_ship, force) = encounter_force(
            &mut state,
            nation,
            OceanZoneId::new(0),
            TaskForceOrder::Patrol,
        );
        let mut ships = vec![first_ship];
        for _ in 0..3 {
            let ship = state.object_ids.ship();
            state.ships.insert(
                ship,
                frigate(nation, OceanZoneId::new(0), NavalAggression::Balanced),
            );
            state.reassign_ship_to_force(ship, force);
            ships.push(ship);
        }
        state.admirals = ships
            .iter()
            .copied()
            .map(|ship| {
                let admiral = state.object_ids.admiral();
                (
                    admiral,
                    AdmiralState {
                        nation,
                        name: String::new(),
                        experience: 0,
                        ship: Some(ship),
                    },
                )
            })
            .collect();
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionState {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(0)),
                    resolved_port_zone: None,
                    selected_ship: Some(ships[2]),
                    task_force: Some(force),
                    state: NavyMissionSelection::ExecuteAtTarget,
                    required_equipage_bits: [0; 4],
                    ships: ships.iter().copied().map(|ship| (ship, false)).collect(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );
        state.ship_mut(ships[1]).expect("ship exists").strength = 0;
        state.ship_mut(ships[3]).expect("ship exists").strength = 0;

        state.prune_sunk_force_ships(force);

        assert_eq!(
            state.ships.keys().copied().collect::<Vec<_>>(),
            vec![ships[0], ships[2]]
        );
        let survivors = state.task_force(force).expect("force survives");
        assert_eq!(
            survivors.ships().collect::<Vec<_>>(),
            [(ships[2], true), (ships[0], true)]
        );
        assert_eq!(survivors.flagship(), Some(ships[2]));
        assert_eq!(
            state.admirals.values().next().map(|admiral| admiral.ship),
            Some(Some(ships[0]))
        );
        assert_eq!(
            state.admirals.values().nth(1).map(|admiral| admiral.ship),
            Some(None)
        );
        assert_eq!(
            state.admirals.values().nth(2).map(|admiral| admiral.ship),
            Some(Some(ships[2]))
        );
        assert_eq!(
            state.admirals.values().nth(3).map(|admiral| admiral.ship),
            Some(None)
        );
        let navy = state.missions[&mission].data.navy().expect("navy mission");
        assert_eq!(navy.selected_ship, Some(ships[2]));
        assert_eq!(
            navy.ships.keys().copied().collect::<Vec<_>>(),
            vec![ships[0], ships[2]]
        );
    }

    #[test]
    fn naval_tier_exhaustion_before_the_first_volley_uses_withdrawal_thresholds() {
        // Retail DoMilitary probes with two frigates. The cautious attacker
        // consumes an extra draw when it tries to evade before the battle.
        use BattleReportSideSlot::{Left, Right};
        use NavalAggression::{Balanced, Cautious};
        for (experience, aggression, winner, rng) in [
            ([0, 100], Balanced, Some(Right), 1_690_128_974),
            ([400, 200], Balanced, Some(Left), 1_690_128_974),
            ([300, 200], Cautious, None, 313_876_441),
        ] {
            let mut state = game_state();
            state.rng.seed_crt(0x1234);
            let active = state.turn.active_nation;
            let enemy = NationId::new(1);
            state.diplomacy.relationships[enemy][active] = DiplomaticRelationship::War;
            let forces = opposing_forces(&mut state, active, enemy, OceanZoneId::new(0));
            state.task_forces[&forces[0].1].aggression = aggression;
            for ((ship, force), experience) in forces.into_iter().zip(experience) {
                state.ships[&ship].strength = 100;
                state.admirals.insert(
                    state.object_ids.admiral(),
                    AdmiralState {
                        nation: state.task_forces[&force].nation,
                        name: String::new(),
                        experience,
                        ship: Some(ship),
                    },
                );
            }
            assert_eq!(state.do_military(), None);
            assert_eq!(state.battle_reports()[0].participant, winner);
            assert_eq!(state.rng.crt_rand.state(), rng);
            for (index, (ship, force)) in forces.into_iter().enumerate() {
                let won = Some([Left, Right][index]) == winner;
                assert_eq!(state.task_forces[&force].defeated, winner.is_some() && !won);
                assert_eq!(state.ships[&ship].strength, 100);
                assert_eq!(state.ships[&ship].experience, if won { 3 } else { 0 });
                assert_eq!(
                    state.admirals[index].experience,
                    experience[index] + i16::from(won)
                );
            }
        }
    }

    #[test]
    fn simultaneous_naval_losses_defeat_both_forces_without_a_winner() {
        let mut state = game_state();
        state.rng.seed_crt(0x1234);
        let forces = opposing_forces(
            &mut state,
            NationId::new(0),
            NationId::new(1),
            OceanZoneId::new(0),
        );
        for (ship, force) in forces {
            state.ships[&ship].strength = 1;
            state.task_forces[&force].aggression = NavalAggression::Aggressive;
        }
        state.resolve_strategic_naval_battle(forces[0].1, forces[1].1);
        let report = &state.battle_reports()[0];
        assert_eq!(report.participant, None);
        for ((ship, force), side) in forces.into_iter().zip(report.sides.values()) {
            assert!(state.ship(ship).is_none());
            assert!(state.task_forces[&force].defeated);
            assert_eq!(side.children[0].stock_or_required, 0);
        }
    }

    #[test]
    fn naval_encounter_between_inactive_nations_resolves_without_a_turn_stop() {
        let mut state = game_state();
        let left = NationId::new(1);
        let right = NationId::new(2);
        state.diplomacy.relationships[right][left] = DiplomaticRelationship::War;
        opposing_forces(&mut state, left, right, OceanZoneId::new(0));
        let rng_before = state.rng;

        assert_eq!(state.carry_out_navy_orders(), None);
        assert_ne!(state.rng, rng_before);
    }

    #[test]
    fn retail_production_resolves_an_active_nation_naval_encounter_strategically() {
        let mut state = game_state();
        let active = NationId::new(0);
        let enemy = NationId::new(1);
        state.turn.active_nation = active;
        state.diplomacy.relationships[enemy][active] = DiplomaticRelationship::War;
        opposing_forces(&mut state, active, enemy, OceanZoneId::new(0));
        let rng_before = state.rng;

        assert_eq!(state.do_military(), None);
        assert_ne!(state.rng, rng_before);
        assert!(state.navy_battle().is_none());
    }

    #[test]
    fn control_sea_give_orders_sails_an_assigned_frigate_one_descriptor_hop() {
        let mut state = game_state();
        let nation = NationId::new(0);
        state.ocean.zones = vec![
            ZoneKind::Zone(zone(vec![OceanZoneId::new(1)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(0), OceanZoneId::new(2)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(1), OceanZoneId::new(3)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(2), OceanZoneId::new(4)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(3)])),
        ];
        state.ships.insert(
            ShipId::new(0),
            frigate(nation, OceanZoneId::new(0), NavalAggression::Cautious),
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionState {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(4)),
                    resolved_port_zone: None,
                    selected_ship: None,
                    task_force: None,
                    state: NavyMissionSelection::ExecuteAtTarget,
                    required_equipage_bits: [0; 4],
                    ships: [(ShipId::new(0), false)].into_iter().collect(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );
        state.give_navy_mission_orders(mission);
        let force = state
            .task_force_of_ship(ShipId::new(0))
            .expect("assigned ship has a task force");
        assert_eq!(state.task_forces[&force].order, TaskForceOrder::Sail);
        let _ = state.carry_out_navy_orders();
        assert_eq!(state.ships[&ShipId::new(0)].location, OceanZoneId::new(3));
        assert!(
            state.task_forces.is_empty(),
            "sail orders are stragglers after CarryOutOrders"
        );

        state.give_navy_mission_orders(mission);
        let _ = state.carry_out_navy_orders();
        assert_eq!(state.ships[&ShipId::new(0)].location, OceanZoneId::new(4));
        state.give_navy_mission_orders(mission);
        let patrol = state.missions[&mission]
            .data
            .navy()
            .unwrap()
            .task_force
            .unwrap();
        let forces: Vec<_> = state
            .task_forces
            .iter()
            .filter_map(|(&id, force)| force.ships.contains_key(&ShipId::new(0)).then_some(id))
            .collect();
        assert_eq!(
            forces,
            [patrol],
            "the mission took the ship from its sail force"
        );
    }
}
