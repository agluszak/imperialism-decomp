use super::*;

/// Player orders carry their required targets. Only an invasion can name a province.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyOrder {
    Sail(OceanZoneId),
    Patrol,
    Marines(ProvinceId),
    Blockade(OceanZoneId),
    Repair,
    Evade,
}

/// `TNavyToolbarCluster` class buckets (`cls0..cls3`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NavyToolbarCounts {
    pub available: NavyToolbarClassTable<i16>,
    pub selected: NavyToolbarClassTable<i16>,
}

fn toolbar_class(ship_type: ShipType) -> Option<NavyToolbarClass> {
    NAVY_DESCRIPTORS[ship_type].toolbar_class
}

impl GameState {
    /// `TTaskForce::Select(TShip*, activeFlag)`.
    pub fn set_task_force_ship_selected(
        &mut self,
        force: TaskForceId,
        ship: ShipId,
        selected: bool,
    ) {
        self.update_ship_selection(force, ship, |_| selected);
    }

    /// The roster may stay open across multiple clicks or a toolbar change.
    pub fn toggle_task_force_ship(
        &mut self,
        force: TaskForceId,
        ship: ShipId,
    ) -> Result<bool, OrderRefused> {
        self.update_ship_selection(force, ship, |selected| !selected)
            .ok_or(OrderRefused)
    }

    fn update_ship_selection(
        &mut self,
        force: TaskForceId,
        ship: ShipId,
        update: impl FnOnce(bool) -> bool,
    ) -> Option<bool> {
        let node = self.task_force_mut(force)?.ships.get_mut(&ship)?;
        let selected = update(*node);
        *node = selected;
        if selected && let Some(state) = self.ship_mut(ship) {
            state.selection = ShipSelection::Available;
        }
        Some(selected)
    }

    /// `TTaskForce::Select(toolbarSlot, activeFlag)`.
    pub fn select_task_force_toolbar_class(
        &mut self,
        force: TaskForceId,
        class: NavyToolbarClass,
        selecting: bool,
    ) -> Result<(), OrderRefused> {
        let Some(entry) = self.task_force(force) else {
            return Err(OrderRefused);
        };
        let Some(ship_id) = entry.ships.iter().find_map(|(&ship_id, &selected)| {
            let ship = self.ship(ship_id)?;
            (toolbar_class(ship.ship_type) == Some(class) && selected != selecting)
                .then_some(ship_id)
        }) else {
            return Err(OrderRefused);
        };
        self.set_task_force_ship_selected(force, ship_id, selecting);
        Ok(())
    }

    /// `TTaskForce::GetSelected` plus `shipCountsByToolbarSlot`.
    pub fn navy_toolbar_counts(&self, force: Option<TaskForceId>) -> NavyToolbarCounts {
        let Some(force) = force.and_then(|id| self.task_force(id)) else {
            return NavyToolbarCounts {
                available: NavyToolbarClassTable::default(),
                selected: NavyToolbarClassTable::from_array([-1; 4]),
            };
        };
        let mut counts = NavyToolbarCounts {
            available: NavyToolbarClassTable::default(),
            selected: NavyToolbarClassTable::default(),
        };
        for (&ship_id, &selected) in &force.ships {
            let Some(ship) = self.ship(ship_id) else {
                continue;
            };
            if let Some(class) = toolbar_class(ship.ship_type) {
                counts.available[class] += 1;
                if selected {
                    counts.selected[class] += 1;
                }
            }
        }
        counts
    }

    /// `TTaskForce::SetAggression`.
    pub fn set_task_force_aggression(
        &mut self,
        force: TaskForceId,
        aggression: NavalAggression,
    ) -> Result<(), OrderRefused> {
        let entry = self.task_force_mut(force).ok_or(OrderRefused)?;
        entry.aggression = aggression;
        Ok(())
    }

    /// `TTaskForce::IsValidTarget(TZone*)`.
    pub fn navy_zone_is_valid_target(&self, force: TaskForceId, zone: OceanZoneId) -> bool {
        let Some(entry) = self.task_force(force) else {
            return false;
        };
        let Some(range) = self.slowest_selected_speed(entry) else {
            return false;
        };
        i32::from(hop_distance(
            &self.zone_hop_distances_from(entry.location),
            zone,
        )) <= range
    }

    /// `TTaskForce::IsValidTarget(Province*)`.
    pub fn navy_province_is_valid_target(&self, force: TaskForceId, province: ProvinceId) -> bool {
        let Some(entry) = self.task_force(force) else {
            return false;
        };
        entry.ships.values().any(|&selected| selected)
            && self.map.provinces[province].navy_order_reachable
    }

    /// Drop unselected ships (`FreeAvailables`) and commit the order.
    pub fn submit_navy_order(&mut self, force: TaskForceId, order: NavyOrder) -> bool {
        self.prune_inactive_ships(force);
        let Some(entry) = self.task_force_mut(force) else {
            return false;
        };
        if entry.ships.is_empty() {
            self.free_task_force(force);
            return false;
        }
        (entry.order, entry.target) = match order {
            NavyOrder::Sail(zone) => (TaskForceOrder::Sail, TaskForceTarget::Zone(zone)),
            NavyOrder::Patrol => (TaskForceOrder::Patrol, TaskForceTarget::None),
            NavyOrder::Marines(province) => {
                (TaskForceOrder::Marines, TaskForceTarget::Province(province))
            }
            NavyOrder::Blockade(zone) => (TaskForceOrder::Blockade, TaskForceTarget::Zone(zone)),
            NavyOrder::Repair => (TaskForceOrder::Repair, TaskForceTarget::None),
            NavyOrder::Evade => (TaskForceOrder::Evade, TaskForceTarget::None),
        };
        self.create_order_marker(force);
        self.refresh_task_force_zone_focus(force);
        true
    }

    /// `TTaskForce::DropShips(reserveExtraSlot)`.
    pub(crate) fn drop_task_force_ships(&mut self, force: TaskForceId, reserve_extra: bool) {
        let Some(entry) = self.task_forces.get(&force) else {
            return;
        };
        let selection = if reserve_extra {
            ShipSelection::Transient
        } else {
            ShipSelection::Reserved
        };
        for (ship, selected) in entry.ships() {
            if selected {
                self.ships[&ship].selection = selection;
            }
        }
        self.fill_task_force_from_loose_ships(entry.location, entry.nation, Some(force));
    }

    pub fn cancel_task_force(&mut self, force: TaskForceId) -> Option<TileId> {
        let zone = self.task_force(force)?.location;
        self.free_task_force(force);
        self.ocean
            .zones
            .get(usize::from(zone.get()))?
            .zone()
            .target_tile
    }

    /// `TNavyMgr::FreeShipsOf` (0x00556f60): cancel every queued force for `nation`.
    pub(crate) fn free_ships_of(&mut self, nation: NationId) {
        while let Some(force) = self
            .task_forces
            .iter()
            .find_map(|(&id, force)| (force.nation == nation).then_some(id))
        {
            self.free_task_force(force);
        }
        for ship in self.ships.values_mut() {
            if ship.nation == nation {
                ship.selection = ShipSelection::Available;
            }
        }
    }

    /// Highest enabled ship type in one retail navy-toolbar class.
    pub fn navy_toolbar_class_ship_type(&self, class: NavyToolbarClass) -> Option<ShipType> {
        for slot in IndustryCapabilitySlot::ALL.into_iter().rev().skip(1) {
            if let Some(ship_type) = ShipType::from_index(slot.retail())
                && NAVY_DESCRIPTORS[ship_type].toolbar_class == Some(class)
                && self.technology.industry_enabled_by_slot[slot]
            {
                return Some(ship_type);
            }
        }
        None
    }

    /// `TOcean::GetLinkedZoneForSeaTile`.
    pub fn zone_for_sea_tile(&self, tile: TileId) -> Option<OceanZoneId> {
        self.ocean
            .linked_zone_for_tile(&self.map, tile)
            .filter(|zone| usize::from(zone.get()) < self.ocean.zones.len())
    }

    /// `TZone::AssembleTaskForce` builds a new force from unassigned ships only.
    pub fn demand_task_force_for_zone(
        &mut self,
        zone: OceanZoneId,
        nation: NationId,
    ) -> Option<TaskForceId> {
        let force = self.fill_task_force_from_loose_ships(zone, nation, None)?;
        self.democratically_determine_aggression(force);
        Some(force)
    }

    /// `TZone::CanDisplayMapOrderEntryInCurrentContext` walk via `prev18`.
    pub fn next_navy_order_zone(
        &self,
        nation: NationId,
        from: Option<OceanZoneId>,
    ) -> Option<OceanZoneId> {
        let end = from.map_or(self.ocean.zones.len(), |zone| usize::from(zone.get()));
        if end > self.ocean.zones.len() {
            return None;
        }
        (0..end)
            .rev()
            .map(|index| OceanZoneId::new(index as u16))
            .find(|&zone| self.zone_can_display_map_order(zone, nation))
    }

    fn zone_can_display_map_order(&self, zone: OceanZoneId, nation: NationId) -> bool {
        self.loose_ships_at(zone, nation)
            .any(|id| self.ships[&id].selection == ShipSelection::Available)
    }

    /// `TZone::ScoreCoastalTile` (0x0055ff70).
    pub(crate) fn coastal_tile_score(
        &self,
        tile: TileId,
        zone: OceanZoneId,
        province: ProvinceId,
    ) -> i32 {
        if self.map[tile].terrain != TerrainKind::Water || self.map[tile].action.is_some() {
            return 0;
        }
        if self.ocean.linked_zone_for_tile(&self.map, tile) != Some(zone) {
            return 1000;
        }
        let mut score = 5000;
        for neighbor in self.map.geometry().neighbors(tile).into_iter().flatten() {
            if self.map[neighbor].terrain == TerrainKind::Water {
                if self.ocean.linked_zone_for_tile(&self.map, neighbor) != Some(zone) {
                    score -= 1;
                }
            } else if self.map[neighbor].province == Some(province) {
                score += 100;
            } else {
                score -= 10;
            }
        }
        score
    }

    /// `TZone::PickInvasionIngotTile` walks eleven rings around the first coastal
    /// tile. Ties keep the earlier tile, including the center of the spiral.
    pub(super) fn pick_invasion_marker(
        &self,
        zone: OceanZoneId,
        province: ProvinceId,
    ) -> Option<TileId> {
        let geometry = self.map.geometry();
        let mut best = TileId::all()
            .find(|&tile| {
                self.map[tile].terrain == TerrainKind::Water
                    && self.ocean.linked_zone_for_tile(&self.map, tile) == Some(zone)
                    && geometry
                        .neighbors(tile)
                        .into_iter()
                        .flatten()
                        .any(|neighbor| {
                            self.map[neighbor].terrain != TerrainKind::Water
                                && self.map[neighbor].province == Some(province)
                        })
            })
            .or_else(|| {
                let center = self
                    .ocean
                    .zones
                    .get(usize::from(zone.get()))?
                    .zone()
                    .target_tile?;
                TileId::try_new(center.get() + STRATEGIC_MAP_WIDTH)
            })?;
        let mut best_score = self.coastal_tile_score(best, zone, province);
        let (row, column) = geometry.row_column(best);
        let mut position = (i32::from(row), i32::from(column));
        for radius in 1..12 {
            position = geometry.step(position, HexDirection::West);
            for direction in HexDirection::ALL {
                for _ in 0..radius {
                    position = geometry.step(position, direction);
                    let Some(tile) = geometry.tile_at(position) else {
                        continue;
                    };
                    let score = self.coastal_tile_score(tile, zone, province);
                    if score > best_score {
                        best = tile;
                        best_score = score;
                    }
                }
            }
        }
        Some(best)
    }

    /// `TTaskForce::CreateIngot` (0x00556410). Evade/repair leave the marker unset.
    fn create_order_marker(&mut self, force: TaskForceId) {
        self.destroy_order_marker(force);
        let Some((order, target, location)) = self
            .task_force(force)
            .map(|entry| (entry.order, entry.target, entry.location))
        else {
            return;
        };
        let target_tile = |zone: OceanZoneId| {
            self.ocean
                .zones
                .get(usize::from(zone.get()))?
                .zone()
                .target_tile
        };
        let (action, tile) = match (order, target) {
            (TaskForceOrder::Sail, TaskForceTarget::Zone(zone)) => (4, target_tile(zone)),
            (TaskForceOrder::Blockade, TaskForceTarget::Zone(zone)) => (2, target_tile(zone)),
            (TaskForceOrder::Patrol, _) => (5, target_tile(location)),
            (TaskForceOrder::Marines, TaskForceTarget::Province(province)) => {
                (6, self.pick_invasion_marker(location, province))
            }
            _ => return,
        };
        if let Some(tile) = tile {
            self.task_forces[&force].order_marker = Some(tile);
            self.map[tile].action = TileAction::try_from_retail(action);
        }
    }

    /// `TOcean::FinalizeQueuedMapOrderEntry` / `TZone::ShowFocusIngot`.
    fn refresh_task_force_zone_focus(&mut self, force: TaskForceId) {
        let Some((zone, nation)) = self
            .task_force(force)
            .map(|entry| (entry.location, entry.nation))
        else {
            return;
        };
        self.refresh_zone_focus(zone, nation);
    }

    pub(crate) fn refresh_zone_focus(&mut self, zone: OceanZoneId, nation: NationId) {
        let has_loose_ship = self.loose_ships_at(zone, nation).next().is_some();
        let Some(zone) = self.ocean.zones.get(usize::from(zone.get())) else {
            return;
        };
        let Some(active_tile) = zone.zone().active_tile else {
            return;
        };
        let currently_shown = self.map[active_tile]
            .action
            .is_some_and(|action| action.retail() >= 0);
        if currently_shown == has_loose_ship {
            return;
        }
        let sign = if has_loose_ship { 1 } else { -1 };
        if matches!(zone, ZoneKind::PortZone(_)) {
            self.map[active_tile].action = TileAction::try_from_retail(sign * 14);
            return;
        }
        self.map[active_tile].action = TileAction::try_from_retail(sign * 16);
        let geometry = self.map.geometry();
        let Some(north_west) = geometry.neighbor(active_tile, HexDirection::NorthWest) else {
            return;
        };
        self.map[north_west].action = TileAction::try_from_retail(sign * 18);
        if let Some(north_east) = geometry.neighbor(north_west, HexDirection::NorthEast) {
            self.map[north_east].action = TileAction::try_from_retail(sign * 20);
        }
    }

    /// `TTaskForce::DestroyIngot` (0x005564f0).
    fn destroy_order_marker(&mut self, force: TaskForceId) {
        if let Some(entry) = self.task_force_mut(force)
            && let Some(tile) = entry.order_marker.take()
        {
            self.map[tile].action = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use indexmap::IndexMap;

    fn two_selected_frigates() -> (GameState, TaskForceId, ShipId, ShipId) {
        let mut state = game_state();
        let first = state.object_ids.ship();
        let second = state.object_ids.ship();
        let force = state.object_ids.task_force();
        let location = OceanZoneId::new(0);
        let nation = NationId::new(0);
        let ship = |name: &str| ShipState {
            ship_type: ShipType::Frigate,
            location,
            aggression: NavalAggression::Balanced,
            nation,
            name: name.to_string(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        };
        state.ships.insert(first, ship("Alpha"));
        state.ships.insert(second, ship("Beta"));
        state.task_forces.insert(
            force,
            TaskForceState::from_parts(
                NavalAggression::Balanced,
                TaskForceOrder::None,
                TaskForceTarget::None,
                location,
                nation,
                false,
                None,
                [(first, true), (second, true)]
                    .into_iter()
                    .collect::<IndexMap<_, _>>(),
            ),
        );
        (state, force, first, second)
    }

    #[test]
    fn invasion_marker_prefers_more_target_coast_and_skips_occupied_water() {
        let (mut game, force, _, _) = two_selected_frigates();
        let zone = OceanZoneId::new(0);
        let province = ProvinceId::new(0);
        for tile in &mut game.map.tiles[..] {
            tile.terrain = TerrainKind::Water;
            tile.owner_nation = Some(TileOwnerTag::from_ocean_zone(zone));
        }
        for tile in [TileId::new(3270), TileId::new(3271)] {
            game.map[tile].terrain = TerrainKind::Plains;
            game.map[tile].province = Some(province);
        }
        let first = TileId::new(3161);
        let best = TileId::new(3162);
        assert_eq!(game.coastal_tile_score(first, zone, province), 5100);
        assert_eq!(game.coastal_tile_score(best, zone, province), 5200);
        game.task_forces[&force].order = TaskForceOrder::Marines;
        game.task_forces[&force].target = TaskForceTarget::Province(province);
        game.create_order_marker(force);
        assert_eq!(game.task_forces[&force].order_marker, Some(best));
        assert_eq!(game.coastal_tile_score(best, zone, province), 0);
        assert_eq!(
            game.pick_invasion_marker(zone, province),
            Some(TileId::new(3378))
        );
    }

    #[test]
    fn assembly_and_refill_order_the_live_roster_by_toolbar_slot() {
        let (mut game, old, first, second) = two_selected_frigates();
        game.free_task_force(old);
        let zone = OceanZoneId::new(0);
        let nation = NationId::new(0);
        let ironclad = game.insert_ship(ShipState {
            ship_type: ShipType::AdvancedIronclad,
            ..game.ships[&first].clone()
        });
        let force = game.demand_task_force_for_zone(zone, nation).unwrap();
        let roster = |game: &GameState| game.task_forces[&force].ships().collect::<Vec<_>>();
        assert_eq!(
            roster(&game),
            [(ironclad, true), (first, true), (second, true)]
        );

        assert_eq!(game.task_forces[&force].flagship(), Some(ironclad));

        let reinforcement = game.insert_ship(game.ships[&first].clone());
        game.drop_task_force_ships(force, false);
        assert_eq!(
            roster(&game),
            [
                (ironclad, false),
                (reinforcement, true),
                (first, false),
                (second, false)
            ]
        );
        game.set_task_force_ship_selected(force, ironclad, true);
        assert!(game.submit_navy_order(force, NavyOrder::Evade));
        assert_eq!(roster(&game), [(ironclad, true), (reinforcement, true)]);
        assert_eq!(game.task_force_of_ship(first), None);
        assert_eq!(game.task_force_of_ship(second), None);
    }

    #[test]
    fn roster_toggles_the_live_ship_and_only_selection_releases_a_reservation() {
        let (mut game, force, first, second) = two_selected_frigates();
        game.ship_mut(first).unwrap().selection = ShipSelection::Reserved;
        assert_eq!(game.toggle_task_force_ship(force, first), Ok(false));
        assert_eq!(game.ship(first).unwrap().selection, ShipSelection::Reserved);
        assert_eq!(game.toggle_task_force_ship(force, first), Ok(true));
        assert_eq!(
            game.ship(first).unwrap().selection,
            ShipSelection::Available
        );
        assert!(
            game.select_task_force_toolbar_class(force, NavyToolbarClass::Class1, false)
                .is_ok()
        );
        assert_eq!(game.toggle_task_force_ship(force, first), Ok(true));
        assert!(
            game.task_force(force)
                .unwrap()
                .ships()
                .eq([(first, true), (second, true)])
        );
        let absent = game.object_ids.ship();
        assert_eq!(
            game.toggle_task_force_ship(force, absent),
            Err(OrderRefused)
        );
    }

    #[test]
    fn navy_toolbar_without_a_force_has_no_available_ships_and_disabled_selections() {
        let counts = game_state().navy_toolbar_counts(None);
        assert_eq!(counts.available.into_array(), [0; 4]);
        assert_eq!(counts.selected.into_array(), [-1; 4]);
    }

    #[test]
    fn deselecting_a_ship_updates_toolbar_counts_without_submitting_an_order() {
        let (mut state, force, first, second) = two_selected_frigates();
        let before = state.navy_toolbar_counts(Some(force));
        assert_eq!(before.available[NavyToolbarClass::Class1], 2);
        assert_eq!(before.selected[NavyToolbarClass::Class1], 2);
        let order = state.task_force(force).map(|entry| entry.order);
        assert_eq!(order, Some(TaskForceOrder::None));

        state.set_task_force_ship_selected(force, first, false);
        let after = state.navy_toolbar_counts(Some(force));
        assert_eq!(after.available[NavyToolbarClass::Class1], 2);
        assert_eq!(after.selected[NavyToolbarClass::Class1], 1);
        assert_eq!(
            state.task_force(force).map(|entry| entry.order),
            Some(TaskForceOrder::None)
        );

        state.set_task_force_ship_selected(force, first, true);
        let restored = state.navy_toolbar_counts(Some(force));
        assert_eq!(restored.selected[NavyToolbarClass::Class1], 2);
        assert!(
            state
                .task_force(force)
                .is_some_and(|entry| entry.ships().eq([(first, true), (second, true)]))
        );
    }

    #[test]
    fn focus_after_a_partial_order_assembles_only_the_remaining_loose_ships() {
        let (mut game, committed, sailing, loose) = two_selected_frigates();
        let zone = OceanZoneId::new(0);
        let destination = OceanZoneId::new(1);
        let marker = TileId::new(1);
        game.ocean.zones = vec![ZoneKind::Zone(Zone::default()); 2];
        game.ocean.zones[1].zone_mut().target_tile = Some(marker);
        game.set_task_force_ship_selected(committed, loose, false);
        assert!(game.submit_navy_order(committed, NavyOrder::Sail(destination)));
        let order = game.task_forces[&committed].clone();

        let temporary = game.focus_navy_zone(zone).force().unwrap();
        assert_ne!(temporary, committed);
        assert!(game.task_forces[&temporary].ships().eq([(loose, true)]));
        assert_eq!(game.task_force_of_ship(sailing), Some(committed));
        assert_eq!(game.focus_navy_zone(zone), NavyFocus::Zone(zone));

        // A stale selection must not retarget a force which now has orders.
        let tile = TileId::new(2);
        game.map[tile].action = TileAction::try_from_retail(16);
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(destination));
        let stale = StrategicSelection::Navy(Some(NavyFocus::Force(committed)));
        assert_eq!(
            game.resolve_strategic_click(stale, tile).into_inner(),
            StrategicMapClick::SelectZone(NavyFocus::Zone(destination))
        );
        assert_eq!(
            game.select_navy_roster_ship(Some(NavyFocus::Force(temporary)), sailing),
            Some(NavyRosterTarget::Order(Some(marker)))
        );
        assert_eq!(game.task_forces[&committed], order);
        assert_eq!(game.map[marker].action, TileAction::try_from_retail(4));
    }

    #[test]
    fn switching_zones_reuses_the_selected_temporary_force_and_releases_old_ships() {
        let (mut game, force, ship, _) = two_selected_frigates();
        let tile = TileId::new(1);
        let other_tile = TileId::new(2);
        let zone = OceanZoneId::new(0);
        let destination = OceanZoneId::new(1);
        game.ocean.zones = vec![ZoneKind::Zone(Zone::default()); 2];
        for (marker, location) in [(tile, zone), (other_tile, destination)] {
            game.map[marker].action = TileAction::try_from_retail(16);
            game.map[marker].owner_nation = Some(TileOwnerTag::from_ocean_zone(location));
        }
        let other = game.insert_ship(ShipState {
            location: destination,
            ..game.ships[&ship].clone()
        });
        assert!(
            game.set_task_force_aggression(force, NavalAggression::Aggressive)
                .is_ok()
        );
        let focus = NavyFocus::Force(force);
        let selected = StrategicSelection::Navy(Some(focus));
        assert_eq!(
            game.select_navy_roster_ship(None, ship),
            Some(NavyRosterTarget::Focus(focus))
        );
        assert_eq!(focus.zone(&game), Some(zone));
        assert_eq!(
            game.resolve_strategic_click(selected, tile).into_inner(),
            StrategicMapClick::Roster(force)
        );

        assert_eq!(
            game.resolve_strategic_click(selected, other_tile)
                .into_inner(),
            StrategicMapClick::SelectZone(focus)
        );
        let moved = &game.task_forces[&force];
        assert_eq!(moved.aggression, NavalAggression::Aggressive);
        assert_eq!(moved.flagship(), Some(other));
        assert!(moved.ships().eq([(other, true)]));
        assert_eq!(game.task_force_of_ship(ship), None);
        assert_eq!(game.task_force_of_ship(other), Some(force));
        assert_eq!(focus.zone(&game), Some(destination));
        assert_eq!(
            game.navy_map_action(tile, Some(focus)),
            NavyMapAction::SelectZone(Some(zone))
        );
        game.cancel_task_force(force);
        assert_eq!(focus.zone(&game), None);
        let Some(NavyRosterTarget::Focus(rebuilt)) =
            game.select_navy_roster_ship(Some(focus), other)
        else {
            panic!("a released ship can be assembled again");
        };
        assert_eq!(rebuilt.zone(&game), Some(destination));
        assert_ne!(rebuilt, focus);
        assert!(rebuilt.force().is_some());
        let absent = game.object_ids.ship();
        assert_eq!(game.select_navy_roster_ship(None, absent), None);
    }

    #[test]
    fn roster_cursor_without_a_live_force_consumes_the_click() {
        let mut game = game_state();
        let tile = TileId::new(1);
        let zone = OceanZoneId::new(0);
        game.ocean.zones.push(ZoneKind::Zone(Zone::default()));
        game.map[tile].action = TileAction::try_from_retail(16);
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(zone));
        let focus = NavyFocus::Zone(zone);
        assert_eq!(
            game.resolve_strategic_click(StrategicSelection::None, tile)
                .into_inner(),
            StrategicMapClick::SelectZone(focus)
        );
        assert_eq!(
            game.navy_map_action(tile, Some(focus)),
            NavyMapAction::Roster
        );
        assert_eq!(
            game.resolve_strategic_click(StrategicSelection::Navy(Some(focus)), tile)
                .into_inner(),
            StrategicMapClick::StaleMarker
        );

        // A docked marker with no linked port compares equal to a missing context.
        game.map[tile].action = TileAction::try_from_retail(14);
        let stale = NavyFocus::Force(game.object_ids.task_force());
        for focus in [None, Some(stale)] {
            assert_eq!(game.navy_map_action(tile, focus), NavyMapAction::Roster);
            assert_eq!(
                game.resolve_strategic_click(StrategicSelection::Navy(focus), tile)
                    .into_inner(),
                StrategicMapClick::StaleMarker
            );
        }
    }

    #[test]
    fn fleet_markers_consume_clicks_even_without_a_current_order() {
        let (mut game, force, _, _) = two_selected_frigates();
        let tile = TileId::new(1);
        let destination = OceanZoneId::new(1);
        game.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                primary_neighbors: vec![destination],
                ..Default::default()
            }),
            ZoneKind::Zone(Zone {
                target_tile: Some(tile),
                ..Default::default()
            }),
        ];
        game.map[tile].terrain = TerrainKind::Water;
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(destination));
        let focus = Some(NavyFocus::Force(force));
        let action = |game: &GameState| game.navy_map_action(tile, focus);
        let click = |game: &mut GameState| {
            game.resolve_strategic_click(StrategicSelection::Navy(focus), tile)
                .into_inner()
        };

        assert_eq!(action(&game), NavyMapAction::SailToSea(destination));
        for marker in [2, 4, 5, 6] {
            game.map[tile].action = TileAction::try_from_retail(marker);
            let before = game.clone();
            assert_eq!(action(&game), NavyMapAction::InspectForce);
            assert_eq!(click(&mut game), StrategicMapClick::StaleMarker);
            assert_eq!(game, before);
        }
        game.map[tile].action = None;
        assert_eq!(click(&mut game), StrategicMapClick::OrdersIssued);
        assert_eq!(game.task_forces[&force].order_marker, Some(tile));
        let before = game.clone();
        assert_eq!(
            click(&mut game),
            StrategicMapClick::FleetReport(FleetReportKind::Friendly(force))
        );
        assert_eq!(game, before);
        game.cancel_task_force(force);
        assert_eq!(game.map[tile].action, None);
    }

    #[test]
    fn intelligence_counts_forces_in_national_queue_order_and_falls_back_to_the_zone() {
        let (mut game, force, first, second) = two_selected_frigates();
        let tile = TileId::new(1);
        let nation = NationId::new(2);
        let zone = OceanZoneId::new(0);
        game.ocean.zones.push(ZoneKind::Zone(Zone::default()));
        game.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(zone));
        game.map[tile].action = TileAction::try_from_retail(9);
        let target = ProvinceId::new(0);
        game.map.provinces[target].name = "Haven".to_string();
        game.ships[&first].nation = nation;
        game.ships[&second].nation = nation;
        let entry = &mut game.task_forces[&force];
        entry.nation = nation;
        entry.order = TaskForceOrder::Marines;
        entry.target = TaskForceTarget::Province(target);
        entry.ships.shift_remove(&second);
        let mut newer = entry.clone();
        newer.ships = [(second, true)].into_iter().collect();
        newer.target = TaskForceTarget::Province(ProvinceId::new(1));
        let newest = game.object_ids.task_force();
        game.task_forces.insert(newest, newer);

        let whole_zone = FleetReportKind::Intelligence { zone, nation };
        let invasion = FleetReportKind::Invasion { zone, force };
        for (index, report) in [
            (None, whole_zone),
            (
                Some(0),
                FleetReportKind::Invasion {
                    zone,
                    force: newest,
                },
            ),
            (Some(1), invasion),
            (Some(2), whole_zone),
        ] {
            game.map[tile].invasion_force_index = index;
            let before = game.clone();
            assert_eq!(
                game.navy_map_action(tile, None),
                NavyMapAction::Intelligence(nation)
            );
            assert_eq!(
                game.resolve_strategic_click(StrategicSelection::None, tile)
                    .into_inner(),
                StrategicMapClick::FleetReport(report)
            );
            assert_eq!(game, before);
        }
        let enemy_report = |kind| match game.fleet_report_model(kind).unwrap() {
            FleetReportModel::Intelligence(report) => report,
            _ => panic!("expected an intelligence report"),
        };
        let report = enemy_report(invasion);
        assert_eq!(
            report.source,
            EnemyFleetSource::Invasion {
                target_city: "Haven".into()
            }
        );
        assert_eq!(report.composition, [(ShipType::Frigate, 1)]);
        assert_eq!(
            enemy_report(whole_zone).composition,
            [(ShipType::Frigate, 2)]
        );
    }

    #[test]
    fn port_orders_depend_on_ownership_established_war_and_adjacency() {
        let (mut game, force, _, _) = two_selected_frigates();
        let tile = TileId::new(1);
        let port_tile = TileId::new(2);
        let zone = OceanZoneId::new(0);
        let port = OceanZoneId::new(1);
        game.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                primary_neighbors: vec![port],
                ..Default::default()
            }),
            ZoneKind::PortZone(PortZone {
                port_tile,
                zone: Zone {
                    target_tile: Some(tile),
                    primary_neighbors: vec![zone],
                    ..Default::default()
                },
            }),
        ];
        game.map[tile].terrain = TerrainKind::Water;
        game.map[tile].action = TileAction::try_from_retail(3);
        let player = game.turn.active_nation;
        game.map[port_tile].owner_nation = Some(TileOwnerTag::from_nation(player));
        let action = |game: &GameState| game.navy_map_action(tile, Some(NavyFocus::Force(force)));
        assert_eq!(action(&game), NavyMapAction::SailToPort(port));
        let enemy = NationId::new(3);
        game.map[port_tile].owner_nation = Some(TileOwnerTag::from_nation(enemy));
        game.diplomacy.relationships[enemy][player] = DiplomaticRelationship::War;
        game.diplomacy.relationship_turns[enemy][player] = Some(game.turn.economic_turn as i16);
        assert_eq!(action(&game), NavyMapAction::Blocked);
        game.turn.advance_season();
        assert_eq!(action(&game), NavyMapAction::Blockade(port));
        game.ocean.zones[1].zone_mut().primary_neighbors.clear();
        assert_eq!(action(&game), NavyMapAction::Blocked);
        game.task_forces[&force].location = port;
        assert_eq!(action(&game), NavyMapAction::Patrol);
    }
}
