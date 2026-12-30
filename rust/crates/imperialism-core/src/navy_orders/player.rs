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
    pub fn toggle_task_force_ship(&mut self, force: TaskForceId, ship: ShipId) -> Option<bool> {
        self.update_ship_selection(force, ship, |selected| !selected)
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
    ) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let Some(ship_id) = entry.ships.iter().find_map(|(&ship_id, &selected)| {
            let ship = self.ship(ship_id)?;
            (toolbar_class(ship.ship_type) == Some(class) && selected != selecting)
                .then_some(ship_id)
        }) else {
            return;
        };
        self.set_task_force_ship_selected(force, ship_id, selecting);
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
    pub fn set_task_force_aggression(&mut self, force: TaskForceId, aggression: NavalAggression) {
        if let Some(entry) = self.task_force_mut(force) {
            entry.aggression = aggression;
        }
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
        self.free_unselected_task_force_ships(force);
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
    pub fn drop_task_force_ships(&mut self, force: TaskForceId, reserve_extra: bool) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let selection = if reserve_extra {
            ShipSelection::Transient
        } else {
            ShipSelection::Reserved
        };
        let selected: Vec<ShipId> = entry
            .ships
            .iter()
            .filter_map(|(&ship, &selected)| selected.then_some(ship))
            .collect();
        for ship in selected {
            if let Some(state) = self.ship_mut(ship) {
                state.selection = selection;
            }
        }
        self.fill_task_force_from_loose_ships(force);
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
    pub fn free_ships_of(&mut self, nation: NationId) {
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

    /// `TOcean::EnsureSelectedTaskForceForOrderOwnerAndRefresh` /
    /// `CreateTaskForceFromNavyOrdersForNationIfEligible`.
    pub fn demand_task_force_for_zone(
        &mut self,
        zone: OceanZoneId,
        nation: NationId,
    ) -> Option<TaskForceId> {
        if let Some(force) = self.task_forces.iter().find_map(|(&id, force)| {
            (force.location == zone && force.nation == nation).then_some(id)
        }) {
            self.fill_task_force_from_loose_ships(force);
            return Some(force);
        }
        let ship = self.loose_ships_in_zone(zone, nation).next()?;
        let force = self.create_task_force(zone, nation, ship);
        self.fill_task_force_from_loose_ships(force);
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
        self.ships.iter().any(|(&id, ship)| {
            ship.location == zone
                && ship.nation == nation
                && self.task_force_of_ship(id).is_none()
                && ship.selection == ShipSelection::Available
        })
    }

    /// `TTaskForce::MaxOut` walks the primary list newest first. Adding a ship
    /// before others in its class then restores creation order within each class.
    fn loose_ships_in_zone(
        &self,
        zone: OceanZoneId,
        nation: NationId,
    ) -> impl Iterator<Item = ShipId> {
        self.ships_in_retail_order().filter_map(move |(id, ship)| {
            (ship.location == zone
                && ship.nation == nation
                && self.task_force_of_ship(id).is_none())
            .then_some(id)
        })
    }

    fn fill_task_force_from_loose_ships(&mut self, force: TaskForceId) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let loose: Vec<_> = self
            .loose_ships_in_zone(entry.location, entry.nation)
            .collect();
        for ship in loose {
            self.reassign_ship_to_force(ship, force);
        }
        for (ship, selected) in &mut self.task_forces[&force].ships {
            *selected = self
                .ships
                .get(ship)
                .is_some_and(|ship| ship.selection == ShipSelection::Available);
        }
    }

    /// `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
    fn democratically_determine_aggression(&mut self, force: TaskForceId) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let mut sum = 0;
        let mut count = 0;
        for (&ship_id, _) in &entry.ships {
            let Some(ship) = self.ship(ship_id) else {
                continue;
            };
            sum += ship.aggression.retail();
            count += 1;
        }
        if let Some(entry) = self.task_force_mut(force) {
            entry.aggression = if count == 0 {
                NavalAggression::Cautious
            } else {
                NavalAggression::from_retail((count / 2 + sum) / count)
                    .expect("average of valid navy aggression levels remains valid")
            };
        }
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
            (TaskForceOrder::Marines, TaskForceTarget::Province(province)) => (
                6,
                self.map.provinces[province]
                    .city_tile()
                    .or_else(|| target_tile(location)),
            ),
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
        let has_loose_ship = self.ships.iter().any(|(&ship_id, ship)| {
            ship.location == zone
                && ship.nation == nation
                && self.task_force_of_ship(ship_id).is_none()
        });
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

    /// `TTaskForce::FreeAvailables`.
    fn free_unselected_task_force_ships(&mut self, force: TaskForceId) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let drop: Vec<ShipId> = entry
            .ships
            .iter()
            .filter_map(|(&ship, &selected)| (!selected).then_some(ship))
            .collect();
        for ship in drop {
            self.remove_ship_from_force(ship, force);
        }
        self.elect_task_force_flagship(force);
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
    fn assembling_a_force_orders_ships_by_toolbar_class_then_creation() {
        let mut game = game_state();
        let location = OceanZoneId::new(0);
        let nation = NationId::new(0);
        let [first, ironclad, second, ship_of_the_line] = [
            ShipType::Frigate,
            ShipType::AdvancedIronclad,
            ShipType::Frigate,
            ShipType::ShipOfTheLine,
        ]
        .map(|ship_type| {
            let id = game.object_ids.ship();
            game.ships.insert(
                id,
                ShipState {
                    ship_type,
                    location,
                    nation,
                    aggression: NavalAggression::Balanced,
                    name: String::new(),
                    strength: ship_stock_cap(ship_type),
                    experience: 0,
                    selection: ShipSelection::Available,
                },
            );
            id
        });

        let force = game.demand_task_force_for_zone(location, nation).unwrap();
        assert_eq!(
            game.task_force(force).unwrap().ships().collect::<Vec<_>>(),
            [
                (ironclad, true),
                (ship_of_the_line, true),
                (first, true),
                (second, true)
            ]
        );
    }

    #[test]
    fn roster_toggles_the_live_ship_and_only_selection_releases_a_reservation() {
        let (mut game, force, first, second) = two_selected_frigates();
        game.ship_mut(first).unwrap().selection = ShipSelection::Reserved;
        assert_eq!(game.toggle_task_force_ship(force, first), Some(false));
        assert_eq!(game.ship(first).unwrap().selection, ShipSelection::Reserved);
        assert_eq!(game.toggle_task_force_ship(force, first), Some(true));
        assert_eq!(
            game.ship(first).unwrap().selection,
            ShipSelection::Available
        );
        game.select_task_force_toolbar_class(force, NavyToolbarClass::Class1, false);
        assert_eq!(game.toggle_task_force_ship(force, first), Some(true));
        assert!(
            game.task_force(force)
                .unwrap()
                .ships()
                .eq([(first, true), (second, true)])
        );
        let absent = game.object_ids.ship();
        assert_eq!(game.toggle_task_force_ship(force, absent), None);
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
    fn fleet_markers_consume_clicks_even_without_a_current_order() {
        let (mut game, force, _, _) = two_selected_frigates();
        let tile = TileId::new(1);
        let zone = OceanZoneId::new(0);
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
        let action = |game: &GameState| game.navy_map_action(tile, Some(force), Some(zone));
        let click = |game: &mut GameState| game.navy_do_tile_click(tile, Some(force), Some(zone));

        assert_eq!(action(&game), NavyMapAction::SailToSea(destination));
        for marker in [2, 4, 5, 6] {
            game.map[tile].action = TileAction::try_from_retail(marker);
            let before = game.clone();
            assert_eq!(action(&game), NavyMapAction::InspectForce);
            assert_eq!(click(&mut game), NavyTileClick::StaleMarker);
            assert_eq!(game, before);
        }
        game.map[tile].action = None;
        assert_eq!(click(&mut game), NavyTileClick::Submitted);
        assert_eq!(game.task_forces[&force].order_marker, Some(tile));
        let before = game.clone();
        assert_eq!(
            click(&mut game),
            NavyTileClick::Report(FleetReportKind::Friendly(force))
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
                game.navy_map_action(tile, None, None),
                NavyMapAction::Intelligence(nation)
            );
            assert_eq!(
                game.navy_do_tile_click(tile, None, None),
                NavyTileClick::Report(report)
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
        let action = |game: &GameState| game.navy_map_action(tile, Some(force), Some(zone));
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
