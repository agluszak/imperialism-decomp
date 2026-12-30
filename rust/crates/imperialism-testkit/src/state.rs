//! Semantic comparison of a reconstructed save with the state after a Rust operation.

use anyhow::{Context, Result, ensure};
use imperialism_core::{
    GameState, MajorNationId, MissionData, NationId, NationTable, ShipId,
    differential::mission_rosters,
};
use serde_json::{Value, to_value};
use std::collections::HashMap;

use crate::difference_at;

pub fn assert_game_state_eq(expected: &GameState, actual: &GameState) -> Result<()> {
    crate::assert_capture_eq("rng", expected.rng(), actual.rng())?;

    // The operation may have installed a story catalog. It is not persisted,
    // so align only that input before trying the inexpensive typed comparison.
    let mut with_catalog;
    let expected = if expected.game_data() == actual.game_data() {
        expected
    } else {
        with_catalog = expected.clone();
        with_catalog.set_game_data(actual.game_data().clone());
        &with_catalog
    };

    // IndexMap and IndexSet deliberately ignore iteration order in PartialEq.
    // Check list order even on the fast path, without building any JSON trees.
    if expected != actual || !same_object_order(expected, actual) {
        let left = semantic_state(expected).context("projecting C++ game state")?;
        let right = semantic_state(actual).context("projecting Rust game state")?;
        if let Some(error) = difference_at(String::new(), Some(&left), Some(&right)) {
            return Err(error);
        }
    }
    check_roster_order(expected, actual)
}

// A save records one roster per country. The interleaving of countries in the
// Rust unit maps is not persisted, but the order within each roster is.
fn check_roster_order(expected: &GameState, actual: &GameState) -> Result<()> {
    let rosters = |game: &GameState| {
        let mut rosters = NationTable::<(Vec<_>, Vec<_>)>::default();
        for (id, unit) in game.military_units() {
            rosters[unit.nation()].0.push(id);
        }
        for (id, unit) in game.civilian_units() {
            rosters[unit.nation()].1.push(id);
        }
        rosters
    };
    let left = rosters(expected);
    let right = rosters(actual);
    for nation in NationId::all() {
        let (military, civilians) = &left[nation];
        ensure!(
            military == &right[nation].0,
            "military_units order differs for {nation:?}: C++ {military:?}, Rust {:?}",
            right[nation].0
        );
        ensure!(
            civilians == &right[nation].1,
            "civilian_units order differs for {nation:?}: C++ {civilians:?}, Rust {:?}",
            right[nation].1
        );
    }
    for id in MajorNationId::all() {
        if let Some(major) = expected.nations().try_major(id) {
            ensure!(
                major
                    .towns
                    .keys()
                    .eq(actual.nations().major(id).towns.keys()),
                "towns order differs for {id:?}"
            );
        }
    }
    Ok(())
}

fn same_object_order(left: &GameState, right: &GameState) -> bool {
    left.ships().eq(right.ships())
        && left.admirals().eq(right.admirals())
        && left
            .task_forces()
            .zip(right.task_forces())
            .all(|((id, a), (other, b))| id == other && a.ships().eq(b.ships()))
        && left
            .missions()
            .zip(right.missions())
            .all(|((id, a), (other, b))| {
                let (army_a, navy_a) = mission_rosters(&a.data);
                let (army_b, navy_b) = mission_rosters(&b.data);
                id == other
                    && army_a.map(|a| a.units.as_slice()) == army_b.map(|b| b.units.as_slice())
                    && navy_a.map(|a| a.ships.as_slice()) == navy_b.map(|b| b.ships.as_slice())
            })
}

// Saves encode links by list position. The process-local allocator and the
// numeric keys it hands out can differ after objects have been removed.
fn semantic_state(game: &GameState) -> Result<Value> {
    let mut state = to_value(game)?;
    state.as_object_mut().unwrap().remove("object_ids");
    for id in MajorNationId::all().filter(|&id| game.nations().major_is_present(id)) {
        for (tile, town) in &game.nations().major(id).towns {
            // TTown::ITown leaves this byte uninitialized until the first yield calculation.
            if town.created_turn > 0
                && town
                    .resource_yield_by_type
                    .values()
                    .all(|&amount| amount == 0)
            {
                state["nations"]["majors"][id.get().to_string()]["towns"][tile.get().to_string()]
                    .as_object_mut()
                    .context("missing town in serialized game state")?
                    .remove("has_adjacent_city");
            }
        }
    }

    let ships: HashMap<_, _> = game
        .ships()
        .enumerate()
        .map(|(i, (id, _))| (id, i))
        .collect();
    let forces: HashMap<_, _> = game
        .task_forces()
        .enumerate()
        .map(|(i, (id, _))| (id, i))
        .collect();
    let ship = |id: ShipId| {
        ships
            .get(&id)
            .copied()
            .with_context(|| format!("unknown ship {id:?}"))
    };
    let member = |(id, selected): (ShipId, bool)| Ok((ship(id)?, selected));

    state["ships"] = to_value(game.ships().map(|(_, ship)| ship).collect::<Vec<_>>())?;
    let mut admirals = Vec::new();
    for (_, admiral) in game.admirals() {
        let mut row = to_value(admiral)?;
        row["ship"] = to_value(admiral.ship.map(ship).transpose()?)?;
        admirals.push(row);
    }
    state["admirals"] = Value::Array(admirals);

    let mut task_forces = Vec::new();
    for (_, force) in game.task_forces() {
        let mut row = to_value(force)?;
        row["flagship"] = to_value(force.flagship().map(ship).transpose()?)?;
        row["ships"] = to_value(force.ships().map(member).collect::<Result<Vec<_>>>()?)?;
        task_forces.push(row);
    }
    state["task_forces"] = Value::Array(task_forces);

    let mut missions = Vec::new();
    for (_, mission) in game.missions() {
        let mut row = to_value(mission)?;
        if let (_, Some(navy)) = mission_rosters(&mission.data) {
            let data = &mut row["data"];
            let navy_row = match mission.data {
                MissionData::Invade { .. } => &mut data["beachhead"],
                MissionData::BlockadePort { .. } => &mut data["navy"],
                _ => data,
            };
            navy_row["ships"] = to_value(
                navy.ships
                    .iter()
                    .map(|(&id, &flag)| member((id, flag)))
                    .collect::<Result<Vec<_>>>()?,
            )?;
            navy_row["selected_ship"] = to_value(navy.selected_ship.map(ship).transpose()?)?;
            navy_row["task_force"] = to_value(
                navy.task_force
                    .map(|id| {
                        forces
                            .get(&id)
                            .with_context(|| format!("unknown task force {id:?}"))
                    })
                    .transpose()?,
            )?;
        }
        missions.push(row);
    }
    state["missions"] = Value::Array(missions);
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_core::{GameData, GameStateParts, NavyMissionSelection, NavyMissionState};
    use imperialism_formats::{LegacyGameStateContext, LegacySaveV62};

    fn load(bytes: &[u8]) -> Result<GameStateParts> {
        Ok(
            LegacySaveV62::parse(bytes)?.game_state_parts(LegacyGameStateContext {
                crt_rand_state: 1,
                map_generation_lcg: 2,
                zone_status_lcg: 3,
            })?,
        )
    }

    const START: &[u8] = include_bytes!("../../../../fixtures/retail/beginning_of_game.imp");
    const NAVY: &[u8] = include_bytes!("../../../../fixtures/retail/midgame_navy.imp");

    #[test]
    fn game_state_comparison_reports_reordered_missions() -> Result<()> {
        let mut parts = load(START)?;
        let expected = GameState::from_parts(parts.clone());
        parts.missions.swap_indices(0, 1);
        let actual = GameState::from_parts(parts);
        assert!(expected == actual);
        let error = assert_game_state_eq(&expected, &actual).unwrap_err();
        assert!(error.to_string().starts_with("missions[0]."), "{error}");
        Ok(())
    }

    #[test]
    fn roster_order_is_checked_within_each_country() -> Result<()> {
        let mut parts = load(START)?;
        let expected = GameState::from_parts(parts.clone());
        parts.military_units.swap_indices(0, 1);
        let actual = GameState::from_parts(parts);
        assert!(expected == actual);
        let error = assert_game_state_eq(&expected, &actual).unwrap_err();
        assert!(
            error.to_string().contains("military_units order"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn only_a_new_town_without_yields_can_have_an_uninitialized_city_flag() -> Result<()> {
        use imperialism_core::{MajorNationTable, Nations, ResourceKind};

        let parts = load(START)?;
        let game = |created_turn, amount, flag| {
            let mut parts = parts.clone();
            let mut majors = MajorNationTable::from_fn(|id| parts.nations.major(id).clone());
            let town = &mut majors[MajorNationId::new(0)].towns[0];
            town.created_turn = created_turn;
            town.resource_yield_by_type = Default::default();
            town.resource_yield_by_type[ResourceKind::Timber] = amount;
            town.has_adjacent_city = flag;
            parts.nations = Nations::new(majors, []);
            GameState::from_parts(parts)
        };
        assert_game_state_eq(&game(1, 0, 0), &game(1, 0, 99))?;
        for (created, amount) in [(0, 0), (1, 2)] {
            let error = assert_game_state_eq(&game(created, amount, 0), &game(created, amount, 99))
                .unwrap_err();
            assert!(error.to_string().contains(".has_adjacent_city"), "{error}");
        }
        Ok(())
    }

    #[test]
    fn immutable_catalogs_are_ignored_but_rng_consumption_is_observable() -> Result<()> {
        let expected = GameState::from_parts(load(START)?);
        let mut actual = expected.clone();
        actual.set_game_data(GameData::from_news_story_ids(vec![123]));
        assert_game_state_eq(&expected, &actual)?;
        actual.next_civilian_animation_rand();
        let error = assert_game_state_eq(&expected, &actual).unwrap_err();
        assert!(error.to_string().starts_with("rng.crt_rand"), "{error}");
        Ok(())
    }

    #[test]
    fn ship_links_follow_order_even_when_local_ids_differ() -> Result<()> {
        let mut parts = load(NAVY)?;
        let expected = GameState::from_parts(parts.clone());
        let (old_id, ship) = parts.ships.pop().unwrap();
        let new_id = parts.object_ids.ship();
        parts.ships.insert(new_id, ship);
        let dangling = GameState::from_parts(parts.clone());
        let error = assert_game_state_eq(&expected, &dangling).unwrap_err();
        assert!(format!("{error:#}").contains("unknown ship"), "{error:#}");

        let mission = parts
            .missions
            .values_mut()
            .find_map(|mission| match &mut mission.data {
                MissionData::ControlSeaZone(navy) if navy.ships.contains_key(&old_id) => Some(navy),
                _ => None,
            })
            .unwrap();
        let selected = mission.ships.shift_remove(&old_id).unwrap();
        mission.ships.insert(new_id, selected);
        assert_game_state_eq(&expected, &GameState::from_parts(parts.clone()))?;
        parts.ships.swap_indices(0, 1);
        let error = assert_game_state_eq(&expected, &GameState::from_parts(parts)).unwrap_err();
        assert!(error.to_string().starts_with("missions["), "{error}");
        Ok(())
    }

    #[test]
    fn mission_membership_order_is_checked_inside_the_list() -> Result<()> {
        let mut parts = load(NAVY)?;
        parts.missions[0].data = MissionData::Escort(NavyMissionState {
            target_zone: None,
            resolved_port_zone: None,
            selected_ship: None,
            task_force: None,
            state: NavyMissionSelection::AssembleAtPort,
            required_equipage_bits: [0; 4],
            ships: parts.ships.keys().map(|&id| (id, true)).collect(),
        });
        let expected = GameState::from_parts(parts.clone());
        let MissionData::Escort(navy) = &mut parts.missions[0].data else {
            unreachable!()
        };
        navy.ships.swap_indices(0, 1);
        let actual = GameState::from_parts(parts);
        assert!(expected == actual);
        let error = assert_game_state_eq(&expected, &actual).unwrap_err();
        assert!(
            error.to_string().starts_with("missions[0].data.ships["),
            "{error}"
        );
        Ok(())
    }
}
