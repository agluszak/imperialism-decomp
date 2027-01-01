//! Semantic comparison of a reconstructed save with the state after a Rust operation.

use anyhow::{Context, Result, ensure};
use imperialism_model::{GameSnapshot, MajorNationId, MissionData, NationId, NationTable, ShipId};
use imperialism_simulation::differential::mission_rosters;
use serde::Serialize;
use serde_json::{Value, to_value};
use std::collections::HashMap;

use crate::difference_at;

pub fn assert_game_state_eq(expected: &GameSnapshot, actual: &GameSnapshot) -> Result<()> {
    crate::assert_capture_eq("rng", &expected.rng, &actual.rng)?;
    crate::assert_capture_eq("turn", &expected.turn, &actual.turn)?;

    // The operation may have installed a story catalog. It is not persisted,
    // so align only that input before trying the inexpensive typed comparison.
    let mut with_catalog;
    let expected = if expected.data == actual.data {
        expected
    } else {
        with_catalog = expected.clone();
        with_catalog.data = actual.data.clone();
        &with_catalog
    };

    // IndexMap and IndexSet deliberately ignore iteration order in PartialEq.
    // Check list order even on the fast path, without building any JSON trees.
    if expected != actual || !same_object_order(expected, actual) {
        // Avoid expanding thousands of tiles to diagnose one map edit.
        if let Some((index, (a, b))) = expected
            .map
            .tiles
            .iter()
            .zip(actual.map.tiles.iter())
            .enumerate()
            .find(|(_, (a, b))| a != b)
        {
            crate::assert_capture_eq(&format!("map.tiles[{index}]"), a, b)?;
        }
        let left = semantic_state(expected, actual).context("projecting C++ game state")?;
        let right = semantic_state(actual, expected).context("projecting Rust game state")?;
        if let Some(error) = difference_at(String::new(), Some(&left), Some(&right)) {
            return Err(error);
        }
    }
    check_roster_order(expected, actual)
}

// A save records one roster per country. The interleaving of countries in the
// Rust unit maps is not persisted, but the order within each roster is.
fn check_roster_order(expected: &GameSnapshot, actual: &GameSnapshot) -> Result<()> {
    let rosters = |game: &GameSnapshot| {
        let mut rosters = NationTable::<(Vec<_>, Vec<_>)>::default();
        for (id, unit) in game.military_units.entries() {
            rosters[unit.nation].0.push(id);
        }
        for (id, unit) in game.civilian_units.entries() {
            rosters[unit.nation].1.push(id);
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
        if let Some(major) = expected.nations.try_major(id) {
            ensure!(
                major.towns.keys().eq(actual.nations.major(id).towns.keys()),
                "towns order differs for {id:?}"
            );
        }
    }
    Ok(())
}

fn same_object_order(left: &GameSnapshot, right: &GameSnapshot) -> bool {
    left.navy.ships().eq(right.navy.ships())
        && left.navy.admirals().eq(right.navy.admirals())
        && left
            .navy
            .task_forces()
            .zip(right.navy.task_forces())
            .all(|((id, a), (other, b))| id == other && a.ships().eq(b.ships()))
        && left
            .missions
            .entries()
            .zip(right.missions.entries())
            .all(|((id, a), (other, b))| {
                let (army_a, navy_a) = mission_rosters(&a.data);
                let (army_b, navy_b) = mission_rosters(&b.data);
                id == other
                    && army_a.map(|a| a.units.as_slice()) == army_b.map(|b| b.units.as_slice())
                    && navy_a.map(|a| a.ships.as_slice()) == navy_b.map(|b| b.ships.as_slice())
            })
}

// A mismatch in one section must not require serializing the entire world.
// Keep the field names even for equal sections so the coverage test can catch
// a newly persisted field. Serde excludes transient fields inside each section.
fn changed<T: PartialEq + Serialize + ?Sized>(value: &T, peer: &T) -> Result<Value> {
    if value == peer {
        Ok(Value::Null)
    } else {
        Ok(to_value(value)?)
    }
}

fn semantic_state(game: &GameSnapshot, peer: &GameSnapshot) -> Result<Value> {
    let mut state = Value::Object(Default::default());
    macro_rules! sections {
        ($($field:ident),+ $(,)?) => {
            $(state[stringify!($field)] = changed(&game.$field, &peer.$field)?;)+
        };
    }
    sections!(
        unit_ids,
        map,
        provinces,
        ocean,
        market,
        technology,
        diplomacy,
        news,
        pending,
        battle_reports,
        nations,
    );
    state["continuation"] = changed(&game.continuation, &peer.continuation)?;
    state["military_units"] = if game
        .military_units
        .entries()
        .eq(peer.military_units.entries())
    {
        Value::Null
    } else {
        to_value(game.military_units.entries().collect::<HashMap<_, _>>())?
    };
    state["civilian_units"] = if game
        .civilian_units
        .entries()
        .eq(peer.civilian_units.entries())
    {
        Value::Null
    } else {
        to_value(game.civilian_units.entries().collect::<HashMap<_, _>>())?
    };
    if !state["nations"].is_null() {
        omit_uninitialized_town_flags(game, &mut state)?;
    }
    project_objects(game, &mut state)?;
    Ok(state)
}

fn omit_uninitialized_town_flags(game: &GameSnapshot, state: &mut Value) -> Result<()> {
    for id in MajorNationId::all().filter(|&id| game.nations.try_major(id).is_some()) {
        for (tile, town) in &game.nations.major(id).towns {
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

    Ok(())
}

// Saves encode links by list position. The process-local allocator and the
// numeric keys it hands out can differ after objects have been removed.
fn project_objects(game: &GameSnapshot, state: &mut Value) -> Result<()> {
    let ships: HashMap<_, _> = game
        .navy
        .ships()
        .enumerate()
        .map(|(i, (id, _))| (id, i))
        .collect();
    let forces: HashMap<_, _> = game
        .navy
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

    state["navy"]["ships"] = to_value(game.navy.ships().map(|(_, ship)| ship).collect::<Vec<_>>())?;
    let mut admirals = Vec::new();
    for (_, admiral) in game.navy.admirals() {
        let mut row = to_value(admiral)?;
        row["ship"] = to_value(admiral.ship.map(ship).transpose()?)?;
        admirals.push(row);
    }
    state["navy"]["admirals"] = Value::Array(admirals);

    let mut task_forces = Vec::new();
    for (_, force) in game.navy.task_forces() {
        let mut row = to_value(force)?;
        row["flagship"] = to_value(force.flagship.map(ship).transpose()?)?;
        row["ships"] = to_value(force.ships().map(member).collect::<Result<Vec<_>>>()?)?;
        task_forces.push(row);
    }
    state["navy"]["task_forces"] = Value::Array(task_forces);

    let mut missions = Vec::new();
    for (_, mission) in game.missions.entries() {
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_formats::LegacySaveV62;
    use imperialism_model::{
        GameData, GameSnapshot, NavyMissionSelection, NavyMissionState, NavyRecord, RetailCrtRng,
        RetailLcg, ShipRecord, SimulationRng,
    };

    fn load(bytes: &[u8]) -> Result<GameSnapshot> {
        Ok(
            LegacySaveV62::parse(bytes)?.game_state_parts(SimulationRng {
                crt_rand: RetailCrtRng::from_state(1),
                map_generation: RetailLcg::from_state(2),
                zone_status: RetailLcg::from_state(3),
            })?,
        )
    }

    const START: &[u8] = include_bytes!("../../../../fixtures/retail/beginning_of_game.imp");
    const NAVY: &[u8] = include_bytes!("../../../../fixtures/retail/midgame_navy.imp");

    #[test]
    fn comparison_covers_every_serialized_game_section() -> Result<()> {
        let game = load(START)?.with_loaded_stacks();
        let mut serialized = to_value(&game)?;
        let fields = serialized.as_object_mut().unwrap();
        // RNG and turn are compared directly. Local object ids are replaced by ordinals.
        for key in ["rng", "turn", "object_ids"] {
            assert!(fields.remove(key).is_some());
        }
        let projected = semantic_state(&game, &game)?;
        assert_eq!(
            fields.keys().collect::<std::collections::BTreeSet<_>>(),
            projected.as_object().unwrap().keys().collect()
        );
        Ok(())
    }

    #[test]
    fn reports_a_changed_tile_by_index() -> Result<()> {
        let mut parts = load(START)?;
        let expected = parts.clone().with_loaded_stacks();
        parts.map.tiles[800].gate ^= 1;
        let error = assert_game_state_eq(&expected, &parts.with_loaded_stacks()).unwrap_err();
        assert!(
            error.to_string().starts_with("map.tiles[800].gate"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn compares_a_suspended_turn_even_with_identical_saves() -> Result<()> {
        let mut parts = load(START)?;
        let expected = parts.clone().with_loaded_stacks();
        parts.continuation = imperialism_model::TurnContinuation::DealBook;
        let error = assert_game_state_eq(&expected, &parts.with_loaded_stacks()).unwrap_err();
        assert!(error.to_string().contains("continuation"), "{error}");
        Ok(())
    }

    #[test]
    fn game_state_comparison_reports_reordered_missions() -> Result<()> {
        let mut parts = load(START)?;
        let expected = parts.clone().with_loaded_stacks();
        parts.missions.swap_indices(0, 1);
        let actual = parts.with_loaded_stacks();
        assert!(expected == actual);
        let error = assert_game_state_eq(&expected, &actual).unwrap_err();
        assert!(error.to_string().starts_with("missions[0]."), "{error}");
        Ok(())
    }

    #[test]
    fn roster_order_is_checked_within_each_country() -> Result<()> {
        let mut parts = load(START)?;
        let expected = parts.clone().with_loaded_stacks();
        parts.military_units.swap_indices(0, 1);
        let actual = parts.with_loaded_stacks();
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
        use imperialism_model::{MajorNationTable, NationRecords, ResourceKind};

        let parts = load(START)?;
        let game = |created_turn, amount, flag| {
            let mut parts = parts.clone();
            let mut majors = MajorNationTable::from_fn(|id| parts.nations.major(id).clone());
            let town = &mut majors[MajorNationId::new(0)].towns[0];
            town.created_turn = created_turn;
            town.resource_yield_by_type = Default::default();
            town.resource_yield_by_type[ResourceKind::Timber] = amount;
            town.has_adjacent_city = flag;
            parts.nations = NationRecords::new(majors, []);
            parts.with_loaded_stacks()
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
        let expected = load(START)?.with_loaded_stacks();
        let mut actual = expected.clone();
        actual.data = GameData::from_news_story_ids(vec![123]);
        assert_game_state_eq(&expected, &actual)?;
        actual.rng.next_crt_rand();
        let error = assert_game_state_eq(&expected, &actual).unwrap_err();
        assert!(error.to_string().starts_with("rng.crt_rand"), "{error}");
        Ok(())
    }

    fn cloned_ships(navy: &NavyRecord) -> Vec<(ShipId, ShipRecord)> {
        navy.ships().map(|(id, ship)| (id, ship.clone())).collect()
    }

    fn with_ships(navy: &NavyRecord, ships: Vec<(ShipId, ShipRecord)>) -> NavyRecord {
        NavyRecord::from_parts(
            ships,
            navy.admirals().map(|(id, admiral)| (id, admiral.clone())),
            navy.task_forces().map(|(id, force)| (id, force.clone())),
        )
        .unwrap()
    }

    #[test]
    fn ship_links_follow_order_even_when_local_ids_differ() -> Result<()> {
        let mut parts = load(NAVY)?;
        let expected = parts.clone().with_loaded_stacks();
        let mut ships = cloned_ships(&parts.navy);
        let (old_id, ship) = ships.pop().unwrap();
        let new_id = parts.object_ids.ship();
        ships.push((new_id, ship));
        parts.navy = with_ships(&parts.navy, ships.clone());
        let dangling = parts.clone().with_loaded_stacks();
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
        assert_game_state_eq(&expected, &parts.clone().with_loaded_stacks())?;
        ships.swap(0, 1);
        parts.navy = with_ships(&parts.navy, ships);
        let error = assert_game_state_eq(&expected, &parts.with_loaded_stacks()).unwrap_err();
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
            ships: parts.navy.ships().map(|(id, _)| (id, true)).collect(),
        });
        let expected = parts.clone().with_loaded_stacks();
        let MissionData::Escort(navy) = &mut parts.missions[0].data else {
            unreachable!()
        };
        navy.ships.swap_indices(0, 1);
        let actual = parts.with_loaded_stacks();
        assert!(expected == actual);
        let error = assert_game_state_eq(&expected, &actual).unwrap_err();
        assert!(
            error.to_string().starts_with("missions[0].data.ships["),
            "{error}"
        );
        Ok(())
    }
}
