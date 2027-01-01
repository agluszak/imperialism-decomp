//! Typed transition replay. A single comparison path owns both assertions.

use anyhow::{Context, Result};
use bevy_ecs::world::World;
use imperialism_model::GameSnapshot;
use imperialism_simulation::StartGame;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{RuntimeRun, assert_capture_eq, assert_game_state_eq, runtime_capture::run_transition};

/// Apply one Rust operation to the native pre-state. Its return value must
/// match the captured operation result, including any ordered effects.
pub fn compare_native<C, R>(name: &str, apply: impl FnOnce(&mut World, C) -> R) -> Result<()>
where
    C: DeserializeOwned,
    R: DeserializeOwned + Serialize + PartialEq,
{
    run_native(name)?.compare(apply)
}

/// Most tests use [compare_native]. For scripted operations the native result
/// also identifies the inputs (e.g. the sequence of tactical moves). Naval
/// reports additionally need orders restored from the pre-battle forces.
#[must_use = "call compare to check the native result and post-state"]
pub struct NativeTransition<C, R> {
    name: String,
    pub before: GameSnapshot,
    pub after: GameSnapshot,
    case: C,
    pub result: R,
}

pub fn run_native<C: DeserializeOwned, R: DeserializeOwned>(
    name: &str,
) -> Result<NativeTransition<C, R>> {
    let run = run_transition(name)?;
    NativeTransition::decode(name, &run).with_context(|| format!("reading native case {name}"))
}

impl<C: DeserializeOwned, R: DeserializeOwned> NativeTransition<C, R> {
    fn decode(name: &str, run: &RuntimeRun) -> Result<Self> {
        Ok(Self {
            name: name.to_owned(),
            case: run.capture("case")?,
            result: run.capture("result")?,
            before: run.save_backed_game_state("before")?,
            after: run.save_backed_parts("after")?,
        })
    }
}

impl<C, R: PartialEq + Serialize> NativeTransition<C, R> {
    pub fn compare(self, apply: impl FnOnce(&mut World, C) -> R) -> Result<()> {
        let mut world = self.before.start();
        let result = apply(&mut world, self.case);
        assert_capture_eq("result", &self.result, &result)
            .with_context(|| format!("native case {}", self.name))?;
        compare_post_state(self.after, &GameSnapshot::capture(&world))
            .with_context(|| format!("native case {} post-state", self.name))
    }
}

fn compare_post_state(mut native: GameSnapshot, actual: &GameSnapshot) -> Result<()> {
    // Retail writes localized strings during combat. Headless Rust operations
    // leave fresh sides pending until the client opens the report. Compare all
    // already captured strings and every gameplay field, including naval orders.
    for (expected, observed) in native
        .battle_reports
        .iter_mut()
        .zip(actual.battle_reports.iter())
    {
        for (slot, side) in &mut expected.sides {
            if observed.sides[slot].caption.is_none() {
                side.caption = None;
            }
        }
    }
    assert_game_state_eq(&native.with_loaded_stacks(), actual)
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_model::{
        DiplomacyState, NewsState, PROVINCE_COUNT, PendingWorkState, PhaseCode, SimulationRng,
        TurnState,
    };
    use serde_json::json;
    use std::fs;

    const SAVE: &[u8] = include_bytes!("../../../../fixtures/retail/beginning_of_game.imp");
    const SCHEDULE: [u8; 12] = [0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 2, 1];

    // A synthetic transition over a real save exercises both overlays, typed
    // arguments, ordered effects and all three RNG streams without Wine.
    fn sample(after: &[u8]) -> Result<NativeTransition<usize, Vec<i32>>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::write(root.join("before.imp"), SAVE)?;
        fs::write(root.join("after.imp"), after)?;
        fs::write(
            root.join("result.json"),
            json!({
                "name": "native_transition_oracle", "seed": 1,
                "status": "passed", "captures_path": "captures.json"
            })
            .to_string(),
        )?;
        let mut tiers = vec![None; PROVINCE_COUNT];
        tiers[0] = Some(3_i16);
        tiers[PROVINCE_COUNT - 1] = Some(27);
        let capture = |save: &str, crt: u32| {
            json!({
                "save": save,
                "ephemeral": {
                    "turn": {
                        "scenario_map": null, "economic_turn": 400, "diplomacy_year_term_raw": 1914,
                        "phase": PhaseCode::QUARTER_GATE, "turn_flow_status_flags": 0,
                        "quarter_gate_by_decade": SCHEDULE, "difficulty": "normal",
                        "active_nation": 0, "last_turn_alert_tick": 0,
                        "music_poll_count": 0, "music_muted": false,
                    },
                    "unit_ids": 0, "rng": { "crt_rand": crt, "map_generation": 2, "zone_status": 3 },
                    "news": NewsState::default(), "pending": PendingWorkState::default(),
                    "last_processed_nation": null, "council_vote_tiers": tiers,
                }
            })
        };
        fs::write(
            root.join("captures.json"),
            json!({
                "native_case": "draws",
                "before": capture("before.imp", 1),
                "case": 2, "result": [41, 18467],
                "after": capture("after.imp", 0xc823f683),
            })
            .to_string(),
        )?;
        let run = RuntimeRun::read(dir, "native_transition_oracle")?;
        NativeTransition::decode("draws", &run)
    }

    fn draw(world: &mut World, count: usize) -> Vec<i32> {
        let mut rng = world.resource_mut::<SimulationRng>();
        (0..count).map(|_| rng.next_crt_rand()).collect()
    }

    #[test]
    fn replays_draws_with_late_councils_and_province_vote_tiers() -> Result<()> {
        sample(SAVE)?.compare(|world, count| {
            assert_eq!(
                world.resource::<TurnState>().phase_state_by_decade,
                SCHEDULE
            );
            let mut tiers = vec![None; PROVINCE_COUNT];
            tiers[0] = Some(3);
            tiers[PROVINCE_COUNT - 1] = Some(27);
            assert_eq!(
                world
                    .resource::<DiplomacyState>()
                    .council_vote_tiers
                    .as_array(),
                tiers.as_slice()
            );
            assert_eq!(world.resource::<SimulationRng>().map_generation.state(), 2);
            assert_eq!(world.resource::<SimulationRng>().zone_status.state(), 3);
            draw(world, count)
        })
    }

    #[test]
    fn mismatches_identify_the_case_and_result_or_post_state_path() -> Result<()> {
        let error = sample(SAVE)?.compare(|_, _| vec![18467, 41]).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("draws") && message.contains("result[0]"),
            "{message}"
        );
        let error = sample(SAVE)?.compare(|_, _| vec![41, 18467]).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("draws") && message.contains("rng.crt_rand"),
            "{message}"
        );
        Ok(())
    }

    #[test]
    fn only_pending_localization_is_excluded_from_combat_replay() -> Result<()> {
        use imperialism_model::BattleReportSideSlot::{Left, Right};
        use imperialism_model::{
            BattleReport, BattleReportCaption, BattleReportKind, BattleReportSide,
            BattleReportSideTable, NationId, OceanZoneId, TaskForceOrder,
        };

        let mut native = sample(SAVE)?.after;
        native.battle_reports.push(BattleReport {
            participant: Some(Left),
            displayed_side: Left,
            kind: BattleReportKind::SeaBattle(OceanZoneId::new(0)),
            sides: BattleReportSideTable::from_array([0, 1].map(|id| BattleReportSide {
                nation: NationId::new(id),
                children: Vec::new(),
                task_force_order: Some(TaskForceOrder::Patrol),
                caption: Some(BattleReportCaption {
                    name: format!("Fleet {id}"),
                    overlay: String::new(),
                }),
            })),
        });
        let mut actual = native.clone();
        actual.battle_reports[0].sides[Left].caption = None;
        let pending = actual.clone().with_loaded_stacks();
        // Direct save comparisons retain the full persisted report.
        assert!(assert_game_state_eq(&native.clone().with_loaded_stacks(), &pending).is_err());
        compare_post_state(native.clone(), &pending)?;

        actual.battle_reports[0].sides[Left].task_force_order = Some(TaskForceOrder::Sail);
        let error =
            compare_post_state(native.clone(), &actual.clone().with_loaded_stacks()).unwrap_err();
        assert!(error.to_string().contains("task_force_order"), "{error}");
        actual.battle_reports[0].sides[Left].task_force_order = Some(TaskForceOrder::Patrol);
        actual.battle_reports[0].sides[Right].caption = Some(BattleReportCaption::default());
        let error = compare_post_state(native, &actual.with_loaded_stacks()).unwrap_err();
        assert!(error.to_string().contains("caption"), "{error}");
        Ok(())
    }

    #[test]
    fn catches_a_changed_asset_set_in_the_post_save() -> Result<()> {
        use imperialism_formats::LegacySaveV62;

        let mut after = sample(SAVE)?.after;
        after.turn.selected_asset_set += 1;
        let bytes = LegacySaveV62::from_game_state(
            &after.with_loaded_stacks(),
            imperialism_model::TileId::new(0),
            &Default::default(),
            &Default::default(),
            Default::default(),
            "changed asset set",
        )
        .to_bytes();
        let error = sample(&bytes)?.compare(draw).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("turn.selected_asset_set"), "{message}");
        Ok(())
    }

    #[test]
    fn rejects_a_truncated_post_state_before_applying_the_operation() {
        let Err(error) = sample(&SAVE[..32]) else {
            panic!("accepted a partial save")
        };
        assert!(error.to_string().contains("restoring after"), "{error:#}");
    }
}
