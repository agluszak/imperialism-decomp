//! Typed transition replay. A single comparison path owns both assertions.

use anyhow::{Context, Result};
use imperialism_core::{GameState, GameStateParts};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{RuntimeRun, assert_capture_eq, assert_game_state_eq, runtime_capture::run_transition};

/// Apply one Rust operation to the native pre-state. Its return value must
/// match the captured operation result, including any ordered effects.
pub fn compare_native<C, R>(name: &str, apply: impl FnOnce(&mut GameState, C) -> R) -> Result<()>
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
    pub before: GameState,
    pub after: GameStateParts,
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
    pub fn compare(mut self, apply: impl FnOnce(&mut GameState, C) -> R) -> Result<()> {
        let result = apply(&mut self.before, self.case);
        assert_capture_eq("result", &self.result, &result)
            .with_context(|| format!("native case {}", self.name))?;
        assert_game_state_eq(&GameState::from_parts(self.after), &self.before)
            .with_context(|| format!("native case {} post-state", self.name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_core::{NewsState, PROVINCE_COUNT, PendingWorkState, PhaseCode};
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

    fn draw(game: &mut GameState, count: usize) -> Vec<i32> {
        (0..count)
            .map(|_| game.next_civilian_animation_rand())
            .collect()
    }

    #[test]
    fn replays_draws_with_late_councils_and_province_vote_tiers() -> Result<()> {
        sample(SAVE)?.compare(|game, count| {
            assert_eq!(game.turn().phase_state_by_decade, SCHEDULE);
            let mut tiers = vec![None; PROVINCE_COUNT];
            tiers[0] = Some(3);
            tiers[PROVINCE_COUNT - 1] = Some(27);
            assert_eq!(
                game.diplomacy().council_vote_tiers.as_array(),
                tiers.as_slice()
            );
            assert_eq!(game.rng().map_generation.state(), 2);
            assert_eq!(game.rng().zone_status.state(), 3);
            draw(game, count)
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
    fn catches_a_changed_asset_set_in_the_post_save() -> Result<()> {
        use imperialism_formats::LegacySaveV62;

        let mut after = sample(SAVE)?.after;
        after.turn.selected_asset_set += 1;
        let bytes = LegacySaveV62::from_game_state(
            &GameState::from_parts(after),
            imperialism_core::TileId::new(0),
            &Default::default(),
            &[],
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
