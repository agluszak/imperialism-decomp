//! Restore the runtime-only overlay on a retail-format save.

use anyhow::{Context, Result};
use imperialism_formats::LegacySaveV62;
use imperialism_model::{
    Difficulty, GameSnapshot, MajorNationId, NationId, NewsState, PendingWorkState, PhaseCode,
    ProvinceTable, ScenarioMapId, SimulationRng, Technology, TurnContinuation, TurnState,
    UnitIdAllocator,
};
use serde::Deserialize;
use serde::de::Error;

use crate::RuntimeRun;

#[derive(Debug, Deserialize)]
struct SaveBackedCapture {
    save: String,
    ephemeral: EphemeralGameState,
}

#[derive(Debug, Deserialize)]
struct EphemeralGameState {
    turn: NativeTurnState,
    unit_ids: UnitIdAllocator,
    rng: SimulationRng,
    news: NewsState,
    pending: PendingWorkState,
    #[serde(default)]
    last_processed_nation: Option<MajorNationId>,
    council_vote_tiers: ProvinceTable<Option<i16>>,
    #[serde(default, deserialize_with = "deserialize_native_continuation")]
    continuation: TurnContinuation,
}

#[derive(Debug, Deserialize)]
struct NativeTurnState {
    scenario_map: Option<ScenarioMapId>,
    economic_turn: i32,
    diplomacy_year_term_raw: i16,
    phase: PhaseCode,
    turn_flow_status_flags: u32,
    quarter_gate_by_decade: [u8; 12],
    difficulty: Difficulty,
    active_nation: NationId,
    last_turn_alert_tick: i32,
    music_poll_count: u8,
    music_muted: bool,
}

impl NativeTurnState {
    fn into_core(self, selected_asset_set: i16) -> TurnState {
        let mut turn = TurnState::new(
            self.scenario_map,
            self.economic_turn,
            self.diplomacy_year_term_raw,
            selected_asset_set,
            self.phase,
            self.turn_flow_status_flags,
            self.quarter_gate_by_decade,
            self.difficulty,
            self.active_nation,
        );
        turn.last_turn_alert_tick = self.last_turn_alert_tick;
        turn.music_poll_count = self.music_poll_count;
        turn.music_muted = self.music_muted;
        turn
    }
}

fn deserialize_native_continuation<'de, D>(deserializer: D) -> Result<TurnContinuation, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    if let Some(technology) = value
        .get("TechnologyReport")
        .and_then(serde_json::Value::as_u64)
    {
        let technology = u8::try_from(technology)
            .ok()
            .and_then(Technology::from_index)
            .ok_or_else(|| D::Error::custom("invalid C++ technology report id"))?;
        return Ok(TurnContinuation::TechnologyReport(technology));
    }
    serde_json::from_value(value).map_err(D::Error::custom)
}

impl RuntimeRun {
    pub fn save_backed_game_state(&self, name: &str) -> Result<GameSnapshot> {
        self.save_backed_parts(name)
            .map(GameSnapshot::with_loaded_stacks)
    }

    pub(crate) fn save_backed_parts(&self, name: &str) -> Result<imperialism_model::GameSnapshot> {
        let capture: SaveBackedCapture = self.capture(name)?;
        let bytes = self.read_save(name, &capture.save)?;
        restore(&bytes, capture.ephemeral).with_context(|| format!("restoring {name} state"))
    }
}

fn restore(bytes: &[u8], ephemeral: EphemeralGameState) -> Result<imperialism_model::GameSnapshot> {
    let save = LegacySaveV62::parse(bytes)?;
    let mut parts = save.game_state_parts(ephemeral.rng)?;
    // CaptureTurn omits the scenario's asset set, which is stored in the save.
    parts.turn = ephemeral.turn.into_core(parts.turn.selected_asset_set);
    parts.unit_ids = ephemeral.unit_ids;
    parts.news = ephemeral.news;
    parts.pending = ephemeral.pending;
    parts.diplomacy.last_processed_nation = ephemeral.last_processed_nation;
    parts.diplomacy.council_vote_tiers = ephemeral.council_vote_tiers;
    parts.continuation = ephemeral.continuation;
    Ok(parts)
}
