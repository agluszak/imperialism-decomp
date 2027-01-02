use super::*;
use serde::{Deserialize, Serialize};

/// Strategic fleets handed to retail's modal naval battle view.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingNavalBattle {
    pub attacker: TaskForceId,
    pub defender: TaskForceId,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NavyPass {
    PatrolAgainstBlockade,
    BlockadeAgainstSail,
    Sail,
    SharedZone,
    SailAgainstMarines,
    MarinesAndRepair,
}

/// Exact `TNavyMgr::CarryOutOrders` semantic scan state following a modal encounter.
/// Indices address an immutable snapshot of stable force IDs, never the mutable
/// authoritative task-force vector.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyOrdersContinuation {
    pub pass: NavyPass,
    pub forces: Vec<TaskForceId>,
    pub outer: usize,
    pub inner: usize,
    pub battle: PendingNavalBattle,
    pub navy_battle: Option<Box<NavyBattle>>,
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
