use crate::{MilitaryUnitKind, NationId, PendingActionKind, ProvinceId, ShipType};
use serde::{Deserialize, Serialize};

/// One status prompt captured before the turn consumes the pending flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnReward {
    NavyGrowthReward(ShipType),
    ArmyGrowthReward(MilitaryUnitKind),
    OverseasDeveloperReward,
    VillageDevelopment(ProvinceId),
    TownDevelopment(ProvinceId),
    ShipyardIronworkingUpgrade,
    ConqueredCapitalArmoryUpgrade(NationId),
    UniversityExpansion { second: bool },
    RailyardExpansion,
    AnnexedGreatPowerCapitalExpansion,
    ColonyMonumentMerchantCapacity(NationId),
    CouncilLeadMonument,
    ConquestMonumentArmory,
}

impl TurnReward {
    pub const fn kind(self) -> PendingActionKind {
        use PendingActionKind::*;

        match self {
            Self::NavyGrowthReward(_) => NavyGrowthReward,
            Self::ArmyGrowthReward(_) => ArmyGrowthReward,
            Self::OverseasDeveloperReward => OverseasDeveloperReward,
            Self::VillageDevelopment(_) => VillageDevelopment,
            Self::TownDevelopment(_) => TownDevelopment,
            Self::ShipyardIronworkingUpgrade => ShipyardIronworkingUpgrade,
            Self::ConqueredCapitalArmoryUpgrade(_) => ConqueredCapitalArmoryUpgrade,
            Self::UniversityExpansion { .. } => UniversityExpansion,
            Self::RailyardExpansion => RailyardExpansion,
            Self::AnnexedGreatPowerCapitalExpansion => AnnexedGreatPowerCapitalExpansion,
            Self::ColonyMonumentMerchantCapacity(_) => ColonyMonumentMerchantCapacity,
            Self::CouncilLeadMonument => CouncilLeadMonument,
            Self::ConquestMonumentArmory => ConquestMonumentArmory,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingActionState {
    status: PendingActionStatus,
    payload: Option<i16>,
}

impl PendingActionState {
    pub const fn new(status: PendingActionStatus, payload: Option<i16>) -> Self {
        Self { status, payload }
    }
    pub const fn status(self) -> PendingActionStatus {
        self.status
    }
    pub const fn payload(self) -> Option<i16> {
        self.payload
    }
    pub fn queue(&mut self) {
        self.status = PendingActionStatus::QUEUED;
        self.payload = None;
    }
    pub fn queue_with_payload(&mut self, payload: i16) {
        self.status = PendingActionStatus::QUEUED;
        self.payload = Some(payload);
    }
    pub fn set_status(&mut self, status: PendingActionStatus) {
        self.status = status;
    }
    pub fn set_payload(&mut self, payload: Option<i16>) {
        self.payload = payload;
    }
    /// Army/navy growth reward level recovered from the status byte.
    ///
    /// Queued has no completed level, `0` is level zero, and handled growth
    /// statuses `0x33..=0x39` are `status - 0x33`. Other action kinds assign
    /// different meaning to the same values.
    pub const fn growth_reward_level(self) -> Option<i16> {
        self.status.growth_reward_level()
    }
}

/// Raw retail pending-action status byte.
///
/// Different action kinds assign different meaning to the same values. Common
/// sentinels are [`NONE`](Self::NONE) (`0`), [`QUEUED`](Self::QUEUED) (`0x32`),
/// and [`HANDLED`](Self::HANDLED) (`0x33`). Army/navy growth then store
/// `0x33 + payload` through `0x39`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct PendingActionStatus(i8);

impl PendingActionStatus {
    pub const NONE: Self = Self(0);
    pub const QUEUED: Self = Self(0x32);
    pub const HANDLED: Self = Self(0x33);

    pub const fn from_retail(value: i8) -> Self {
        Self(value)
    }

    pub const fn retail(self) -> i8 {
        self.0
    }

    pub const fn is_queued(self) -> bool {
        self.0 == 0x32
    }

    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    pub const fn growth_reward_level(self) -> Option<i16> {
        match self.0 {
            0 => Some(0),
            0x32 => None,
            0x33..=0x39 => Some(self.0 as i16 - 0x33),
            _ => None,
        }
    }

    pub fn has_reached(self, other: Self) -> bool {
        self >= other
    }
}
