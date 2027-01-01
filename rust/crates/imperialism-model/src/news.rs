use crate::*;
use bevy_ecs::prelude::Resource;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

impl PendingWorkState {
    /// Retail's shared news list places a newly copied record at the front for
    /// the observed phase-six producer path. Newspaper selection traverses this
    /// stored order, so the semantic queue must preserve that LIFO behavior.
    pub fn queue_newspaper_event(&mut self, event: PendingNewspaperEvent) {
        self.newspaper_events.insert(0, event);
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Resource, Serialize)]
pub struct PendingWorkState {
    pub nations: MajorNationTable<NationPendingWork>,
    pub newspaper_events: Vec<PendingNewspaperEvent>,
    pub war_transitions: Vec<WarTransition>,
}

pub const NEWS_TEMPLATE_COUNT: usize = 360;

pub const PAGE_SIDE: usize = 3;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Resource, Serialize)]
pub struct NewsState {
    pub pages: MajorNationTable<Option<NewsPage>>,
    #[serde(with = "template_history")]
    pub last_used_turn_by_nation_and_template: MajorNationTable<Box<[i16; NEWS_TEMPLATE_COUNT]>>,
    /// Ordered notifications for the active player's fresh issue only.
    #[serde(skip)]
    pub rewards: Vec<TurnReward>,
}

impl Default for NewsState {
    fn default() -> Self {
        Self {
            pages: MajorNationTable::default(),
            last_used_turn_by_nation_and_template: MajorNationTable::from_fn(|_| {
                Box::new([0; NEWS_TEMPLATE_COUNT])
            }),
            rewards: Vec::new(),
        }
    }
}

/// Preserve the existing sequence representation while requiring a history
/// slot for every physical row, including duplicate story IDs.
mod template_history {
    use super::*;
    use serde::{Deserializer, Serializer};

    type History = MajorNationTable<Box<[i16; NEWS_TEMPLATE_COUNT]>>;

    pub(super) fn serialize<S: Serializer>(
        history: &History,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        history
            .as_array()
            .each_ref()
            .map(|row| row.as_slice())
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<History, D::Error> {
        let rows = <[Box<[i16]>; MAJOR_NATION_COUNT]>::deserialize(deserializer)?;
        if let Some(row) = rows.iter().find(|row| row.len() != NEWS_TEMPLATE_COUNT) {
            return Err(serde::de::Error::invalid_length(
                row.len(),
                &"one usage tick per newspaper template",
            ));
        }
        Ok(MajorNationTable::from_array(rows.map(|row| {
            row.try_into().expect("validated template count")
        })))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct NewsPage {
    /// Retail stores the page as `[column][row]`.
    pub stories: [[Option<NewsStory>; PAGE_SIDE]; PAGE_SIDE],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NewsStory {
    pub template_index: u16,
    pub story_id: i16,
    pub feature: bool,
    pub arguments: [NewsArgument; 4],
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NewsArgument {
    #[default]
    Empty,
    NationMask {
        nations: NationTable<bool>,
    },
    ResourceList {
        resources: Vec<ResourceKind>,
    },
    Province {
        province: ProvinceId,
    },
    Zone {
        ordinal: i16,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum InterNationNewsKind {
    WarDeclaredBySubject = 0x00,
    WarDeclaredAgainstSubject = 0x01,
    PeaceTreatyAccepted = 0x02,
    JoinEmpireAccepted = 0x03,
    AllianceAccepted = 0x04,
    NonAggressionPactAccepted = 0x05,
    PeaceTreatyRejected = 0x07,
    JoinEmpireRejected = 0x09,
    AllianceRejected = 0x0b,
    NonAggressionPactRejected = 0x0d,
    TradeConsulateEstablished = 0x12,
    EmbassyEstablished = 0x14,
    MinorEmpireAffiliationChanged = 0x16,
    MinorTerritoryRelationshipAffected = 0x17,
    PeaceRelationshipPropagated = 0x18,
    WarWithIndependentMinor = 0x19,
    AllianceRelationshipEstablished = 0x1a,
    NationJoinedEmpire = 0x1b,
    NationJoinedWar = 0x1c,
    NationTransferred = 0x1d,
}

impl InterNationNewsKind {
    pub const fn retail(self) -> i32 {
        self as i32
    }

    /// `AddTreatyEvent` combines these events into an existing story.
    pub const fn concatenates_into_existing_story(self) -> bool {
        matches!(self.retail(), 0x05..=0x15)
    }

    pub const fn also_queues_for_second_major(self) -> bool {
        matches!(self.retail(), 0x02..=0x18)
    }

    /// `ConcatenateTreaty` does not add the second great power as its own subject.
    pub const fn concatenate_skips_second_major(self) -> bool {
        matches!(self.retail(), 0x06..=0x15)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingNewspaperEvent {
    InterNation {
        event: InterNationNewsKind,
        subject: MajorNationId,
        related_nations: NationTable<bool>,
    },
    Shortage {
        subject: MajorNationId,
        affected_nations: NationTable<bool>,
        resource: crate::ResourceKind,
    },
    Miscellaneous {
        audience: Option<MajorNationId>,
        story_code: i32,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WarTransition {
    pub first: NationId,
    pub second: NationId,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct NationPendingWork {
    pub turn_events: Vec<DiplomacyNotice>,
    pub proposals: Vec<DiplomacyProposal>,
    pub turn_summary: Vec<TurnSummary>,
    pub turn_start_events: Vec<TurnStartEvent>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiplomacyNotice {
    pub source: NationId,
    pub code: i16,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiplomacyProposal {
    pub source: NationId,
    pub policy: DiplomacyPolicy,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TurnSummary {
    pub turn_tick: i32,
    pub count: i16,
    #[serde(flatten)]
    pub unit: ProducedUnit,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "unit_type", rename_all = "snake_case")]
pub enum ProducedUnit {
    Warship(ShipType),
    Merchant(ShipType),
    CivilianRecruit(CivilianUnitKind),
    MilitaryRecruit(MilitaryUnitKind),
    Admiral,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TurnStartEvent {
    LandSale { tag: i32, sale: LandSale },
    Tagged { class: String, tag: i32 },
}

impl TurnStartEvent {
    /// TLandSaleEvent::ILandSaleEvent tags newly constructed notices as 'land'.
    pub const fn land_sale(sale: LandSale) -> Self {
        Self::LandSale {
            tag: i32::from_be_bytes(*b"land"),
            sale,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LandSale {
    pub tile: TileId,
    pub nation: NationId,
}

/// Events use the first matching ID. Features draw physical rows, including
/// duplicate IDs, and each row has its own saved usage history.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct NewsTemplates {
    ids: Box<[i32]>,
    first_by_id: BTreeMap<i32, u16>,
}

impl NewsTemplates {
    pub(crate) fn new(mut ids: Vec<i32>) -> Self {
        ids.truncate(NEWS_TEMPLATE_COUNT);
        let mut first_by_id = BTreeMap::new();
        for (index, &id) in ids.iter().enumerate() {
            first_by_id.entry(id).or_insert(index as u16);
        }
        Self {
            ids: ids.into(),
            first_by_id,
        }
    }

    pub fn story_ids(&self) -> &[i32] {
        &self.ids
    }

    pub fn event(&self, id: i32, first: NewsArgument, second: NewsArgument) -> Option<NewsStory> {
        Some(NewsStory {
            template_index: *self.first_by_id.get(&id)?,
            story_id: id as i16,
            feature: false,
            arguments: [first, second, NewsArgument::Empty, NewsArgument::Empty],
        })
    }

    pub fn battle_story(&self, report: &BattleReport) -> Option<NewsStory> {
        let at_sea = |zone: OceanZoneId| NewsArgument::Zone {
            ordinal: zone.get() as i16,
        };
        let (id, location) = match report.kind {
            BattleReportKind::Land(province, _) => (
                i32::from(report.participant == Some(BattleReportSideSlot::Right)) - 0x1a,
                NewsArgument::Province { province },
            ),
            BattleReportKind::SeaBattle(zone) => (-0x1b, at_sea(zone)),
            BattleReportKind::MerchantInterception(zone) => (-0x1c, at_sea(zone)),
        };
        Some(NewsStory {
            template_index: *self.first_by_id.get(&id)?,
            story_id: id as i16,
            feature: true,
            arguments: [
                location,
                nation_mask_arg(1 << report.sides[BattleReportSideSlot::Left].nation.get()),
                nation_mask_arg(1 << report.sides[BattleReportSideSlot::Right].nation.get()),
                NewsArgument::Empty,
            ],
        })
    }
}

pub fn nation_mask_arg(bits: i32) -> NewsArgument {
    NewsArgument::NationMask {
        nations: NationTable::from_fn(|nation| bits & (1 << nation.get()) != 0),
    }
}

#[cfg(test)]
mod tests;
