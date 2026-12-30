use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

impl PendingWorkState {
    /// Retail's shared news list places a newly copied record at the front for
    /// the observed phase-six producer path. Newspaper selection traverses this
    /// stored order, so the semantic queue must preserve that LIFO behavior.
    pub(crate) fn queue_newspaper_event(&mut self, event: PendingNewspaperEvent) {
        self.newspaper_events.insert(0, event);
    }
}

impl GameState {
    /// `TNewsMgr::AddTreatyEvent` for a single-player pass.
    pub(crate) fn add_treaty_event(
        &mut self,
        event: InterNationNewsKind,
        nation_a: NationId,
        nation_b: NationId,
    ) {
        if event.concatenates_into_existing_story() {
            self.concatenate_treaty(event, nation_a, nation_b);
            return;
        }

        if self.treaty_event_already_queued(event, nation_a, nation_b) {
            return;
        }

        if let Some(subject) = MajorNationId::from_nation(nation_a) {
            self.pending
                .queue_newspaper_event(inter_nation_event(event, subject, nation_b));
        }
        if event.also_queues_for_second_major()
            && let Some(subject) = MajorNationId::from_nation(nation_b)
        {
            self.pending
                .queue_newspaper_event(inter_nation_event(event, subject, nation_a));
        }
    }

    fn concatenate_treaty(
        &mut self,
        event: InterNationNewsKind,
        nation_a: NationId,
        nation_b: NationId,
    ) {
        let mut nation_a_handled = MajorNationId::from_nation(nation_a).is_none();
        let mut nation_b_handled = MajorNationId::from_nation(nation_b).is_none();
        if event.concatenate_skips_second_major() {
            nation_b_handled = true;
        }

        for pending in &mut self.pending.newspaper_events {
            let PendingNewspaperEvent::InterNation {
                event: queued,
                subject,
                related_nations,
            } = pending
            else {
                continue;
            };
            if *queued != event {
                continue;
            }
            if !nation_a_handled && subject.nation() == nation_a {
                related_nations[nation_b] = true;
                nation_a_handled = true;
            }
            if !nation_b_handled && subject.nation() == nation_b {
                related_nations[nation_a] = true;
                nation_b_handled = true;
            }
        }

        if !nation_a_handled {
            let subject = MajorNationId::from_nation(nation_a).expect("major subject");
            self.pending
                .queue_newspaper_event(inter_nation_event(event, subject, nation_b));
        }
        if !nation_b_handled {
            let subject = MajorNationId::from_nation(nation_b).expect("major subject");
            self.pending
                .queue_newspaper_event(inter_nation_event(event, subject, nation_a));
        }
    }

    fn treaty_event_already_queued(
        &self,
        event: InterNationNewsKind,
        nation_a: NationId,
        nation_b: NationId,
    ) -> bool {
        self.pending.newspaper_events.iter().any(|pending| {
            let PendingNewspaperEvent::InterNation {
                event: queued,
                subject,
                related_nations,
            } = pending
            else {
                return false;
            };
            *queued == event
                && ((subject.nation() == nation_a && related_nations[nation_b])
                    || (subject.nation() == nation_b && related_nations[nation_a]))
        })
    }
}

fn inter_nation_event(
    event: InterNationNewsKind,
    subject: MajorNationId,
    related: NationId,
) -> PendingNewspaperEvent {
    let mut related_nations = NationTable::default();
    related_nations[related] = true;
    PendingNewspaperEvent::InterNation {
        event,
        subject,
        related_nations,
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingWorkState {
    pub nations: MajorNationTable<NationPendingWork>,
    pub newspaper_events: Vec<PendingNewspaperEvent>,
    pub war_transitions: Vec<WarTransition>,
}

pub const NEWS_TEMPLATE_COUNT: usize = 360;
const PAGE_SIDE: usize = 3;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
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
    const fn concatenates_into_existing_story(self) -> bool {
        matches!(self.retail(), 0x05..=0x15)
    }

    const fn also_queues_for_second_major(self) -> bool {
        matches!(self.retail(), 0x02..=0x18)
    }

    /// `ConcatenateTreaty` does not add the second great power as its own subject.
    const fn concatenate_skips_second_major(self) -> bool {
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

impl GameState {
    /// TGreatPower::AnnounceLater. TAutoGreatPower overrides this with a no-op.
    pub(crate) fn announce_later(&mut self, nation: MajorNationId, unit: ProducedUnit, count: i16) {
        if self.nations.major(nation).is_auto() {
            return;
        }
        let entry = TurnSummary {
            turn_tick: self.turn.economic_turn,
            count,
            unit,
        };
        // TPtrList inserts a stack packet before its heap copies. Comparing the
        // pointers consumes no random draws, even for two units of the same kind.
        self.pending.nations[nation].turn_summary.insert(0, entry);
    }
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

impl GameState {
    /// The current edition only exists after StartNewsPhase. Retail leaves it out of saves.
    pub fn can_reopen_newspaper(&self) -> bool {
        MajorNationId::from_nation(self.turn.active_nation)
            .is_some_and(|nation| self.news.pages[nation].is_some())
    }

    /// Mirrors `TNewsMgr::StartNewsPhase`. Consume the queue once, then draw
    /// battle reports and features in live nation order using the shared RNG.
    pub fn construct_newspaper_pages(&mut self) {
        let templates = &self.data.news;
        let mut events = IssueEvents::default();
        for event in self.pending.newspaper_events.drain(..) {
            events.add(event, templates);
        }

        let active = MajorNationId::from_nation(self.turn.active_nation);
        self.news.pages = MajorNationTable::from_fn(|nation| {
            if active != Some(nation)
                && !self
                    .nations
                    .try_major(nation)
                    .is_some_and(|major| major.economy.diplomacy_eligible)
            {
                return None;
            }

            let mut page = PageBuilder::default();
            page.extend(events.treaties_for(nation));
            page.extend(events.shortages[nation].drain(..));
            if !page.full() && !self.battle_reports.is_empty() {
                let pick = self.rng.next_crt_rand() as usize % self.battle_reports.len();
                page.extend(templates.battle_story(&self.battle_reports[pick]));
            }
            page.extend(events.local[nation].drain(..));
            page.extend(events.world.iter().cloned());
            page.fill_features(
                nation,
                &self.nations,
                self.turn.economic_turn,
                templates.story_ids(),
                self.news.last_used_turn_by_nation_and_template[nation].as_mut(),
                &mut self.rng,
            );
            page.finish()
        });
    }
}

/// Events use the first matching ID. Features draw physical rows, including
/// duplicate IDs, and each row has its own saved usage history.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct NewsTemplates {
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

    pub(crate) fn story_ids(&self) -> &[i32] {
        &self.ids
    }

    fn event(&self, id: i32, first: NewsArgument, second: NewsArgument) -> Option<NewsStory> {
        Some(NewsStory {
            template_index: *self.first_by_id.get(&id)?,
            story_id: id as i16,
            feature: false,
            arguments: [first, second, NewsArgument::Empty, NewsArgument::Empty],
        })
    }

    fn battle_story(&self, report: &BattleReport) -> Option<NewsStory> {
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

/// Keep priority between kinds and insertion order within a kind. A treaty or
/// a world story can appear in several editions. Other stories have one reader.
#[derive(Default)]
struct IssueEvents {
    treaties: BTreeMap<i32, Vec<TreatyStory>>,
    shortages: MajorNationTable<Vec<NewsStory>>,
    local: MajorNationTable<Vec<NewsStory>>,
    world: Vec<NewsStory>,
}

struct TreatyStory {
    subject: MajorNationId,
    sole_counterpart: Option<NationId>,
    story: NewsStory,
}

impl IssueEvents {
    fn add(&mut self, pending: PendingNewspaperEvent, templates: &NewsTemplates) {
        match pending {
            PendingNewspaperEvent::InterNation {
                event,
                subject,
                related_nations,
            } => {
                let code = event.retail();
                let (first, multiple) = {
                    let mut countries = listed_nations(&related_nations);
                    (countries.next(), countries.next().is_some())
                };
                let plural = event.concatenates_into_existing_story() && multiple;
                let id = -100 - code - i32::from(plural);
                if let Some(story) = templates.event(
                    id,
                    nation_mask_arg(1 << subject.get()),
                    NewsArgument::NationMask {
                        nations: related_nations,
                    },
                ) {
                    self.treaties.entry(code).or_default().push(TreatyStory {
                        subject,
                        sole_counterpart: first.filter(|_| !multiple),
                        story,
                    });
                }
            }
            PendingNewspaperEvent::Shortage {
                subject,
                affected_nations,
                resource,
            } => {
                let id = if listed_nations(&affected_nations).nth(1).is_some() {
                    -0x15
                } else {
                    -0x14
                };
                self.shortages[subject].extend(templates.event(
                    id,
                    NewsArgument::ResourceList {
                        resources: vec![resource],
                    },
                    NewsArgument::NationMask {
                        nations: affected_nations,
                    },
                ));
            }
            PendingNewspaperEvent::Miscellaneous {
                audience,
                story_code,
            } => {
                let Some(id) = (-1000_i32).checked_sub(story_code) else {
                    return;
                };
                // World stories use the retail subject sentinel as a wrapping shift.
                let subject = audience.map_or(999, |id| u32::from(id.get()));
                let stories = match audience {
                    Some(reader) => &mut self.local[reader],
                    None => &mut self.world,
                };
                stories.extend(templates.event(
                    id,
                    nation_mask_arg(1i32.wrapping_shl(subject)),
                    NewsArgument::Empty,
                ));
            }
        }
    }

    fn treaties_for(&self, reader: MajorNationId) -> impl Iterator<Item = NewsStory> {
        self.treaties.iter().flat_map(move |(&code, group)| {
            let foreign = code >= 0x19;
            group
                .iter()
                .filter(move |item| (item.subject != reader) == foreign)
                // A foreign item naming only the reader ends this kind's scan.
                .take_while(move |item| !foreign || item.sole_counterpart != Some(reader.nation()))
                .map(|item| item.story.clone())
        })
    }
}

#[derive(Default)]
struct PageBuilder {
    page: NewsPage,
    len: usize,
}

impl PageBuilder {
    const CAPACITY: usize = PAGE_SIDE * PAGE_SIDE;

    fn full(&self) -> bool {
        self.len == Self::CAPACITY
    }

    fn extend(&mut self, stories: impl IntoIterator<Item = NewsStory>) {
        for story in stories.into_iter().take(Self::CAPACITY - self.len) {
            self.push(story);
        }
    }

    fn push(&mut self, story: NewsStory) {
        self.page.stories[self.len % PAGE_SIDE][self.len / PAGE_SIDE] = Some(story);
        self.len += 1;
    }

    fn finish(self) -> Option<NewsPage> {
        (self.len != 0).then_some(self.page)
    }

    fn fill_features(
        &mut self,
        nation: MajorNationId,
        nations: &Nations,
        turn: i32,
        ids: &[i32],
        ticks: &mut [i16; NEWS_TEMPLATE_COUNT],
        rng: &mut RngState,
    ) {
        // A feature requires a second live power for the companion draw.
        if self.full() || !nations.majors.keys().any(|&id| id != nation) {
            return;
        }
        let tick = turn as i16;
        let year = turn / 4;
        let eligible =
            |id: i32| id == 1 || (id > 9 && id % 10 == 0 && (id - 10..id).contains(&year));
        // Repeats count as misses even outside their decade. Without a possible
        // repeat or feature, retail's rejection loop could never terminate.
        if !ids
            .iter()
            .zip(ticks.iter())
            .any(|(&id, &used)| id >= 0 && (used == tick || eligible(id)))
        {
            return;
        }

        let mut order: [u16; NEWS_TEMPLATE_COUNT] = std::array::from_fn(|i| i as u16);
        let order = &mut order[..ids.len()];
        rank_templates(order, &ticks[..ids.len()]);

        let mut misses = 0;
        while !self.full() && misses < 4 {
            let first = rng.next_crt_rand() % ids.len() as i32;
            let second = rng.next_crt_rand() % ids.len() as i32;
            let pick = order[first.min(second) as usize] as usize;
            let id = ids[pick];
            if id < 0 {
                continue;
            }
            if ticks[pick] == tick {
                misses += 1;
                continue;
            }
            if !eligible(id) {
                continue;
            }
            let other = random_other_major(rng, nations, nation);
            self.push(NewsStory {
                template_index: pick as u16,
                story_id: id as i16,
                feature: true,
                arguments: [
                    nation_mask_arg(1 << nation.get()),
                    nation_mask_arg(1 << other.get()),
                    NewsArgument::Empty,
                    NewsArgument::Empty,
                ],
            });
            ticks[pick] = tick;
            misses = 0;
        }
    }
}

/// Retail swaps immediately on a lower tick. The resulting order of ties
/// affects future draws. A minimum tick can never be swapped further.
fn rank_templates(order: &mut [u16], ticks: &[i16]) {
    if ticks.is_sorted() {
        return;
    }
    let minimum = *ticks.iter().min().unwrap();
    for i in 0..order.len() {
        for j in i + 1..order.len() {
            if ticks[order[i] as usize] == minimum {
                break;
            }
            if ticks[order[j] as usize] < ticks[order[i] as usize] {
                order.swap(i, j);
            }
        }
    }
}

fn listed_nations(nations: &NationTable<bool>) -> impl Iterator<Item = NationId> {
    NationId::all().filter(|&id| nations[id])
}

fn nation_mask_arg(bits: i32) -> NewsArgument {
    NewsArgument::NationMask {
        nations: NationTable::from_fn(|nation| bits & (1 << nation.get()) != 0),
    }
}

fn random_other_major(
    rng: &mut RngState,
    nations: &Nations,
    nation: MajorNationId,
) -> MajorNationId {
    loop {
        let other =
            MajorNationId::new((rng.next_crt_rand() % i32::from(MajorNationId::COUNT)) as u8);
        if other != nation && nations.major_is_present(other) {
            return other;
        }
    }
}

#[cfg(test)]
mod tests;
