use bevy_ecs::prelude::{Query, Res, ResMut};
use imperialism_model::*;
use std::collections::BTreeMap;

/// `TNewsMgr::AddTreatyEvent` for a single-player pass.
pub(crate) fn add_treaty_event(
    event: InterNationNewsKind,
    nation_a: NationId,
    nation_b: NationId,
    pending: &mut PendingWorkState,
) {
    if event.concatenates_into_existing_story() {
        concatenate_treaty(event, nation_a, nation_b, pending);
        return;
    }

    if treaty_event_already_queued(event, nation_a, nation_b, pending) {
        return;
    }

    if let Some(subject) = MajorNationId::from_nation(nation_a) {
        pending.queue_newspaper_event(inter_nation_event(event, subject, nation_b));
    }
    if event.also_queues_for_second_major()
        && let Some(subject) = MajorNationId::from_nation(nation_b)
    {
        pending.queue_newspaper_event(inter_nation_event(event, subject, nation_a));
    }
}

fn concatenate_treaty(
    event: InterNationNewsKind,
    nation_a: NationId,
    nation_b: NationId,
    pending_state: &mut PendingWorkState,
) {
    let mut nation_a_handled = MajorNationId::from_nation(nation_a).is_none();
    let mut nation_b_handled = MajorNationId::from_nation(nation_b).is_none();
    if event.concatenate_skips_second_major() {
        nation_b_handled = true;
    }

    for pending in &mut pending_state.newspaper_events {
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
        pending_state.queue_newspaper_event(inter_nation_event(event, subject, nation_b));
    }
    if !nation_b_handled {
        let subject = MajorNationId::from_nation(nation_b).expect("major subject");
        pending_state.queue_newspaper_event(inter_nation_event(event, subject, nation_a));
    }
}

fn treaty_event_already_queued(
    event: InterNationNewsKind,
    nation_a: NationId,
    nation_b: NationId,
    pending_state: &PendingWorkState,
) -> bool {
    pending_state.newspaper_events.iter().any(|pending| {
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

/// TGreatPower::AnnounceLater. TAutoGreatPower overrides this with a no-op.
pub(crate) fn announce_later(
    nation: MajorNationId,
    unit: ProducedUnit,
    count: i16,
    turn: &TurnState,
    auto: bool,
    pending: &mut PendingWorkState,
) {
    if auto {
        return;
    }
    let entry = TurnSummary {
        turn_tick: turn.economic_turn,
        count,
        unit,
    };
    // TPtrList inserts a stack packet before its heap copies. Comparing the
    // pointers consumes no random draws, even for two units of the same kind.
    pending.nations[nation].turn_summary.insert(0, entry);
}

/// The current edition only exists after StartNewsPhase. Retail leaves it out of saves.
pub fn can_reopen_newspaper(turn: &TurnState, news: &NewsState) -> bool {
    MajorNationId::from_nation(turn.active_nation)
        .is_some_and(|nation| news.pages[nation].is_some())
}

/// Mirrors `TNewsMgr::StartNewsPhase`. Consume the queue once, then draw
/// battle reports and features in live nation order using the shared RNG.
pub fn construct_newspaper_pages(
    turn: Res<TurnState>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    eligible: Query<&DiplomacyEligible>,
    mut news: ResMut<NewsState>,
    mut pending: ResMut<PendingWorkState>,
    battle_reports: Res<BattleReports>,
    data: Res<GameData>,
) {
    let templates = &data.news;
    let mut events = IssueEvents::default();
    for event in pending.newspaper_events.drain(..) {
        events.add(event, templates);
    }

    let active = MajorNationId::from_nation(turn.active_nation);
    news.pages = MajorNationTable::from_fn(|nation| {
        if active != Some(nation)
            && !nations
                .nation(nation)
                .and_then(|entity| eligible.get(entity).ok())
                .is_some_and(|eligible| eligible.0)
        {
            return None;
        }

        let mut page = PageBuilder::default();
        page.extend(events.treaties_for(nation));
        page.extend(events.shortages[nation].drain(..));
        if !page.full() && !battle_reports.is_empty() {
            let pick = rng.next_crt_rand() as usize % battle_reports.len();
            page.extend(templates.battle_story(&battle_reports[pick]));
        }
        page.extend(events.local[nation].drain(..));
        page.extend(events.world.iter().cloned());
        page.fill_features(
            nation,
            &nations,
            turn.economic_turn,
            templates.story_ids(),
            news.last_used_turn_by_nation_and_template[nation].as_mut(),
            &mut rng,
        );
        page.finish()
    });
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
        nations: &NationEntities,
        turn: i32,
        ids: &[i32],
        ticks: &mut [i16; NEWS_TEMPLATE_COUNT],
        rng: &mut SimulationRng,
    ) {
        // A feature requires a second live power for the companion draw.
        if self.full() || !nations.majors().any(|id| id != nation) {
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

fn random_other_major(
    rng: &mut SimulationRng,
    nations: &NationEntities,
    nation: MajorNationId,
) -> MajorNationId {
    loop {
        let other =
            MajorNationId::new((rng.next_crt_rand() % i32::from(MajorNationId::COUNT)) as u8);
        if other != nation && nations.contains(other) {
            return other;
        }
    }
}

#[cfg(test)]
mod tests;
