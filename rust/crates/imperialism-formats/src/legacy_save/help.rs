//! Retail THelpMgr's ordered list of 14-byte HelpSetRecord entries.

use super::model::LegacyFixedRecordList;
use crate::legacy_stream::{LegacyStream, LegacyWriter};
use imperialism_model::{CivilianCompletion, NationId};

const RECORD_SIZE: u16 = 14;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelpSet {
    pub group: i16,
    pub previous: Option<i16>,
    pub next: Option<i16>,
    pub topic_count: usize,
    context: i16,
    rank: i16,
    flag: u8,
    padding: u8,
}

fn link(group: i16) -> Option<i16> {
    (group != 0).then_some(group)
}

impl HelpSet {
    fn decode(bytes: &[u8]) -> Self {
        let mut record = LegacyStream::new(bytes);
        Self {
            group: record.read_le_i16(),
            previous: link(record.read_le_i16()),
            next: link(record.read_le_i16()),
            context: record.read_le_i16(),
            rank: record.read_le_i16(),
            flag: record.read_u8(),
            padding: record.read_u8(),
            topic_count: usize::from(record.read_le_u16()),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut record = LegacyWriter::new();
        record.write_le_i16(self.group);
        record.write_le_i16(self.previous.unwrap_or_default());
        record.write_le_i16(self.next.unwrap_or_default());
        record.write_le_i16(self.context);
        record.write_le_i16(self.rank);
        record.write_u8(self.flag);
        record.write_u8(self.padding);
        record.write_le_u16(self.topic_count as u16);
        record.into_bytes()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HelpIndex {
    sets: Vec<HelpSet>,
    pub(super) civilian_completion_counters: [i16; 5],
    pub(super) trade_advice_detail_level: i16,
}

impl Default for HelpIndex {
    fn default() -> Self {
        // IHelpMgr entries in new-game list order. StartGame calls
        // ResetHelpSetRanksAndFlags before handing over control.
        let sets = [
            (0, 0, 3001, 0x0000, 3),
            (3350, 0, 0, 0x1a0d, 1),
            (3340, 0, 0, 0x1a0c, 1),
            (3310, 0, 0, 0x1a0b, 1),
            (3290, 0, 0, 0x10cc, 2),
            (3280, 0, 0, 0x03b8, 5),
            (3270, 3100, 0, 0x1a0a, 2),
            (3260, 0, 0, 0x2103, 5),
            (3250, 0, 0, 0x1036, 3),
            (3240, 3230, 0, 0x07dd, 5),
            (3230, 3220, 3240, 0x07dd, 5),
            (3220, 3020, 3230, 0x07dd, 5),
            (3210, 0, 0, 0x2260, 4),
            (3190, 0, 0, 0x07e0, 5),
            (3180, 0, 0, 0x0ed8, 5),
            (3170, 0, 0, 0x0547, 3),
            (3150, 3140, 0, 0x07db, 5),
            (3140, 3030, 3150, 0x07db, 5),
            (3130, 0, 0, 0x07de, 5),
            (3120, 0, 0, 0x2134, 4),
            (3110, 3070, 0, 0x07d8, 5),
            (3100, 3090, 3270, 0x1a0a, 5),
            (3090, 0, 3100, 0x1a0a, 5),
            (3080, 0, 0, 0x08fc, 4),
            (3070, 0, 3110, 0x07d8, 5),
            (3060, 3050, 0, 0x07d9, 4),
            (3050, 0, 3060, 0x07d9, 5),
            (3030, 0, 3140, 0x07db, 5),
            (3020, 3010, 3220, 0x07dd, 5),
            (3010, 0, 3020, 0x07dd, 5),
        ]
        .into_iter()
        .map(|(group, previous, next, context, topic_count)| HelpSet {
            group,
            previous: link(previous),
            next: link(next),
            context,
            topic_count,
            rank: 0,
            flag: 0,
            padding: 0,
        })
        .collect();
        Self {
            sets,
            civilian_completion_counters: [0; 5],
            trade_advice_detail_level: 1,
        }
    }
}

impl HelpIndex {
    pub(super) fn from_records(
        records: LegacyFixedRecordList,
        civilian_completion_counters: [i16; 5],
        trade_advice_detail_level: i16,
    ) -> super::LoadResult<Self> {
        if records.record_size == 0 && records.records.is_empty() {
            // A missing list has no record size. An initialized list may itself be empty.
            return Ok(Self {
                civilian_completion_counters,
                trade_advice_detail_level,
                ..Self::default()
            });
        }
        if records.record_size != RECORD_SIZE {
            return Err(super::LoadGameError::InvalidRecord("help record width"));
        }
        // TSortedPtrList::WriteTo visits entries in forward order. The order
        // varies between saves and resolves equal ranks in ShowLatestHelp.
        Ok(Self {
            sets: records
                .records
                .iter()
                .map(|row| HelpSet::decode(row))
                .collect(),
            civilian_completion_counters,
            trade_advice_detail_level,
        })
    }

    pub(super) fn records(&self) -> LegacyFixedRecordList {
        LegacyFixedRecordList {
            record_size: RECORD_SIZE,
            records: self.sets.iter().map(HelpSet::encode).collect(),
        }
    }

    pub fn get(&self, group: i16) -> Option<HelpSet> {
        self.sets.iter().find(|set| set.group == group).copied()
    }

    /// The reference manual opens the first matching record in saved list order.
    pub fn first_in_context(&self, context: i16) -> Option<HelpSet> {
        self.sets.iter().find(|set| set.context == context).copied()
    }

    /// THelpMgr::CheckHelp stops at the first unread entry or a current
    /// turn rank, whichever comes first in the saved list.
    pub fn automatic(&self, context: i16, turn: i32) -> Option<HelpSet> {
        for &set in self.sets.iter().filter(|set| set.context == context) {
            if set.rank == turn as i16 {
                return None;
            }
            if set.flag == 0 {
                return Some(set);
            }
        }
        None
    }

    /// ShowLatestHelp prefers the first lowest rank strictly below the turn.
    /// Fallbacks use the last flagged match and then the last unlinked head.
    pub fn latest(&self, context: i16, turn: i32) -> Option<HelpSet> {
        let mut threshold = turn as i16;
        let mut best = None;
        let mut flagged = None;
        let mut head = None;
        for &set in self.sets.iter().filter(|set| set.context == context) {
            if set.flag != 0 {
                flagged = Some(set);
            } else if set.rank < threshold {
                best = Some(set);
                threshold = set.rank;
            } else if set.previous.is_none() {
                head = Some(set);
            }
        }
        best.or(flagged).or(head)
    }

    /// ShowHelpSet replaces the rank with the active nation's slot.
    pub fn mark_shown(&mut self, group: i16, nation: NationId) {
        if let Some(set) = self.sets.iter_mut().find(|set| set.group == group) {
            set.rank = i16::from(nation.get());
            set.flag = 1;
        }
    }

    /// THelpMgr::CheckUnitAdvice. All development professions share one tip.
    pub fn record_civilian_completion(&mut self, completion: CivilianCompletion) -> bool {
        let (slot, threshold) = match completion {
            CivilianCompletion::MineralsDiscovered => (0, 1),
            CivilianCompletion::Rail => (1, 3),
            CivilianCompletion::Depot => (2, 1),
            CivilianCompletion::Port => (3, 1),
            CivilianCompletion::Development(_) => (4, 1),
        };
        let count = &mut self.civilian_completion_counters[slot];
        *count = count.wrapping_add(1);
        *count == threshold
    }

    pub fn trade_advice_detail_level(&self) -> i16 {
        self.trade_advice_detail_level
    }

    /// THelpMgr::ToggleTradeAdvice (0x503b90) leaves unknown save values alone.
    pub fn cycle_trade_advice(&mut self) {
        self.trade_advice_detail_level = match self.trade_advice_detail_level {
            0 => 1,
            1 => 2,
            2 => 0,
            other => other,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_help_stops_at_the_first_unread_or_current_turn_record() {
        let mut index = HelpIndex::default();
        let map = 0x07dd;
        assert_eq!(index.automatic(map, 0), None);
        index.mark_shown(3230, NationId::new(1));
        assert_eq!(index.automatic(map, 1), index.get(3240));
        index.mark_shown(3240, NationId::new(2));
        assert_eq!(index.automatic(map, 1), None);
        assert_eq!(index.automatic(map, 2), None);
        assert_eq!(index.automatic(map, 3), index.get(3220));
        index.mark_shown(3260, NationId::new(3));
        assert_eq!(index.automatic(0x2103, 4), None);
    }

    #[test]
    fn completion_thresholds_resume_from_saved_signed_counts() {
        use CivilianCompletion::*;
        use imperialism_model::CivilianUnitKind::{Farmer, Miner};
        let mut index = HelpIndex::default();
        for (event, due) in [
            (Rail, false),
            (Depot, true),
            (Rail, false),
            (Development(Miner), true),
            (MineralsDiscovered, true),
            (Development(Farmer), false),
            (Port, true),
        ] {
            assert_eq!(index.record_civilian_completion(event), due);
        }
        assert_eq!(index.civilian_completion_counters, [1, 2, 1, 1, 2]);
        let mut index =
            HelpIndex::from_records(index.records(), [1, 2, 1, i16::MAX, 2], 1).unwrap();
        assert!(index.record_civilian_completion(Rail));
        for event in [Rail, Depot, Port, MineralsDiscovered, Development(Miner)] {
            assert!(!index.record_civilian_completion(event));
        }
        assert_eq!(index.civilian_completion_counters, [2, 4, 2, i16::MIN, 3]);
    }

    #[test]
    fn trade_advice_cycles_only_the_three_known_detail_levels() {
        let initial = HelpIndex::default();
        assert_eq!(initial.trade_advice_detail_level(), 1);
        for (from, to) in [(-1, -1), (0, 1), (1, 2), (2, 0), (3, 3)] {
            let mut index = HelpIndex::from_records(initial.records(), [4; 5], from).unwrap();
            index.cycle_trade_advice();
            assert_eq!(
                index,
                HelpIndex::from_records(initial.records(), [4; 5], to).unwrap()
            );
        }
    }

    #[test]
    fn new_index_matches_the_retail_save() {
        let save = include_bytes!("../../../../../fixtures/retail/beginning_of_game.imp");
        let index = HelpIndex::default();
        let data = &save[save.len() - 438..];
        assert_eq!(&data[..6], &[14, 0, 30, 0, 0, 0]);
        assert_eq!(index.records().records.concat(), &data[6..426]);
        assert_eq!(index.latest(0x07dd, 0), index.get(3010));
        assert_eq!(index.latest(0x07dd, 1), index.get(3240));
        let empty = LegacyFixedRecordList {
            record_size: 0,
            records: vec![],
        };
        assert_eq!(HelpIndex::from_records(empty, [0; 5], 1).unwrap(), index);
    }

    #[test]
    fn loaded_order_breaks_ties_and_marking_preserves_the_other_fields() {
        let mut records = HelpIndex::default().records();
        records.records.reverse();
        records.records[0][11] = 0xa5;
        let mut expected = records.records.clone();
        let mut index = HelpIndex::from_records(records, [4; 5], 2).unwrap();
        assert_eq!(index.latest(0x07dd, 1).unwrap().group, 3010);
        index.mark_shown(3010, NationId::new(4));
        expected[0][8..11].copy_from_slice(&[4, 0, 1]);
        assert_eq!(index.records().records, expected);
        assert_eq!(index.latest(0x07dd, 1).unwrap().group, 3020);
        assert_eq!(index.latest(0x07dd, 0).unwrap().group, 3010);
        assert_eq!(
            HelpIndex::from_records(index.records(), [4; 5], 2).unwrap(),
            index
        );
    }
}
