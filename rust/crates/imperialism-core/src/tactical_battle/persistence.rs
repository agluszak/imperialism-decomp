//! Persist stable source IDs and resolve them into battle-local indices on load.

use super::*;
use serde::{Deserializer, Serializer, de::Error as _};

pub(super) mod tile_array {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(
        tiles: &[Tile; TACTICAL_TILE_COUNT],
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        tiles.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[Tile; TACTICAL_TILE_COUNT], D::Error>
    where
        D: Deserializer<'de>,
    {
        Vec::<Tile>::deserialize(deserializer)?
            .try_into()
            .map_err(|_: Vec<Tile>| D::Error::custom("army battle tile count is not retail-sized"))
    }
}

#[derive(Deserialize, Serialize)]
struct ArmyBattleState<B> {
    battle: B,
    selected_unit: Option<MilitaryUnitId>,
    tile_occupants: Vec<Option<MilitaryUnitId>>,
    side_units: BattleSideTable<Vec<MilitaryUnitId>>,
    side_reserves: BattleSideTable<Vec<MilitaryUnitId>>,
    action_order: Vec<MilitaryUnitId>,
}

impl Serialize for ArmyBattle {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let source = |index: usize| self.inner.units[index].source;
        ArmyBattleState {
            battle: &self.inner,
            selected_unit: self.inner.selected.map(source),
            tile_occupants: self
                .inner
                .tiles
                .iter()
                .map(|tile| tile.occupant.map(source))
                .collect(),
            side_units: BattleSideTable::from_fn(|side| {
                self.inner.sides[side]
                    .units
                    .iter()
                    .copied()
                    .map(source)
                    .collect()
            }),
            side_reserves: BattleSideTable::from_fn(|side| {
                self.inner.sides[side]
                    .reserves
                    .iter()
                    .copied()
                    .map(source)
                    .collect()
            }),
            action_order: self.inner.records.iter().copied().map(source).collect(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ArmyBattle {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let ArmyBattleState {
            mut battle,
            selected_unit,
            tile_occupants,
            side_units,
            side_reserves,
            action_order,
        } = ArmyBattleState::<Battle>::deserialize(deserializer)?;
        if tile_occupants.len() != TACTICAL_TILE_COUNT {
            return Err(D::Error::custom(
                "army battle tile occupant count is not retail-sized",
            ));
        }
        let mut indices = std::collections::HashMap::with_capacity(battle.units.len());
        for (index, unit) in battle.units.iter().enumerate() {
            if indices.insert(unit.source, index).is_some() {
                return Err(D::Error::custom("army battle has a duplicate source unit"));
            }
        }
        let resolve = |source: MilitaryUnitId| {
            indices
                .get(&source)
                .copied()
                .ok_or_else(|| D::Error::custom("army battle references an unknown source unit"))
        };
        for target in battle.units.iter().filter_map(|unit| unit.attack_target) {
            resolve(target)?;
        }
        battle.selected = selected_unit.map(resolve).transpose()?;
        for (tile, occupant) in battle.tiles.iter_mut().zip(tile_occupants) {
            tile.occupant = occupant.map(resolve).transpose()?;
        }
        for side in [BattleSide::Attacker, BattleSide::Defender] {
            battle.sides[side].units = side_units[side]
                .iter()
                .copied()
                .map(resolve)
                .collect::<Result<_, _>>()?;
            battle.sides[side].reserves = side_reserves[side]
                .iter()
                .copied()
                .map(resolve)
                .collect::<Result<_, _>>()?;
        }
        battle.records = action_order
            .into_iter()
            .map(resolve)
            .collect::<Result<_, _>>()?;
        if battle.live
            && let Some(selected) = battle.selected
        {
            battle.compute_reachable(selected);
        }
        Ok(Self { inner: battle })
    }
}
