use enum_map::{Enum, EnumMap};
use imperialism_model::*;
use serde::Deserialize;

/// Retail's three strategic stack-composition classes.
///
/// Their numeric labels have not been recovered; unlike
/// [`TacticalCombatClass`], they are only used to select strategic stack
/// ordering scores.
#[derive(Clone, Copy, Debug, Enum, Eq, Ord, PartialEq, PartialOrd)]
pub enum StrategicCombatClass {
    First,
    Second,
    Third,
}

pub type StrategicCombatClassTable<T> = EnumMap<StrategicCombatClass, T>;

/// Dense retail-index array form used by the C++ army-toolbar capture.
pub fn deserialize_army_category_table<'de, T, D>(
    deserializer: D,
) -> Result<ArmyCategoryTable<T>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let values = <[T; ArmyUnitCategory::LENGTH]>::deserialize(deserializer)?;
    Ok(EnumMap::from_array(values))
}

/// Retail tactical category ordinal used only by native-capture JSON.
pub fn deserialize_army_unit_category<'de, D>(deserializer: D) -> Result<ArmyUnitCategory, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let ordinal = u8::deserialize(deserializer)?;
    ArmyUnitCategory::from_index(ordinal)
        .ok_or_else(|| serde::de::Error::custom("unknown retail army category"))
}
