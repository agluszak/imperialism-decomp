use enum_map::EnumMap;
use imperialism_model::Difficulty;

pub type DifficultyTable<T> = EnumMap<Difficulty, T>;
