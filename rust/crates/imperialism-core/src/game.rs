use crate::*;
use bevy_ecs::prelude::{Resource, World};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Immutable retail catalogs used by simulation.
///
/// Loaded once for a session. Not written to `.imp` saves; restore from retail
/// data after load.
#[derive(Clone, Debug, Default, Eq, PartialEq, Resource)]
pub struct GameData {
    pub(crate) news: Arc<crate::news::NewsTemplates>,
    pub(crate) capital_name_affixes: Option<Arc<(String, String)>>,
}

impl GameData {
    pub fn from_news_story_ids(news_story_ids: Vec<i32>) -> Self {
        Self {
            news: crate::news::NewsTemplates::new(news_story_ids).into(),
            ..Self::default()
        }
    }

    /// Localized text surrounding the country's name in a random capital name.
    pub fn with_capital_name_affixes(mut self, prefix: &str, suffix: &str) -> Self {
        self.capital_name_affixes = Some(Arc::new((prefix.to_owned(), suffix.to_owned())));
        self
    }

    pub fn news_story_ids(&self) -> &[i32] {
        self.news.story_ids()
    }
}

/// One part of a game as a value, and how the running game stores it.
pub(crate) trait GamePart: Sized {
    fn install(self, world: &mut World);
    fn capture(world: &World) -> Self;
    fn remove(world: &mut World);

    /// Moves this part out where possible. Call [`remove`](Self::remove) once every
    /// part is taken, because game objects refer to each other.
    fn take(world: &mut World) -> Self {
        Self::capture(world)
    }
}

/// Global facts are resources.
impl<T: Clone + Resource> GamePart for T {
    fn install(self, world: &mut World) {
        world.insert_resource(self);
    }

    fn capture(world: &World) -> Self {
        world.resource::<T>().clone()
    }

    fn remove(world: &mut World) {
        world.remove_resource::<T>();
    }

    fn take(world: &mut World) -> Self {
        world.remove_resource().expect("the world runs a game")
    }
}

/// Declares the parts of a game once. [`GameSnapshot`] holds them outside a world.
macro_rules! game_snapshot {
    ($($(#[doc = $doc:literal])* $(#[serde($serde:ident)])? $field:ident: $ty:ty,)*) => {
        /// The complete state of a game as a value.
        ///
        /// Loaders and new-game setup assemble it, saves and comparisons read it.
        /// The running game lives in the world, never in a snapshot beside it.
        #[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
        pub struct GameSnapshot {
            $($(#[doc = $doc])* $(#[serde($serde)])? pub $field: $ty,)*
        }

        impl GameSnapshot {
            /// Starts this game in `world`, replacing any other.
            pub fn install(self, world: &mut World) {
                $(self.$field.install(world);)*
            }

            /// Copies the game that is running in `world`.
            pub fn capture(world: &World) -> Self {
                Self {
                    $($field: <$ty>::capture(world),)*
                }
            }

            /// Ends the game that is running in `world` and returns it.
            pub(crate) fn take(world: &mut World) -> Self {
                let game = Self {
                    $($field: <$ty>::take(world),)*
                };
                Self::remove(world);
                game
            }

            /// Ends the game that is running in `world`.
            pub fn remove(world: &mut World) {
                $(<$ty>::remove(world);)*
            }
        }
    };
}

game_snapshot! {
    turn: TurnState,
    unit_ids: UnitIdAllocator,
    map: MapMgr,
    provinces: ProvinceRecords,
    ocean: Ocean,
    rng: RngState,
    market: TradeMarketState,
    technology: TechnologyState,
    diplomacy: DiplomacyState,
    nations: Nations,
    military_units: MilitaryUnitRecords,
    civilian_units: CivilianUnits,
    object_ids: ObjectIdAllocator,
    navy: NavyRecord,
    missions: MissionRecords,
    news: NewsState,
    pending: PendingWorkState,
    /// `TArmyMgr::mapContextActionRecordList04`. Marker fields are omitted from `.imp`.
    #[serde(default)]
    battle_reports: BattleReports,
    /// Live interruptible-phase resume state. Not written to `.imp`.
    #[serde(default)]
    continuation: TurnContinuation,
    /// Immutable catalogs for this session. Restored from retail data on load.
    #[serde(skip)]
    data: GameData,
}

impl GameSnapshot {
    /// Stacks the civilians on each tile as loading a save does, which places
    /// each at the front of its tile in file order. Subsequent movement changes
    /// tile order independently of the roster.
    pub fn with_loaded_stacks(mut self) -> Self {
        let mut depths = std::collections::HashMap::new();
        for unit in self.civilian_units.values_mut().rev() {
            if let Some(tile) = unit.location.tile() {
                let depth = depths.entry(tile).or_insert(0);
                unit.stack_depth = *depth;
                *depth += 1;
            }
        }
        self
    }

    /// This game in a world of its own, ready for the player's commands.
    pub fn start(self) -> World {
        let mut app = bevy_app::App::empty();
        app.add_plugins(crate::SimulationPlugin);
        self.install(app.world_mut());
        std::mem::take(app.world_mut())
    }

    /// Runs an operation that needs a world on this game.
    pub fn run<R>(&mut self, operation: impl FnOnce(&mut World) -> R) -> R {
        let mut world = self.clone().start();
        let result = operation(&mut world);
        *self = Self::take(&mut world);
        result
    }

    /// Runs a rule that only reads parts of a world on this game.
    pub fn read<Marker, F: Access<Marker>>(&self, body: F) -> F::Out {
        self.clone().start().access(body)
    }

    /// Runs a rule that borrows parts of a world on this game.
    pub fn access<Marker, F: Access<Marker>>(&mut self, body: F) -> F::Out {
        self.run(|world| world.access(body))
    }
}

/// Declares the ordered table that holds one kind of game object.
macro_rules! object_table {
    ($(#[$meta:meta])* $name:ident: $id:ty => $state:ty) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
        #[serde(transparent)]
        pub struct $name(IndexMap<$id, $state>);

        impl $name {
            /// Every object with its identifier, in roster order.
            pub fn entries(&self) -> impl ExactSizeIterator<Item = ($id, &$state)> {
                self.0.iter().map(|(&id, state)| (id, state))
            }
        }

        impl std::ops::Deref for $name {
            type Target = IndexMap<$id, $state>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl std::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl IntoIterator for $name {
            type Item = ($id, $state);
            type IntoIter = indexmap::map::IntoIter<$id, $state>;

            fn into_iter(self) -> Self::IntoIter {
                self.0.into_iter()
            }
        }

        impl<'a> IntoIterator for &'a $name {
            type Item = (&'a $id, &'a $state);
            type IntoIter = indexmap::map::Iter<'a, $id, $state>;

            fn into_iter(self) -> Self::IntoIter {
                self.0.iter()
            }
        }

        impl<'a> IntoIterator for &'a mut $name {
            type Item = (&'a $id, &'a mut $state);
            type IntoIter = indexmap::map::IterMut<'a, $id, $state>;

            fn into_iter(self) -> Self::IntoIter {
                self.0.iter_mut()
            }
        }

        impl FromIterator<($id, $state)> for $name {
            fn from_iter<I: IntoIterator<Item = ($id, $state)>>(objects: I) -> Self {
                Self(objects.into_iter().collect())
            }
        }
    };
}

object_table! {
    /// Every military unit, in the order they were raised.
    MilitaryUnitRecords: MilitaryUnitId => MilitaryUnitRecord
}

object_table! {
    #[derive(Resource)]
    /// Every civilian, in the order they were hired.
    CivilianUnits: CivilianUnitId => CivilianUnitState
}

object_table! {
    /// Every mission of the computer players, in the order they were planned.
    MissionRecords: MissionId => MissionRecord
}

/// A player order that the game declines without a reason to show, such as one
/// for a unit that is already gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderRefused;
