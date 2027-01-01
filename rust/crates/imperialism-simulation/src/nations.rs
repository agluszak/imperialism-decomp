use bevy_ecs::component::Mutable;
use bevy_ecs::prelude::*;
use imperialism_model::*;

/// The towns of a nation with their tiles, in order.
pub fn towns_of(
    nation: MajorNationId,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
) -> Vec<(TileId, Entity)> {
    nations
        .get(nation, towns)
        .into_iter()
        .flat_map(|towns| towns.iter())
        .map(|town| {
            (
                town_tiles.get(town).expect("a town stands on a tile").0,
                town,
            )
        })
        .collect()
}

/// The town of a nation on a tile.
pub(crate) fn town_at(
    tile: TileId,
    nation: MajorNationId,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
) -> Option<Entity> {
    towns_of(nation, nations, towns, town_tiles)
        .into_iter()
        .find_map(|(other, town)| (other == tile).then_some(town))
}

/// Takes a great power, its city and its towns out of the game.
pub(crate) fn remove_major(nation: MajorNationId, world: &mut World) {
    let mut nations = world.resource_mut::<NationEntities>();
    let country = nations.nations[nation.nation()].take();
    let city = nations.cities[nation].take();
    world.despawn(country.expect("removed major must exist"));
    world.despawn(city.expect("a great power has a city"));
}

/// Direct access to one fact about a nation or its city, for operations that
/// reach the whole game.
pub trait NationAccess {
    fn nation<C: Component>(&self, nation: impl Into<NationId>) -> &C;
    fn nation_mut<C: Component<Mutability = Mutable>>(
        &mut self,
        nation: impl Into<NationId>,
    ) -> Mut<'_, C>;
    fn city<C: Component>(&self, nation: MajorNationId) -> &C;
    fn city_mut<C: Component<Mutability = Mutable>>(&mut self, nation: MajorNationId)
    -> Mut<'_, C>;
}

impl NationAccess for World {
    fn nation<C: Component>(&self, nation: impl Into<NationId>) -> &C {
        let nation = self.resource::<NationEntities>().nation(nation);
        self.get(nation.expect("the nation is in the game"))
            .expect("the nation has the component")
    }

    fn nation_mut<C: Component<Mutability = Mutable>>(
        &mut self,
        nation: impl Into<NationId>,
    ) -> Mut<'_, C> {
        let nation = self.resource::<NationEntities>().nation(nation);
        self.get_mut(nation.expect("the nation is in the game"))
            .expect("the nation has the component")
    }

    fn city<C: Component>(&self, nation: MajorNationId) -> &C {
        let city = self.resource::<NationEntities>().capital(nation);
        self.get(city.expect("the nation is in the game"))
            .expect("the city has the component")
    }

    fn city_mut<C: Component<Mutability = Mutable>>(
        &mut self,
        nation: MajorNationId,
    ) -> Mut<'_, C> {
        let city = self.resource::<NationEntities>().capital(nation);
        self.get_mut(city.expect("the nation is in the game"))
            .expect("the city has the component")
    }
}
