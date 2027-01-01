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

/// Despawning a great power also removes its linked towns.
#[cfg(test)]
pub(crate) fn remove_major(nation: MajorNationId, world: &mut World) {
    let mut nations = world.resource_mut::<NationEntities>();
    let country = nations.nations[nation.nation()].take();
    world.despawn(country.expect("removed major must exist"));
}

/// Direct access to one fact about a nation or its city, for operations that
/// reach the whole game.
pub trait NationAccess {
    fn nation<C: Component>(&self, nation: impl Into<NationId>) -> &C;
    fn nation_mut<C: Component<Mutability = Mutable>>(
        &mut self,
        nation: impl Into<NationId>,
    ) -> Mut<'_, C>;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;

    #[test]
    fn capital_economies_round_trip_on_their_own_powers_and_despawn_with_them() {
        let mut records = game_state().nations;
        let ai = MajorNationId::new(1);
        let subject = MajorNationId::new(2);
        let minor = MinorNationId::new(7);
        records.major_mut(ai).auto = Some(AutoGreatPowerState::default());
        records.major_mut(ai).city.stockpile[ResourceKind::Iron] = 17;
        records.major_mut(subject).common.status = CountryStatus::ProtectorateOf(ai.nation());
        records.major_mut(subject).city = CityState::inactive();
        let common = records.major(ai).common.clone();
        records.minors.insert(
            minor,
            MinorNation {
                common,
                consortium_members: Consortium([minor; 4]),
                trade: MinorTradeState::default(),
            },
        );

        let mut world = World::new();
        records.clone().install(&mut world);
        assert_eq!(NationRecords::capture(&world), records);
        let capital = world.resource::<NationEntities>().nation(ai).unwrap();
        let town = world.get::<Towns>(capital).unwrap().iter().next().unwrap();
        let mut economies = world.query::<(&NationId, &Treasury, &Stockpile, &Workforce)>();
        assert_eq!(economies.iter(&world).count(), records.majors.len());
        let (&id, _, stocks, _) = economies.get(&world, capital).unwrap();
        assert_eq!(id, ai.nation());
        assert_eq!(stocks[ResourceKind::Iron], 17);
        let minor = world.resource::<NationEntities>().nation(minor).unwrap();
        assert!(world.get::<Stockpile>(minor).is_none());

        remove_major(ai, &mut world);
        assert!(world.get_entity(capital).is_err());
        assert!(world.get_entity(town).is_err());
        assert_eq!(economies.iter(&world).count(), records.majors.len() - 1);
        records.install(&mut world);
        assert!(world.get_entity(minor).is_err());
        NationRecords::remove(&mut world);
        assert_eq!(world.query::<&Stockpile>().iter(&world).count(), 0);
        assert_eq!(world.query::<&TownTile>().iter(&world).count(), 0);
    }
}
