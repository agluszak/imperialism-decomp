use bevy_ecs::prelude::*;
use bevy_ecs::system::{SystemParam, SystemParamItem, SystemState};
use bevy_ecs::world::World;
use std::any::{Any, TypeId};
use std::collections::HashMap;

/// Lets an exclusive operation call rules that borrow parts of the world.
///
/// An operation that creates or removes game objects needs the whole world, and
/// so does everything that calls it. The rules it uses along the way do not:
///
/// ```ignore
/// world.access(|mut rng: ResMut<SimulationRng>, map: Res<MapMgr>| {
///     place_marker(tile, &mut rng, &map)
/// })
/// ```
pub trait WorldAccess {
    fn access<Marker, F: Access<Marker>>(&mut self, body: F) -> F::Out;
}

impl WorldAccess for World {
    fn access<Marker, F: Access<Marker>>(&mut self, body: F) -> F::Out {
        let key = TypeId::of::<F::Param>();
        let mut state = self
            .get_resource_or_init::<AccessStates>()
            .0
            .remove(&key)
            .and_then(|state| state.downcast::<SystemState<F::Param>>().ok())
            .unwrap_or_else(|| Box::new(SystemState::new(self)));
        let params = state
            .get_mut(self)
            .unwrap_or_else(|error| panic!("the world has no game in progress: {error}"));
        let out = body.call(params);
        state.apply(self);
        self.resource_mut::<AccessStates>().0.insert(key, state);
        out
    }
}

/// Prepared parameters of earlier [`WorldAccess::access`] calls.
#[derive(Default, Resource)]
struct AccessStates(HashMap<TypeId, Box<dyn Any + Send + Sync>>);

/// A closure whose arguments are all system parameters.
pub trait Access<Marker> {
    type Param: SystemParam + 'static;
    type Out;

    fn call(self, params: SystemParamItem<Self::Param>) -> Self::Out;
}

macro_rules! impl_access {
    ($($param:ident)*) => {
        impl<Out, F, $($param: SystemParam + 'static),*> Access<fn($($param),*) -> Out> for F
        where
            F: FnOnce($($param),*) -> Out + FnOnce($(SystemParamItem<$param>),*) -> Out,
        {
            type Param = ($($param,)*);
            type Out = Out;

            #[expect(non_snake_case, reason = "one variable per type parameter")]
            fn call(self, ($($param,)*): SystemParamItem<Self::Param>) -> Out {
                // The compiler cannot choose between the two `FnOnce` bounds by itself.
                fn call_inner<Out, $($param),*>(
                    body: impl FnOnce($($param),*) -> Out,
                    $($param: $param),*
                ) -> Out {
                    body($($param),*)
                }
                call_inner(self, $($param),*)
            }
        }
    };
}

impl_access!(A);

impl_access!(A B);

impl_access!(A B C);

impl_access!(A B C D);

impl_access!(A B C D E);

impl_access!(A B C D E G);

impl_access!(A B C D E G H);

impl_access!(A B C D E G H I);

impl_access!(A B C D E G H I J);

impl_access!(A B C D E G H I J K);

impl_access!(A B C D E G H I J K L);

impl_access!(A B C D E G H I J K L M);

impl_access!(A B C D E G H I J K L M N);

impl_access!(A B C D E G H I J K L M N O);

impl_access!(A B C D E G H I J K L M N O P);
