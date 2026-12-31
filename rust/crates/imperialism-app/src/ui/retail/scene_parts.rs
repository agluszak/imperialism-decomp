use bevy::ecs::system::SystemParam;
use bevy::prelude::*;

/// Controls of a generated scene, whether it is the screen itself or the
/// content of a modal barrier. The generated type names every control, so a
/// binding to one that the recovered scene lacks does not compile.
#[derive(SystemParam)]
pub(in crate::ui) struct SceneParts<'w, 's, T: Component> {
    parts: Query<'w, 's, &'static T>,
    children: Query<'w, 's, &'static Children>,
}

impl<T: Component> SceneParts<'_, '_, T> {
    pub(in crate::ui) fn get(&self, root: Entity) -> Option<&T> {
        self.parts.get(root).ok().or_else(|| {
            self.children
                .get(root)
                .ok()?
                .iter()
                .find_map(|scene| self.parts.get(scene).ok())
        })
    }

    #[track_caller]
    pub(in crate::ui) fn of(&self, root: Entity) -> &T {
        self.get(root)
            .unwrap_or_else(|| panic!("{root} has no {}", std::any::type_name::<T>()))
    }
}
