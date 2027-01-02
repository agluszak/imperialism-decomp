use crate::ui::retail::resources::ResourceKindRetailResources;
use crate::ui::retail::{
    absolute_bounds, absolute_node, load_template_transparent_picture, retail_text_style,
};
use crate::ui::window::{bind_dialog_choice, bind_modal_keys};
use bevy::prelude::*;
use imperialism_model::{ResourceKind, ResourceTable};

const ROW_HEIGHT: i32 = 32;
const CELL_WIDTH: i32 = 44;
const CITY_WIDTH: i32 = 328;
const MARGIN: i32 = 16;
const CITY_COLUMNS: i32 = (CITY_WIDTH - 2 * MARGIN) / CELL_WIDTH + 1;

/// Startup 953 and MapView 3508 both expand their recovered dialog around
/// nonzero resource yields. The screens own the actions on the two buttons.
#[derive(Clone, Copy)]
pub(in crate::ui) enum ResourceDialog {
    CityGrid,
    TownList,
}

/// The frames that grow with the yields, then accept and cancel.
#[derive(Clone, Copy)]
pub(in crate::ui) struct ResourceDialogControls {
    pub window: Entity,
    pub dialog: Entity,
    pub buttons: [Entity; 2],
}

impl ResourceDialog {
    pub(in crate::ui) fn bind(
        self,
        commands: &mut Commands,
        root: Entity,
        controls: ResourceDialogControls,
        nodes: &mut Query<(&mut Node, Option<&mut ImageNode>)>,
        yields: ResourceTable<i16>,
    ) -> [Entity; 2] {
        let ResourceDialogControls {
            window,
            dialog,
            buttons,
        } = controls;
        let mut visible = 0;
        for (resource, amount) in yields {
            if amount != 0 {
                commands
                    .spawn_scene(self.item(visible, resource, amount))
                    .insert(ChildOf(dialog));
                visible += 1;
            }
        }
        // The city dialog reserves one row even for an empty site. Retail
        // sizes by total item width but wraps by the left edge of each icon.
        let rows = match self {
            Self::CityGrid => visible * CELL_WIDTH / (CITY_WIDTH - 2 * MARGIN) + 1,
            Self::TownList => visible,
        };
        let extra = (rows * ROW_HEIGHT) as f32;
        for entity in [window, dialog] {
            let (mut node, picture) = nodes.get_mut(entity).expect("dialog chrome has Node");
            let Val::Px(height) = node.height else {
                panic!("dialog requires pixel height")
            };
            node.height = px(height + extra);
            if entity == dialog && matches!(self, Self::CityGrid) {
                picture.expect("city dialog has background").rect =
                    Some(Rect::new(0.0, 0.0, CITY_WIDTH as f32, height + extra));
            }
        }
        for button in buttons {
            let (mut node, _) = nodes.get_mut(button).expect("dialog button has Node");
            let Val::Px(top) = node.top else {
                panic!("button requires pixel offset")
            };
            node.top = px(top + extra);
            bind_dialog_choice(commands, button, root);
        }
        let [okay, cancel] = buttons;
        bind_modal_keys(commands, root, Some(okay), Some(cancel));
        buttons
    }

    fn item(self, index: i32, resource: ResourceKind, amount: i16) -> impl Scene {
        let (bounds, caption, size, alignment) = match self {
            Self::CityGrid => (
                absolute_node(
                    MARGIN + (index % CITY_COLUMNS) * CELL_WIDTH,
                    112 + (index / CITY_COLUMNS) * ROW_HEIGHT,
                    CELL_WIDTH,
                    ROW_HEIGHT,
                ),
                absolute_node(0, ROW_HEIGHT - 12, CELL_WIDTH, 12),
                9,
                -1,
            ),
            Self::TownList => (
                absolute_node(24, 64 + index * ROW_HEIGHT, 220, 16),
                absolute_node(40, 0, 176, 16),
                10,
                -2,
            ),
        };
        bsn! {
            bounds
            Children [
                @absolute_bounds(0, 0, 31, 23)
                template(move |context| Ok(ImageNode::new(
                    load_template_transparent_picture(context, resource.material_picture(), 0x10)?
                )))
                Pickable::IGNORE
                --
                caption
                template(move |_| Ok(Text::new(amount.to_string())))
                @retail_text_style(3, 0, size, alignment, Some(0))
                Pickable::IGNORE
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AppState;
    use crate::ui::{generated, test_support};
    use bevy::ecs::system::RunSystemOnce;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn resource_dialogs_expand_around_nonzero_yields_in_table_order() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::CitySite)?;
        let world = app.world_mut();
        let city = world.spawn_scene(generated::startup_953()).unwrap().id();
        let town = world.spawn_scene(generated::mapview_3508()).unwrap().id();
        let city_scene = test_support::scene::<generated::Startup953>(world);
        let city_controls = ResourceDialogControls {
            window: city_scene.wind,
            dialog: city_scene.dlog,
            buttons: [city_scene.okay, city_scene.cncl],
        };
        let town_scene = test_support::scene::<generated::Mapview3508>(world);
        let town_controls = ResourceDialogControls {
            window: town_scene.wind,
            dialog: town_scene.dlog,
            buttons: [town_scene.okay, town_scene.cncl],
        };
        let mut yields = ResourceTable::default();
        for (index, amount) in yields.values_mut().take(7).enumerate() {
            *amount = index as i16 + 1;
        }
        yields[ResourceKind::Grain] = 9;

        for (layout, root, controls, height, tops, last, crop) in [
            (
                ResourceDialog::CityGrid,
                city,
                city_controls,
                239,
                [206, 206],
                [16, 144],
                Some(Rect::new(0., 0., 328., 239.)),
            ),
            (
                ResourceDialog::TownList,
                town,
                town_controls,
                356,
                [323, 324],
                [24, 288],
                None,
            ),
        ] {
            let (window, dialog) = (controls.window, controls.dialog);
            let start = world.get::<Children>(dialog).unwrap().len();
            let buttons = world
                .run_system_once(
                    move |mut commands: Commands,
                          mut nodes: Query<(&mut Node, Option<&mut ImageNode>)>| {
                        layout.bind(&mut commands, root, controls, &mut nodes, yields)
                    },
                )
                .unwrap();
            let node = |entity| world.get::<Node>(entity).unwrap();
            assert_eq!(node(window).height, px(height));
            assert_eq!(node(dialog).height, px(height));
            assert_eq!(world.get::<ImageNode>(dialog).unwrap().rect, crop);
            assert_eq!(buttons.map(|e| node(e).top), tops.map(px));
            let items = &world.get::<Children>(dialog).unwrap()[start..];
            assert_eq!(items.len(), 8);
            let final_item = node(items[7]);
            assert_eq!([final_item.left, final_item.top], last.map(px));
            for (&item, amount) in items.iter().zip([1, 2, 3, 4, 5, 6, 7, 9]) {
                let children = world.get::<Children>(item).unwrap();
                assert!(world.get::<ImageNode>(children[0]).is_some());
                assert_eq!(
                    world.get::<Text>(children[1]).unwrap().0,
                    amount.to_string()
                );
            }
        }
        Ok(())
    }
}
