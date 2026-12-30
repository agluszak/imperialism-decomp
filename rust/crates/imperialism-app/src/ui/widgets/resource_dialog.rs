use crate::ui::retail::resources::ResourceKindRetailResources;
use crate::ui::retail::{
    RetailTree, absolute_node, load_template_transparent_picture, retail_text_style,
};
use crate::ui::window::bind_modal_keys;
use bevy::prelude::*;
use imperialism_core::{ResourceKind, ResourceTable};
use imperialism_formats::{OKAY, fourcc};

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

impl ResourceDialog {
    pub(in crate::ui) fn bind(
        self,
        commands: &mut Commands,
        tree: &RetailTree,
        root: Entity,
        nodes: &mut Query<(&mut Node, Option<&mut ImageNode>)>,
        yields: ResourceTable<i16>,
    ) -> [Entity; 2] {
        let view = tree.view(root);
        let dialog = view.find(fourcc!("DLOG"));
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
        for entity in [view.find(fourcc!("WIND")), dialog] {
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
        let buttons = [view.find(OKAY), view.find(fourcc!("cncl"))];
        for button in buttons {
            let (mut node, _) = nodes.get_mut(button).expect("dialog button has Node");
            let Val::Px(top) = node.top else {
                panic!("button requires pixel offset")
            };
            node.top = px(top + extra);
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
                Node {
                    position_type: PositionType::Absolute,
                    left: px(0), top: px(0), width: px(31), height: px(23),
                }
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
        let mut yields = ResourceTable::default();
        for (index, amount) in yields.values_mut().take(7).enumerate() {
            *amount = index as i16 + 1;
        }
        yields[ResourceKind::Grain] = 9;

        for (layout, root, height, tops, last, crop) in [
            (
                ResourceDialog::CityGrid,
                city,
                239,
                [206, 206],
                [16, 144],
                Some(Rect::new(0., 0., 328., 239.)),
            ),
            (
                ResourceDialog::TownList,
                town,
                356,
                [323, 324],
                [24, 288],
                None,
            ),
        ] {
            let (window, dialog, buttons, start) = world
                .run_system_once(
                    move |mut commands: Commands,
                          tree: RetailTree,
                          mut nodes: Query<(&mut Node, Option<&mut ImageNode>)>| {
                        let dialog = tree.find(root, fourcc!("DLOG"));
                        let window = tree.find(root, fourcc!("WIND"));
                        let start = tree.children.get(dialog).unwrap().len();
                        let buttons = layout.bind(&mut commands, &tree, root, &mut nodes, yields);
                        (window, dialog, buttons, start)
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
