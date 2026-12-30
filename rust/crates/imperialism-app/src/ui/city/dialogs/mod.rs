use super::*;

mod basic;
mod construction;
mod industry;
mod order_row;
mod shipyard;
mod training_armory;
mod university;

pub(in crate::ui::city) use basic::*;
pub(in crate::ui::city) use construction::*;
pub(in crate::ui::city) use industry::*;
pub(in crate::ui::city) use order_row::render_order_bars;
use order_row::{SelectionRow, bind_order_bar, bind_recruitment_order_row};
pub(in crate::ui::city) use shipyard::*;
pub(in crate::ui::city) use training_armory::*;
pub(in crate::ui::city) use university::*;

// TIndustryView and TTradeSchoolView share the same 9pt input indicator.
fn bind_input_marker(commands: &mut Commands, assets: &RetailUiAssets, control: Entity) -> Entity {
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(9, 0));
    commands.entity(control).insert((
        Text::new("X"),
        font,
        layout,
        height,
        TextColor(assets.palette_color(0xcb)),
        Pickable::IGNORE,
    ));
    control
}

fn bind_recruitment_labels(
    commands: &mut Commands,
    assets: &RetailUiAssets,
    root: Entity,
    tree: &RetailTree,
    group: u16,
    title_index: u16,
) {
    for (tag, index) in [fourcc!("titl"), fourcc!("fix0"), fourcc!("fix1")]
        .into_iter()
        .zip(title_index..)
    {
        commands
            .entity(tree.find(root, tag))
            .insert(Text::new(assets.ui_string(group, index)));
    }
}

/// Numeric overlays drawn at recovered baselines over the dialog artwork.
/// Keep the text entities attached to the dialog for its whole lifetime.
fn detail_label(
    commands: &mut Commands,
    assets: &RetailUiAssets,
    parent: Entity,
    left: i32,
    baseline: i32,
    text: impl Into<String>,
) -> Entity {
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 0, 10, -2));
    commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(left),
                top: px(baseline - 11),
                ..default()
            },
            Text::new(text),
            font,
            layout,
            line_height,
            TextColor(assets.palette_color(0xd2)),
            Pickable::IGNORE,
            ChildOf(parent),
        ))
        .id()
}
