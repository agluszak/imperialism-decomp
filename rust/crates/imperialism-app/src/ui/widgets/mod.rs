//! Composable Bevy controls and the behavior shared by their screen bindings.

pub(super) mod amount_bar;
mod button;
mod numbered_arrow;
mod page_corner;
mod placard;
mod resource_dialog;
mod slider;
mod step_arrow;
pub(super) mod transport_gauge;

use bevy::ecs::system::SystemParam;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;

pub(super) use amount_bar::{
    AmountBarParts, retail_production_amount_bar, retail_trade_amount_bar,
};
pub(super) use button::{
    RADIO_CLUSTER_FRAME_PALETTE, RetailPictureSwap, retail_madness_picture, retail_picture_swap,
    retail_pressed_overlay, retail_radio_text_fill,
};
pub(super) use numbered_arrow::{NumberedArrowParts, retail_numbered_arrow};
#[cfg(test)]
pub(super) use page_corner::PageIndex;
pub(super) use page_corner::{RetailPageCorner, bind_paged_rows};
pub(super) use placard::{
    PlacardParts, placard_text_layout, retail_army_placard, retail_placard, retail_ship_placard,
};
pub(super) use resource_dialog::ResourceDialog;
pub(super) use slider::{RetailTwoPicSliderParts, retail_two_pic_slider};
pub(super) use step_arrow::{RetailSidewaysArrow, RetailSidewaysArrowHilite, Step, bind_step_pair};
pub(super) use transport_gauge::{
    TransportGaugeParts, transport_allocation_gauge, transport_capacity_gauge,
    transport_gauge_width,
};

/// Keep the control's interaction state in sync with its local visibility.
pub(super) fn set_control_visible(commands: &mut Commands, entity: Entity, visible: bool) {
    if visible {
        commands
            .entity(entity)
            .insert(Visibility::Inherited)
            .remove::<InteractionDisabled>();
    } else {
        commands
            .entity(entity)
            .insert((Visibility::Hidden, InteractionDisabled));
    }
}

/// Keyboard shortcuts, direct activation and held repeats bypass pointer picking.
#[derive(SystemParam)]
pub(super) struct EnabledControls<'w, 's> {
    controls: Query<
        'w,
        's,
        (&'static Visibility, &'static InheritedVisibility),
        Without<InteractionDisabled>,
    >,
}

impl EnabledControls<'_, '_> {
    pub(super) fn contains(&self, entity: Entity) -> bool {
        // A control can be hidden locally since the last propagation pass.
        self.controls
            .get(entity)
            .is_ok_and(|(local, inherited)| *local != Visibility::Hidden && inherited.get())
    }
}

pub(super) fn register(app: &mut App) {
    button::register(app);
    slider::register_slider(app);
    numbered_arrow::register_numbered_arrow(app);
    step_arrow::register_sideways_arrow(app);
    page_corner::register_page_corner(app);
}
