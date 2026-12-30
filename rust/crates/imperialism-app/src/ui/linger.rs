use super::generated;
use super::retail::{RetailTextAssets, RetailTree, RetailUiAssets};
use super::window::{bind_dialog_choice, bind_modal_keys, queue_screen_menu, spawn_modal_window};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui::UiSystems;
use bevy::ui_widgets::{
    Activate, Button, ControlOrientation, ScrollArea, Scrollbar, ScrollbarThumb,
};
use imperialism_core::{MajorNationId, NationId};
use imperialism_formats::{PictureId, RetailTextStylePreset, fourcc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Minister {
    Foreign,
    Military,
    Interior,
}

/// TGarrisonView can switch the interior minister's portrait for the rest
/// of the process. This override survives closing the current game.
#[derive(Resource)]
pub(super) struct AlternateInteriorMinister;

impl Minister {
    pub(super) fn picture(self, assets: &RetailUiAssets) -> PictureId {
        if self == Self::Interior && assets.alternate_interior_minister.is_some() {
            PictureId::new(0x24d0)
        } else {
            PictureId::new(9421 + 2 * self.context())
        }
    }

    pub(super) const fn context(self) -> i16 {
        match self {
            Self::Foreign => 0,
            Self::Military => 1,
            Self::Interior => 2,
        }
    }
}

pub(super) enum MinisterHeading {
    Report(String),
    Advice(String),
}

pub struct LingerControls {
    pub(super) dialog: Entity,
    pub title: Entity,
    pub body: Entity,
    pub okay: Entity,
    pub cancel: Entity,
    pub coat: Entity,
}

/// A screen notice cannot open on top of another dialog in the same flush.
pub(super) fn queue_screen_notice(commands: &mut Commands, extra: impl Bundle, screen: AppState) {
    queue_screen_menu(
        commands,
        generated::linger_2020(),
        (extra, DespawnOnExit(screen)),
    );
}

pub fn spawn_linger_dialog(
    commands: &mut Commands,
    extra: impl Bundle,
    screen: AppState,
) -> Entity {
    let (modal, _window) = spawn_modal_window(commands, generated::linger_2020());
    commands
        .entity(modal)
        .insert((extra, DespawnOnExit(screen)));
    modal
}

pub fn bind_linger_dialog(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
) -> LingerControls {
    let view = tree.view(root);
    // TViewMgr puts overflowing reports in a TScrollView. Keep the recovered
    // info frame and let Bevy measure the text at its natural height.
    let frame = view.find(fourcc!("info"));
    commands
        .entity(frame)
        .insert((ScrollArea, Pickable::default()))
        .entry::<Node>()
        .and_modify(|mut node| {
            node.overflow = Overflow::scroll_y();
            node.flex_direction = FlexDirection::Column;
        });
    let body = commands
        .spawn((
            Node {
                width: percent(100),
                flex_shrink: 0.0,
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(frame),
        ))
        .id();
    commands.entity(frame).insert(MeasureMessageBody);
    let controls = LingerControls {
        dialog: view.find(fourcc!("DLOG")),
        title: view.find(fourcc!("titl")),
        body,
        okay: view.find(fourcc!("okay")),
        cancel: view.find(fourcc!("cncl")),
        coat: view.find(fourcc!("coat")),
    };
    for button in [controls.okay, controls.cancel] {
        bind_dialog_choice(commands, button, root);
    }
    bind_modal_keys(commands, root, Some(controls.okay), Some(controls.cancel));
    controls
}

impl LingerControls {
    /// TViewMgr::RunNationInfoModalAndReturnNonCancel, message kind 3.
    pub fn set_minister(
        &self,
        commands: &mut Commands,
        assets: &mut RetailUiAssets,
        player: NationId,
        minister: Minister,
    ) {
        self.set_minister_heading(
            commands,
            assets,
            player,
            minister,
            MinisterHeading::Report(String::new()),
        );
    }

    pub(super) fn set_minister_heading(
        &self,
        commands: &mut Commands,
        assets: &mut RetailUiAssets,
        player: NationId,
        minister: Minister,
        heading: MinisterHeading,
    ) {
        let (kind, suffix) = match heading {
            MinisterHeading::Report(title) => (3, title),
            MinisterHeading::Advice(title) => (5, title),
        };
        let context = minister.context();
        let picture = minister.picture(assets);
        commands
            .entity(self.dialog)
            .insert(ImageNode::new(assets.picture(picture)));
        let mut title = assets.fill_brackets(
            &assets.get_string(0x2749, kind),
            &[&assets.get_string(0x2749, context as u16)],
        );
        title.push_str("\n\n");
        title.push_str(&suffix);
        self.set_title(commands, assets, title);
        if let Some(nation) = MajorNationId::from_nation(player) {
            let coat = PictureId::new(9500).offset(i16::from(nation.get()));
            commands
                .entity(self.coat)
                .insert(ImageNode::new(assets.picture(coat)));
        } else {
            commands.entity(self.coat).insert(Visibility::Hidden);
        }
    }

    pub fn set_notice(
        &self,
        commands: &mut Commands,
        assets: &RetailTextAssets,
        title: impl AsRef<str>,
        body: impl AsRef<str>,
    ) {
        self.set_title(commands, assets, title);
        self.set_notice_body(commands, assets, body);
    }

    /// Keep a minister heading or a title already supplied by the scene.
    pub fn set_notice_body(
        &self,
        commands: &mut Commands,
        assets: &RetailTextAssets,
        body: impl AsRef<str>,
    ) {
        self.set_body(commands, assets, body);
        commands.entity(self.okay).remove::<InteractionDisabled>();
        // The recovered cancel button has no action on a one-button notice.
        commands
            .entity(self.cancel)
            .insert((Visibility::Hidden, InteractionDisabled));
    }

    /// Confirmations allow both the default action and an explicit cancellation.
    pub fn set_confirmation_body(
        &self,
        commands: &mut Commands,
        assets: &RetailTextAssets,
        body: impl AsRef<str>,
    ) {
        self.set_body(commands, assets, body);
        commands.entity(self.okay).remove::<InteractionDisabled>();
        commands
            .entity(self.cancel)
            .insert(Visibility::Inherited)
            .remove::<InteractionDisabled>();
    }

    pub fn set_body(
        &self,
        commands: &mut Commands,
        assets: &RetailTextAssets,
        text: impl AsRef<str>,
    ) {
        insert_linger_text(commands, assets, self.body, text.as_ref(), 0);
    }

    pub fn set_title(
        &self,
        commands: &mut Commands,
        assets: &RetailTextAssets,
        text: impl AsRef<str>,
    ) {
        insert_linger_text(commands, assets, self.title, text.as_ref(), 1);
    }
}

pub(super) fn insert_linger_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    entity: Entity,
    text: &str,
    alignment: i32,
) {
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(1, 0, 12, alignment));
    commands.entity(entity).insert((
        Text::new(text.to_owned()),
        Label,
        font,
        layout,
        line_height,
        TextColor(assets.palette_color(0)),
    ));
}

#[derive(Component)]
struct MeasureMessageBody;

pub(super) fn register(app: &mut App) {
    app.add_systems(
        PostUpdate,
        fit_message_body
            .after(UiSystems::Layout)
            .run_if(any_with_component::<MeasureMessageBody>),
    );
}

/// TViewMgr::RunNationInfoModalAndReturnNonCancel (0x5d6084) first moves
/// the top edge up ten pixels. Only text that still overflows gets a scroll bar.
fn fit_message_body(
    mut commands: Commands,
    mut frames: Query<(Entity, &ChildOf, &ComputedNode, &mut Node), With<MeasureMessageBody>>,
    mut assets: RetailUiAssets,
) {
    for (entity, parent, layout, mut node) in &mut frames {
        let measured = layout.content_size().y * layout.inverse_scale_factor;
        if measured <= 0.0 {
            continue;
        }
        commands.entity(entity).remove::<MeasureMessageBody>();
        if let Some(bounds) = fit_body_frame(&mut node, measured) {
            spawn_message_scrollbar(&mut commands, &mut assets, parent.parent(), entity, bounds);
        }
    }
}

fn fit_body_frame(node: &mut Node, measured: f32) -> Option<Rect> {
    let (Val::Px(left), Val::Px(top), Val::Px(width), Val::Px(height)) =
        (node.left, node.top, node.width, node.height)
    else {
        return None;
    };
    if measured <= height {
        return None;
    }
    let top = top - 10.0;
    let height = height + 10.0;
    node.top = px(top);
    node.height = px(height);
    if measured <= height {
        return None;
    }
    node.width = px(width - 28.0);
    Some(Rect::new(
        left + width - 25.0,
        top,
        left + width,
        top + height,
    ))
}

/// TScrollBarView uses strip 805, with its handle in the last 18 rows.
/// Bevy owns the scroll position for wheel, page, drag and arrow input.
fn spawn_message_scrollbar(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    parent: Entity,
    target: Entity,
    bounds: Rect,
) {
    let strip = assets.picture(PictureId::new(805));
    let height = bounds.height();
    let bar = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(bounds.min.x),
                top: px(bounds.min.y),
                width: px(bounds.width()),
                height: px(height),
                ..default()
            },
            ImageNode::new(strip.clone()).with_rect(Rect::new(0.0, 0.0, 25.0, 300.0)),
            ChildOf(parent),
        ))
        .id();
    let track = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                top: px(18),
                width: percent(100),
                height: px(height - 36.0),
                ..default()
            },
            Scrollbar::new(target, ControlOrientation::Vertical, 18.0),
            ChildOf(bar),
        ))
        .id();
    commands.spawn((
        ScrollbarThumb::default(),
        ImageNode::new(strip).with_rect(Rect::new(0.0, 300.0, 25.0, 318.0)),
        ChildOf(track),
    ));
    for (id, top, delta) in [(0xbbb, 0.0, -12.0), (0xbbc, height - 18.0, 12.0)] {
        commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    left: px(3),
                    top: px(top),
                    width: px(18),
                    height: px(18),
                    ..default()
                },
                Button,
                ImageNode::new(assets.picture(PictureId::new(id))),
                ChildOf(bar),
            ))
            .observe(
                move |_: On<Activate>, mut scrolls: Query<(&mut ScrollPosition, &ComputedNode)>| {
                    if let Ok((mut scroll, frame)) = scrolls.get_mut(target) {
                        let range =
                            (frame.content_size().y - frame.size().y) * frame.inverse_scale_factor;
                        scroll.y = (scroll.y + delta).clamp(0.0, range.max(0.0));
                    }
                },
            );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_body_grows_upward_before_it_needs_scroll_controls() {
        for (measured, top, height, width, scrollbar) in [
            (84., 160, 84, 354, false),
            (85., 150, 94, 354, false),
            (94., 150, 94, 354, false),
            (95., 150, 94, 326, true),
        ] {
            let mut node = Node {
                top: px(160),
                left: px(17),
                height: px(84),
                width: px(354),
                ..default()
            };
            let bar = fit_body_frame(&mut node, measured);
            assert_eq!(bar, scrollbar.then_some(Rect::new(346., 150., 371., 244.)));
            assert_eq!(
                (node.top, node.height, node.width),
                (px(top), px(height), px(width))
            );
        }
    }
}
