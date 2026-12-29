use super::retail::RetailTree;
use bevy::picking::hover::DirectlyHovered;
use bevy::prelude::*;
use bevy::ui::UiSystems;
use imperialism_formats::FourCc;

/// Hover-help string shown in the screen's info bar while this control is the cursor hit.
///
/// Retail stores this on `TView::hoverHelpText58` after `SetHoverHelpText`. `TView::DoSetCursor`
/// then forwards it to `g_pCursorControlPanel` (`TInfoBarText::SetTextAndLayoutRect`).
#[derive(Component, Clone, Debug, Eq, PartialEq)]
#[require(DirectlyHovered)]
pub(crate) struct HoverHelpText(pub String);

/// Marker for the retail `curs` / `hot!` info-bar control that displays hover-help text.
#[derive(Component, Default, Clone, Copy)]
pub(crate) struct HoverHelpBar;

type ChangedHoverHelp = (
    With<HoverHelpText>,
    Or<(Changed<DirectlyHovered>, Changed<HoverHelpText>)>,
);

pub(crate) fn hover_help_bar() -> impl Scene {
    bsn! {
        HoverHelpBar
        Node {
            flex_direction: FlexDirection::Column,
            justify_content: JustifyContent::Center,
            overflow: Overflow::clip(),
        }
        Text("")
    }
}

pub(crate) fn register_hover_help(app: &mut App) {
    app.add_systems(
        PostUpdate,
        (sync_hover_help_bar, sync_hover_help_accessible_labels).before(UiSystems::Prepare),
    );
}

pub(crate) fn bind_hover_help_texts(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    texts: impl IntoIterator<Item = (FourCc, String)>,
) {
    for (tag, text) in texts {
        commands
            .entity(tree.find(root, tag))
            .insert(HoverHelpText(text));
    }
}

fn sync_hover_help_bar(
    sources: Query<(&HoverHelpText, &DirectlyHovered)>,
    changed: Query<(), ChangedHoverHelp>,
    mut bars: Query<(Ref<HoverHelpBar>, &mut Text)>,
) {
    if changed.is_empty() && !bars.iter().any(|(bar, _)| bar.is_added()) {
        return;
    }

    let Some(help) = sources
        .iter()
        .find_map(|(help, hovered)| hovered.get().then_some(&help.0))
    else {
        return;
    };

    for (_, mut bar) in &mut bars {
        if bar.0 != *help {
            bar.0.clone_from(help);
        }
    }
}

fn sync_hover_help_accessible_labels(
    mut commands: Commands,
    sources: Query<(Entity, &HoverHelpText, Option<&AccessibleLabel>), Changed<HoverHelpText>>,
) {
    for (entity, help, label) in &sources {
        if help.0.is_empty() {
            if label.is_some() {
                commands.entity(entity).remove::<AccessibleLabel>();
            }
        } else if label.is_none_or(|current| current.0 != help.0) {
            commands
                .entity(entity)
                .insert(AccessibleLabel::new(help.0.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bevy::asset::AssetPlugin;
    use bevy::scene::ScenePlugin;

    fn app() -> App {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, AssetPlugin::default(), ScenePlugin));
        register_hover_help(&mut app);
        app
    }

    fn spawn_bar_and_source(app: &mut App, text: &str) -> (Entity, Entity) {
        let bar = app
            .world_mut()
            .spawn_scene(hover_help_bar())
            .expect("hover help bar scene")
            .id();
        let source = app.world_mut().spawn(HoverHelpText(text.to_owned())).id();
        (bar, source)
    }

    #[test]
    fn late_bar_and_update_system_help_are_visible_in_the_same_frame() {
        let mut app = app();
        let source = app
            .world_mut()
            .spawn((HoverHelpText("first".into()), DirectlyHovered(true)))
            .id();
        app.update();
        let bar = app.world_mut().spawn_scene(hover_help_bar()).unwrap().id();
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "first");
        app.add_systems(Update, move |mut commands: Commands| {
            commands
                .entity(source)
                .insert(HoverHelpText("second".into()));
        });
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "second");
        let tick = app
            .world()
            .entity(bar)
            .get_ref::<Text>()
            .unwrap()
            .last_changed();
        app.update();
        assert_eq!(
            app.world()
                .entity(bar)
                .get_ref::<Text>()
                .unwrap()
                .last_changed(),
            tick
        );
    }

    #[test]
    fn empty_hover_help_clears_the_info_bar() {
        let mut app = app();
        let (bar, source) = spawn_bar_and_source(&mut app, "");
        app.world_mut()
            .entity_mut(source)
            .insert(DirectlyHovered(true));
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "");
    }

    #[test]
    fn a_new_directly_hovered_control_replaces_the_info_bar_text() {
        let mut app = app();
        let (bar, first) = spawn_bar_and_source(&mut app, "Random");
        let second = app.world_mut().spawn(HoverHelpText("Quit".to_owned())).id();
        app.world_mut()
            .entity_mut(first)
            .insert(DirectlyHovered(true));
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "Random");
        app.world_mut()
            .entity_mut(first)
            .insert(DirectlyHovered(false));
        app.world_mut()
            .entity_mut(second)
            .insert(DirectlyHovered(true));
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "Quit");
    }

    #[test]
    fn leaving_a_help_control_keeps_the_previous_info_bar_text() {
        let mut app = app();
        let (bar, source) = spawn_bar_and_source(&mut app, "Quit");
        app.world_mut()
            .entity_mut(source)
            .insert(DirectlyHovered(true));
        app.update();
        app.world_mut()
            .entity_mut(source)
            .insert(DirectlyHovered(false));
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "Quit");
    }

    #[test]
    fn changing_help_on_the_same_hovered_control_updates_the_bar() {
        let mut app = app();
        let (bar, source) = spawn_bar_and_source(&mut app, "civilian date");
        app.world_mut()
            .entity_mut(source)
            .insert(DirectlyHovered(true));
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "civilian date");
        app.world_mut()
            .entity_mut(source)
            .insert(HoverHelpText("army date".to_owned()));
        app.update();
        assert_eq!(app.world().get::<Text>(bar).unwrap().0, "army date");
    }
}
