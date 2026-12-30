use super::generated;
use super::retail::{RetailTextAssets, RetailTree};
use super::session::{ScreenAction, screen_control_accepts_input};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::{Activate, Button};
use imperialism_formats::{RetailTextStylePreset, StringResourceId, fourcc};

#[derive(Component)]
struct CreditsRoot;

#[derive(Component)]
enum CreditsPage {
    First([Entity; 2]),
    Second,
}

#[derive(Component)]
struct AdvanceCredits;

pub(crate) struct CreditsPlugin;

impl Plugin for CreditsPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Credits),
            (spawn_credits, bind_credits).chain(),
        )
        .add_systems(Update, consume_request.run_if(in_state(AppState::Credits)));
    }
}

fn spawn_credits(mut commands: Commands) {
    commands
        .spawn_scene(generated::linger_4175())
        .insert((CreditsRoot, DespawnOnExit(AppState::Credits)));
}

fn bind_credits(
    mut commands: Commands,
    root: Single<Entity, Added<CreditsRoot>>,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    let view = tree.view(*root);
    let columns = [fourcc!("cred"), fourcc!("cre2")].map(|tag| view.find(tag));
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::explicit(3, 0, 12, 0));
    // TCreditsPicture::SetTextFromUiStringResourceId uses flat LoadStringA IDs.
    for (column, id) in columns.into_iter().zip([0xfb0, 0xfb1]) {
        commands.entity(column).remove::<TextShadow>().insert((
            Text::new(assets.string(StringResourceId::new(id))),
            font.clone(),
            layout,
            height,
            TextColor(assets.palette_color(0x13)),
        ));
    }
    // Multiple activations in one frame must not skip the second page.
    let advance = |event: On<Activate>, mut commands: Commands| {
        commands.entity(event.entity).insert(AdvanceCredits);
    };
    let button = view.find(fourcc!("main"));
    commands
        .entity(button)
        .insert((Button, CreditsPage::First(columns)))
        .observe(advance.run_if(screen_control_accepts_input(button)))
        .observe(advance_credits.run_if(screen_control_accepts_input(button)))
        .remove::<InteractionDisabled>();
}

fn consume_request(mut commands: Commands, button: Single<Entity, With<AdvanceCredits>>) {
    // Drop blocked presses too, so dismissing a modal cannot replay them.
    commands.entity(*button).remove::<AdvanceCredits>();
    commands.trigger(ScreenAction { entity: *button });
}

fn advance_credits(
    press: On<ScreenAction>,
    mut commands: Commands,
    pages: Query<&CreditsPage>,
    assets: Res<crate::RetailAssetsResource>,
    mut next: ResMut<NextState<AppState>>,
) {
    let button = press.entity;
    let Ok(page) = pages.get(button) else { return };
    let CreditsPage::First(columns) = *page else {
        next.set(AppState::StrategicMap);
        return;
    };
    for (column, id) in columns.into_iter().zip([0xfb2, 0xfb3]) {
        commands.entity(column).insert((
            Text::new(assets.string(StringResourceId::new(id))),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(0xd2),
            },
        ));
    }
    commands.entity(button).insert(CreditsPage::Second);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_activation_still_displays_both_pages_before_returning_to_the_map()
    -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::Credits)?;
        crate::ui::insert_game_session_world(
            app.world_mut(),
            crate::ui::test_support::beginning_of_game(),
        );
        app.add_plugins(CreditsPlugin);
        app.update();
        let (button, CreditsPage::First(columns)) = app
            .world_mut()
            .query::<(Entity, &CreditsPage)>()
            .single(app.world())?
        else {
            panic!("credits start on the first page");
        };
        let columns = *columns;
        app.world_mut()
            .entity_mut(button)
            .insert(InteractionDisabled);
        app.world_mut().trigger(Activate { entity: button });
        app.update();
        assert!(matches!(
            app.world().get::<CreditsPage>(button),
            Some(CreditsPage::First(_))
        ));
        app.world_mut()
            .entity_mut(button)
            .remove::<InteractionDisabled>();

        app.world_mut().trigger(Activate { entity: button });
        app.world_mut().flush();
        let modal = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
        app.update();
        app.world_mut().despawn(modal);
        app.update();
        assert!(matches!(
            app.world().get::<CreditsPage>(button),
            Some(CreditsPage::First(_))
        ));

        for (page, ids) in [[0xfb0, 0xfb1], [0xfb2, 0xfb3]].into_iter().enumerate() {
            let assets = app.world().resource::<crate::RetailAssetsResource>();
            for (column, id) in columns.into_iter().zip(ids) {
                assert_eq!(
                    app.world().get::<Text>(column).unwrap().0,
                    assets.string(StringResourceId::new(id))
                );
                assert_eq!(app.world().get::<TextShadow>(column).is_some(), page == 1);
            }
            for _ in 0..2 {
                app.world_mut().trigger(Activate { entity: button });
            }
            app.update();
            app.update();
        }
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        assert!(app.world().get_entity(button).is_err());
        Ok(())
    }
}
