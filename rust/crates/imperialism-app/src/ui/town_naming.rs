use crate::ui::generated;
use crate::ui::retail::SceneParts;
use crate::ui::session::TurnResponse;
use crate::ui::widgets::{ResourceDialog, ResourceDialogControls};
use crate::ui::window::{DialogChoice, open_dialog};
use crate::{AppState, RetailAssetsResource};
use bevy::input_focus::AutoFocus;
use bevy::prelude::*;
use bevy::text::{EditableText, EditableTextFilter};
use bevy::ui_widgets::SelectAllOnFocus;
use imperialism_formats::{TOWN_NAME_LENGTH, is_save_text_character, normalize_town_name};
use imperialism_model::{NationEntities, TownNaming, TownState, TownTile, Towns, TurnContinuation};
use imperialism_simulation::{TurnAnswer, current_town_naming, towns_of};

pub(crate) struct TownNamingPlugin;

impl Plugin for TownNamingPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(OnEnter(AppState::TownNaming), spawn_town_naming);
    }
}

fn spawn_town_naming(mut commands: Commands) {
    open_dialog(
        &mut commands,
        AppState::TownNaming,
        generated::mapview_3508(),
        bind_town_naming,
        |root| root,
    );
}

fn bind_town_naming(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3508>,
    mut nodes: Query<(&mut Node, Option<&mut ImageNode>)>,
    retail_assets: Res<RetailAssetsResource>,
    nations: Res<NationEntities>,
    towns: Query<&Towns>,
    town_tiles: Query<&TownTile>,
    town_states: Query<&TownState>,
    continuation: Res<TurnContinuation>,
) {
    let scene = scenes.of(root);
    let Some(TownNaming {
        nation,
        tile,
        suggestion,
    }) = current_town_naming(&continuation)
    else {
        return;
    };
    let suggestion = retail_assets.ui_string(0x1c52, u16::from(suggestion));
    let town = towns_of(nation, &nations, &towns, &town_tiles)
        .into_iter()
        .find_map(|(other, town)| (other == tile).then_some(town));
    let yields = town_states
        .get(town.expect("the named town is in the game"))
        .expect("a town has its state")
        .resource_yield_by_type;
    let name = scene.name;
    commands.entity(name).insert((
        AutoFocus,
        SelectAllOnFocus,
        EditableTextFilter::new(is_save_text_character),
        EditableText {
            max_characters: Some(TOWN_NAME_LENGTH),
            allow_newlines: false,
            ..EditableText::new(normalize_town_name(&suggestion))
        },
    ));
    // Both buttons submit the current field.
    for button in ResourceDialog::TownList.bind(
        &mut commands,
        root,
        ResourceDialogControls {
            window: scene.wind,
            dialog: scene.dlog,
            buttons: [scene.okay, scene.cncl],
        },
        &mut nodes,
        yields,
    ) {
        commands.entity(button).observe(
            move |_: On<DialogChoice>, fields: Query<&EditableText>, turn: TurnResponse| {
                let field = fields.get(name).expect("bound town name");
                let name = normalize_town_name(&field.value().to_string());
                turn.answer(TurnAnswer::TownName(name));
            },
        );
    }
}
