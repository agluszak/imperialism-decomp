use crate::RetailAssetsResource;
use crate::ui::generated;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::linger::{bind_linger_dialog, spawn_linger_dialog};
use crate::ui::retail::{RetailPictureSwap, RetailTextAssets, RetailTree, RetailUiAssets};
use crate::ui::satellite_preview::SatellitePreview;
use crate::ui::session::Briefings;
use crate::ui::window::{bind_modal_keys, dismiss_on_activate, no_modal, spawn_modal_window};
use crate::ui::{
    BattleReportPresentation, CityWindows, GameSession, StrategicMapSession, remove_game_session,
    restore_game,
};
use crate::{AppState, ReturnTo};
use bevy::app::AppExit;
use bevy::ecs::system::SystemParam;
use bevy::input::{ButtonState, keyboard::KeyboardInput};
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::input_focus::{AutoFocus, FocusedInput};
use bevy::prelude::*;
use bevy::text::{EditableText, EditableTextFilter, LineHeight, TextCursorStyle, TextEdit};
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::{Activate, Button, SelectAllOnFocus, TextInput};
use bevy::window::PrimaryWindow;
use imperialism_core::{GameState, NationId, PhaseCode, TileId, TileOwnerTag};
use imperialism_formats::{
    FourCc, LegacyGameStateContext, LoadGameError, NUMBERED_SAVE_SLOT_COUNT, OverwritePolicy,
    PictureId, RetailTextStylePreset, SAVE_LABEL_MAX_CHARS, SaveDirectoryListing, SaveFileError,
    SavePreview, SaveSlot, fourcc, list_save_slots, load_game_from_path, retail_save_path,
    write_game_state, write_save_file,
};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SLOT_TAGS: [FourCc; NUMBERED_SAVE_SLOT_COUNT as usize] = [
    fourcc!("slt0"),
    fourcc!("slt1"),
    fourcc!("slt2"),
    fourcc!("slt3"),
    fourcc!("slt4"),
    fourcc!("slt5"),
    fourcc!("slt6"),
    fourcc!("slt7"),
];
const LOAD_OKAY_IDLE_PICTURE: PictureId = PictureId::new(4524);
const LOAD_OKAY_ACTIVE_PICTURE: PictureId = PictureId::new(4525);
const EMPTY_SLOT_STRING_GROUP: u16 = 0x2737;
const EMPTY_SLOT_STRING_INDEX: u16 = 0xd;
const DIFFICULTY_STRING_GROUP: u16 = 0x2737;
const DIFFICULTY_STRING_BASE: u16 = 0xd;
const CONFIRM_LOAD_STRING_GROUP: u16 = 0x2737;
const CONFIRM_LOAD_STRING_INDEX: u16 = 0x33;
const PICK_SLOT_STRING_GROUP: u16 = 0x2758;
const PICK_SLOT_STRING_INDEX: u16 = 0x17;
const FLAG_MENU_STRING_GROUP: u16 = 0x2743;
const FLAG_MENU_ROWS: [(FourCc, Option<FourCc>, Option<FlagMenuAction>); 8] = [
    (fourcc!("txt0"), None, None),
    (
        fourcc!("txt1"),
        Some(fourcc!("save")),
        Some(FlagMenuAction::Save),
    ),
    (
        fourcc!("txt2"),
        Some(fourcc!("load")),
        Some(FlagMenuAction::Load),
    ),
    (
        fourcc!("txt3"),
        Some(fourcc!("newg")),
        Some(FlagMenuAction::NewGame),
    ),
    (
        fourcc!("txt4"),
        Some(fourcc!("pref")),
        Some(FlagMenuAction::Preferences),
    ),
    (
        fourcc!("txt5"),
        Some(fourcc!("cred")),
        Some(FlagMenuAction::Credits),
    ),
    (
        fourcc!("txt6"),
        Some(fourcc!("quit")),
        Some(FlagMenuAction::Quit),
    ),
    (fourcc!("txt7"), Some(fourcc!("cncl")), None),
];

/// Directory that holds retail `slotN.imp` / `slotA.imp` files.
#[derive(Resource, Clone, Debug, Eq, PartialEq)]
pub(crate) struct SaveDirectory(pub(crate) PathBuf);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LoadSaveMode {
    Load,
    Save,
}

/// Mode to use when entering `AppState::LoadSave`.
#[derive(Resource, Clone, Copy, Debug, Eq, PartialEq)]
struct LoadSaveRequest(LoadSaveMode);

pub(crate) fn open_load_save(
    commands: &mut Commands,
    next_state: &mut NextState<AppState>,
    mode: LoadSaveMode,
    return_to: AppState,
) {
    commands.insert_resource(LoadSaveRequest(mode));
    commands.insert_resource(ReturnTo(return_to));
    next_state.set(AppState::LoadSave);
}

#[derive(Component)]
struct PendingLoadSave(LoadSaveMode);

struct LoadSaveControls {
    slots: [Entity; NUMBERED_SAVE_SLOT_COUNT as usize],
    autosave: Entity,
    okay: Entity,
    cancel: Entity,
}

#[derive(Component)]
struct LoadSaveRoot {
    mode: LoadSaveMode,
    controls: LoadSaveControls,
    selected: Option<SaveSlot>,
    info: Entity,
    map: Entity,
    name_field: Option<Entity>,
    listing: SaveDirectoryListing,
    empty_label: String,
}

#[derive(Component)]
enum LoadSaveNotice {
    PickSlot,
    ConfirmLoad,
    SaveError(SaveFileError),
    LoadError(LoadGameError),
}

#[derive(Component)]
struct FlagMenuRoot;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FlagMenuAction {
    Save,
    Load,
    NewGame,
    Preferences,
    Credits,
    Quit,
}

/// New-game or quit confirmation posed by the flag menu.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FlagMenuPending {
    NewGame,
    Quit,
}

#[derive(Component)]
struct FlagMenuPrompt {
    kind: FlagMenuPending,
}

pub(crate) struct LoadSavePlugin;

impl Plugin for LoadSavePlugin {
    fn build(&self, app: &mut App) {
        app.add_observer(
            load_save_key.run_if(in_state(AppState::LoadSave).and_then(screen_accepts_input())),
        );
        app.add_systems(OnEnter(AppState::Newspaper), autosave_newspaper)
            .add_systems(
                OnEnter(AppState::LoadSave),
                (enter_load_save, bind_load_save).chain(),
            )
            .add_systems(
                Update,
                (bind_load_save_notice, sync_load_selection).run_if(in_state(AppState::LoadSave)),
            )
            .add_systems(
                Update,
                (bind_flag_menu, bind_flag_menu_prompt).run_if(in_state(AppState::StrategicMap)),
            )
            .add_systems(
                OnExit(AppState::LoadSave),
                crate::ui::session::clear_return_to,
            );
    }
}

/// Retail `DoRead` never stores or reseeds these streams. CRT `rand()` is a process
/// global seeded by `TSimMgr::ISimMgr` via `srand(time(0))`; the map LCG is BSS-zero
/// until map generation; the zone LCG starts as `GetTickCountDiv16()`. A later load
/// leaves whatever the process currently has.
fn runtime_context_for_load(existing: Option<&GameState>) -> LegacyGameStateContext {
    if let Some(state) = existing {
        let rng = state.rng();
        return LegacyGameStateContext {
            crt_rand_state: rng.crt_rand.state(),
            map_generation_lcg: rng.map_generation.state(),
            zone_status_lcg: rng.zone_status.state(),
        };
    }
    LegacyGameStateContext {
        crt_rand_state: clock_derived_crt_seed(),
        map_generation_lcg: 0,
        zone_status_lcg: tick_derived_zone_seed(),
    }
}

fn clock_derived_crt_seed() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as u32)
}

fn tick_derived_zone_seed() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| (duration.as_millis() / 16) as u32)
}

/// The same presentation and simulation data backs manual and automatic saves.
/// No save is available when loading from the main menu.
#[derive(SystemParam)]
struct CurrentGame<'w> {
    session: Res<'w, GameSession>,
    map: Res<'w, StrategicMapSession>,
    city_windows: Res<'w, CityWindows>,
    battle_reports: Res<'w, BattleReportPresentation>,
    briefings: Res<'w, Briefings>,
    preferences: Res<'w, crate::ui::GamePreferences>,
}

impl CurrentGame<'_> {
    fn save(&self, directory: &Path, slot: SaveSlot, label: &str) -> Result<(), SaveFileError> {
        let game = &self.session.game;
        let bytes = write_game_state(
            game,
            self.map.view.detailed_origin(game),
            &self.city_windows.0,
            &self.battle_reports.0,
            &self.briefings.0,
            self.preferences.saved_settings(),
            label,
            slot,
        );
        write_save_file(
            retail_save_path(directory, slot),
            &bytes,
            OverwritePolicy::Replace,
        )
    }
}

fn autosave_newspaper(
    current: CurrentGame,
    directory: Res<SaveDirectory>,
    assets: Res<RetailAssetsResource>,
) {
    if !current.session.game.turn().newspaper_autosave_due() {
        return;
    }
    let label = assets.ui_string(0x2758, 9);
    if let Err(error) = current.save(&directory.0, SaveSlot::Autosave, &label) {
        warn!("could not autosave in {}: {error}", directory.0.display());
    }
}

pub(crate) fn loaded_game_destination(game: &GameState) -> AppState {
    match game.turn().phase() {
        PhaseCode::STRATEGIC_MAP => AppState::StrategicMap,
        PhaseCode::CAPITAL_SELECTION => AppState::CitySite,
        phase => {
            panic!("load_game_from_bytes must reject phase {phase:?} before replacing the session")
        }
    }
}

fn enter_load_save(mut commands: Commands, request: Res<LoadSaveRequest>) {
    let root = commands.spawn_scene(generated::linger_1502()).id();
    commands.entity(root).insert((
        PendingLoadSave(request.0),
        DespawnOnExit(AppState::LoadSave),
    ));
    commands.remove_resource::<LoadSaveRequest>();
}

fn bind_load_save(
    mut commands: Commands,
    pending: Query<(Entity, &PendingLoadSave), Added<PendingLoadSave>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    save_dir: Res<SaveDirectory>,
    session: Option<Res<GameSession>>,
) {
    let Ok((root_entity, pending)) = pending.single() else {
        return;
    };
    let mode = pending.0;
    let info = tree.find(root_entity, fourcc!("info"));
    let map = tree.find(root_entity, fourcc!("map "));
    let controls = bind_load_save_actions(&mut commands, root_entity, &tree, mode);
    let listing = list_save_slots(&save_dir.0);
    let empty_label = assets.ui_string(EMPTY_SLOT_STRING_GROUP, EMPTY_SLOT_STRING_INDEX);
    populate_load_save_slots(&mut commands, &controls, mode, &listing, &empty_label);
    let image = match mode {
        LoadSaveMode::Load => {
            apply_load_okay_pictures(&mut commands, &mut assets, controls.okay);
            Image::transparent()
        }
        LoadSaveMode::Save => {
            let game = &session
                .expect("saving requires an active game")
                .into_inner()
                .game;
            satellite_preview(
                |tile| game.map()[tile].owner_nation,
                game.turn().active_nation,
            )
            .to_image(assets.default_dib_palette())
        }
    };
    commands
        .entity(map)
        .insert(ImageNode::new(assets.add_image(image)));
    let root = LoadSaveRoot {
        mode,
        controls,
        selected: None,
        info,
        map,
        name_field: None,
        listing,
        empty_label,
    };
    bind_load_save_text(&mut commands, root_entity, &tree, &root, &assets);
    commands
        .entity(root_entity)
        .insert(root)
        .remove::<PendingLoadSave>();
}

/// TLoadSavePicture::DoKeyEvent. A focused single-line editor passes these
/// keys up to the window. An active confirmation gets first use of them.
fn load_save_key(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    root: Single<&LoadSaveRoot>,
    mut commands: Commands,
) {
    if !windows.contains(input.focused_entity)
        || input.input.state != ButtonState::Pressed
        || input.input.repeat
    {
        return;
    }
    let entity = match input.input.key_code {
        KeyCode::Enter | KeyCode::NumpadEnter => root.controls.okay,
        KeyCode::Escape => root.controls.cancel,
        _ => return,
    };
    commands.trigger(Activate { entity });
}

// Controls stay alive until Bevy applies the next state. Further activations
// in this frame must not write a cancelled save or redirect a restored game.
fn no_pending_transition(next: Res<NextState<AppState>>) -> bool {
    matches!(*next, NextState::Unchanged)
}

fn screen_accepts_input() -> impl SystemCondition<()> {
    no_modal.and_then(no_pending_transition)
}

fn bind_load_save_actions(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    mode: LoadSaveMode,
) -> LoadSaveControls {
    let controls = LoadSaveControls {
        slots: SLOT_TAGS.map(|tag| tree.find(root, tag)),
        autosave: tree.find(root, fourcc!("otto")),
        okay: tree.find(root, fourcc!("okay")),
        cancel: tree.find(root, fourcc!("cncl")),
    };
    for (entity, slot) in controls.slots.into_iter().zip(SaveSlot::all_numbered()) {
        commands.entity(entity).insert(Button);
        observe_select_slot(commands, entity, slot);
    }
    let mut okay = commands.entity(controls.okay);
    okay.remove::<InteractionDisabled>();
    match mode {
        LoadSaveMode::Load => okay.observe(on_load.run_if(screen_accepts_input())),
        LoadSaveMode::Save => okay.observe(on_save.run_if(screen_accepts_input())),
    };
    commands
        .entity(controls.cancel)
        .remove::<InteractionDisabled>()
        .observe(on_cancel.run_if(screen_accepts_input()));
    if mode == LoadSaveMode::Load {
        commands
            .entity(controls.autosave)
            .remove::<InteractionDisabled>();
        observe_select_slot(commands, controls.autosave, SaveSlot::Autosave);
    } else {
        commands
            .entity(controls.autosave)
            .insert(InteractionDisabled);
    }
    controls
}

fn observe_select_slot(commands: &mut Commands, entity: Entity, slot: SaveSlot) {
    let select = move |activate: On<Activate>,
                       mut root: Single<&mut LoadSaveRoot>,
                       labels: Query<(&Text, &TextFont, &LineHeight)>,
                       mut commands: Commands| {
        if root.selected == Some(slot) || root.name_field.is_some() {
            return;
        }
        root.selected = Some(slot);
        if root.mode == LoadSaveMode::Save {
            let (text, font, height) = labels.get(activate.entity).expect("save slot label");
            root.name_field = Some(edit_slot_name(
                &mut commands,
                activate.entity,
                text,
                font,
                height,
            ));
        }
    };
    commands
        .entity(entity)
        .observe(select.run_if(screen_accepts_input()));
}

fn bind_load_save_text(
    commands: &mut Commands,
    entity: Entity,
    tree: &RetailTree,
    root: &LoadSaveRoot,
    assets: &RetailTextAssets,
) {
    // SetControlString uses direct resource indexes in both modes.
    let controls = &root.controls;
    let main = tree.find(entity, fourcc!("main"));
    let (hints, slot_hint) = match root.mode {
        LoadSaveMode::Load => (
            [
                (main, 0x2737, 0x0c),
                (controls.autosave, 0x2758, 0x11),
                (controls.cancel, 0x2737, 0x14),
                (controls.okay, 0x2758, 0x14),
            ],
            0x12,
        ),
        LoadSaveMode::Save => (
            [
                (main, 0x2737, 0x0b),
                (controls.autosave, 0x2737, 0x0b),
                (controls.cancel, 0x2758, 0x15),
                (controls.okay, 0x2743, 2),
            ],
            0x16,
        ),
    };
    for (control, group, index) in hints {
        commands
            .entity(control)
            .insert(HoverHelpText(assets.ui_string(group, index)));
    }
    commands
        .entity(root.map)
        .insert(HoverHelpText(assets.ui_string(0x2737, 0x16)));
    commands
        .entity(tree.find(entity, fourcc!("curs")))
        .insert(TextShadow {
            offset: Vec2::ONE,
            color: assets.palette_color(0xd2),
        });
    let hint = HoverHelpText(assets.ui_string(0x2758, slot_hint));
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(12, 0));
    for slot in controls.slots {
        commands
            .entity(slot)
            .insert((hint.clone(), font.clone(), layout, height));
    }
    commands.entity(root.info).insert((
        Text::default(),
        font,
        layout,
        height,
        TextColor(assets.palette_color(0x5c)),
    ));
}

fn sync_load_selection(
    root: Single<&LoadSaveRoot, Changed<LoadSaveRoot>>,
    mut colors: Query<&mut TextColor>,
    mut texts: Query<&mut Text>,
    nodes: Query<&ImageNode>,
    mut images: ResMut<Assets<Image>>,
    assets: Res<RetailAssetsResource>,
) {
    // Only a numbered load slot gets the selected style. Choosing Auto Save
    // restores the previous row, and an editable save name keeps its ink.
    for (entity, slot) in root
        .controls
        .slots
        .into_iter()
        .zip(SaveSlot::all_numbered())
    {
        let selected = root.mode == LoadSaveMode::Load && root.selected == Some(slot);
        if let Ok(mut color) = colors.get_mut(entity) {
            color.set_if_neq(TextColor(assets.palette_color(if selected {
                0x13
            } else {
                0x28
            })));
        }
    }
    let (LoadSaveMode::Load, Some(slot)) = (root.mode, root.selected) else {
        return;
    };
    // Caption and map come from the same directory snapshot. A damaged slot
    // must clear both instead of retaining the last successful selection.
    let preview = root
        .listing
        .header(slot)
        .and_then(|header| header.preview.as_ref());
    let mut caption = texts.get_mut(root.info).expect("load information");
    caption.0 = preview
        .map(|data| slot_caption(data, &assets))
        .unwrap_or_default();
    let image = nodes.get(root.map).expect("load preview image");
    *images
        .get_mut(&image.image)
        .expect("screen-owned map image") = match preview {
        Some(data) if let Some(selected) = data.active_nation() => {
            satellite_preview(|tile| data.owner_at(tile), selected)
                .to_image(assets.default_dib_palette())
        }
        _ => Image::transparent(),
    };
}

fn slot_caption(preview: &SavePreview, assets: &RetailAssetsResource) -> String {
    let year = i32::from(preview.economic_year_offset) + 1815;
    let Some(level) = preview.difficulty() else {
        return year.to_string();
    };
    let difficulty = assets.get_string(
        DIFFICULTY_STRING_GROUP,
        DIFFICULTY_STRING_BASE + u16::from(level.retail()),
    );
    format!("{year}, {difficulty}")
}

fn populate_load_save_slots(
    commands: &mut Commands,
    controls: &LoadSaveControls,
    mode: LoadSaveMode,
    listing: &SaveDirectoryListing,
    empty_label: &str,
) {
    for (index, &entity) in controls.slots.iter().enumerate() {
        match listing.slots[index].as_ref() {
            Some(slot) => {
                commands
                    .entity(entity)
                    .insert((Text::new(slot.label.clone()), Visibility::Visible))
                    .remove::<InteractionDisabled>();
            }
            None if mode == LoadSaveMode::Load => {
                commands.entity(entity).insert((
                    Text::new(String::new()),
                    Visibility::Hidden,
                    InteractionDisabled,
                ));
            }
            None => {
                commands
                    .entity(entity)
                    .insert((Text::new(empty_label), Visibility::Visible))
                    .remove::<InteractionDisabled>();
            }
        }
    }
}

fn apply_load_okay_pictures(commands: &mut Commands, assets: &mut RetailUiAssets, okay: Entity) {
    let idle = assets.picture(LOAD_OKAY_IDLE_PICTURE);
    let active = assets.picture(LOAD_OKAY_ACTIVE_PICTURE);
    commands.entity(okay).insert((
        RetailPictureSwap {
            idle: idle.clone(),
            active,
        },
        ImageNode::new(idle),
    ));
}

fn satellite_preview(
    owners: impl Fn(TileId) -> Option<TileOwnerTag>,
    selected_nation: NationId,
) -> SatellitePreview {
    let mut preview = SatellitePreview::compose(owners);
    preview.enhance(selected_nation);
    preview
}

fn on_cancel(
    _activate: On<Activate>,
    returning: Res<ReturnTo>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    next_state.set(returning.0);
}

fn on_load(
    _activate: On<Activate>,
    root: Single<&LoadSaveRoot>,
    save_dir: Res<SaveDirectory>,
    returning: Res<ReturnTo>,
    mut next_state: ResMut<NextState<AppState>>,
    mut commands: Commands,
) {
    let Some(slot) = root.selected else {
        return;
    };
    if returning.0 != AppState::MainMenu {
        spawn_notice(&mut commands, LoadSaveNotice::ConfirmLoad);
        return;
    }
    apply_load(&mut commands, &save_dir.0, slot, None, &mut next_state);
}

fn on_save(
    _activate: On<Activate>,
    root: Single<&LoadSaveRoot>,
    editables: Query<&EditableText>,
    save_dir: Res<SaveDirectory>,
    returning: Res<ReturnTo>,
    current: CurrentGame,
    mut next_state: ResMut<NextState<AppState>>,
    mut commands: Commands,
) {
    let Some(slot) = root.selected else {
        spawn_notice(&mut commands, LoadSaveNotice::PickSlot);
        return;
    };
    let label = root
        .name_field
        .and_then(|entity| editables.get(entity).ok())
        .map(|field| field.value().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| root.empty_label.clone());
    match current.save(&save_dir.0, slot, &label) {
        Ok(()) => next_state.set(returning.0),
        Err(error) => spawn_notice(&mut commands, LoadSaveNotice::SaveError(error)),
    }
}

fn edit_slot_name(
    commands: &mut Commands,
    entity: Entity,
    text: &Text,
    font: &TextFont,
    height: &LineHeight,
) -> Entity {
    // TLoadSavePicture creates a fresh editor over the slot. Giving it
    // its own entity keeps Bevy's static and editable text layouts separate.
    let mut name = EditableText {
        max_characters: Some(SAVE_LABEL_MAX_CHARS),
        allow_newlines: false,
        ..EditableText::new(text.0.clone())
    };
    name.queue_edit(TextEdit::SelectAll);
    commands
        .entity(entity)
        .remove_with_requires::<Button>()
        .remove::<Text>();
    commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                width: percent(100),
                height: percent(100),
                border: UiRect::all(px(2)),
                ..default()
            },
            BackgroundColor(Color::WHITE),
            BorderColor::all(Color::BLACK),
            TextColor(Color::BLACK),
            font.clone(),
            *height,
            TextInput,
            TabIndex(0),
            SelectAllOnFocus,
            AutoFocus,
            TextCursorStyle::default(),
            EditableTextFilter::new(|character| !character.is_control()),
            name,
            ChildOf(entity),
        ))
        .id()
}

fn apply_load(
    commands: &mut Commands,
    save_dir: &Path,
    slot: SaveSlot,
    existing: Option<&GameState>,
    next_state: &mut NextState<AppState>,
) {
    let path = retail_save_path(save_dir, slot);
    if !path.is_file() {
        return;
    }
    match load_game_from_path(&path, runtime_context_for_load(existing)) {
        Ok(loaded) => {
            let destination = loaded_game_destination(&loaded.game);
            commands.queue(move |world: &mut World| restore_game(world, loaded));
            next_state.set(destination);
        }
        Err(error) => spawn_notice(commands, LoadSaveNotice::LoadError(error)),
    }
}

fn load_error_text(assets: &RetailAssetsResource, error: &LoadGameError) -> String {
    let retail = match error {
        LoadGameError::InvalidMagic
        | LoadGameError::Truncated
        | LoadGameError::InvalidDifficulty(_) => Some(assets.ui_string(0x2737, 7)),
        LoadGameError::UnsupportedVersion(_) => Some(assets.ui_string(0x2737, 8)),
        _ => None,
    };
    retail.unwrap_or_else(|| error.to_string())
}

fn spawn_notice(commands: &mut Commands, notice: LoadSaveNotice) {
    spawn_linger_dialog(commands, notice, AppState::LoadSave);
}

fn bind_load_save_notice(
    mut commands: Commands,
    notice: Single<(Entity, &LoadSaveNotice), Added<LoadSaveNotice>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
) {
    let (root, notice) = notice.into_inner();
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    let body = match notice {
        LoadSaveNotice::PickSlot => {
            assets.ui_string(PICK_SLOT_STRING_GROUP, PICK_SLOT_STRING_INDEX)
        }
        LoadSaveNotice::ConfirmLoad => {
            assets.ui_string(CONFIRM_LOAD_STRING_GROUP, CONFIRM_LOAD_STRING_INDEX)
        }
        LoadSaveNotice::LoadError(error) => load_error_text(&assets, error),
        LoadSaveNotice::SaveError(error) => error.to_string(),
    };
    linger.set_body(&mut commands, &mut assets, &body);
    commands.entity(linger.okay).remove::<InteractionDisabled>();
    match notice {
        LoadSaveNotice::ConfirmLoad => {
            commands
                .entity(linger.okay)
                .observe(on_confirm_load_notice.run_if(no_pending_transition));
            commands
                .entity(linger.cancel)
                .remove::<InteractionDisabled>();
        }
        LoadSaveNotice::PickSlot | LoadSaveNotice::LoadError(_) | LoadSaveNotice::SaveError(_) => {
            commands.entity(linger.cancel).insert(Visibility::Hidden);
        }
    }
}

fn on_confirm_load_notice(
    _activate: On<Activate>,
    root: Single<&LoadSaveRoot>,
    save_dir: Res<SaveDirectory>,
    session: Res<GameSession>,
    mut next_state: ResMut<NextState<AppState>>,
    mut commands: Commands,
) {
    let Some(slot) = root.selected else {
        return;
    };
    apply_load(
        &mut commands,
        &save_dir.0,
        slot,
        Some(&session.game),
        &mut next_state,
    );
}

pub(crate) fn bind_open_flag_menu(commands: &mut Commands, flag: Entity) {
    commands
        .entity(flag)
        .remove::<InteractionDisabled>()
        .observe(on_open_flag_menu.run_if(screen_accepts_input()));
}

fn on_open_flag_menu(_activate: On<Activate>, mut commands: Commands) {
    let (modal, _window) = spawn_modal_window(&mut commands, generated::linger_4140());
    commands
        .entity(modal)
        .insert((FlagMenuRoot, DespawnOnExit(AppState::StrategicMap)));
}

fn bind_flag_menu(
    mut commands: Commands,
    root: Single<Entity, Added<FlagMenuRoot>>,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    let root = *root;
    for (index, (label_tag, control, action)) in FLAG_MENU_ROWS.iter().copied().enumerate() {
        let entity = tree.find(root, label_tag);
        let (font, layout, line_height, _) =
            assets.text_style(imperialism_formats::RetailTextStylePreset::explicit(
                1,
                0,
                if index == 0 { 12 } else { 14 },
                if index > 1 { -2 } else { 1 },
            ));
        let (text_palette, shadow_palette) = if index == 0 {
            (0x5c, 0x28)
        } else {
            (0x28, 0xd2)
        };
        let caption = assets.get_string(FLAG_MENU_STRING_GROUP, index as u16);
        commands.entity(entity).insert((
            Text::new(caption.clone()),
            Label,
            font,
            layout,
            line_height,
            TextColor(assets.palette_color(text_palette)),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(shadow_palette),
            },
        ));
        let Some(control_tag) = control else {
            continue;
        };
        let control_entity = tree.find(root, control_tag);
        let mut control = commands.entity(control_entity);
        control
            .insert(AccessibleLabel::new(caption))
            .remove::<InteractionDisabled>();
        if let Some(action) = action {
            let choose = move |_: On<Activate>,
                               mut next_state: ResMut<NextState<AppState>>,
                               mut commands: Commands| {
                apply_flag_menu_action(action, &mut commands, &mut next_state);
            };
            control.observe(
                choose.run_if(
                    no_pending_transition.and_then(not(any_with_component::<FlagMenuPrompt>)),
                ),
            );
        } else {
            dismiss_on_activate(&mut commands, control_entity, root);
            bind_modal_keys(&mut commands, root, None, Some(control_entity));
        }
    }
}

fn apply_flag_menu_action(
    action: FlagMenuAction,
    commands: &mut Commands,
    next_state: &mut NextState<AppState>,
) {
    match action {
        FlagMenuAction::Save => {
            open_load_save(
                commands,
                next_state,
                LoadSaveMode::Save,
                AppState::StrategicMap,
            );
        }
        FlagMenuAction::Load => {
            open_load_save(
                commands,
                next_state,
                LoadSaveMode::Load,
                AppState::StrategicMap,
            );
        }
        FlagMenuAction::Preferences => {
            commands.insert_resource(ReturnTo(AppState::StrategicMap));
            next_state.set(AppState::Preferences);
        }
        FlagMenuAction::Credits => {
            commands.insert_resource(ReturnTo(AppState::StrategicMap));
            next_state.set(AppState::Credits);
        }
        FlagMenuAction::NewGame => {
            open_flag_menu_prompt(commands, FlagMenuPending::NewGame);
        }
        FlagMenuAction::Quit => {
            open_flag_menu_prompt(commands, FlagMenuPending::Quit);
        }
    }
}

fn open_flag_menu_prompt(commands: &mut Commands, pending: FlagMenuPending) {
    spawn_linger_dialog(
        commands,
        FlagMenuPrompt { kind: pending },
        AppState::StrategicMap,
    );
}

fn bind_flag_menu_prompt(
    mut commands: Commands,
    prompt: Single<(Entity, &FlagMenuPrompt), Added<FlagMenuPrompt>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
) {
    let (root, prompt) = prompt.into_inner();
    // `TViewMgr::DispatchGameStateEventIfLocalizedPromptAccepted` for single-player.
    let index = match prompt.kind {
        FlagMenuPending::NewGame => 0x2b,
        FlagMenuPending::Quit => 0x2a,
    };
    let body = assets.ui_string(0x2737, index);
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    linger.set_body(&mut commands, &mut assets, body);
    commands
        .entity(linger.okay)
        .remove::<InteractionDisabled>()
        .observe(on_flag_menu_prompt_activate.run_if(no_pending_transition));
    commands
        .entity(linger.cancel)
        .remove::<InteractionDisabled>();
}

fn on_flag_menu_prompt_activate(
    _activate: On<Activate>,
    prompts: Query<&FlagMenuPrompt>,
    menus: Query<Entity, With<FlagMenuRoot>>,
    mut next_state: ResMut<NextState<AppState>>,
    mut exit: MessageWriter<AppExit>,
    mut commands: Commands,
) {
    let Ok(prompt) = prompts.single() else {
        return;
    };
    for entity in &menus {
        commands.entity(entity).try_despawn();
    }
    match prompt.kind {
        FlagMenuPending::NewGame => {
            remove_game_session(&mut commands);
            next_state.set(AppState::MainMenu);
        }
        FlagMenuPending::Quit => {
            exit.write(AppExit::Success);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::insert_game_session_world;
    use crate::ui::retail::RetailTag;
    use crate::ui::test_support::beginning_of_game;
    use crate::ui::window::ModalWindow;
    use bevy::input::keyboard::Key;
    use imperialism_formats::{HelpIndex, SaveHeaderInfo, load_game_from_bytes, peek_save_header};

    fn fixture_state() -> GameState {
        beginning_of_game()
    }

    fn reloaded_fixture_state() -> GameState {
        // Retail reconstructs each IUnit before restoring its saved ID.
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let count = parts.military_units.len() + parts.civilian_units.len();
        parts.unit_ids = imperialism_core::UnitIdAllocator::from_retail(
            parts.unit_ids.current() + i32::try_from(count).unwrap(),
        );
        GameState::from_parts(parts)
    }

    fn save_fixture(directory: &Path, slot: SaveSlot, session: &GameSession, label: &str) {
        let mut world = World::new();
        insert_game_session_world(&mut world, session.game.clone());
        let mut current = bevy::ecs::system::SystemState::<CurrentGame>::new(&mut world);
        current
            .get(&world)
            .unwrap()
            .save(directory, slot, label)
            .unwrap();
    }

    fn test_app(initial: AppState) -> App {
        let mut app = App::new();
        app.add_plugins(MinimalPlugins)
            .add_plugins(bevy::state::app::StatesPlugin)
            .add_plugins(bevy::ui_widgets::ButtonPlugin)
            .add_plugins(crate::ui::UiWindowPlugin)
            .add_observer(
                load_save_key.run_if(in_state(AppState::LoadSave).and_then(screen_accepts_input())),
            )
            .add_message::<AppExit>()
            .insert_state(initial)
            .insert_resource(ReturnTo(AppState::MainMenu));
        app.add_systems(OnEnter(AppState::Newspaper), autosave_newspaper)
            .add_systems(
                OnEnter(AppState::LoadSave),
                (spawn_test_load_save, bind_test_load_save).chain(),
            );
        app
    }

    fn spawn_test_load_save(mut commands: Commands, request: Res<LoadSaveRequest>) {
        let root = commands
            .spawn((
                PendingLoadSave(request.0),
                Node::default(),
                DespawnOnExit(AppState::LoadSave),
            ))
            .id();
        for tag in SLOT_TAGS {
            commands.spawn((RetailTag(tag), Text::new(String::new()), ChildOf(root)));
        }
        commands.spawn((RetailTag(fourcc!("okay")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("cncl")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("otto")), Node::default(), ChildOf(root)));
        commands.spawn((
            RetailTag(fourcc!("info")),
            Text::new(String::new()),
            ChildOf(root),
        ));
    }

    fn bind_test_load_save(
        mut commands: Commands,
        pending: Query<(Entity, &PendingLoadSave), Added<PendingLoadSave>>,
        tree: RetailTree,
    ) {
        let Ok((entity, pending)) = pending.single() else {
            return;
        };
        let info = tree.find(entity, fourcc!("info"));
        let controls = bind_load_save_actions(&mut commands, entity, &tree, pending.0);
        commands.entity(entity).insert(LoadSaveRoot {
            mode: pending.0,
            controls,
            selected: None,
            info,
            map: info,
            name_field: None,
            listing: default(),
            empty_label: String::new(),
        });
        commands.entity(entity).remove::<PendingLoadSave>();
    }

    fn populate_test_save_labels(mut commands: Commands, root: Single<&LoadSaveRoot>) {
        let mut listing = SaveDirectoryListing::default();
        listing.slots[0] = Some(SaveHeaderInfo {
            label: "England".into(),
            ..default()
        });
        populate_load_save_slots(
            &mut commands,
            &root.controls,
            LoadSaveMode::Load,
            &listing,
            "Empty Slot",
        );
    }

    fn tagged(app: &mut App, tag: FourCc) -> Entity {
        app.world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find(|(_, retail)| retail.0 == tag)
            .map(|(entity, _)| entity)
            .expect("tagged control")
    }

    fn press_key(app: &mut App, window: Entity, focus: Entity, key_code: KeyCode) {
        let key = KeyboardInput {
            key_code,
            logical_key: if key_code == KeyCode::Escape {
                Key::Escape
            } else {
                Key::Enter
            },
            state: ButtonState::Pressed,
            text: None,
            repeat: false,
            window,
        };
        app.world_mut()
            .trigger(FocusedInput::new(focus, key, window));
        app.update();
    }

    #[test]
    fn escape_respects_modals_then_cancels_the_edit_without_writing() {
        let mut app = test_app(AppState::LoadSave);
        let window = app
            .world_mut()
            .spawn((Window::default(), PrimaryWindow))
            .id();
        let directory = tempfile::tempdir().unwrap();
        app.insert_resource(SaveDirectory(directory.path().to_owned()))
            .insert_resource(LoadSaveRequest(LoadSaveMode::Save));
        app.update();
        let slot = tagged(&mut app, fourcc!("slt3"));
        app.world_mut().trigger(Activate { entity: slot });
        app.update();
        let modal = app.world_mut().spawn(ModalWindow).id();
        press_key(&mut app, window, slot, KeyCode::Escape);
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::LoadSave
        );
        app.world_mut().despawn(modal);
        press_key(&mut app, window, slot, KeyCode::Escape);
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::MainMenu
        );
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn cancel_then_okay_in_one_frame_cannot_write_a_save() {
        let mut app = test_app(AppState::LoadSave);
        let directory = tempfile::tempdir().unwrap();
        insert_game_session_world(app.world_mut(), fixture_state());
        app.insert_resource(SaveDirectory(directory.path().to_owned()))
            .insert_resource(LoadSaveRequest(LoadSaveMode::Save))
            .insert_resource(ReturnTo(AppState::StrategicMap));
        app.update();
        let slot = tagged(&mut app, fourcc!("slt3"));
        app.world_mut().trigger(Activate { entity: slot });
        app.update();
        for tag in [fourcc!("cncl"), fourcc!("okay")] {
            let entity = tagged(&mut app, tag);
            app.world_mut().commands().trigger(Activate { entity });
        }
        app.world_mut().flush();
        app.update();
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::StrategicMap
        );
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_flag_activations_open_one_menu_and_keep_the_first_choice() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::StrategicMap)?;
        let directory = tempfile::tempdir()?;
        insert_game_session_world(app.world_mut(), fixture_state());
        app.insert_resource(SaveDirectory(directory.path().to_owned()))
            .add_plugins(LoadSavePlugin);
        let flag = app.world_mut().spawn_empty().id();
        bind_open_flag_menu(&mut app.world_mut().commands(), flag);
        app.update();
        for _ in 0..2 {
            app.world_mut()
                .commands()
                .trigger(Activate { entity: flag });
        }
        app.world_mut().flush();
        app.update();
        app.world_mut()
            .query::<&FlagMenuRoot>()
            .single(app.world())?;
        for tag in [fourcc!("save"), fourcc!("load")] {
            let entity = tagged(&mut app, tag);
            app.world_mut().commands().trigger(Activate { entity });
        }
        app.world_mut().flush();
        app.update();
        let dialog = app
            .world_mut()
            .query::<&LoadSaveRoot>()
            .single(app.world())?;
        assert_eq!(dialog.mode, LoadSaveMode::Save);
        assert!(!app.world().contains_resource::<LoadSaveRequest>());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn load_hints_highlight_and_numpad_enter_use_the_bound_controls() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::LoadSave)?;
        let window = app
            .world_mut()
            .spawn((Window::default(), PrimaryWindow))
            .id();
        let directory = tempfile::tempdir()?;
        let session = GameSession::new(fixture_state());
        save_fixture(directory.path(), SaveSlot::Numbered(0), &session, "England");
        save_fixture(directory.path(), SaveSlot::Autosave, &session, "Auto");
        app.insert_resource(SaveDirectory(directory.path().to_owned()))
            .insert_resource(LoadSaveRequest(LoadSaveMode::Load))
            .insert_resource(ReturnTo(AppState::MainMenu))
            .add_plugins(LoadSavePlugin);
        app.update();
        let slot = tagged(&mut app, fourcc!("slt0"));
        let auto = tagged(&mut app, fourcc!("otto"));
        let assets = app.world().resource::<RetailAssetsResource>();
        assert_eq!(
            app.world().get::<HoverHelpText>(slot).unwrap().0,
            assets.ui_string(0x2758, 0x12)
        );
        assert_eq!(
            app.world().get::<HoverHelpText>(auto).unwrap().0,
            assets.ui_string(0x2758, 0x11)
        );
        let original = app.world().get::<TextColor>(slot).unwrap().0;
        app.world_mut().trigger(Activate { entity: slot });
        app.update();
        assert_ne!(app.world().get::<TextColor>(slot).unwrap().0, original);
        app.world_mut().trigger(Activate { entity: auto });
        app.update();
        assert_eq!(app.world().get::<TextColor>(slot).unwrap().0, original);
        press_key(&mut app, window, window, KeyCode::NumpadEnter);
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::StrategicMap
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn changing_slots_uses_the_listed_header_and_clears_a_missing_preview() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::LoadSave)?;
        let directory = tempfile::tempdir()?;
        let valid = SaveSlot::Numbered(0);
        let short = SaveSlot::Numbered(1);
        save_fixture(
            directory.path(),
            valid,
            &GameSession::new(fixture_state()),
            "England",
        );
        std::fs::write(retail_save_path(directory.path(), short), b"short")?;
        app.insert_resource(SaveDirectory(directory.path().to_owned()))
            .insert_resource(LoadSaveRequest(LoadSaveMode::Load))
            .insert_resource(ReturnTo(AppState::MainMenu))
            .add_plugins(LoadSavePlugin);
        app.update();
        let first = tagged(&mut app, fourcc!("slt0"));
        let second = tagged(&mut app, fourcc!("slt1"));
        let root = app
            .world_mut()
            .query::<&LoadSaveRoot>()
            .single(app.world())?;
        let (map, info) = (root.map, root.info);
        let image = app.world().get::<ImageNode>(map).unwrap().image.clone();
        // A replaced file cannot mix a previously listed caption
        // with a new map. The actual load still opens the file on confirmation.
        std::fs::write(retail_save_path(directory.path(), valid), b"short")?;
        for (entity, present) in [(first, true), (second, false), (first, true)] {
            app.world_mut().trigger(Activate { entity });
            app.update();
            assert_eq!(app.world().get::<ImageNode>(map).unwrap().image, image);
            let pixels = app.world().resource::<Assets<Image>>().get(&image).unwrap();
            assert_eq!(pixels.width() > 1, present);
            assert_eq!(
                !app.world().get::<Text>(info).unwrap().0.is_empty(),
                present
            );
        }
        let okay = tagged(&mut app, fourcc!("okay"));
        app.world_mut().trigger(Activate { entity: okay });
        app.update();
        let notice = app
            .world_mut()
            .query::<&LoadSaveNotice>()
            .single(app.world())?;
        assert!(matches!(
            notice,
            LoadSaveNotice::LoadError(LoadGameError::Truncated)
        ));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn confirming_a_truncated_slot_reports_the_error_and_keeps_the_session() -> anyhow::Result<()> {
        use crate::ui::test_support::{BEGINNING_OF_GAME, retail_app};

        let mut app = retail_app(AppState::LoadSave)?;
        let directory = tempfile::tempdir()?;
        let path = retail_save_path(directory.path(), SaveSlot::Numbered(0));
        std::fs::write(&path, &BEGINNING_OF_GAME[..BEGINNING_OF_GAME.len() - 1])?;
        let original = fixture_state();
        insert_game_session_world(app.world_mut(), original.clone());
        app.insert_resource(SaveDirectory(directory.path().to_owned()))
            .insert_resource(LoadSaveRequest(LoadSaveMode::Load))
            .insert_resource(ReturnTo(AppState::StrategicMap))
            .add_plugins(LoadSavePlugin);
        app.update();
        let slot = tagged(&mut app, fourcc!("slt0"));
        let okay = tagged(&mut app, fourcc!("okay"));
        for entity in [slot, okay] {
            app.world_mut().trigger(Activate { entity });
            app.update();
        }
        let confirm = app
            .world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find(|(entity, tag)| *entity != okay && tag.0 == fourcc!("okay"))
            .expect("generated confirmation dialog")
            .0;
        app.world_mut().trigger(Activate { entity: confirm });
        app.update();
        let notice = app
            .world_mut()
            .query::<&LoadSaveNotice>()
            .single(app.world())?;
        assert!(matches!(
            notice,
            LoadSaveNotice::LoadError(LoadGameError::Truncated)
        ));
        assert_eq!(app.world().resource::<GameSession>().game, original);
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::LoadSave
        );
        Ok(())
    }

    #[test]
    fn selecting_a_save_slot_starts_editing_its_label_and_saves() {
        let mut app = test_app(AppState::StrategicMap);
        let game = fixture_state();
        let directory = tempfile::tempdir().unwrap();
        insert_game_session_world(app.world_mut(), game.clone());
        app.world_mut()
            .resource_mut::<Briefings>()
            .0
            .mark_shown(0x0bc2, game.turn().active_nation);
        app.insert_resource(SaveDirectory(directory.path().to_owned()));
        app.insert_resource(LoadSaveRequest(LoadSaveMode::Save));
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::LoadSave);
        app.update();

        let slot = tagged(&mut app, fourcc!("slt0"));
        app.world_mut()
            .commands()
            .trigger(Activate { entity: slot });
        app.world_mut().flush();

        let root = app
            .world_mut()
            .query::<&LoadSaveRoot>()
            .single(app.world())
            .unwrap();
        assert_eq!(root.selected, Some(SaveSlot::Numbered(0)));
        let field = root.name_field.unwrap();
        let editor = app.world().entity(field);
        assert_eq!(editor.get::<ChildOf>().unwrap().parent(), slot);
        assert!(!app.world().entity(slot).contains::<Button>());
        assert!(!app.world().entity(slot).contains::<Text>());
        assert!(editor.contains::<EditableText>());
        assert!(editor.contains::<TextInput>());
        assert!(editor.contains::<TabIndex>());
        assert!(!editor.contains::<Button>());
        assert!(!editor.contains::<Text>());

        let window = app
            .world_mut()
            .spawn((Window::default(), PrimaryWindow))
            .id();
        press_key(&mut app, window, field, KeyCode::Enter);

        let bytes = std::fs::read(retail_save_path(directory.path(), SaveSlot::Numbered(0)))
            .expect("Enter from the name field writes the selected save slot");
        let loaded = load_game_from_bytes(&bytes, runtime_context_for_load(Some(&game))).unwrap();
        assert_eq!(loaded.game, reloaded_fixture_state());
        assert_ne!(loaded.help_index, HelpIndex::default());
        assert_eq!(loaded.help_index, app.world().resource::<Briefings>().0);

        let mut menu = test_app(AppState::MainMenu);
        let catalog = imperialism_core::GameData::from_news_story_ids(vec![32, 7, 45])
            .with_capital_name_affixes("Capital of ", "");
        menu.insert_resource(crate::ui::GameCatalog(catalog.clone()));
        menu.insert_resource(SaveDirectory(directory.path().to_owned()));
        menu.insert_resource(LoadSaveRequest(LoadSaveMode::Load));
        menu.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::LoadSave);
        menu.update();
        // A late Cancel from the same frame cannot redirect a restored game.
        for tag in [fourcc!("slt0"), fourcc!("okay"), fourcc!("cncl")] {
            let entity = tagged(&mut menu, tag);
            menu.world_mut().commands().trigger(Activate { entity });
            menu.world_mut().flush();
        }
        menu.update();
        assert_eq!(menu.world().resource::<Briefings>().0, loaded.help_index);
        assert_eq!(
            menu.world().resource::<GameSession>().game.game_data(),
            &catalog
        );
        assert_eq!(
            menu.world().resource::<State<AppState>>().get(),
            &AppState::StrategicMap
        );
    }

    #[test]
    fn populated_save_slot_displays_its_header_label() {
        let mut app = test_app(AppState::MainMenu);
        app.insert_resource(LoadSaveRequest(LoadSaveMode::Load));
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::LoadSave);
        app.update();

        app.add_systems(Update, populate_test_save_labels);
        app.update();

        let slot = tagged(&mut app, fourcc!("slt0"));
        assert_eq!(app.world().get::<Text>(slot).unwrap().0, "England");
        for (index, tag) in SLOT_TAGS.iter().copied().enumerate().skip(1) {
            let entity = tagged(&mut app, tag);
            assert_eq!(
                app.world().get::<Text>(entity).unwrap().0,
                "",
                "empty load slot {index} keeps an empty caption"
            );
        }
    }

    #[test]
    fn confirmed_load_replaces_the_session_and_restores_the_catalog() {
        let original = fixture_state();
        let dir = tempfile::tempdir().unwrap();
        save_fixture(
            dir.path(),
            SaveSlot::Numbered(1),
            &GameSession::new(original.clone()),
            "England",
        );
        let catalog = imperialism_core::GameData::from_news_story_ids(vec![8, 3, 5]);
        let mut app = test_app(AppState::LoadSave);
        insert_game_session_world(app.world_mut(), original);
        app.insert_resource(crate::ui::GameCatalog(catalog.clone()))
            .insert_resource(SaveDirectory(dir.path().to_owned()))
            .insert_resource(ReturnTo(AppState::StrategicMap))
            .insert_resource(LoadSaveRequest(LoadSaveMode::Load));
        app.update();
        let slot = tagged(&mut app, fourcc!("slt1"));
        app.world_mut().trigger(Activate { entity: slot });
        let confirm = app
            .world_mut()
            .spawn_empty()
            .observe(on_confirm_load_notice)
            .id();
        app.world_mut().trigger(Activate { entity: confirm });
        app.update();
        let mut expected = reloaded_fixture_state();
        expected.set_game_data(catalog);
        assert_eq!(app.world().resource::<GameSession>().game, expected);
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::StrategicMap
        );
    }

    #[test]
    fn save_helper_overwrites_an_existing_slot_file() {
        let original = fixture_state();
        let session = GameSession::new(original.clone());
        let dir = tempfile::tempdir().unwrap();
        save_fixture(dir.path(), SaveSlot::Numbered(0), &session, "First");
        save_fixture(dir.path(), SaveSlot::Numbered(0), &session, "Second");
        let loaded = load_game_from_path(
            retail_save_path(dir.path(), SaveSlot::Numbered(0)),
            runtime_context_for_load(Some(&original)),
        )
        .unwrap();
        assert_eq!(loaded.game, reloaded_fixture_state());
        let bytes = std::fs::read(retail_save_path(dir.path(), SaveSlot::Numbered(0))).unwrap();
        assert_eq!(
            peek_save_header(&bytes).map(|header| header.label),
            Some("Second".to_owned())
        );
    }

    #[test]
    fn command_line_load_starts_on_the_saved_screen() {
        use crate::ui::{GameCatalog, test_support};
        use imperialism_core::{GameData, TurnState};

        for (phase, expected) in [
            (PhaseCode::CAPITAL_SELECTION, AppState::CitySite),
            (PhaseCode::STRATEGIC_MAP, AppState::StrategicMap),
        ] {
            let mut parts = test_support::beginning_of_game_parts();
            let t = parts.turn;
            parts.turn = TurnState::new(
                t.scenario_map,
                t.economic_turn,
                t.diplomacy_year_term_raw,
                t.selected_asset_set,
                phase,
                t.turn_flow_status_flags,
                t.phase_state_by_decade,
                t.difficulty,
                t.active_nation,
            );
            let game = GameState::from_parts(parts);
            // The slot writer would replace either phase with HOME_PLACEMENT.
            let bytes = imperialism_formats::LegacySaveV62::from_game_state(
                &game,
                test_support::beginning_map_view_origin(),
                &default(),
                &[],
                &default(),
                default(),
                "Startup",
            )
            .to_bytes();
            let loaded = load_game_from_bytes(&bytes, test_support::beginning_context()).unwrap();
            let catalog = GameData::from_news_story_ids(vec![8, 3, 5]);
            let mut app = App::new();
            app.add_plugins(bevy::state::app::StatesPlugin)
                .insert_resource(GameCatalog(catalog.clone()));
            crate::initialize_app_state(&mut app, Some(loaded));
            assert_eq!(app.world().resource::<State<AppState>>().get(), &expected);
            let restored = &app.world().resource::<GameSession>().game;
            assert_eq!(restored.turn().phase(), phase);
            assert_eq!(restored.game_data(), &catalog);
            assert_eq!(restored.rng(), game.rng());
        }
    }

    #[test]
    fn in_game_load_inherits_the_live_session_rng() {
        let original = fixture_state();
        let session = GameSession::new(original.clone());
        let dir = tempfile::tempdir().unwrap();
        save_fixture(dir.path(), SaveSlot::Numbered(0), &session, "England");
        let loaded = load_game_from_path(
            retail_save_path(dir.path(), SaveSlot::Numbered(0)),
            runtime_context_for_load(Some(&original)),
        )
        .unwrap();
        assert_eq!(loaded.game.rng(), original.rng());
    }

    #[test]
    fn main_menu_load_uses_retail_startup_rng_context() {
        let original = fixture_state();
        let session = GameSession::new(original.clone());
        let dir = tempfile::tempdir().unwrap();
        save_fixture(dir.path(), SaveSlot::Numbered(0), &session, "England");
        let loaded = load_game_from_path(
            retail_save_path(dir.path(), SaveSlot::Numbered(0)),
            runtime_context_for_load(None),
        )
        .unwrap();
        assert_eq!(
            loaded.game.rng().map_generation.state(),
            0,
            "main-menu load leaves the map LCG at its BSS-zero startup value"
        );
        assert_ne!(
            loaded.game.rng().crt_rand,
            original.rng().crt_rand,
            ".imp does not persist CRT rand; a main-menu load uses the clock-seeded stream"
        );
        assert_ne!(
            loaded.game.rng().zone_status,
            original.rng().zone_status,
            ".imp does not persist the zone LCG; a main-menu load uses the tick-derived stream"
        );
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn only_a_fresh_issue_autosaves_and_main_menu_load_restores_the_catalog() -> anyhow::Result<()>
    {
        use crate::ui::{self, test_support};
        use imperialism_core::{TurnState, TurnStop};

        let mut app = test_support::retail_app(AppState::Newspaper)?;
        let dir = tempfile::tempdir()?;
        let path = retail_save_path(dir.path(), SaveSlot::Autosave);
        let mut parts = test_support::beginning_of_game_parts();
        let t = parts.turn;
        parts.turn = TurnState::new(
            t.scenario_map,
            10,
            t.diplomacy_year_term_raw,
            t.selected_asset_set,
            PhaseCode::NEWSPAPER,
            0,
            t.phase_state_by_decade,
            t.difficulty,
            t.active_nation,
        );
        let mut game = GameState::from_parts(parts);
        let data = app.world().resource::<ui::GameCatalog>().0.clone();
        game.set_game_data(data.clone());
        assert_eq!(game.advance_turn(), TurnStop::Newspaper);
        insert_game_session_world(app.world_mut(), game);
        app.insert_resource(SaveDirectory(dir.path().to_owned()))
            .add_plugins((LoadSavePlugin, ui::newspaper::NewspaperPlugin));
        app.update();
        let bytes = std::fs::read(&path)?;
        let date = tagged(&mut app, fourcc!("date"));
        let issue_date = app.world().get::<Text>(date).unwrap().0.clone();
        assert_eq!(issue_date, "Summer, 1817");
        let header = peek_save_header(&bytes).unwrap();
        assert_eq!(header.label, "- Autosave -");
        assert_eq!(header.preview.unwrap().economic_year_offset, 2);

        let end = tagged(&mut app, fourcc!("end "));
        app.world_mut().trigger(Activate { entity: end });
        app.update();
        let after = app.world().resource::<GameSession>().game.clone();
        assert!(after.can_reopen_newspaper());
        std::fs::write(&path, b"previous save")?;
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::Newspaper);
        app.update();
        assert_eq!(std::fs::read(&path)?, b"previous save");
        assert_eq!(app.world().resource::<GameSession>().game, after);

        std::fs::write(&path, bytes)?;
        ui::remove_game_session(&mut app.world_mut().commands());
        app.world_mut().flush();
        app.insert_resource(ReturnTo(AppState::MainMenu))
            .insert_resource(LoadSaveRequest(LoadSaveMode::Load));
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::LoadSave);
        app.update();
        for tag in [fourcc!("otto"), fourcc!("okay")] {
            let entity = tagged(&mut app, tag);
            app.world_mut().trigger(Activate { entity });
            app.update();
        }
        let loaded = &app.world().resource::<GameSession>().game;
        assert_eq!(loaded.turn().phase(), PhaseCode::STRATEGIC_MAP);
        assert_eq!(loaded.turn().economic_turn, 10);
        let assets = app.world().resource::<RetailAssetsResource>();
        assert_eq!(
            assets.turn_date(loaded.turn().economic_turn, ", "),
            issue_date
        );
        assert_eq!(assets.turn_date(12, ", "), "Winter, 1818");
        assert_eq!(loaded.game_data(), &data);
        assert!(!loaded.can_reopen_newspaper());
        Ok(())
    }
}
