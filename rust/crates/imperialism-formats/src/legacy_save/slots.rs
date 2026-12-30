use super::parse::read_save_preview;
use super::{ACTIVE_NATION_NAME_LENGTH, SAVE_LABEL_LENGTH};
use super::{CityWindowLayout, HelpIndex, LegacySaveV62, LoadedGame};
use super::{SavePreview, SavedSettings};
use crate::legacy_stream::LegacyStream;
use crate::windows_1252::decode_fixed as fixed_text;
use imperialism_core::{
    GameState, MajorNationId, PhaseCode, RngState, STRATEGIC_TILE_COUNT, TileId,
};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

pub const SAVE_MAGIC: u32 = 0x414d_4249;
pub const SAVE_FORMAT_VERSION: u32 = 0x3e;
// TAmbitFileBasedDocument::OpenDocument rejects files predating 0x23.
pub(super) const READABLE_VERSIONS: std::ops::RangeInclusive<u32> = 0x23..=SAVE_FORMAT_VERSION;
pub const SAVE_LABEL_MAX_CHARS: usize = 0x1f;
pub const NUMBERED_SAVE_SLOT_COUNT: u8 = 8;
const SINGLE_PLAYER_SLOT_PREFIX: &str = "slot";
const SAVE_EXTENSION: &str = ".imp";
const HEADER_LABEL_OFFSET: usize = 0x0c;
const HEADER_OWNERS_OFFSET: usize = HEADER_LABEL_OFFSET + SAVE_LABEL_LENGTH;
const HEADER_LENGTH: usize =
    HEADER_OWNERS_OFFSET + STRATEGIC_TILE_COUNT + 4 + ACTIVE_NATION_NAME_LENGTH;

/// One of the eight numbered retail slots, or the autosave slot `slotA.imp`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SaveSlot {
    Numbered(u8),
    Autosave,
}

impl SaveSlot {
    pub fn numbered(index: u8) -> Option<Self> {
        (index < NUMBERED_SAVE_SLOT_COUNT).then_some(Self::Numbered(index))
    }

    pub fn all_numbered() -> impl Iterator<Item = Self> {
        (0..NUMBERED_SAVE_SLOT_COUNT).map(Self::Numbered)
    }

    fn file_stem(self) -> String {
        match self {
            Self::Numbered(index) => format!("{SINGLE_PLAYER_SLOT_PREFIX}{index}"),
            Self::Autosave => format!("{SINGLE_PLAYER_SLOT_PREFIX}A"),
        }
    }
}

/// Browser metadata retail reads from the save header without loading the game.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SaveHeaderInfo {
    pub label: String,
    /// Short files still have a selectable slot and may have a readable label.
    pub preview: Option<SavePreview>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SaveDirectoryListing {
    pub slots: [Option<SaveHeaderInfo>; NUMBERED_SAVE_SLOT_COUNT as usize],
    pub autosave: Option<SaveHeaderInfo>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverwritePolicy {
    CreateNew,
    Replace,
}

#[derive(Debug, thiserror::Error)]
pub enum SaveFileError {
    #[error("a save already exists at {}", .0.display())]
    AlreadyExists(PathBuf),
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum LoadGameError {
    #[error("invalid {0} in save file")]
    InvalidRecord(&'static str),
    #[error("unsupported mission class {0:?} in save file")]
    UnsupportedMission(String),
    #[error("this save contains an unsupported turn-start queue")]
    UnsupportedTurnStartQueue,
    #[error("save file is too short to be a retail .imp")]
    Truncated,
    #[error("save file is not a retail Imperialism document")]
    InvalidMagic,
    #[error("unsupported save format version {0:#x}")]
    UnsupportedVersion(u32),
    #[error(
        "this save is in phase {phase:?}; retail cannot create a single-player save in that phase"
    )]
    UnsupportedPhase { phase: PhaseCode },
    #[error("invalid simulation difficulty {0} in save file")]
    InvalidDifficulty(u8),
    #[error("invalid task force at navy queue index {index}")]
    InvalidTaskForce { index: usize },
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub fn retail_save_path(directory: impl AsRef<Path>, slot: SaveSlot) -> PathBuf {
    directory
        .as_ref()
        .join(format!("{}{SAVE_EXTENSION}", slot.file_stem()))
}

pub fn normalize_save_label(label: &str) -> String {
    label
        .chars()
        .filter(|ch| super::is_save_text_character(*ch))
        .take(SAVE_LABEL_MAX_CHARS)
        .collect()
}

pub fn peek_save_header(bytes: &[u8]) -> Option<SaveHeaderInfo> {
    let mut stream = LegacyStream::new(bytes);
    stream.skip(HEADER_LABEL_OFFSET);
    let label = fixed_text(stream.read_bytes(SAVE_LABEL_LENGTH)?);
    let preview = read_save_preview(&mut stream);
    Some(SaveHeaderInfo { label, preview })
}

impl SaveDirectoryListing {
    pub fn header(&self, slot: SaveSlot) -> Option<&SaveHeaderInfo> {
        match slot {
            SaveSlot::Numbered(index) => self.slots.get(usize::from(index))?.as_ref(),
            SaveSlot::Autosave => self.autosave.as_ref(),
        }
    }
}

/// TLoadSavePicture displays the running game's map in save mode. It only
/// needs the numbered slot labels, without autosave or the ownership grids.
pub fn list_save_labels(
    directory: impl AsRef<Path>,
) -> [Option<String>; NUMBERED_SAVE_SLOT_COUNT as usize] {
    let directory = directory.as_ref();
    std::array::from_fn(|index| {
        let path = retail_save_path(directory, SaveSlot::Numbered(index as u8));
        read_slot_label(std::fs::File::open(path).ok()?).ok()
    })
}

fn read_slot_label(mut reader: impl Read) -> io::Result<String> {
    let mut header = [0; HEADER_OWNERS_OFFSET];
    match reader.read_exact(&mut header) {
        Ok(()) => Ok(fixed_text(&header[HEADER_LABEL_OFFSET..])),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(String::new()),
        Err(error) => Err(error),
    }
}

pub fn list_save_slots(directory: impl AsRef<Path>) -> SaveDirectoryListing {
    let directory = directory.as_ref();
    let read = |slot| {
        let file = std::fs::File::open(retail_save_path(directory, slot)).ok()?;
        read_slot_header(file).ok()
    };
    SaveDirectoryListing {
        slots: std::array::from_fn(|index| read(SaveSlot::Numbered(index as u8))),
        autosave: read(SaveSlot::Autosave),
    }
}

fn read_slot_header(reader: impl Read) -> io::Result<SaveHeaderInfo> {
    let mut bytes = Vec::with_capacity(HEADER_LENGTH);
    reader.take(HEADER_LENGTH as u64).read_to_end(&mut bytes)?;
    Ok(peek_save_header(&bytes).unwrap_or_default())
}

pub fn write_save_file(
    path: impl AsRef<Path>,
    bytes: &[u8],
    policy: OverwritePolicy,
) -> Result<(), SaveFileError> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    // A failed autosave must leave the preceding turn playable. Write in
    // the destination directory so replacement is a same-filesystem rename.
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    let installed = match policy {
        OverwritePolicy::CreateNew => file.persist_noclobber(path),
        OverwritePolicy::Replace => file.persist(path),
    };
    match installed {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            Err(SaveFileError::AlreadyExists(path.to_path_buf()))
        }
        Err(error) => Err(error.error.into()),
    }
}

pub fn load_game_from_bytes(bytes: &[u8], rng: RngState) -> Result<LoadedGame, LoadGameError> {
    let save = LegacySaveV62::parse(bytes)?;
    let parts = save.game_state_parts(rng)?;
    let mut game = GameState::from_parts(parts);
    match game.turn().phase() {
        PhaseCode::STRATEGIC_MAP | PhaseCode::CAPITAL_SELECTION => {}
        // Manual saves are written while the optional save screen has phase 4;
        // the newspaper autosave is written after case 0xf sets phase 0x12.
        // TSimMgr::ReadFrom resumes both through phase 4 onto the strategic map.
        PhaseCode::HOME_PLACEMENT | PhaseCode::RETURN_TO_MAP => {
            game.resume_retail_save_on_strategic_map();
        }
        phase => return Err(LoadGameError::UnsupportedPhase { phase }),
    }
    // Every supported resume screen reads the active great power immediately.
    if !MajorNationId::from_nation(game.turn().active_nation)
        .is_some_and(|id| game.nations().major_is_present(id))
    {
        return Err(LoadGameError::InvalidRecord("active great power"));
    }
    Ok(LoadedGame {
        settings: SavedSettings {
            automatic_help: save.simulation.preference_slot_10.map(|value| value != 0),
            language_code: save.simulation.language_code,
        },
        game,
        map_view_origin: save.map_view_origin(),
        city_windows: save.city_window_layout(),
        help_index: save.help,
    })
}

pub fn load_game_from_path(
    path: impl AsRef<Path>,
    rng: RngState,
) -> Result<LoadedGame, LoadGameError> {
    let bytes = std::fs::read(path)?;
    load_game_from_bytes(&bytes, rng)
}

pub fn write_game_state(
    state: &GameState,
    map_view_origin: TileId,
    city_windows: &CityWindowLayout,
    help_index: &HelpIndex,
    settings: SavedSettings,
    label: &str,
    slot: SaveSlot,
) -> Vec<u8> {
    let mut save = LegacySaveV62::from_game_state(
        state,
        map_view_origin,
        city_windows,
        help_index,
        settings,
        label,
    );
    // TSimMgr writes both the next phase and the mode which opened the screen.
    // These are file metadata, not a phase transition for the running game.
    let simulation = &mut save.simulation;
    match slot {
        SaveSlot::Numbered(_) => {
            simulation.turn_state_code = PhaseCode::HOME_PLACEMENT.retail() as i16;
            simulation.mode = 0x6f; // kGamePhaseOptionalSaveGame
            simulation.previous_turn_state_code = state.turn().phase().retail() as i16;
        }
        SaveSlot::Autosave => {
            simulation.turn_state_code = PhaseCode::RETURN_TO_MAP.retail() as i16;
            simulation.mode = PhaseCode::NEWSPAPER.retail() as i16;
        }
    }
    save.to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbered_slot_paths_use_the_retail_single_player_names() {
        let dir = Path::new("saves");
        assert_eq!(
            retail_save_path(dir, SaveSlot::numbered(0).unwrap()),
            PathBuf::from("saves/slot0.imp")
        );
        assert_eq!(
            retail_save_path(dir, SaveSlot::numbered(7).unwrap()),
            PathBuf::from("saves/slot7.imp")
        );
        assert_eq!(
            retail_save_path(dir, SaveSlot::Autosave),
            PathBuf::from("saves/slotA.imp")
        );
        assert!(SaveSlot::numbered(8).is_none());
    }

    #[test]
    fn normalize_save_label_truncates_to_the_retail_edit_limit() {
        assert_eq!(normalize_save_label(""), "");
        assert_eq!(normalize_save_label("England"), "England");
        assert_eq!(normalize_save_label(&"é".repeat(32)), "é".repeat(31));
        let long = "abcdefghijklmnopqrstuvwxyz0123456789";
        assert_eq!(normalize_save_label(long).len(), SAVE_LABEL_MAX_CHARS);
        assert_eq!(&normalize_save_label(long), &long[..SAVE_LABEL_MAX_CHARS]);
    }

    #[test]
    fn overwrite_policy_create_new_fails_when_the_file_exists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("slot0.imp");
        write_save_file(&path, b"first", OverwritePolicy::CreateNew).unwrap();
        let error = write_save_file(&path, b"second", OverwritePolicy::CreateNew).unwrap_err();
        assert!(matches!(error, SaveFileError::AlreadyExists(_)));
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
    }

    #[test]
    fn overwrite_policy_replace_overwrites_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("slot0.imp");
        write_save_file(&path, b"first", OverwritePolicy::CreateNew).unwrap();
        write_save_file(&path, b"second", OverwritePolicy::Replace).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
    }

    #[test]
    fn list_save_slots_reads_header_labels_from_existing_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut header = vec![0; HEADER_LABEL_OFFSET + SAVE_LABEL_LENGTH];
        header[HEADER_LABEL_OFFSET..HEADER_LABEL_OFFSET + 5].copy_from_slice(b"Alpha");
        write_save_file(
            retail_save_path(dir.path(), SaveSlot::Numbered(0)),
            &header,
            OverwritePolicy::CreateNew,
        )
        .unwrap();
        let listing = list_save_slots(dir.path());
        assert_eq!(
            listing.slots[0].as_ref().map(|info| info.label.as_str()),
            Some("Alpha")
        );
        assert!(listing.slots[1].is_none());
        assert!(listing.autosave.is_none());
    }

    #[test]
    fn load_game_from_bytes_rejects_invalid_magic_without_parsing() {
        use imperialism_core::{RetailCrtRng, RetailLcg};
        let error = load_game_from_bytes(
            &[0; 16],
            RngState {
                crt_rand: RetailCrtRng::from_state(0),
                map_generation: RetailLcg::from_state(0),
                zone_status: RetailLcg::from_state(0),
            },
        )
        .unwrap_err();
        assert!(matches!(error, LoadGameError::InvalidMagic));
    }

    #[test]
    fn save_mode_reads_only_numbered_labels_and_skips_the_map() {
        let directory = tempfile::tempdir().unwrap();
        let mut bytes = vec![0; HEADER_LENGTH];
        bytes[HEADER_LABEL_OFFSET..][..3].copy_from_slice(b"R\xe9s");
        let mut reader = bytes.as_slice();
        let label = read_slot_label(&mut reader).unwrap();
        assert_eq!(reader.len(), HEADER_LENGTH - HEADER_OWNERS_OFFSET);
        assert_eq!(label, "Rés");
        assert_eq!(label, peek_save_header(&bytes).unwrap().label);
        for (slot, content) in [
            (SaveSlot::Numbered(0), bytes.as_slice()),
            (SaveSlot::Numbered(1), b"short".as_slice()),
            (SaveSlot::Autosave, bytes.as_slice()),
        ] {
            std::fs::write(retail_save_path(directory.path(), slot), content).unwrap();
        }
        let labels = list_save_labels(directory.path());
        assert_eq!(labels[0].as_deref(), Some("Rés"));
        assert_eq!(labels[1].as_deref(), Some(""));
        assert!(labels[2..].iter().all(Option::is_none));
    }

    #[test]
    fn listing_reads_only_the_header_and_preserves_signed_owner_tags() {
        use imperialism_core::TileOwnerTag;
        let mut bytes = vec![0; HEADER_LENGTH + 32];
        bytes[HEADER_OWNERS_OFFSET] = 3;
        bytes[HEADER_OWNERS_OFFSET + 1] = 0xff;
        let mut reader = bytes.as_slice();
        let preview = read_slot_header(&mut reader).unwrap().preview.unwrap();
        assert_eq!(reader.len(), 32);
        assert_eq!(preview.owner_at(TileId::new(0)), Some(TileOwnerTag::new(3)));
        assert_eq!(preview.owner_at(TileId::new(1)), None);
        let short = read_slot_header(&bytes[..HEADER_LENGTH - 1]).unwrap();
        assert!(short.preview.is_none());
    }
}
