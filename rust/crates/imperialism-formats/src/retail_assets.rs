mod language;
use imperialism_model::{
    GameData, MajorNationId, MapMgr, NEWS_TEMPLATE_COUNT, NationId, NationTable, ProvinceRecords,
    RandomGameNames, ScenarioInstruction, ScenarioMapId,
};
pub use language::LanguageTable;

use crate::color::DibPalette;
use crate::media::{MovieId, MusicTrack, SoundId};
use crate::retail_resources::*;
use crate::{PictureId, RetailCursor, RetailFontFace, ScenarioInfo, StringGroup, StringResourceId};
use pelite::pe32::{Pe, PeFile};
use pelite::resources::{FindError, Name};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Display;
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const ENGLISH_LANGUAGE: u32 = 1033;
const NEUTRAL_LANGUAGE: u32 = 0;
const STRING_RESOURCE_TYPE: u32 = 6;
const VERSION_RESOURCE_TYPE: u32 = 16;
const BITMAP_RESOURCE_TYPE: u32 = 2;
const CURSOR_RESOURCE_TYPE: u32 = 1;
const GROUP_CURSOR_RESOURCE_TYPE: u32 = 12;
const CHROME_BACKDROP_BITMAP_ID: u32 = 0x119;
const EXE_PATH: &str = "Imperialism.exe";
const STRINGS_ARCHIVE_PATH: &str = "Data/STR#ENU.GOB";
const TABLE_ARCHIVE_PATH: &str = "Data/tabsenu.gob";
const WAVE_ARCHIVE_PATH: &str = "Data/wave.gob";
const WAVE_RESOURCE_TYPE: &str = "WAVE";
const MUSIC_DIRECTORY: &str = "MUSIC";
const MUSIC_EXTENSIONS: [&str; 4] = ["ogg", "mp3", "flac", "wav"];

const PICTURE_ARCHIVE_PATHS: [&str; 4] = [
    "Data/pictenu.gob",
    "Data/pictpaid.gob",
    "Data/pictwv0.gob",
    "Data/pictuniv.gob",
];
const NEWS_TAB_NAME: &str = "news.tab";
const NEWS_TEX_NAME: &str = "news.tex";
const NEWS_ROW_BYTES: usize = 24;

/// Direct access to the retail files needed by the current application.
///
/// The object owns raw archive/exe bytes and indexes PE resource ranges during opening.
/// It deliberately retains no borrowed PE views.
#[derive(Clone, Debug)]
pub struct RetailAssets {
    root: PathBuf,
    language_code: u32,
    language: Arc<LanguageTable>,
    map_art: i16,
    pictures: [Arc<ResourceArchive>; 4],
    strings: Arc<ResourceArchive>,
    exe: Arc<ResourceArchive>,
    waves: Option<Arc<ResourceArchive>>,
    default_dib_palette: DibPalette,
    game_data: GameData,
    news: NewsTable,
}

/// The simulation selects a row by story ID. Saves and the UI refer to that
/// same row by index, including when several templates share a story ID.
#[derive(Clone, Debug)]
pub struct NewsTable {
    templates: Arc<[NewsTemplate]>,
}

#[derive(Debug)]
struct NewsTemplate {
    headline: String,
    body: String,
}

impl NewsTable {
    /// Headline and body in retail order. Preserve both blank text blocks
    /// when a saved issue references a missing row.
    pub fn template(&self, template_index: u16) -> (&str, &str) {
        self.templates
            .get(usize::from(template_index))
            .map(|row| (row.headline.as_str(), row.body.as_str()))
            .unwrap_or_default()
    }
}

impl RetailAssets {
    /// Opens the installed language pack and indexes its PE libraries.
    pub fn open(retail_dir: impl AsRef<Path>) -> Result<Self, RetailAssetError> {
        let root = retail_dir.as_ref().to_owned();
        let pack = LanguagePack::installed(&root)?;
        let pictures = [
            ResourceArchive::read(&root, &pack.pictures)?,
            ResourceArchive::read(&root, PICTURE_ARCHIVE_PATHS[1])?,
            ResourceArchive::read(&root, PICTURE_ARCHIVE_PATHS[2])?,
            ResourceArchive::read(&root, PICTURE_ARCHIVE_PATHS[3])?,
        ];
        let default_dib_palette = {
            let archive = &pictures[0];
            let dib = archive
                .find(
                    ResourceName::Id(BITMAP_RESOURCE_TYPE),
                    ResourceName::Text("950.BMP".to_owned()),
                )
                .ok_or(RetailAssetError::DefaultDibPaletteNotFound)?;
            bitmap_palette_rgb(dib).map_err(|error| resource_error(&archive.path, error))?
        };
        let strings = ResourceArchive::read(&root, &pack.strings)?;
        let exe = ResourceArchive::read(&root, EXE_PATH)?;
        let waves = optional_archive(&root, &pack.waves)?;
        let language = LanguageTable::load(&root, pack.code)?;
        let (news, data) = load_news_table(&root, &pack.tables, &language)?;
        let template = strings.string(StringGroup::new(0x272a).offset(0))?;
        let (prefix, suffix) = template.split_once("[1:]").ok_or_else(|| {
            resource_error(&strings.path, "missing country placeholder in capital name")
        })?;

        Ok(Self {
            root,
            language_code: pack.code,
            language: Arc::new(language),
            map_art: 0,
            pictures: pictures.map(Arc::new),
            strings: Arc::new(strings),
            exe: Arc::new(exe),
            waves: waves.map(Arc::new),
            default_dib_palette,
            game_data: data.with_capital_name_affixes(prefix, suffix),
            news,
        })
    }

    pub fn name_nation(&self) -> NationId {
        self.language.name_nation
    }

    pub fn language(&self) -> &LanguageTable {
        &self.language
    }

    pub fn country_name_forms(&self, name: &str) -> Vec<(char, String)> {
        self.language.country_name_forms(name)
    }

    pub const fn language_code(&self) -> u32 {
        self.language_code
    }

    /// The map graphics archive occupies the third picture library slot.
    pub fn select_map_art(&mut self, slot: i16) -> Result<bool, RetailAssetError> {
        if self.map_art == slot {
            return Ok(false);
        }
        self.pictures[2] = Arc::new(ResourceArchive::read(
            &self.root,
            &format!("Data/pictwv{slot}.gob"),
        )?);
        self.map_art = slot;
        Ok(true)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn news_table(&self) -> &NewsTable {
        &self.news
    }

    /// Share the immutable catalogs loaded for this language pack with a new or restored game.
    pub fn game_data(&self) -> GameData {
        self.game_data.clone()
    }

    /// Decodes the retail startup script for one scenario map.
    pub fn scenario_script(
        &self,
        scenario: ScenarioMapId,
    ) -> Result<Vec<ScenarioInstruction>, RetailAssetError> {
        let relative = format!("Scenario/s{}.scn", scenario.index());
        let path = installed_path(&self.root, &relative);
        let bytes = fs::read(&path).map_err(|source| RetailAssetError::Io {
            path: path.clone(),
            source,
        })?;
        crate::decode_scenario_script(&bytes)
            .map_err(|source| RetailAssetError::ScenarioScript { path, source })
    }

    /// Reads every installed single-player scenario chooser entry.
    pub fn single_player_scenarios(&self) -> Result<Vec<ScenarioInfo>, RetailAssetError> {
        let mut scenarios = Vec::new();
        for index in 0..64 {
            let scenario = ScenarioMapId::new(index);
            let relative = format!("Scenario/s{index}.inf");
            let path = installed_path(&self.root, &relative);
            if !path.exists() {
                continue;
            }
            let bytes = fs::read(&path).map_err(|source| RetailAssetError::Io {
                path: path.clone(),
                source,
            })?;
            scenarios.push(
                crate::decode_scenario_info(scenario, &bytes)
                    .map_err(|detail| RetailAssetError::ScenarioInfo { path, detail })?,
            );
        }
        Ok(scenarios)
    }

    /// Decodes the fixed retail strategic map for one scenario.
    pub fn scenario_map(
        &self,
        scenario: ScenarioMapId,
    ) -> Result<(MapMgr, ProvinceRecords), RetailAssetError> {
        let relative = format!("Scenario/s{}.map", scenario.index());
        let path = installed_path(&self.root, &relative);
        let bytes = fs::read(&path).map_err(|source| RetailAssetError::Io {
            path: path.clone(),
            source,
        })?;
        crate::legacy_save::decode_scenario_map(&bytes)
            .map_err(|detail| RetailAssetError::ScenarioMap { path, detail })
    }

    /// Resolves a retail picture using name-before-numeric and library-slot precedence.
    ///
    /// The returned bytes are a BMP file assembled from the retail DIB resource.
    pub fn picture(&self, picture_id: PictureId) -> Result<Vec<u8>, RetailAssetError> {
        let (path, dib) = self.picture_resource(picture_id)?;
        bitmap_resource_to_bmp(dib).map_err(|error| resource_error(path, error))
    }

    /// Resolves a 1-bpp or 8-bpp retail picture as unpacked palette indexes.
    pub fn indexed_picture(
        &self,
        picture_id: PictureId,
    ) -> Result<IndexedPicture, RetailAssetError> {
        let (path, dib) = self.picture_resource(picture_id)?;
        bitmap_resource_to_indexed_picture(dib).map_err(|error| resource_error(path, error))
    }

    /// Loads one Windows `LoadStringA` / `RT_STRING` identifier from the retail string library.
    pub fn string(&self, id: StringResourceId) -> Result<String, RetailAssetError> {
        self.strings.string(id)
    }

    /// Loads one long-form help body by its raw PE resource ID.
    ///
    /// Callers treat these as a distinct provenance from ordinary UI string
    /// lookups even though retail stores both in the same `RT_STRING` table.
    pub fn text(&self, resource_id: u16) -> Result<String, RetailAssetError> {
        match self.strings.string_table_entry(resource_id) {
            Some(result) => result,
            None => Err(RetailAssetError::TextNotFound(resource_id)),
        }
    }

    /// Materializes the localized STR# inputs used by random-game province and ocean naming.
    pub fn random_game_names(&self) -> Result<RandomGameNames, RetailAssetError> {
        let nation_names = StringGroup::new(0x2715);
        let zone_headlines = StringGroup::new(0x275a);
        let fallback_oceans = StringGroup::new(0x275b);

        let mut localized_nation_names = NationTable::default();
        for nation in NationId::all() {
            // `TSimMgr::GetString(0x2715, nationSlot)` adds one before direct lookup.
            localized_nation_names[nation] =
                self.string(nation_names.offset(u16::from(nation.get())))?;
        }

        let mut province_names_by_nation: NationTable<Vec<String>> = NationTable::default();
        for nation in NationId::all() {
            let name_count = if MajorNationId::from_nation(nation).is_some() {
                8
            } else {
                4
            };
            let province_names = StringGroup::new(8000 + u16::from(nation.get()));
            for ordinal in 1..=name_count {
                // `TSimMgr::GetString(group, offset)` adds one before the direct resource lookup.
                province_names_by_nation[nation].push(
                    self.string(
                        province_names.offset(
                            u16::try_from(ordinal).expect("province-name ordinal fits u16"),
                        ),
                    )?,
                );
            }
        }

        let mut zone_headline_templates = Vec::with_capacity(24);
        for status_code in 0..24u16 {
            // `TSimMgr::GetString(0x275a, statusCode)` performs this same +1 conversion.
            zone_headline_templates.push(self.string(zone_headlines.offset(status_code))?);
        }
        let mut fallback_ocean_names = Vec::with_capacity(37);
        for cache_id in 0..37u16 {
            // The localized fallback cursor is a zero-based `GetString(0x275b, cacheId)` offset.
            fallback_ocean_names.push(self.string(fallback_oceans.offset(cache_id))?);
        }

        Ok(RandomGameNames {
            name_nation: self.name_nation(),
            localized_nation_names,
            province_names_by_nation,
            zone_headline_templates,
            fallback_ocean_names,
        })
    }

    fn picture_resource(&self, picture_id: PictureId) -> Result<(&Path, &[u8]), RetailAssetError> {
        let named = format!("{picture_id}.BMP");
        let names = [
            ResourceName::Text(named),
            ResourceName::Id(u32::from(picture_id.get() as u16)),
        ];
        for name in &names {
            for archive in &self.pictures {
                if let Some(dib) =
                    archive.find(ResourceName::Id(BITMAP_RESOURCE_TYPE), name.clone())
                {
                    return Ok((&archive.path, dib));
                }
            }
        }
        Err(RetailAssetError::PictureNotFound(picture_id))
    }

    /// Returns the RGB palette carried by the retail default DIB, `950.BMP`.
    ///
    /// The native UI builds its indexed preview surfaces with this named bitmap
    /// from the localized picture library before it draws the random-map preview.
    pub fn default_dib_palette(&self) -> &DibPalette {
        &self.default_dib_palette
    }

    /// `TViewMgr::LoadTurnEventCursorTable`: `LoadCursorA("~C%d")` for 1000..=1053.
    pub const TURN_EVENT_CURSOR_BASE: u16 = 1000;
    pub const TURN_EVENT_CURSOR_COUNT: usize = 0x36;

    /// Resolves one turn-event cursor loaded by `LoadTurnEventCursorByResourceIdOffset1000`.
    pub fn turn_event_cursor(&self, resource_id: u16) -> Result<RetailCursor, RetailAssetError> {
        let name = format!("~C{resource_id}");
        let group = self
            .exe
            .find(
                ResourceName::Id(GROUP_CURSOR_RESOURCE_TYPE),
                ResourceName::Text(name),
            )
            .ok_or(RetailAssetError::CursorNotFound { resource_id })?;
        group_cursor_to_rgba(group, |cursor_id| {
            self.exe
                .find(
                    ResourceName::Id(CURSOR_RESOURCE_TYPE),
                    ResourceName::Id(cursor_id),
                )
                .map(ToOwned::to_owned)
        })
        .map_err(|error| resource_error(&self.exe.path, error))
    }

    /// Loads the 54-entry `TViewMgr::turnEventCursors` table.
    pub fn turn_event_cursors(
        &self,
    ) -> Result<[RetailCursor; Self::TURN_EVENT_CURSOR_COUNT], RetailAssetError> {
        let mut cursors = Vec::with_capacity(Self::TURN_EVENT_CURSOR_COUNT);
        for index in 0..Self::TURN_EVENT_CURSOR_COUNT {
            cursors.push(self.turn_event_cursor(
                Self::TURN_EVENT_CURSOR_BASE
                    + u16::try_from(index).expect("turn-event cursor index fits u16"),
            )?);
        }
        Ok(cursors
            .try_into()
            .unwrap_or_else(|_| unreachable!("turn-event cursor table is a fixed 54-entry array")))
    }

    /// Reads a GOG-shipped TrueType face from `Data/*.ttf`.
    ///
    /// `RetailFontFace::System` is not a retail file; the application supplies it.
    pub fn read_font(&self, face: RetailFontFace) -> Result<Option<Vec<u8>>, RetailAssetError> {
        let Some(relative) = shipped_font_relative_path(face) else {
            return Ok(None);
        };
        Ok(Some(read_file(&installed_path(&self.root, relative))?))
    }

    /// Missing movies are a caller-side continue, matching `PlayMovieClipAndDispatchTurnStateFollowup`.
    pub fn movie_path(&self, movie: MovieId) -> PathBuf {
        resolve_movie_path(&self.root, movie)
    }

    /// GOG replacement for CD track `cue`, usually `MUSIC/TrackNN.ogg`.
    pub fn music_track_path(&self, track: MusicTrack) -> Result<PathBuf, RetailAssetError> {
        let stem = track.file_stem();
        for directory in [MUSIC_DIRECTORY, "Music"] {
            for extension in MUSIC_EXTENSIONS {
                for name in [
                    format!("{stem}.{extension}"),
                    format!("{}.{extension}", stem.to_ascii_lowercase()),
                ] {
                    let path = self.root.join(directory).join(name);
                    if path.is_file() {
                        return Ok(path);
                    }
                }
            }
        }
        Err(RetailAssetError::MusicTrackNotFound(track))
    }

    /// Raw RIFF WAVE bytes from `Data/wave.gob`.
    pub fn sound(&self, sound_id: SoundId) -> Result<Vec<u8>, RetailAssetError> {
        let waves = self
            .waves
            .as_ref()
            .ok_or(RetailAssetError::WaveArchiveNotFound)?;
        waves
            .find(
                ResourceName::Text(WAVE_RESOURCE_TYPE.to_owned()),
                ResourceName::Id(u32::from(sound_id.get())),
            )
            .map(ToOwned::to_owned)
            .ok_or(RetailAssetError::SoundNotFound(sound_id))
    }

    /// WAVE resource ids present in `Data/wave.gob`, in archive order.
    pub fn sound_ids(&self) -> Vec<SoundId> {
        let Some(waves) = &self.waves else {
            return Vec::new();
        };
        waves
            .resources
            .keys()
            .filter(|key| key.resource_type == ResourceName::Text(WAVE_RESOURCE_TYPE.to_owned()))
            .filter_map(|key| match key.name {
                ResourceName::Id(id) => u16::try_from(id).ok().map(SoundId::new),
                ResourceName::Text(_) => None,
            })
            .collect()
    }

    /// The fixed file version may differ from the localized FileVersion string.
    pub fn file_version(&self) -> Option<[u16; 4]> {
        let data = self
            .exe
            .find(ResourceName::Id(VERSION_RESOURCE_TYPE), ResourceName::Id(1))?;
        let info = pelite::resources::version_info::VersionInfo::try_from(data).ok()?;
        let version = info.fixed()?.dwFileVersion;
        Some([version.Major, version.Minor, version.Patch, version.Build])
    }

    /// Host-frame tile from `Imperialism.exe` BITMAP `0x119` (`CMainFrame::OnEraseBkgnd`).
    ///
    /// The returned bytes are a BMP file assembled from the retail DIB, same as `picture()`.
    pub fn chrome_backdrop(&self) -> Result<Vec<u8>, RetailAssetError> {
        let dib = self
            .exe
            .find(
                ResourceName::Id(BITMAP_RESOURCE_TYPE),
                ResourceName::Id(CHROME_BACKDROP_BITMAP_ID),
            )
            .ok_or(RetailAssetError::ChromeBackdropNotFound)?;
        bitmap_resource_to_bmp(dib).map_err(|error| resource_error(&self.exe.path, error))
    }
}

fn resolve_movie_path(root: &Path, movie: MovieId) -> PathBuf {
    let name = format!("{movie}.avi");
    // GOG ships uppercase paths. The original executable constructs Movies/<stem>.avi.
    let shipped = root.join("MOVIES").join(name.to_ascii_uppercase());
    if shipped.is_file() {
        shipped
    } else {
        root.join("Movies").join(name)
    }
}

fn shipped_font_relative_path(face: RetailFontFace) -> Option<&'static str> {
    match face {
        RetailFontFace::System => None,
        RetailFontFace::BelweBold => Some("Data/WeBeBd__.ttf"),
        RetailFontFace::BookAntiquaRegular => Some("Data/Antqua.ttf"),
        RetailFontFace::BookAntiquaBold => Some("Data/Antquab.ttf"),
    }
}

/// Resolve DOS paths on case-sensitive filesystems.
fn installed_path(root: &Path, relative: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for component in relative.split('/') {
        let exact = path.join(component);
        if exact.exists() {
            path = exact;
        } else {
            path = fs::read_dir(&path)
                .ok()
                .and_then(|entries| {
                    entries
                        .flatten()
                        .find(|entry| entry.file_name().eq_ignore_ascii_case(component))
                        .map(|entry| entry.path())
                })
                .unwrap_or(exact);
        }
    }
    path
}

struct LanguagePack {
    code: u32,
    pictures: String,
    strings: String,
    tables: String,
    waves: String,
}

impl LanguagePack {
    fn installed(root: &Path) -> Result<Self, RetailAssetError> {
        // ImperialismApp::LoadLanguageResourcesFromIrgFiles uses the first IRG.
        let data = installed_path(root, "Data");
        let entries = fs::read_dir(&data).map_err(|source| RetailAssetError::Io {
            path: data.clone(),
            source,
        })?;
        for entry in entries {
            let path = entry
                .map_err(|source| RetailAssetError::Io {
                    path: data.clone(),
                    source,
                })?
                .path();
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("irg"))
            {
                let archive = ResourceArchive::read_path(path)?;
                return Self::from_archive(&archive);
            }
        }
        // Some installations provide the English libraries without a selector.
        Ok(Self {
            code: u32::from_le_bytes(*b"enu\0"),
            pictures: PICTURE_ARCHIVE_PATHS[0].to_owned(),
            strings: STRINGS_ARCHIVE_PATH.to_owned(),
            tables: TABLE_ARCHIVE_PATH.to_owned(),
            waves: WAVE_ARCHIVE_PATH.to_owned(),
        })
    }

    fn from_archive(archive: &ResourceArchive) -> Result<Self, RetailAssetError> {
        let string = |id| {
            archive.string_table_entry(id).ok_or_else(|| {
                invalid_resource_shape(&archive.path, "missing language pack string")
            })?
        };
        let library = |id| {
            let name = string(id)?.replace('\\', "/");
            let name = name.trim_start_matches("./");
            let file = match name.split_once('/') {
                Some((dir, file)) if dir.eq_ignore_ascii_case("Data") => file,
                _ => name,
            };
            if file.is_empty() || file.contains(['/', ':']) || matches!(file, "." | "..") {
                return Err(invalid_resource_shape(
                    &archive.path,
                    "invalid language library name",
                ));
            }
            Ok(format!("Data/{file}"))
        };
        let code = string(0x323)?;
        let [a, b, c, ..] = code.as_bytes() else {
            return Err(invalid_resource_shape(
                &archive.path,
                "truncated language code",
            ));
        };
        Ok(Self {
            code: u32::from_le_bytes([*a, *b, *c, 0]),
            pictures: library(0x2c6)?,
            strings: library(0x297)?,
            tables: library(0x840)?,
            waves: library(0x80)?,
        })
    }
}

#[derive(Debug)]
struct ResourceArchive {
    path: PathBuf,
    bytes: Vec<u8>,
    resources: BTreeMap<ResourceKey, Range<usize>>,
}

impl ResourceArchive {
    fn string(&self, id: StringResourceId) -> Result<String, RetailAssetError> {
        match self.string_table_entry(id.get()) {
            Some(result) => result,
            None => Err(RetailAssetError::StringNotFound(id)),
        }
    }

    fn string_table_entry(&self, id: u16) -> Option<Result<String, RetailAssetError>> {
        let block_id = u32::from((id >> 4) + 1);
        let slot = usize::from(id & 0xf);
        let block = self.find(
            ResourceName::Id(STRING_RESOURCE_TYPE),
            ResourceName::Id(block_id),
        )?;
        Some(decode_string_table_entry(&self.path, block, slot))
    }

    fn read(root: &Path, relative: &str) -> Result<Self, RetailAssetError> {
        Self::read_path(installed_path(root, relative))
    }

    fn read_path(path: PathBuf) -> Result<Self, RetailAssetError> {
        let bytes = read_file(&path)?;
        let resources = index_resources(&path, &bytes)?;
        Ok(Self {
            path,
            bytes,
            resources,
        })
    }

    fn find(&self, resource_type: ResourceName, name: ResourceName) -> Option<&[u8]> {
        let key = ResourceKey {
            resource_type,
            name,
        };
        self.resources
            .get(&key)
            .map(|range| &self.bytes[range.clone()])
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ResourceName {
    Id(u32),
    Text(String),
}

impl ResourceName {
    fn from_pelite(name: Name<'_>, path: &Path) -> Result<Self, RetailAssetError> {
        match name {
            Name::Id(id) => Ok(Self::Id(id)),
            Name::Wide(words) => String::from_utf16(words)
                .map(Self::Text)
                .map_err(|error| resource_error(path, error)),
            Name::Str(text) => Ok(Self::Text(text.to_owned())),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ResourceKey {
    resource_type: ResourceName,
    name: ResourceName,
}

fn index_resources(
    path: &Path,
    bytes: &[u8],
) -> Result<BTreeMap<ResourceKey, Range<usize>>, RetailAssetError> {
    let pe = PeFile::from_bytes(bytes).map_err(|error| resource_error(path, error))?;
    let resources = pe
        .resources()
        .map_err(|error| resource_error(path, error))?;
    let root = resources
        .root()
        .map_err(|error| resource_error(path, error))?;
    let mut index = BTreeMap::new();
    for type_entry in root.entries() {
        let resource_type = ResourceName::from_pelite(
            type_entry
                .name()
                .map_err(|error| resource_error(path, error))?,
            path,
        )?;
        let names = type_entry
            .entry()
            .map_err(|error| resource_error(path, error))?
            .dir()
            .ok_or_else(|| invalid_resource_shape(path, "resource type is not a directory"))?;
        for name_entry in names.entries() {
            let name = ResourceName::from_pelite(
                name_entry
                    .name()
                    .map_err(|error| resource_error(path, error))?,
                path,
            )?;
            let languages = name_entry
                .entry()
                .map_err(|error| resource_error(path, error))?
                .dir()
                .ok_or_else(|| invalid_resource_shape(path, "resource name is not a directory"))?;
            let data = match languages.get_data(Name::Id(ENGLISH_LANGUAGE)) {
                Ok(data) => data,
                Err(FindError::NotFound) => match languages.get_data(Name::Id(NEUTRAL_LANGUAGE)) {
                    Ok(data) => data,
                    Err(FindError::NotFound) => {
                        let Some(entry) = languages.entries().next() else {
                            continue;
                        };
                        entry
                            .entry()
                            .map_err(|error| resource_error(path, error))?
                            .data()
                            .ok_or_else(|| {
                                invalid_resource_shape(path, "resource language is not data")
                            })?
                    }
                    Err(error) => return Err(resource_error(path, error)),
                },
                Err(error) => return Err(resource_error(path, error)),
            };
            let start = pe
                .rva_to_file_offset(data.image().OffsetToData)
                .map_err(|error| resource_error(path, error))?;
            let end = start
                .checked_add(data.size())
                .ok_or_else(|| invalid_resource_shape(path, "resource range overflows"))?;
            if bytes.get(start..end).is_none() {
                return Err(invalid_resource_shape(
                    path,
                    "resource range is outside the PE file",
                ));
            }
            let key = ResourceKey {
                resource_type: resource_type.clone(),
                name,
            };
            if index.insert(key, start..end).is_some() {
                return Err(invalid_resource_shape(path, "duplicate resource name"));
            }
        }
    }
    Ok(index)
}

#[derive(Debug, thiserror::Error)]
pub enum RetailAssetError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{}: {source}", path.display())]
    ScenarioScript {
        path: PathBuf,
        #[source]
        source: crate::ScenarioScriptError,
    },
    #[error("{}: {detail}", path.display())]
    ScenarioMap { path: PathBuf, detail: String },
    #[error("could not decode scenario metadata {path}: {detail}")]
    ScenarioInfo { path: PathBuf, detail: String },
    #[error("{}: invalid PE/resource data: {detail}", path.display())]
    Resource { path: PathBuf, detail: String },
    #[error("no picture {0} is available")]
    PictureNotFound(PictureId),
    #[error("no WAVE resource {0} is available")]
    SoundNotFound(SoundId),
    #[error("the WAVE library is not present in the retail directory")]
    WaveArchiveNotFound,
    #[error("no GOG music file is available for CD track {0}")]
    MusicTrackNotFound(MusicTrack),
    #[error("Imperialism.exe has no BITMAP resource 0x119")]
    ChromeBackdropNotFound,
    #[error("no turn-event cursor ~C{resource_id} is available")]
    CursorNotFound { resource_id: u16 },
    #[error("no string resource {0} is available")]
    StringNotFound(StringResourceId),
    #[error("no TEXT resource {0} is available")]
    TextNotFound(u16),
    #[error("the localized picture library has no BITMAP resource 950.BMP")]
    DefaultDibPaletteNotFound,
    #[error("news.tab / news.tex are unavailable in the table library or as Data files")]
    NewsTableNotFound,
    #[error("{}: news.tab does not contain 360 rows", path.display())]
    NewsTableSize { path: PathBuf },
    #[error("{}: news.tab row {row} text range is outside news.tex", path.display())]
    NewsTextRange { path: PathBuf, row: usize },
}

fn load_news_table(
    root: &Path,
    tables: &str,
    language: &LanguageTable,
) -> Result<(NewsTable, GameData), RetailAssetError> {
    let archive = optional_archive(root, tables)?;
    let tab = load_named_table(root, archive.as_ref(), &language.news_tab)?;
    let tex = load_named_table(root, archive.as_ref(), &language.news_tex)?;
    parse_news_table(root, &tab, &tex)
}

fn load_named_table<'a>(
    root: &Path,
    archive: Option<&'a ResourceArchive>,
    name: &str,
) -> Result<Cow<'a, [u8]>, RetailAssetError> {
    if let Some(archive) = archive
        && let Some(bytes) = archive.find(
            ResourceName::Text("TABLE".to_owned()),
            ResourceName::Text(name.to_ascii_uppercase()),
        )
    {
        return Ok(Cow::Borrowed(bytes));
    }
    for relative in [name, &format!("Data/{name}")] {
        let path = installed_path(root, relative);
        if path.exists() {
            return read_file(&path).map(Cow::Owned);
        }
    }
    Err(RetailAssetError::NewsTableNotFound)
}

fn parse_news_table(
    root: &Path,
    tab: &[u8],
    tex: &[u8],
) -> Result<(NewsTable, GameData), RetailAssetError> {
    let path = root.join(NEWS_TAB_NAME);
    if tab.len() != NEWS_TEMPLATE_COUNT * NEWS_ROW_BYTES {
        return Err(RetailAssetError::NewsTableSize { path });
    }
    let mut story_ids = Vec::with_capacity(NEWS_TEMPLATE_COUNT);
    let mut templates = Vec::with_capacity(NEWS_TEMPLATE_COUNT);
    let (records, _) = tab.as_chunks::<NEWS_ROW_BYTES>();
    for (row, record) in records.iter().enumerate() {
        let story_id = i32::from_be_bytes(record[0..4].try_into().expect("news.tab story id"));
        let headline = news_tex_slice(&path, row, tex, record[4..12].try_into().unwrap())?;
        let body = news_tex_slice(&path, row, tex, record[12..20].try_into().unwrap())?;
        story_ids.push(story_id);
        templates.push(NewsTemplate { headline, body });
    }
    Ok((
        NewsTable {
            templates: templates.into(),
        },
        GameData::from_news_story_ids(story_ids),
    ))
}

fn news_tex_slice(
    path: &Path,
    row: usize,
    tex: &[u8],
    fields: [u8; 8],
) -> Result<String, RetailAssetError> {
    let offset = i32::from_be_bytes(fields[0..4].try_into().expect("news.tex offset"));
    let length = i32::from_be_bytes(fields[4..8].try_into().expect("news.tex length"));
    if offset < 0 || length < 0 {
        return Err(RetailAssetError::NewsTextRange {
            path: path.to_owned(),
            row,
        });
    }
    let start = offset as usize;
    let end = start.saturating_add(length as usize);
    let bytes = tex
        .get(start..end)
        .ok_or_else(|| RetailAssetError::NewsTextRange {
            path: path.to_owned(),
            row,
        })?;
    // The recorded span includes the terminating NUL.
    Ok(crate::windows_1252::decode_fixed(bytes))
}

fn read_file(path: &Path) -> Result<Vec<u8>, RetailAssetError> {
    fs::read(path).map_err(|source| RetailAssetError::Io {
        path: path.to_owned(),
        source,
    })
}

fn optional_archive(
    root: &Path,
    relative: &str,
) -> Result<Option<ResourceArchive>, RetailAssetError> {
    match ResourceArchive::read(root, relative) {
        Ok(archive) => Ok(Some(archive)),
        Err(RetailAssetError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn resource_error(path: &Path, error: impl Display) -> RetailAssetError {
    RetailAssetError::Resource {
        path: path.to_owned(),
        detail: error.to_string(),
    }
}

fn invalid_resource_shape(path: &Path, detail: &str) -> RetailAssetError {
    RetailAssetError::Resource {
        path: path.to_owned(),
        detail: detail.to_owned(),
    }
}

fn decode_string_table_entry(
    path: &Path,
    block: &[u8],
    slot: usize,
) -> Result<String, RetailAssetError> {
    let mut offset = 0;
    for current_slot in 0..=slot {
        let length_bytes = block
            .get(offset..offset + 2)
            .ok_or_else(|| invalid_resource_shape(path, "truncated RT_STRING entry length"))?;
        let length = usize::from(u16::from_le_bytes([length_bytes[0], length_bytes[1]]));
        offset += 2;
        let end = offset
            .checked_add(length * 2)
            .ok_or_else(|| invalid_resource_shape(path, "RT_STRING entry length overflows"))?;
        let encoded = block
            .get(offset..end)
            .ok_or_else(|| invalid_resource_shape(path, "truncated RT_STRING entry text"))?;
        if current_slot == slot {
            let (pairs, _) = encoded.as_chunks::<2>();
            let words = pairs
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>();
            return String::from_utf16(&words).map_err(|error| resource_error(path, error));
        }
        offset = end;
    }
    unreachable!("RT_STRING slot loop includes the requested slot")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn irg_selects_localized_libraries_and_language_code() -> Result<(), RetailAssetError> {
        let mut archive = ResourceArchive {
            path: PathBuf::from("conffra.irg"),
            bytes: Vec::new(),
            resources: BTreeMap::new(),
        };
        // These five strings occupy separate RT_STRING blocks.
        for (id, value) in [
            (0x323u16, "fra"),
            (0x2c6, "pictfra.gob"),
            (0x297, r"DATA\STR#FRA.GOB"),
            (0x840, r".\Data\tabsfra.gob"),
            (0x80, "wavefra.gob"),
        ] {
            let start = archive.bytes.len();
            archive.bytes.resize(start + usize::from(id & 15) * 2, 0);
            archive.bytes.extend((value.len() as u16).to_le_bytes());
            archive
                .bytes
                .extend(value.encode_utf16().flat_map(u16::to_le_bytes));
            archive.resources.insert(
                ResourceKey {
                    resource_type: ResourceName::Id(STRING_RESOURCE_TYPE),
                    name: ResourceName::Id(1 + u32::from(id >> 4)),
                },
                start..archive.bytes.len(),
            );
        }
        let pack = LanguagePack::from_archive(&archive)?;
        assert_eq!(pack.code.to_le_bytes(), *b"fra\0");
        assert_eq!(pack.pictures, "Data/pictfra.gob");
        assert_eq!(pack.strings, "Data/STR#FRA.GOB");
        assert_eq!(pack.tables, "Data/tabsfra.gob");
        assert_eq!(pack.waves, "Data/wavefra.gob");
        Ok(())
    }

    #[test]
    fn movie_lookup_supports_both_gog_and_original_paths() -> std::io::Result<()> {
        for relative in ["MOVIES/OPEN.AVI", "Movies/open.avi"] {
            let install = tempfile::tempdir()?;
            let path = install.path().join(relative);
            fs::create_dir(path.parent().unwrap())?;
            fs::write(path, b"clip")?;
            assert_eq!(
                fs::read(resolve_movie_path(install.path(), MovieId::Open))?,
                b"clip"
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR pointing at an English GOG installation"]
    fn inventories_gog_movies_and_music() -> Result<(), RetailAssetError> {
        let root = std::env::var_os("IMPERIALISM_RETAIL_DIR").expect("set IMPERIALISM_RETAIL_DIR");
        let assets = RetailAssets::open(root)?;
        for movie in [MovieId::Open, MovieId::Vote, MovieId::Win, MovieId::Lose] {
            let path = assets.movie_path(movie);
            assert!(path.is_file(), "missing movie at {}", path.display());
        }
        for track in 2..=12 {
            assets.music_track_path(MusicTrack::new(track))?;
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn new_and_restored_games_share_the_news_catalog() -> Result<(), RetailAssetError> {
        let root = std::env::var_os("IMPERIALISM_RETAIL_DIR").expect("set IMPERIALISM_RETAIL_DIR");
        let assets = RetailAssets::open(root)?;
        let new_game = assets.game_data();
        let restored_game = assets.game_data();
        assert!(std::ptr::eq(
            new_game.news_story_ids(),
            restored_game.news_story_ids(),
        ));
        Ok(())
    }

    #[test]
    fn news_rows_pair_text_and_catalog_ids_in_file_order() {
        let mut tab = vec![0; NEWS_TEMPLATE_COUNT * NEWS_ROW_BYTES];
        let tex = b"A\0First\0B\0Second\0";
        for (row, fields) in [
            (0, [-25_i32, 0, 2, 2, 6]),
            (1, [-25, 8, 2, 10, 7]),
            (NEWS_TEMPLATE_COUNT - 1, [1, 8, 2, 2, 6]),
        ] {
            let start = row * NEWS_ROW_BYTES;
            for (dst, field) in tab[start..].as_chunks_mut::<4>().0.iter_mut().zip(fields) {
                dst.copy_from_slice(&field.to_be_bytes());
            }
        }
        let (news, data) = parse_news_table(Path::new("."), &tab, tex).unwrap();
        let ids = data.news_story_ids();
        assert_eq!(ids.len(), NEWS_TEMPLATE_COUNT);
        assert_eq!(&ids[..3], &[-25, -25, 0]);
        assert_eq!(ids[NEWS_TEMPLATE_COUNT - 1], 1);
        assert_eq!(news.template(0), ("A", "First"));
        assert_eq!(news.template(1), ("B", "Second"));
        assert_eq!(news.template(359), ("B", "First"));
        assert_eq!(news.template(360), ("", ""));
        assert_eq!(news.template(u16::MAX), ("", ""));
    }

    #[test]
    fn malformed_news_tables_cannot_shift_or_truncate_rows() {
        let root = Path::new(".");
        let size = NEWS_TEMPLATE_COUNT * NEWS_ROW_BYTES;
        for length in [
            size - NEWS_ROW_BYTES,
            size - 1,
            size + 1,
            size + NEWS_ROW_BYTES,
        ] {
            assert!(matches!(
                parse_news_table(root, &vec![0; length], &[]),
                Err(RetailAssetError::NewsTableSize { .. })
            ));
        }
        for field in [4, 8, 12, 16] {
            let mut tab = vec![0; size];
            let start = 2 * NEWS_ROW_BYTES + field;
            tab[start..start + 4].copy_from_slice(&(-1_i32).to_be_bytes());
            assert!(matches!(
                parse_news_table(root, &tab, &[]),
                Err(RetailAssetError::NewsTextRange { row: 2, .. })
            ));
        }
    }

    #[test]
    fn news_text_discards_the_retail_c_string_terminator() {
        let path = Path::new("news.tex");
        assert_eq!(
            news_tex_slice(path, 0, b"Headline\0", [0, 0, 0, 0, 0, 0, 0, 9]).unwrap(),
            "Headline"
        );
    }

    #[test]
    fn pelite_indexes_a_minimal_english_resource_directory() {
        let path = Path::new("fixture.gob");
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/minimal_resource.pe"
        ))
        .expect("checked-in minimal PE fixture");
        assert_eq!(bytes.len(), 66_048);
        let index = index_resources(path, &bytes).unwrap();
        let key = ResourceKey {
            resource_type: ResourceName::Id(STRING_RESOURCE_TYPE),
            name: ResourceName::Id(1117),
        };
        let range = index.get(&key).expect("RT_STRING block 1117");
        let block = &bytes[range.clone()];
        assert_eq!(
            decode_string_table_entry(path, block, 5).unwrap(),
            "Textile Mill"
        );
    }

    #[test]
    fn resource_archive_find_resolves_indexed_bytes() {
        let payload = b"payload";
        let mut index = BTreeMap::new();
        index.insert(
            ResourceKey {
                resource_type: ResourceName::Text(WAVE_RESOURCE_TYPE.to_owned()),
                name: ResourceName::Id(7000),
            },
            0..payload.len(),
        );
        let archive = ResourceArchive {
            path: PathBuf::from("test.gob"),
            bytes: payload.to_vec(),
            resources: index,
        };
        assert_eq!(
            archive.find(
                ResourceName::Text(WAVE_RESOURCE_TYPE.to_owned()),
                ResourceName::Id(7000),
            ),
            Some(b"payload".as_slice())
        );
        assert!(
            archive
                .find(
                    ResourceName::Text(WAVE_RESOURCE_TYPE.to_owned()),
                    ResourceName::Id(7001),
                )
                .is_none()
        );
    }

    #[test]
    fn decode_string_table_entry_reads_the_requested_slot() {
        let mut block = Vec::new();
        for slot in 0..16 {
            let words = if slot == 9 {
                "Clipper description".encode_utf16().collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            block.extend_from_slice(&(words.len() as u16).to_le_bytes());
            for word in words {
                block.extend_from_slice(&word.to_le_bytes());
            }
        }
        assert_eq!(
            decode_string_table_entry(Path::new("strings.gob"), &block, 9).unwrap(),
            "Clipper description"
        );
    }
}
