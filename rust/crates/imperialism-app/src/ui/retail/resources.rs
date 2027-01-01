//! Shared, reusable mappings from `imperialism-model` semantic values to typed
//! retail resource identities. Screen-specific resource choices stay local to
//! their modules. Loading stays in `RetailUiAssets` / `RetailAssets`.

use imperialism_formats::{PictureId, SoundId, StringGroup, StringResourceId};
use imperialism_model::{
    CityFacilitySlot, CivilianUnitKind, CivilianUnitTable, FortLevel, MilitaryUnitKind,
    ResourceKind, ShipType, ShipTypeTable, Technology, TechnologyTable,
};
use imperialism_simulation::EngineerConstructionChoice;

const CITY_BUILDING_NAMES: StringGroup = StringGroup::new(0x2719);
const CITY_CONSTRUCTION_HEADLINE_GROUP_BASE: u16 = 0x2422;
const SHIP_NAMES: StringGroup = StringGroup::new(0x2716);
const SHIP_PLURAL_NAMES: StringGroup = StringGroup::new(0x271a);
const SHIP_DESCRIPTIONS: StringGroup = StringGroup::new(0x2752);
const RESOURCE_NAMES: StringGroup = StringGroup::new(0x2711);
const TECHNOLOGY_NAMES: StringGroup = StringGroup::new(0x2712);
const TECHNOLOGY_DESCRIPTIONS: StringGroup = StringGroup::new(0x274e);
const CIVILIAN_NAMES: StringGroup = StringGroup::new(0x2718);
const CIVILIAN_DESCRIPTIONS: StringGroup = StringGroup::new(0x2751);
const CIVILIAN_WORK_ACTIONS: StringGroup = StringGroup::new(0x2725);
const CIVILIAN_DISBAND: StringGroup = StringGroup::new(0x274d);
const CIVILIAN_WORK_REPORT: StringGroup = StringGroup::new(0x2724);
const ENGINEER_CONSTRUCTION: StringGroup = StringGroup::new(0x1c20);
const MILITARY_UNIT_NAMES: StringGroup = StringGroup::new(0x2717);
const MILITARY_UNIT_DESCRIPTIONS: StringGroup = StringGroup::new(0x2750);
const NAVY_ROSTER_STATUS: StringGroup = StringGroup::new(0x2760);

/// Sparse retail status-label indices for the navy roster (`0x2760`).
const NAVY_ROSTER_STATUS_INDEX: ShipTypeTable<i16> =
    ShipTypeTable::from_array([-1, -1, -1, 0, 1, -1, -1, 2, 3, 4, -1, 5, 6, 7]);

pub(crate) const SHIP_ROSTER_ATLAS: PictureId = PictureId::new(0xdba);

const SHIP_DETAIL_PICTURES: PictureId = PictureId::new(0x266a);
const MATERIAL_PICTURES: PictureId = PictureId::new(700);
const TECHNOLOGY_STORE_PICTURES: PictureId = PictureId::new(0x08ff);
const TECHNOLOGY_HISTORY_PICTURES: PictureId = PictureId::new(0x0944);
const TECHNOLOGY_STATUS_PICTURES: PictureId = PictureId::new(0x897);
const CIVILIAN_PORTRAIT_PICTURES: PictureId = PictureId::new(0x438);
const CIVILIAN_UNIVERSITY_PREVIEW_PICTURES: PictureId = PictureId::new(400);
const ARMORY_PLACARD_PICTURES: PictureId = PictureId::new(0x1d9c);
const ARMY_TOOLBAR_PLACARD_PICTURES: PictureId = PictureId::new(0x4c4);
const CITY_CONSTRUCTION_PICTURES: PictureId = PictureId::new(9250);
const CITY_VIEW_PICTURES: PictureId = PictureId::new(7000);
const CITY_VIEW_EXPANDING_PICTURES: PictureId = PictureId::new(7300);
const CITY_HIT_MASK_PICTURES: PictureId = PictureId::new(7100);
const TACTICAL_UNIT_PORTRAIT_PICTURES: PictureId = PictureId::new(0xf1e);

/// Retail sprite-class remapping shared by university previews and map sprites.
const CIVILIAN_SPRITE_CLASS: CivilianUnitTable<u8> =
    CivilianUnitTable::from_array([2, 3, 1, 6, 0, 7, 5, 4, 8]);

/// Retail ability-status frame remapping used by the technology-advance screen.
const TECHNOLOGY_STATUS_FRAME: TechnologyTable<i16> = TechnologyTable::from_array([
    0, 1, 3, 2, 7, 5, 6, 9, 10, 4, 8, 16, 12, 19, 22, 11, 17, 13, 14, 21, 15, 18, 26, 20, 23, 28,
    24, 25, 27,
]);

pub(crate) trait ShipTypeRetailResources {
    fn name_string(self) -> StringResourceId;
    fn plural_name_string(self) -> StringResourceId;
    fn description_string(self) -> StringResourceId;
    fn detail_picture(self) -> PictureId;
    fn navy_toolbar_picture(self) -> PictureId;
    fn navy_roster_status_string(self) -> Option<StringResourceId>;
    fn roster_ship_offset(self, selected: bool) -> i16;
}

impl ShipTypeRetailResources for ShipType {
    fn name_string(self) -> StringResourceId {
        SHIP_NAMES.entry(u16::from(self.retail()) + 1)
    }

    fn plural_name_string(self) -> StringResourceId {
        SHIP_PLURAL_NAMES.offset(u16::from(self.retail()))
    }

    fn description_string(self) -> StringResourceId {
        SHIP_DESCRIPTIONS.entry(u16::from(self.retail()))
    }

    fn detail_picture(self) -> PictureId {
        SHIP_DETAIL_PICTURES.offset(i16::from(self.retail()))
    }

    fn navy_toolbar_picture(self) -> PictureId {
        PictureId::new(0x5e6).offset(i16::from(self.retail()))
    }

    fn navy_roster_status_string(self) -> Option<StringResourceId> {
        let index = NAVY_ROSTER_STATUS_INDEX[self];
        (index >= 0).then(|| NAVY_ROSTER_STATUS.offset(index as u16))
    }

    fn roster_ship_offset(self, selected: bool) -> i16 {
        // g_ShipRosterAtlasHorizontalOffsetByResourceType uses the status order,
        // with a grey and a full-colour 80px frame for each of the eight warships.
        NAVY_ROSTER_STATUS_INDEX[self].max(0) * 160 + i16::from(selected) * 80
    }
}

pub(crate) trait CityFacilityRetailResources {
    fn name_string(self) -> StringResourceId;
    fn construction_headline_string(self) -> StringResourceId;
    fn construction_picture(self, level: u8) -> PictureId;
    fn city_view_picture(self, level: i16, expanding: bool) -> PictureId;
    fn city_hit_mask_picture(self, level: i16) -> PictureId;
}

impl CityFacilityRetailResources for CityFacilitySlot {
    fn name_string(self) -> StringResourceId {
        CITY_BUILDING_NAMES.offset(u16::from(self.retail()))
    }

    fn construction_headline_string(self) -> StringResourceId {
        StringGroup::new(CITY_CONSTRUCTION_HEADLINE_GROUP_BASE + u16::from(self.retail())).entry(1)
    }

    fn construction_picture(self, level: u8) -> PictureId {
        CITY_CONSTRUCTION_PICTURES.offset(i16::from(self.retail()) * 5 + i16::from(level))
    }

    fn city_view_picture(self, level: i16, expanding: bool) -> PictureId {
        let offset = i16::from(self.retail());
        let normal = level == 0 || offset > 5 || !expanding || !self.is_capacity_center();
        let base = if normal {
            CITY_VIEW_PICTURES
        } else {
            CITY_VIEW_EXPANDING_PICTURES
        };
        base.offset(level * 16 + offset)
    }

    fn city_hit_mask_picture(self, level: i16) -> PictureId {
        CITY_HIT_MASK_PICTURES.offset(level * 16 + i16::from(self.retail()))
    }
}

pub(crate) trait ResourceKindRetailResources {
    fn name_string(self) -> StringResourceId;
    fn material_picture(self) -> PictureId;
}

impl ResourceKindRetailResources for ResourceKind {
    fn name_string(self) -> StringResourceId {
        RESOURCE_NAMES.offset(u16::from(self.retail()))
    }

    fn material_picture(self) -> PictureId {
        MATERIAL_PICTURES.offset(i16::from(self.retail()))
    }
}

pub(crate) trait TechnologyRetailResources {
    fn name_string(self) -> StringResourceId;
    fn description_string(self) -> StringResourceId;
    fn history_text_id(self) -> u16;
    fn store_pictures(self) -> [PictureId; 2];
    fn history_picture(self) -> PictureId;
    fn status_picture(self) -> PictureId;
}

impl TechnologyRetailResources for Technology {
    fn name_string(self) -> StringResourceId {
        TECHNOLOGY_NAMES.offset(u16::from(self.retail()))
    }

    fn description_string(self) -> StringResourceId {
        TECHNOLOGY_DESCRIPTIONS.entry(u16::from(self.retail()))
    }

    fn history_text_id(self) -> u16 {
        u16::from(self.retail()) + 0x08fc
    }

    fn store_pictures(self) -> [PictureId; 2] {
        let base = TECHNOLOGY_STORE_PICTURES.offset(i16::from(self.retail()) * 2);
        [base, base.offset(1)]
    }

    fn history_picture(self) -> PictureId {
        TECHNOLOGY_HISTORY_PICTURES.offset(i16::from(self.retail()))
    }

    fn status_picture(self) -> PictureId {
        TECHNOLOGY_STATUS_PICTURES.offset(TECHNOLOGY_STATUS_FRAME[self])
    }
}

pub(crate) trait CivilianUnitKindRetailResources {
    fn name_string(self) -> StringResourceId;
    fn description_string(self) -> StringResourceId;
    fn work_action_string(self) -> StringResourceId;
    fn disband_confirmation_string(self) -> StringResourceId;
    fn work_report_template_string(self) -> StringResourceId;
    fn sprite_class(self) -> u8;
    fn portrait_picture(self) -> PictureId;
    fn university_preview_picture(self) -> PictureId;
}

impl CivilianUnitKindRetailResources for CivilianUnitKind {
    fn name_string(self) -> StringResourceId {
        CIVILIAN_NAMES.offset(u16::from(self.retail()))
    }

    fn description_string(self) -> StringResourceId {
        CIVILIAN_DESCRIPTIONS.offset(u16::from(self.retail()))
    }

    fn work_action_string(self) -> StringResourceId {
        CIVILIAN_WORK_ACTIONS.offset(u16::from(self.retail()))
    }

    fn disband_confirmation_string(self) -> StringResourceId {
        CIVILIAN_DISBAND.offset(if self == CivilianUnitKind::Developer {
            5
        } else {
            4
        })
    }

    fn work_report_template_string(self) -> StringResourceId {
        CIVILIAN_WORK_REPORT.offset(if self == CivilianUnitKind::Developer {
            5
        } else {
            7
        })
    }

    fn sprite_class(self) -> u8 {
        CIVILIAN_SPRITE_CLASS[self]
    }

    fn portrait_picture(self) -> PictureId {
        CIVILIAN_PORTRAIT_PICTURES.offset(i16::from(self.retail()))
    }

    fn university_preview_picture(self) -> PictureId {
        CIVILIAN_UNIVERSITY_PREVIEW_PICTURES.offset(i16::from(self.sprite_class()))
    }
}

pub(crate) trait EngineerConstructionChoiceRetailResources {
    fn picture(self) -> PictureId;
    fn label_string(self, fort_level: FortLevel) -> StringResourceId;
    fn confirm_sound(self) -> SoundId;
}

impl EngineerConstructionChoiceRetailResources for EngineerConstructionChoice {
    fn picture(self) -> PictureId {
        match self {
            Self::Fort => PictureId::new(0x1c2a),
            Self::Depot => PictureId::new(0x1c2c),
            Self::Port => PictureId::new(0x1c2e),
        }
    }

    fn label_string(self, fort_level: FortLevel) -> StringResourceId {
        ENGINEER_CONSTRUCTION.entry(match self {
            Self::Fort => fort_level.retail() as u16 + 3,
            Self::Depot => 1,
            Self::Port => 2,
        })
    }

    fn confirm_sound(self) -> SoundId {
        match self {
            Self::Fort => SoundId::new(0x232c),
            Self::Depot => SoundId::new(0x232a),
            Self::Port => SoundId::new(0x232b),
        }
    }
}

pub(crate) trait MilitaryUnitKindRetailResources {
    fn name_string(self) -> StringResourceId;
    fn description_string(self) -> StringResourceId;
    fn armory_placard_picture(self) -> PictureId;
    fn army_toolbar_placard_picture(self, empty: bool) -> PictureId;
    fn tactical_portrait_picture(self, defender_side: bool) -> PictureId;
}

impl MilitaryUnitKindRetailResources for MilitaryUnitKind {
    fn name_string(self) -> StringResourceId {
        MILITARY_UNIT_NAMES.offset(u16::from(self.retail()))
    }

    fn description_string(self) -> StringResourceId {
        MILITARY_UNIT_DESCRIPTIONS.offset(u16::from(self.retail()))
    }

    fn armory_placard_picture(self) -> PictureId {
        ARMORY_PLACARD_PICTURES.offset(i16::from(self.retail()))
    }

    fn army_toolbar_placard_picture(self, empty: bool) -> PictureId {
        let picture = ARMY_TOOLBAR_PLACARD_PICTURES.offset(i16::from(self.retail()));
        if empty { picture.offset(0x1e) } else { picture }
    }

    fn tactical_portrait_picture(self, defender_side: bool) -> PictureId {
        TACTICAL_UNIT_PORTRAIT_PICTURES
            .offset(i16::from(self.retail()) * 2 + i16::from(defender_side))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technology_status_picture_uses_nonlinear_frame_table() {
        assert_eq!(
            Technology::CottonGin.status_picture(),
            PictureId::new(0x897 + 2)
        );
        assert_eq!(TECHNOLOGY_STATUS_FRAME[Technology::CottonGin], 2);
    }

    #[test]
    fn civilian_sprite_class_drives_university_preview() {
        assert_eq!(CivilianUnitKind::Engineer.sprite_class(), 0);
        assert_eq!(CivilianUnitKind::Miner.sprite_class(), 2);
        assert_eq!(
            CivilianUnitKind::Engineer.university_preview_picture(),
            PictureId::new(400)
        );
        assert_eq!(
            CivilianUnitKind::Miner.university_preview_picture(),
            PictureId::new(402)
        );
    }

    #[test]
    fn city_view_picture_selects_expanding_atlas_for_capacity_centers() {
        assert_eq!(
            CityFacilitySlot::TextileMill.city_view_picture(2, false),
            PictureId::new(7000 + 2 * 16)
        );
        assert_eq!(
            CityFacilitySlot::TextileMill.city_view_picture(2, true),
            PictureId::new(7300 + 2 * 16)
        );
    }

    #[test]
    fn army_toolbar_placard_applies_empty_offset() {
        assert_eq!(
            MilitaryUnitKind::Regulars.army_toolbar_placard_picture(false),
            PictureId::new(0x4c4 + 2)
        );
        assert_eq!(
            MilitaryUnitKind::Regulars.army_toolbar_placard_picture(true),
            PictureId::new(0x4c4 + 2 + 0x1e)
        );
    }

    #[test]
    fn civilian_developer_uses_special_disband_and_work_report_offsets() {
        assert_eq!(
            CivilianUnitKind::Developer.disband_confirmation_string(),
            StringGroup::new(0x274d).offset(5)
        );
        assert_eq!(
            CivilianUnitKind::Engineer.disband_confirmation_string(),
            StringGroup::new(0x274d).offset(4)
        );
        assert_eq!(
            CivilianUnitKind::Developer.work_report_template_string(),
            StringGroup::new(0x2724).offset(5)
        );
        assert_eq!(
            CivilianUnitKind::Miner.work_report_template_string(),
            StringGroup::new(0x2724).offset(7)
        );
    }

    #[test]
    fn engineer_construction_labels_depend_on_fort_level() {
        assert_eq!(
            EngineerConstructionChoice::Fort.label_string(FortLevel::None),
            StringGroup::new(0x1c20).entry(3)
        );
        assert_eq!(
            EngineerConstructionChoice::Fort.label_string(FortLevel::Two),
            StringGroup::new(0x1c20).entry(5)
        );
        assert_eq!(
            EngineerConstructionChoice::Depot.label_string(FortLevel::Three),
            StringGroup::new(0x1c20).entry(1)
        );
        assert_eq!(
            EngineerConstructionChoice::Port.label_string(FortLevel::One),
            StringGroup::new(0x1c20).entry(2)
        );
    }

    #[test]
    fn navy_roster_status_uses_sparse_ship_type_table() {
        assert_eq!(ShipType::Clipper.navy_roster_status_string(), None);
        assert_eq!(
            ShipType::Frigate.navy_roster_status_string(),
            Some(StringGroup::new(0x2760).offset(0))
        );
        assert_eq!(
            ShipType::Raider.navy_roster_status_string(),
            Some(StringGroup::new(0x2760).offset(2))
        );
        assert_eq!(
            ShipType::Battlecruiser.navy_roster_status_string(),
            Some(StringGroup::new(0x2760).offset(7))
        );
    }
}
