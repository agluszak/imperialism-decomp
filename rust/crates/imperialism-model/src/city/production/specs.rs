//! Fixed retail recipes and cost tables for city orders.

use crate::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecruitmentOrderSpec {
    pub primary: ResourceCost,
    pub secondary: Option<ResourceCost>,
    pub cash_per_unit: i16,
    pub workforce: SkillBand,
}

pub const EXPANSION_INPUTS: (ResourceKind, ResourceKind) =
    (ResourceKind::Lumber, ResourceKind::Steel);

pub const fn civilian_recruitment_spec(kind: CivilianUnitKind) -> RecruitmentOrderSpec {
    let cash_per_unit = match kind {
        CivilianUnitKind::Miner => 1_500,
        CivilianUnitKind::Prospector => 500,
        CivilianUnitKind::Farmer
        | CivilianUnitKind::Forester
        | CivilianUnitKind::Rancher
        | CivilianUnitKind::Fisherman => 1_000,
        CivilianUnitKind::Engineer => 2_000,
        CivilianUnitKind::Developer => 2_000,
        CivilianUnitKind::Driller => 5_000,
    };
    RecruitmentOrderSpec {
        primary: ResourceCost::new(ResourceKind::Paper, 2),
        secondary: None,
        cash_per_unit,
        workforce: SkillBand::High,
    }
}

/// Retail `g_abUniversityRequirementLevelById`, including the unused 24th overflow row
/// the flat-ID heatmap algorithm reads past the semantic resource domain.
pub const UNIVERSITY_REQUIREMENT_LEVEL_BY_RETAIL_ID: [[u8; 4]; 24] = [
    [1, 2, 3, 4],
    [1, 2, 3, 4],
    [1, 2, 3, 4],
    [0, 2, 4, 6],
    [0, 2, 4, 6],
    [1, 1, 1, 1],
    [0, 2, 4, 6],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [1, 2, 3, 4],
    [1, 2, 3, 4],
    [1, 2, 3, 4],
    [1, 2, 3, 4],
    [0, 1, 2, 3],
    [0, 1, 2, 3],
    [0, 0, 0, 0],
];

/// TMapMgr::GetResourceAmtAt (0x513610) and the strategic heatmap index
/// 0x696d98 as a flat byte table. A packed tile value can cross rows and
/// read the flags and order tables after the last row (starting at 0x696df8).
pub fn resource_yield_at_offset(resource: ResourceKind, offset: i8) -> u8 {
    const FOLLOWING_BYTES: [u8; 120] = [
        0, 0, 0, 1, 1, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 10, 0, 4, 0, 7, 0,
        6, 0, 8, 0, 0, 0, 9, 0, 5, 0, 1, 0, 2, 0, 4, 0, 8, 0, 16, 0, 32, 0, 0, 0, 0, 0, 1, 0, 2, 0,
        3, 0, 4, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 0, 4, 0, 8, 0, 16, 0, 32, 0, 0, 0, 0, 0, 1, 0,
        2, 0, 4, 0, 8, 0, 16, 0, 32, 0, 0, 0, 0, 0, 3, 0, 4, 0, 5, 0, 0, 0, 1, 0, 2, 0, 255, 255,
        0, 0,
    ];
    let index = i16::from(resource.retail()) * 4 + i16::from(offset);
    let Ok(index) = usize::try_from(index) else {
        return 0;
    };
    let rows = UNIVERSITY_REQUIREMENT_LEVEL_BY_RETAIL_ID.as_flattened();
    if index < rows.len() {
        rows[index]
    } else {
        FOLLOWING_BYTES[index - rows.len()]
    }
}

pub const fn military_recruitment_spec(
    unit_kind: MilitaryUnitKind,
) -> Option<RecruitmentOrderSpec> {
    let (primary_per_unit, secondary, cash_per_unit, workforce) = match unit_kind {
        MilitaryUnitKind::Skirmishers => (1, None, 200, SkillBand::Low),
        MilitaryUnitKind::Regulars => (1, None, 500, SkillBand::Low),
        MilitaryUnitKind::Grenadiers => (1, None, 1_000, SkillBand::Medium),
        MilitaryUnitKind::Hussars => (1, Some((ResourceKind::Horses, 1)), 100, SkillBand::Low),
        MilitaryUnitKind::Cuirassiers => {
            (1, Some((ResourceKind::Horses, 1)), 500, SkillBand::Medium)
        }
        MilitaryUnitKind::LightArtillery => {
            (2, Some((ResourceKind::Horses, 1)), 1_000, SkillBand::Medium)
        }
        MilitaryUnitKind::Artillery => (2, None, 1_000, SkillBand::Medium),
        MilitaryUnitKind::Sharpshooters | MilitaryUnitKind::RifleInfantry => {
            (2, None, 3_000, SkillBand::Low)
        }
        MilitaryUnitKind::Guards => (2, None, 4_000, SkillBand::Medium),
        MilitaryUnitKind::Scouts => (2, Some((ResourceKind::Horses, 1)), 2_000, SkillBand::Low),
        MilitaryUnitKind::CarbineCavalry => {
            (2, Some((ResourceKind::Horses, 1)), 3_500, SkillBand::Medium)
        }
        MilitaryUnitKind::FieldArtillery => {
            (4, Some((ResourceKind::Horses, 1)), 5_000, SkillBand::Medium)
        }
        MilitaryUnitKind::SiegeArtillery
        | MilitaryUnitKind::Rangers
        | MilitaryUnitKind::Infantry => (4, None, 5_000, SkillBand::Medium),
        MilitaryUnitKind::MachineGunners => (4, None, 7_000, SkillBand::Medium),
        MilitaryUnitKind::MechanizedInfantry => {
            (4, Some((ResourceKind::Fuel, 4)), 5_000, SkillBand::Medium)
        }
        MilitaryUnitKind::Armor => (10, Some((ResourceKind::Fuel, 4)), 9_000, SkillBand::Medium),
        MilitaryUnitKind::MobileArtillery => {
            (6, Some((ResourceKind::Fuel, 4)), 5_000, SkillBand::Medium)
        }
        MilitaryUnitKind::RailroadGuns => (8, None, 9_000, SkillBand::Medium),
        MilitaryUnitKind::Sappers => (2, None, 5_000, SkillBand::High),
        MilitaryUnitKind::CombatEngineers => (2, None, 7_000, SkillBand::High),
        MilitaryUnitKind::Saboteurs => (3, None, 9_000, SkillBand::High),
        MilitaryUnitKind::Minutemen
        | MilitaryUnitKind::Militia
        | MilitaryUnitKind::Conscripts
        | MilitaryUnitKind::GeneralEra1
        | MilitaryUnitKind::GeneralEra2
        | MilitaryUnitKind::GeneralEra3 => return None,
    };
    Some(RecruitmentOrderSpec {
        primary: ResourceCost::new(ResourceKind::Arms, primary_per_unit),
        secondary: match secondary {
            Some((resource, per_unit)) => Some(ResourceCost::new(resource, per_unit)),
            None => None,
        },
        cash_per_unit,
        workforce,
    })
}
