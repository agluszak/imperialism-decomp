use enum_map::EnumMap;
use imperialism_model::*;

/// `g_anUniversityRequirementIdByRecruitRow`, retained as semantic resource kinds.
pub const CIVILIAN_RESOURCE_SPECIALTIES: CivilianUnitTable<[Option<ResourceKind>; 4]> =
    EnumMap::from_array([
        [
            Some(ResourceKind::Coal),
            Some(ResourceKind::Iron),
            Some(ResourceKind::Gems),
            Some(ResourceKind::Gold),
        ],
        [None; 4],
        [
            Some(ResourceKind::Cotton),
            Some(ResourceKind::Grain),
            Some(ResourceKind::Fruit),
            None,
        ],
        [Some(ResourceKind::Timber), None, None, None],
        [None; 4],
        [
            Some(ResourceKind::Wool),
            Some(ResourceKind::Livestock),
            None,
            None,
        ],
        [Some(ResourceKind::Fish), None, None, None],
        [None; 4],
        [Some(ResourceKind::Oil), None, None, None],
    ]);

/// The university and civilian capability displays use a single four-column row.
pub fn resource_development_yield(resource: ResourceKind, level: u8) -> i16 {
    assert!(level <= 3, "resource development level must be in 0..=3");
    i16::from(
        UNIVERSITY_REQUIREMENT_LEVEL_BY_RETAIL_ID[usize::from(resource.retail())]
            [usize::from(level)],
    )
}

const fn ship_materials(
    lumber: i16,
    fabric: i16,
    arms: i16,
    steel: i16,
    coal: i16,
    fuel: i16,
) -> ShipMaterials {
    ShipMaterials {
        lumber,
        fabric,
        arms,
        steel,
        coal,
        fuel,
    }
}

pub fn ship_order_costs(ship_type: ShipType) -> ShipMaterials {
    const COSTS: ShipTypeTable<ShipMaterials> = ShipTypeTable::from_array([
        ship_materials(0, 0, 0, 0, 0, 0),
        ship_materials(4, 2, 0, 0, 0, 0),
        ship_materials(7, 3, 0, 0, 0, 0),
        ship_materials(5, 2, 2, 0, 0, 0),
        ship_materials(8, 3, 5, 0, 0, 0),
        ship_materials(6, 0, 0, 2, 10, 0),
        ship_materials(6, 2, 0, 0, 0, 0),
        ship_materials(6, 0, 3, 0, 10, 0),
        ship_materials(4, 0, 6, 4, 10, 0),
        ship_materials(8, 0, 15, 10, 20, 0),
        ship_materials(0, 0, 0, 8, 20, 0),
        ship_materials(2, 0, 8, 6, 20, 0),
        ship_materials(0, 0, 24, 30, 0, 20),
        ship_materials(0, 0, 18, 22, 0, 20),
    ]);
    COSTS[ship_type]
}
