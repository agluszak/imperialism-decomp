use super::{LoadGameError::InvalidRecord, LoadResult};
use imperialism_model::*;

pub(super) fn optional_u8(value: i8) -> Option<u8> {
    (value != -1).then_some(value as u8)
}

pub(super) fn optional_u16(value: i16) -> Option<u16> {
    (value != -1).then_some(value as u16)
}

pub(super) fn option_i8(value: Option<u8>) -> i8 {
    value.map(|value| value as i8).unwrap_or(-1)
}

pub(super) fn option_i16(value: Option<u16>) -> i16 {
    value.map(|value| value as i16).unwrap_or(-1)
}

pub(super) fn option_i32(value: Option<u16>) -> i32 {
    value.map(i32::from).unwrap_or(-1)
}

/// The report ID selects both the meaning of the node and the row identity table.
pub(super) fn battle_report_kind_from_retail(kind: i32, node_id: i16) -> Option<BattleReportKind> {
    use BattleReportKind::*;
    use LandBattleOutcome::*;

    let node = node_id as u16;
    Some(match kind {
        0 => Land(ProvinceId::try_new(node)?, Fought),
        1 => SeaBattle(OceanZoneId::new(node)),
        2 => MerchantInterception(OceanZoneId::new(node)),
        3 => Land(ProvinceId::try_new(node)?, Preempted),
        4 => Land(ProvinceId::try_new(node)?, UncontestedTakeover),
        _ => return None,
    })
}

pub(super) fn battle_report_kind_to_retail(kind: BattleReportKind) -> (i32, i16) {
    use BattleReportKind::*;
    use LandBattleOutcome::*;

    match kind {
        Land(province, Fought) => (0, province.get() as i16),
        SeaBattle(zone) => (1, zone.get() as i16),
        MerchantInterception(zone) => (2, zone.get() as i16),
        Land(province, Preempted) => (3, province.get() as i16),
        Land(province, UncontestedTakeover) => (4, province.get() as i16),
    }
}

pub(super) fn production_constraint_from_retail(value: i16) -> LoadResult<ProductionConstraint> {
    Ok(match value {
        0 => ProductionConstraint::Resources,
        1 => ProductionConstraint::Workforce,
        2 => ProductionConstraint::Capacity,
        3 => ProductionConstraint::Treasury,
        _ => return Err(InvalidRecord("city production constraint")),
    })
}

pub(super) fn production_constraint_to_retail(constraint: ProductionConstraint) -> i16 {
    match constraint {
        ProductionConstraint::Resources => 0,
        ProductionConstraint::Workforce => 1,
        ProductionConstraint::Capacity => 2,
        ProductionConstraint::Treasury => 3,
    }
}

pub(super) fn ai_target_from_retail(value: u8) -> LoadResult<AiTargetState> {
    Ok(match value {
        0 => AiTargetState::Unmarked,
        1 => AiTargetState::Candidate,
        2 => AiTargetState::MissionQueued,
        _ => return Err(InvalidRecord("AI target state")),
    })
}

pub(super) fn ai_target_to_retail(target: AiTargetState) -> u8 {
    match target {
        AiTargetState::Unmarked => 0,
        AiTargetState::Candidate => 1,
        AiTargetState::MissionQueued => 2,
    }
}

pub(super) fn technology_research_status_from_retail(
    value: u8,
) -> LoadResult<TechnologyResearchStatus> {
    Ok(match value {
        0 => TechnologyResearchStatus::NotStarted,
        1 => TechnologyResearchStatus::Pending,
        2 => TechnologyResearchStatus::Researched,
        _ => return Err(InvalidRecord("technology research status")),
    })
}

pub(super) fn technology_research_status_to_retail(status: TechnologyResearchStatus) -> u8 {
    match status {
        TechnologyResearchStatus::NotStarted => 0,
        TechnologyResearchStatus::Pending => 1,
        TechnologyResearchStatus::Researched => 2,
    }
}

pub(super) fn deal_book_entry_kind_from_retail(value: i16) -> LoadResult<DealBookEntryKind> {
    Ok(match value {
        0 => DealBookEntryKind::Accept,
        1 => DealBookEntryKind::Offer,
        _ => return Err(InvalidRecord("deal-book entry kind")),
    })
}

pub(super) fn deal_book_entry_kind_to_retail(kind: DealBookEntryKind) -> i16 {
    match kind {
        DealBookEntryKind::Accept => 0,
        DealBookEntryKind::Offer => 1,
    }
}

pub(super) fn defense_minister_from_retail(id: i16) -> LoadResult<DefenseMinisterPersonality> {
    Ok(match id {
        0 => DefenseMinisterPersonality::Napoleon,
        1 => DefenseMinisterPersonality::Bismarck,
        2 => DefenseMinisterPersonality::Pirate,
        3 => DefenseMinisterPersonality::Defender,
        4 => DefenseMinisterPersonality::Bully,
        _ => return Err(InvalidRecord("AI defense-minister setup policy")),
    })
}

pub(super) fn defense_minister_to_retail(personality: DefenseMinisterPersonality) -> i16 {
    match personality {
        DefenseMinisterPersonality::Napoleon => 0,
        DefenseMinisterPersonality::Bismarck => 1,
        DefenseMinisterPersonality::Pirate => 2,
        DefenseMinisterPersonality::Defender => 3,
        DefenseMinisterPersonality::Bully => 4,
    }
}

/// Setup-policy id 0 is `Arms` for an Auto great power and `Base` otherwise.
pub(super) fn foreign_minister_personality_from_retail(
    is_auto: bool,
    setup_policy_id: i16,
) -> LoadResult<ForeignMinisterPersonality> {
    if !is_auto {
        return Ok(ForeignMinisterPersonality::Base);
    }
    Ok(match setup_policy_id {
        0 => ForeignMinisterPersonality::Arms,
        1 => ForeignMinisterPersonality::Trader,
        2 => ForeignMinisterPersonality::Textile,
        3 => ForeignMinisterPersonality::Diplomat,
        4 => ForeignMinisterPersonality::Bill,
        5 => ForeignMinisterPersonality::Ted,
        _ => return Err(InvalidRecord("AI foreign-minister setup policy")),
    })
}

pub(super) fn foreign_minister_personality_to_retail(
    personality: ForeignMinisterPersonality,
) -> i16 {
    match personality {
        ForeignMinisterPersonality::Base | ForeignMinisterPersonality::Arms => 0,
        ForeignMinisterPersonality::Trader => 1,
        ForeignMinisterPersonality::Textile => 2,
        ForeignMinisterPersonality::Diplomat => 3,
        ForeignMinisterPersonality::Bill => 4,
        ForeignMinisterPersonality::Ted => 5,
    }
}

pub(super) fn country_status_from_retail(value: i16) -> LoadResult<CountryStatus> {
    Ok(match value {
        -1 => CountryStatus::Independent,
        100..=122 => CountryStatus::ProtectorateOf(NationId::new((value - 100) as u8)),
        200..=222 => CountryStatus::ColonyOf(NationId::new((value - 200) as u8)),
        _ => return Err(InvalidRecord("encoded nation status")),
    })
}

pub(super) fn country_status_to_retail(status: CountryStatus) -> i16 {
    match status {
        CountryStatus::Independent => -1,
        CountryStatus::ProtectorateOf(nation) => 100 + i16::from(nation.get()),
        CountryStatus::ColonyOf(nation) => 200 + i16::from(nation.get()),
    }
}
