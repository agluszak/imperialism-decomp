//! Research is offered globally, purchased by nations and completed in slot order.
//! A player sees one report per advance. Every other nation finishes its whole row.

use crate::military_phase::eligible_great_power;
use crate::navy::RetireShip;
use crate::player::{ResearchRefused, ToggleResearch};
use bevy_app::App;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use enum_map::Enum;
use imperialism_model::*;

pub(crate) fn register(app: &mut App) {
    app.add_observer(toggle_research)
        .add_observer(scenario_advance)
        .add_observer(report_next_technology)
        .add_observer(finish_research)
        .add_observer(activate_land_unit)
        .add_observer(grant_arms)
        .add_observer(activate_ship)
        .add_observer(share_experience);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TechnologyResearchRejection {
    Locked,
    MissingPrerequisite,
    AlreadyResearched,
    InsufficientFunds { cost: i32 },
}

/// Orders and refunds change the year and balance now. The end of the turn
/// grants the actual abilities.
fn toggle_research(
    order: On<ToggleResearch>,
    turn: Res<TurnState>,
    mut state: ResMut<TechnologyState>,
    nations: Res<NationEntities>,
    mut accounts: Query<(&mut Treasury, &Credit)>,
    mut commands: Commands,
) {
    use TechnologyResearchRejection as Reject;
    let nation = turn.active_major_nation();
    let technology = order.0;
    let (mut treasury, credit) = accounts.get_mut(nations.nation(nation).unwrap()).unwrap();
    let rejection = match state.store_offer(nation, technology) {
        None => Reject::Locked,
        Some(TechnologyOffer::Researched { .. }) => Reject::AlreadyResearched,
        Some(TechnologyOffer::Missing { .. }) => Reject::MissingPrerequisite,
        Some(TechnologyOffer::Pending) => {
            treasury.0 += TECH_ITEM_PURCHASE_COST[technology];
            state.research_status_by_nation[nation][technology] =
                TechnologyResearchStatus::NotStarted;
            state.completion_year_by_nation[nation][technology] = 0;
            return;
        }
        Some(TechnologyOffer::Available { cost }) => {
            if cost <= credit.available_diplomacy_budget(treasury.0) {
                purchase(nation, technology, &turn, &mut state, &mut treasury);
                return;
            }
            Reject::InsufficientFunds { cost }
        }
    };
    commands.trigger(ResearchRefused(rejection));
}

fn purchase(
    nation: MajorNationId,
    technology: Technology,
    turn: &TurnState,
    state: &mut TechnologyState,
    treasury: &mut Treasury,
) {
    treasury.0 -= TECH_ITEM_PURCHASE_COST[technology];
    state.research_status_by_nation[nation][technology] = TechnologyResearchStatus::Pending;
    state.completion_year_by_nation[nation][technology] = (turn.economic_turn / 4) as i16;
}

pub(crate) fn technology_phase() -> ScheduleConfigs<ScheduleSystem> {
    check_technology_advances
        .pipe(complete_advances)
        .into_configs()
}

/// TTechMgr::CheckForAdvances. The old catalog is the one the AI buys from.
/// Newly published items only generate news. Independent accounts can buy all
/// eligible entries together, including any still pending from a previous turn.
pub fn check_technology_advances(
    turn: Res<TurnState>,
    mut state: ResMut<TechnologyState>,
    mut powers: Query<(&NationId, &CountryStatus, &DiplomacyEligible, &mut Treasury)>,
    mut pending: ResMut<PendingWorkState>,
) -> bool {
    let offered = state.global_unlocks_by_technology;
    let previous = state.latest_global_unlock;
    for tech in Technology::all().skip(3) {
        if !offered[tech]
            && i32::from(state.scheduled_unlock_turn_by_technology[tech]) == turn.economic_turn
        {
            publish(&mut state, tech);
            pending.queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
                audience: None,
                story_code: tech as i32,
            });
        }
    }
    for (&id, status, player, mut treasury) in &mut powers {
        if player.0 || !eligible_great_power(status) {
            continue;
        }
        let nation = MajorNationId::from_nation(id).unwrap();
        for tech in Technology::all().skip(3) {
            if offered[tech]
                && state.research_status_by_nation[nation][tech]
                    != TechnologyResearchStatus::Researched
            {
                purchase(nation, tech, &turn, &mut state, &mut treasury);
            }
        }
    }
    state.latest_global_unlock == previous
}

fn complete_advances(
    In(unchanged): In<bool>,
    mut turn: ResMut<TurnState>,
    nations: Res<NationEntities>,
    powers: Query<(&NationId, &CountryStatus), With<DiplomacyEligible>>,
    mut commands: Commands,
) {
    if unchanged {
        turn.turn_flow_status_flags |= ManagementScreen::Technology.flag();
    }
    for (&id, status) in powers.iter_many(nations.in_slot_order()).matched() {
        if id == turn.active_nation && turn.turn_cooldown_defer_counter < 1 {
            turn.turn_cooldown_defer_counter = 0;
            if eligible_great_power(status) {
                commands.trigger(NextTechnologyReport);
                continue;
            }
        }
        commands.trigger(FinishResearch::All(MajorNationId::from_nation(id).unwrap()));
    }
}

/// Acknowledging a report resumes GetNextNewAdvance without publishing or
/// charging again. The reported advance takes effect before the player sees it.
#[derive(Event)]
pub(crate) struct NextTechnologyReport;

fn report_next_technology(
    _: On<NextTechnologyReport>,
    turn: Res<TurnState>,
    state: Res<TechnologyState>,
    mut continuation: ResMut<TurnContinuation>,
    mut commands: Commands,
) {
    let nation = turn.active_major_nation();
    *continuation = if let Some(tech) = first_pending(nation, &state) {
        commands.trigger(FinishResearch::One(nation, tech));
        TurnContinuation::TechnologyReport(tech)
    } else {
        TurnContinuation::None
    };
}

fn first_pending(nation: MajorNationId, state: &TechnologyState) -> Option<Technology> {
    Technology::all().find(|&tech| {
        state.research_status_by_nation[nation][tech] == TechnologyResearchStatus::Pending
    })
}

#[derive(Event)]
pub(crate) struct ScenarioAdvance {
    pub forced: MajorNationId,
    pub technology: Technology,
}

/// TTechMgr::ActivateAdvance bypasses the store. A scenario can explicitly
/// include one player alongside all automatically managed powers.
fn scenario_advance(
    grant: On<ScenarioAdvance>,
    turn: Res<TurnState>,
    mut state: ResMut<TechnologyState>,
    nations: Res<NationEntities>,
    powers: Query<(&NationId, &DiplomacyEligible)>,
    mut commands: Commands,
) {
    publish(&mut state, grant.technology);
    for (&id, player) in powers.iter_many(nations.in_slot_order()).matched() {
        let nation = MajorNationId::from_nation(id).unwrap();
        if !player.0 || nation == grant.forced {
            state.completion_year_by_nation[nation][grant.technology] =
                (turn.economic_turn / 4) as i16;
            commands.trigger(FinishResearch::One(nation, grant.technology));
        }
    }
}

#[derive(Event)]
pub enum FinishResearch {
    One(MajorNationId, Technology),
    All(MajorNationId),
}

impl FinishResearch {
    #[cfg(feature = "oracle")]
    pub fn first(nation: MajorNationId, state: &TechnologyState) -> Option<Self> {
        first_pending(nation, state).map(|tech| Self::One(nation, tech))
    }
}

/// TTechMgr::GeneralActivation. Surface improvements are monotone and neither
/// land nor naval upgrades consult them. Keep the highest level seen in this
/// batch, even when a later technology writes a lower requirement.
fn finish_research(
    request: On<FinishResearch>,
    nations: Res<NationEntities>,
    mut state: ResMut<TechnologyState>,
    mut map: ResMut<MapMgr>,
    mut commands: Commands,
) {
    let (nation, single) = match *request {
        FinishResearch::One(nation, tech) => (nation, Some(tech)),
        FinishResearch::All(nation) => (nation, None),
    };
    let entity = nations
        .nation(nation)
        .expect("a nation completing research");
    let mut ceiling = ResourceTable::<UniversityRequirementLevel>::default();
    let mut changed = false;
    for tech in Technology::all() {
        let status = &mut state.research_status_by_nation[nation][tech];
        let requested = match single {
            Some(chosen) => chosen == tech,
            None => *status == TechnologyResearchStatus::Pending,
        };
        if !requested || *status == TechnologyResearchStatus::Researched {
            continue;
        }
        *status = TechnologyResearchStatus::Researched;
        changed = true;
        let university = &mut state.university_by_nation[nation];
        advance_university(tech, university);
        for (resource, &level) in &university.requirement_levels {
            ceiling[resource] = ceiling[resource].max(level);
        }
        for &kind in land_units(tech) {
            commands.trigger(ActivateLandUnit { entity, kind });
        }
        // Combat units upgrade against existing stores. The bonus comes last.
        match tech {
            Technology::RifledArtillery | Technology::BreechLoadingRifles => {
                commands.trigger(GrantArms { entity, scale: 10 });
            }
            Technology::LargeArtillery | Technology::MachineGuns => {
                commands.trigger(GrantArms { entity, scale: 20 });
            }
            _ => {}
        }
        for &hull in ships(tech) {
            commands.trigger(ActivateShip { entity, hull });
        }
    }
    if changed {
        upgrade_owned_surface_development(nation, &mut map, &ceiling);
    }
}

fn advance_university(tech: Technology, university: &mut UniversityTechnologyState) {
    use ResourceKind::*;
    use Technology::*;
    use UniversityRequirementLevel::{One, Three, Two};

    let levels = &mut university.requirement_levels;
    let mut improve = |level, resources: &[ResourceKind]| {
        for &resource in resources {
            levels[resource] = level;
        }
    };
    match tech {
        CottonGin => improve(One, &[Cotton]),
        SeedDrill => improve(One, &[Grain]),
        SquareSetTimbering => improve(Two, &[Coal, Iron, Gold, Gems]),
        IronRailroadBridge => {
            improve(One, &[Timber]);
            university.available[CivilianUnitKind::Forester] = true;
        }
        SteelPlows => improve(Two, &[Fruit, Grain]),
        FeedGrasses => {
            improve(One, &[Livestock, Wool]);
            university.available[CivilianUnitKind::Rancher] = true;
        }
        SpinningJenny => improve(Two, &[Cotton, Wool]),
        CompoundSteamEngine => improve(Two, &[Timber]),
        MechanicalReaper => improve(Three, &[Grain]),
        CommercialFertilizer => improve(Three, &[Fruit]),
        BarbedWire => improve(Two, &[Livestock]),
        PowerLoom => improve(Three, &[Cotton, Wool]),
        Dynamite => improve(Three, &[Coal, Iron, Gold, Gems, Timber]),
        OilDrilling => {
            improve(One, &[Oil]);
            university.available[CivilianUnitKind::Driller] = true;
        }
        Chemistry => {
            improve(Two, &[Oil]);
            improve(Three, &[Livestock]);
        }
        InternalCombustion => improve(Three, &[Oil]),
        _ => {}
    }
}

fn land_units(tech: Technology) -> &'static [MilitaryUnitKind] {
    use MilitaryUnitKind::*;
    use Technology::*;
    match tech {
        BessemerConverter => &[Scouts, Sharpshooters, CombatEngineers, GeneralEra2],
        RifledArtillery => &[FieldArtillery, SiegeArtillery],
        Dynamite => &[Saboteurs],
        BreechLoadingRifles => &[Militia, CarbineCavalry, RifleInfantry, Guards],
        LargeArtillery => &[MobileArtillery, RailroadGuns],
        InternalCombustion => &[MechanizedInfantry, Armor],
        MachineGuns => &[Conscripts, Rangers, Infantry, MachineGunners, GeneralEra3],
        _ => &[],
    }
}

fn ships(tech: Technology) -> &'static [ShipType] {
    use ShipType::*;
    use Technology::*;
    match tech {
        StreamlinedHulls => &[Clipper],
        Paddlewheels => &[Raider, Paddlewheeler],
        AdvancedIronWorking => &[Ironclad],
        SteelArmorPlate => &[AdvancedIronclad],
        MarineEngineering => &[ArmoredCruiser, Freighter],
        ImprovedRangeFinding => &[Dreadnought, Battlecruiser],
        _ => &[],
    }
}

/// A new weapon replaces the matching city order. Garrisons and generals
/// instead upgrade in seniority order, drawing on the same stores and credit.
#[derive(EntityEvent)]
pub struct ActivateLandUnit {
    pub entity: Entity,
    pub kind: MilitaryUnitKind,
}

fn activate_land_unit(
    advance: On<ActivateLandUnit>,
    mut state: ResMut<TechnologyState>,
    mut powers: Query<(&NationId, &CountryStatus, &mut CityOrders)>,
    mut budgets: Query<(&mut Treasury, &DiplomacyEligible, &Credit, &mut Stockpile)>,
    mut units: UpgradableUnits,
) {
    let (&id, status, mut orders) = powers.get_mut(advance.entity).unwrap();
    let nation = MajorNationId::from_nation(id).unwrap();
    let kind = advance.kind;
    let group = kind.tactical_category();
    state.military_unit_ability_active_by_nation[nation][kind] = true;
    state.selected_capability_slots[nation][group] = kind;
    if let Some(category) = military_recruitment_category(group) {
        let row = &mut orders.military_recruitment[category];
        if row.unit_kind != kind {
            state.military_unit_ability_active_by_nation[nation][row.unit_kind] = false;
            row.unit_kind = kind;
        }
    } else if eligible_great_power(status) {
        let (mut treasury, eligible, credit, mut stockpile) =
            budgets.get_mut(advance.entity).unwrap();
        for (_, _, owner, mut current) in units.iter_mut().sort::<&Seniority>() {
            if owner.0 == id && current.tactical_category() == group {
                upgrade_military_unit(
                    nation,
                    &mut current,
                    &state,
                    &mut treasury,
                    eligible,
                    credit,
                    &mut stockpile,
                );
            }
        }
    }
}

#[derive(EntityEvent)]
struct GrantArms {
    entity: Entity,
    scale: i16,
}

fn grant_arms(
    bonus: On<GrantArms>,
    turn: Res<TurnState>,
    mut powers: Query<(&DiplomacyEligible, &mut Stockpile)>,
) {
    let (player, mut stock) = powers.get_mut(bonus.entity).unwrap();
    let extra = i16::from(turn.difficulty.retail()) - 2;
    if !player.0 && extra > 0 {
        stock.wrapping_add_and_verify(ResourceKind::Arms, extra * bonus.scale);
    }
}

#[derive(EntityEvent)]
struct ActivateShip {
    entity: Entity,
    hull: ShipType,
}

#[derive(Event)]
struct ShareExperience {
    nation: NationId,
    gain: i16,
}

/// TTechMgr::ActivateShip. Each hull sees the fleet left by the preceding
/// hull. An admiral may move again if the next ship in the list also retires.
fn activate_ship(
    advance: On<ActivateShip>,
    mut state: ResMut<TechnologyState>,
    mut powers: Query<(&NationId, &mut CityOrders)>,
    roster: Res<FleetRoster>,
    ships: Query<(Entity, &Owner, &ShipType, &Experience)>,
    mut commands: Commands,
) {
    let (&id, mut orders) = powers.get_mut(advance.entity).unwrap();
    let nation = MajorNationId::from_nation(id).unwrap();
    let selected = &mut state.selected_ship_types_by_nation[nation];
    update_shipyard(advance.hull, selected, &mut orders);

    let mut score = 0;
    let mut survivors = 0;
    for (entity, owner, &kind, experience) in ships.iter_many(roster.ships().rev()).matched() {
        if owner.0 != id {
            continue;
        }
        if selected[kind] {
            survivors += 1;
        } else {
            score += i32::from(experience.0 / 100);
            commands.trigger(RetireShip { entity });
        }
    }
    if survivors > 0 {
        commands.trigger(ShareExperience {
            nation: id,
            gain: (score / survivors) as i16,
        });
    }
}

/// Rank replacement flagships and admirals before crediting the survivors.
fn share_experience(
    award: On<ShareExperience>,
    mut ships: Query<(&Owner, &mut Experience), With<ShipType>>,
) {
    for (owner, mut experience) in &mut ships {
        if owner.0 == award.nation {
            experience.0 = experience.0.wrapping_add(award.gain).min(499);
        }
    }
}

fn update_shipyard(hull: ShipType, selected: &mut ShipTypeTable<bool>, city: &mut CityOrders) {
    let class = NAVY_DESCRIPTORS[hull].toolbar_class;
    for (candidate, flag) in selected.iter_mut() {
        if NAVY_DESCRIPTORS[candidate].toolbar_class == class {
            *flag = candidate == hull;
        }
    }
    const ORDER_SLOT_BY_SHIP_TYPE: [usize; ShipType::LENGTH] =
        [0, 0, 1, 4, 5, 2, 3, 6, 7, 7, 2, 6, 7, 6];
    let slot = ORDER_SLOT_BY_SHIP_TYPE[usize::from(hull.retail())];
    let row = ShipOrderSlot::from_usize(slot);
    let orders = &mut city.ships;
    if slot >= 6 && orders[row].ship_type != ShipType::NoShip {
        let carried = ShipOrderSlot::from_usize(slot - 2);
        selected[orders[carried].ship_type] = false;
        orders[carried].ship_type = orders[row].ship_type;
    } else if hull == ShipType::Freighter {
        orders[ShipOrderSlot::MerchantEarlyPrimary].ship_type = ShipType::Paddlewheeler;
        orders[ShipOrderSlot::MerchantEarlySecondary].ship_type = ShipType::Clipper;
        orders[ShipOrderSlot::MerchantAdvancedSecondary].ship_type = ShipType::NoShip;
    }
    orders[row].ship_type = hull;
}

fn upgrade_owned_surface_development(
    nation: MajorNationId,
    map: &mut MapMgr,
    requirements: &ResourceTable<UniversityRequirementLevel>,
) {
    let owner = TileOwnerTag::from_nation(nation.nation());
    for tile in map.tiles.iter_mut() {
        if tile.owner_nation != Some(owner) || !tile.flags.contains(TileFlags::BASE_TRANSPORT) {
            continue;
        }
        let level = tile
            .edge_resources
            .into_iter()
            .flatten()
            .filter(|resource| !resource.is_extractive())
            .map(|resource| requirements[resource])
            .max()
            .unwrap_or(UniversityRequirementLevel::None);
        if tile.development.surface.get() < level.retail() {
            tile.development.surface = DevelopmentLevel::new(level.retail());
        }
    }
}

/// The units that a new weapon can replace.
pub(crate) type UpgradableUnits<'w, 's> = Query<
    'w,
    's,
    (
        Entity,
        &'static Seniority,
        &'static Owner,
        &'static mut MilitaryUnitKind,
    ),
>;

/// Pay for the next kind of unit, unless the nation cannot afford it.
pub(crate) fn upgrade_military_unit(
    nation: MajorNationId,
    kind: &mut MilitaryUnitKind,
    technology: &TechnologyState,
    treasury: &mut Treasury,
    eligible: &DiplomacyEligible,
    credit: &Credit,
    stockpile: &mut Stockpile,
) -> bool {
    let Some(candidate) = upgrade_type(nation, *kind, technology) else {
        return false;
    };
    let (arms_cost, cash_cost, fuel_cost) = upgrade_resource_costs(candidate);

    if arms_cost > stockpile[ResourceKind::Arms]
        || fuel_cost > stockpile[ResourceKind::Fuel]
        || eligible.0 && i32::from(cash_cost) > credit.available_diplomacy_budget(treasury.0)
    {
        return false;
    }
    stockpile.wrapping_add_and_verify(ResourceKind::Arms, -arms_cost);
    stockpile.wrapping_add_and_verify(ResourceKind::Fuel, -fuel_cost);
    treasury.0 -= i32::from(cash_cost);
    *kind = candidate;
    true
}

pub(crate) fn upgrade_type(
    nation: MajorNationId,
    unit_type: MilitaryUnitKind,
    technology: &TechnologyState,
) -> Option<MilitaryUnitKind> {
    let candidate = unit_type.upgrade_successor()?;
    let active = &technology.military_unit_ability_active_by_nation[nation];
    if !active[candidate] && active[unit_type] {
        return None;
    }
    Some(candidate)
}

fn military_recruitment_category(group: ArmyUnitCategory) -> Option<MilitaryRecruitmentCategory> {
    match group {
        ArmyUnitCategory::LightInfantry => Some(MilitaryRecruitmentCategory::LightInfantry),
        ArmyUnitCategory::LineInfantry => Some(MilitaryRecruitmentCategory::RegularInfantry),
        ArmyUnitCategory::EliteInfantry => Some(MilitaryRecruitmentCategory::HeavyInfantry),
        ArmyUnitCategory::LightCavalry => Some(MilitaryRecruitmentCategory::LightCavalry),
        ArmyUnitCategory::HeavyCavalry => Some(MilitaryRecruitmentCategory::HeavyCavalry),
        ArmyUnitCategory::FieldArtillery => Some(MilitaryRecruitmentCategory::LightArtillery),
        ArmyUnitCategory::SiegeArtillery => Some(MilitaryRecruitmentCategory::HeavyArtillery),
        ArmyUnitCategory::Engineers => Some(MilitaryRecruitmentCategory::Demolitionist),
        ArmyUnitCategory::Garrison | ArmyUnitCategory::Generals => None,
    }
}

pub(crate) fn upgrade_resource_costs(kind: MilitaryUnitKind) -> (i16, i16, i16) {
    match military_recruitment_spec(kind) {
        Some(spec) => {
            let fuel = spec
                .secondary
                .filter(|cost| cost.resource == ResourceKind::Fuel)
                .map(|cost| cost.per_unit())
                .unwrap_or(0);
            (spec.primary.per_unit(), spec.cash_per_unit, fuel)
        }
        None => (0, 0, 0),
    }
}

fn publish(technology: &mut TechnologyState, tech_id: Technology) {
    technology.latest_global_unlock = tech_id;
    technology.global_unlocks_by_technology[tech_id] = true;
    match tech_id {
        Technology::Paddlewheels => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::Shipyard] = true;
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::FurnitureFactory] = true;
        }
        Technology::StreamlinedHulls => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::OilRefinery] = true
        }
        Technology::AdvancedIronWorking => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::Armory] = true;
            technology.navy_growth_ship_type = ShipType::Ironclad;
        }
        Technology::SteelArmorPlate => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::TradeSchool] = true;
            technology.navy_growth_ship_type = ShipType::AdvancedIronclad;
        }
        Technology::MarineEngineering => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::PowerPlant] = true;
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::University] = true;
        }
        Technology::ImprovedRangeFinding => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::FoodProcessing] = true;
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::Warehouse] = true;
            technology.navy_growth_ship_type = ShipType::Dreadnought;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{OPTIONS, game_state, push_unit, unit_records};
    use crate::{NationAccess, StartGame, TurnAnswer, advance_turn, answer};
    use Technology::*;
    use TechnologyResearchStatus::{NotStarted, Pending, Researched};
    use bevy_ecs::system::RunSystemOnce;

    const PLAYER: MajorNationId = MajorNationId::new(0);
    const AI: MajorNationId = MajorNationId::new(1);

    #[test]
    fn new_discoveries_make_news_before_automatic_purchases() {
        let mut game = game_state();
        game.turn.economic_turn = 44;
        game.nations.major_mut(AI).economy.diplomacy_eligible.0 = false;
        let absent = MajorNationId::new(2);
        game.nations.major_mut(absent).economy.diplomacy_eligible.0 = false;
        game.nations.major_mut(absent).common.status =
            CountryStatus::ProtectorateOf(PLAYER.nation());
        game.technology.global_unlocks_by_technology[CottonGin] = true;
        game.technology.research_status_by_nation[AI][CottonGin] = Pending;
        let discoveries = [StreamlinedHulls, AdvancedIronWorking];
        for tech in discoveries {
            game.technology.scheduled_unlock_turn_by_technology[tech] = 44;
        }
        let mut world = game.start();
        world
            .run_system_once(check_technology_advances.pipe(complete_advances))
            .unwrap();

        let state = world.resource::<TechnologyState>();
        assert_eq!(state.latest_global_unlock, AdvancedIronWorking);
        assert!(state.industry_enabled_by_slot[IndustryCapabilitySlot::OilRefinery]);
        assert_eq!(state.navy_growth_ship_type, ShipType::Ironclad);
        assert_eq!(
            world.resource::<PendingWorkState>().newspaper_events,
            [AdvancedIronWorking, StreamlinedHulls].map(|tech| {
                PendingNewspaperEvent::Miscellaneous {
                    audience: None,
                    story_code: tech as i32,
                }
            })
        );
        assert_eq!(
            world.resource::<TurnState>().turn_flow_status_flags & 0x40,
            0
        );
        // Even a pending purchase is charged, but the new hulls must wait.
        assert_eq!(world.nation::<Treasury>(AI).0, 0);
        assert_eq!(state.completion_year_by_nation[AI][CottonGin], 11);
        assert!(state.researched(AI, CottonGin));
        assert_eq!(
            state.research_status_by_nation[AI][StreamlinedHulls],
            NotStarted
        );
        assert_eq!(
            state.research_status_by_nation[absent][CottonGin],
            NotStarted
        );
        assert_eq!(
            state.research_status_by_nation[PLAYER][CottonGin],
            NotStarted
        );

        world.resource_mut::<TurnState>().economic_turn += 1;
        world
            .run_system_once(check_technology_advances.pipe(complete_advances))
            .unwrap();
        assert_ne!(
            world.resource::<TurnState>().turn_flow_status_flags & 0x40,
            0
        );
        assert!(
            world
                .resource::<TechnologyState>()
                .researched(AI, StreamlinedHulls)
        );
    }

    #[test]
    fn a_report_stops_one_nation_after_one_advance_and_continues_with_the_next() {
        let mut game = game_state();
        game.turn.phase = PhaseCode::TECHNOLOGY_ADVANCES;
        // Only the active slot and cooldown govern reports.
        game.nations.major_mut(PLAYER).economy.diplomacy_eligible.0 = false;
        for nation in [PLAYER, AI] {
            for tech in [CottonGin, SpinningJenny] {
                game.technology.research_status_by_nation[nation][tech] = Pending;
            }
        }
        game.technology.completion_year_by_nation[PLAYER][CottonGin] = 77;
        let tile = TileId::new(20);
        game.map[tile].owner_nation = Some(TileOwnerTag::from_nation(PLAYER.nation()));
        game.map[tile].flags.insert(TileFlags::BASE_TRANSPORT);
        game.map[tile].edge_resources = [Some(ResourceKind::Cotton), None];
        let mut world = game.start();

        assert_eq!(
            advance_turn(OPTIONS, &mut world),
            TurnStop::TechnologyAdvance
        );
        assert_eq!(world.resource::<TurnState>().phase, PhaseCode::NEWSPAPER);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::TechnologyReport(CottonGin)
        );
        let state = world.resource::<TechnologyState>();
        assert_eq!(state.completion_year_by_nation[PLAYER][CottonGin], 77);
        assert!(state.researched(AI, SpinningJenny));
        assert!(!state.researched(PLAYER, SpinningJenny));
        assert_eq!(
            world.resource::<MapMgr>()[tile].development.surface.get(),
            1
        );

        assert_eq!(
            answer(TurnAnswer::AcknowledgeTechnology, OPTIONS, &mut world).unwrap(),
            TurnStop::TechnologyAdvance
        );
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::TechnologyReport(SpinningJenny)
        );
        assert_eq!(
            world.resource::<MapMgr>()[tile].development.surface.get(),
            2
        );
    }

    #[test]
    fn cooldown_consumes_the_entire_shipyard_sequence_in_order() {
        let mut game = game_state();
        game.turn.turn_cooldown_defer_counter = 1;
        for tech in [
            Paddlewheels,
            AdvancedIronWorking,
            SteelArmorPlate,
            MarineEngineering,
            ImprovedRangeFinding,
        ] {
            game.technology.research_status_by_nation[PLAYER][tech] = Pending;
        }
        let mut world = game.start();
        world
            .run_system_once(check_technology_advances.pipe(complete_advances))
            .unwrap();
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        let state = world.resource::<TechnologyState>();
        assert_eq!(first_pending(PLAYER, state), None);
        let selected = &state.selected_ship_types_by_nation[PLAYER];
        use ShipType::*;
        let final_hulls = [
            AdvancedIronclad,
            Freighter,
            ArmoredCruiser,
            Dreadnought,
            Battlecruiser,
        ];
        for (hull, &enabled) in selected {
            assert_eq!(enabled, final_hulls.contains(&hull), "{hull:?}");
        }
        use ShipOrderSlot::*;
        let orders = &world.nation::<CityOrders>(PLAYER).ships;
        for (row, hull) in [
            (MerchantEarlyPrimary, Paddlewheeler),
            (MerchantEarlySecondary, Clipper),
            (MerchantAdvancedPrimary, Freighter),
            (WarshipEarlyPrimary, ArmoredCruiser),
            (WarshipEarlySecondary, AdvancedIronclad),
            (WarshipAdvancedPrimary, Battlecruiser),
            (WarshipAdvancedSecondary, Dreadnought),
        ] {
            assert_eq!(orders[row].ship_type, hull, "{row:?}");
        }
    }

    #[test]
    fn a_scenario_grants_the_named_player_and_automatic_powers_each_ability_once() {
        let mut game = game_state();
        game.turn.difficulty = Difficulty::Hard;
        game.turn.economic_turn = 16;
        game.nations.major_mut(AI).economy.diplomacy_eligible.0 = false;
        push_unit(&mut game, AI.get(), 0, MilitaryUnitKind::GeneralEra1, None);
        let mut world = game.start();
        for technology in [BessemerConverter, RifledArtillery, RifledArtillery] {
            world.trigger(ScenarioAdvance {
                forced: PLAYER,
                technology,
            });
            world.flush();
        }
        let state = world.resource::<TechnologyState>();
        assert!(state.researched(PLAYER, BessemerConverter));
        assert_eq!(state.completion_year_by_nation[AI][RifledArtillery], 4);
        assert!(!state.researched(MajorNationId::new(2), RifledArtillery));
        assert_eq!(world.nation::<Stockpile>(AI)[ResourceKind::Arms], 10);
        assert_eq!(world.nation::<Stockpile>(PLAYER)[ResourceKind::Arms], 0);
        assert!(state.military_unit_ability_active_by_nation[AI][MilitaryUnitKind::GeneralEra2]);
        assert_eq!(
            state.selected_capability_slots[AI][ArmyUnitCategory::Generals],
            MilitaryUnitKind::GeneralEra2
        );
        assert_eq!(
            unit_records(&world)[0].unit_type,
            MilitaryUnitKind::GeneralEra2
        );
        let orders = &world.nation::<CityOrders>(AI).military_recruitment;
        assert_eq!(
            orders[MilitaryRecruitmentCategory::LightInfantry].unit_kind,
            MilitaryUnitKind::Sharpshooters
        );
        assert!(!state.military_unit_ability_active_by_nation[AI][MilitaryUnitKind::Skirmishers]);
    }

    #[test]
    fn ordering_and_refunding_technology_restore_funds_dates_and_fort_limits() {
        let mut game = game_state();
        game.turn.economic_turn = 8;
        game.nations.major_mut(PLAYER).common.treasury.0 = 100_000;
        for tech in [BessemerConverter, LargeArtillery] {
            game.technology.global_unlocks_by_technology[tech] = true;
        }
        game.technology.research_status_by_nation[PLAYER][RifledArtillery] = Researched;
        let mut world = game.start();
        for (tech, cash, year, cap) in [
            (BessemerConverter, 94_000, 2, FortLevel::Two),
            (LargeArtillery, 54_000, 2, FortLevel::Three),
            (LargeArtillery, 94_000, 0, FortLevel::Two),
            (BessemerConverter, 100_000, 0, FortLevel::One),
        ] {
            world.trigger(ToggleResearch(tech));
            let state = world.resource::<TechnologyState>();
            assert_eq!(world.nation::<Treasury>(PLAYER).0, cash);
            assert_eq!(state.completion_year_by_nation[PLAYER][tech], year);
            assert_eq!(state.fort_level_cap(PLAYER), cap);
        }
    }

    #[test]
    fn the_store_reports_the_first_missing_requirement_then_the_price() {
        #[derive(Resource, Default)]
        struct Errors(Vec<TechnologyResearchRejection>);
        let mut game = game_state();
        game.technology.global_unlocks_by_technology[SpinningJenny] = true;
        game.nations
            .major_mut(PLAYER)
            .economy
            .credit
            .diplomacy_budget_base = 0;
        let mut world = game.start();
        world.init_resource::<Errors>();
        world.add_observer(|error: On<ResearchRefused>, mut errors: ResMut<Errors>| {
            errors.0.push(error.0)
        });
        for (first, second) in [(FeedGrasses, Some(CottonGin)), (CottonGin, None)] {
            assert_eq!(
                world
                    .resource::<TechnologyState>()
                    .store_offer(PLAYER, SpinningJenny),
                Some(TechnologyOffer::Missing { first, second })
            );
            world.trigger(ToggleResearch(SpinningJenny));
            world.flush();
            world
                .resource_mut::<TechnologyState>()
                .research_status_by_nation[PLAYER][first] = Researched;
        }
        world.trigger(ToggleResearch(SpinningJenny));
        world.flush();
        use TechnologyResearchRejection::*;
        assert_eq!(
            world.resource::<Errors>().0,
            [
                MissingPrerequisite,
                MissingPrerequisite,
                InsufficientFunds { cost: 3_000 }
            ]
        );
        assert_eq!(world.nation::<Treasury>(PLAYER).0, 1_000);
    }
}
