use crate::civilian_phase::CountResourceYields;
use crate::civilian_work::{BuildTown, TownSite};
use crate::diplomacy_phase::relationships::set_relationship;
use crate::diplomacy_phase::{Treaties, TreatyParty};
use crate::military::launch_ship;
use crate::recruitment::{NameLandUnits, RecruitCivilian, RecruitSite, ScenarioArmy};
use crate::technology::ScenarioAdvance;
use crate::territory::ChangeProvinceOwner;
use crate::trade::DiplomacyAccount;

use crate::NationAccess;
use bevy_ecs::prelude::{Commands, Event, On, Query, Res, ResMut, World};
use imperialism_model::*;

pub(crate) fn register(app: &mut bevy_app::App) {
    app.add_observer(set_initial_treaty)
        .add_observer(set_initial_trade)
        .add_observer(set_initial_standing)
        .add_observer(allocate_initial_transport)
        .add_observer(start_campaign);
}

#[derive(Event)]
struct InitialTreaty(NationId, NationId, DiplomaticRelationship);

#[derive(Event)]
struct InitialTrade(MajorNationId, NationId, TradePolicyScore);

#[derive(Event)]
struct InitialStanding(NationId, NationId, i16);

#[derive(Event)]
struct ScriptComplete;

fn set_initial_treaty(
    treaty: On<InitialTreaty>,
    turn: Res<TurnState>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut countries: Query<TreatyParty>,
) {
    let InitialTreaty(source, target, relation) = *treaty;
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    treaties.sign(source, target, relation, false);
    if relation == DiplomaticRelationship::JoinedEmpire {
        *treaties[target].status = CountryStatus::ColonyOf(source);
    }
}

fn set_initial_trade(
    policy: On<InitialTrade>,
    nations: Res<NationEntities>,
    mut powers: Query<(DiplomacyAccount, &mut TradePolicies)>,
) {
    let InitialTrade(owner, target, score) = *policy;
    let (mut account, mut trade) = powers.get_mut(nations[owner]).unwrap();
    account.set_trade_policy(owner, target, score, &mut trade);
}

fn set_initial_standing(
    standing: On<InitialStanding>,
    mut diplomacy: ResMut<DiplomacyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
) {
    let InitialStanding(source, target, value) = *standing;
    set_relationship(source, target, value, &mut diplomacy, |id| {
        statuses.get(nations.nation(id)?).ok().copied()
    });
}

#[derive(Event)]
struct InitialTransport {
    nation: MajorNationId,
    target: Option<(ResourceKind, i16, i16)>,
}

fn allocate_initial_transport(
    request: On<InitialTransport>,
    nations: Res<NationEntities>,
    mut cities: Query<(&mut TransportNeeds, &mut NationCapacities)>,
) {
    let (mut needs, mut capacities) = cities.get_mut(nations[request.nation]).unwrap();
    let Some((resource, mut target, previous)) = request.target else {
        for resource in all_resources() {
            needs.update_need_target(resource, 0, &mut capacities);
        }
        return;
    };
    let alternate = match resource {
        ResourceKind::Cotton => Some(ResourceKind::Wool),
        ResourceKind::Livestock => Some(ResourceKind::Fish),
        _ => None,
    };
    if let Some(alternate) = alternate
        && previous < target
    {
        needs.update_need_target(alternate, target - previous, &mut capacities);
        target = previous;
    }
    needs.update_need_target(resource, target, &mut capacities);
}

fn start_campaign(
    _: On<ScriptComplete>,
    nations: Res<NationEntities>,
    mut progress: Query<(&NationId, &mut CampaignProgress)>,
    mut commands: Commands,
) {
    let mut powers = progress.iter_many_mut(nations.in_slot_order()).matched();
    while let Some((&id, mut campaign)) = powers.fetch_next() {
        commands.trigger(NameLandUnits(id));
        campaign.scenario_initialized = true;
    }
}

/// A script mixes literal initial values with actions. The next instruction
/// can depend on any effect of the preceding action, including a new owner,
/// the next shared unit ID or the supplies made available by a new technology.
pub(crate) fn apply_scenario_script(instructions: &[ScenarioInstruction], world: &mut World) {
    use ScenarioInstruction::*;
    for instruction in instructions {
        match *instruction {
            SetLabor {
                nation,
                unskilled,
                skilled,
                professionals,
            } => {
                world.nation_mut::<Workforce>(nation).set_population(
                    unskilled,
                    skilled,
                    professionals,
                );
                world.trigger(CountResourceYields(nation));
            }
            SetProductionCapacity {
                nation,
                slot,
                value,
            } => {
                let slot = CityFacilitySlot::from_index(slot as u8)
                    .expect("scenario production-capacity slot");

                let mut city = world.nation_mut::<Production>(nation);
                let delta = value.wrapping_sub(city.production_orders[slot]);
                city.production_accum[slot] = city.production_accum[slot].wrapping_add(delta);
                city.production_orders[slot] = value;
            }
            SetStockpile {
                nation,
                resource,
                value,
            } => {
                let stockpile = world.nation_mut::<Stockpile>(nation).into_inner();
                stockpile[resource] = value;
                stockpile.verify_stocks();
            }
            CreateArmy {
                province,
                kind,
                count,
            } => {
                world.trigger(ScenarioArmy {
                    province,
                    kind,
                    count,
                });
            }
            CreateCivilian { kind, tile } => {
                let owner = world.resource::<MapMgr>()[tile]
                    .owner_nation
                    .and_then(TileOwnerTag::nation)
                    .expect("scenario civilian tile has a nation owner");
                world.trigger(RecruitCivilian {
                    nation: owner,
                    kind,
                    site: RecruitSite::Scenario(tile),
                });
            }
            CreateShips {
                nation,
                kind,
                zone,
                count,
            } => {
                let ordered = &mut world
                    .nation_mut::<OutputCounts>(nation)
                    .into_inner()
                    .ship_order_count_by_type[kind];
                *ordered = ordered.wrapping_add(count as i16);
                for _ in 0..count {
                    launch_ship(
                        nation.nation(),
                        kind,
                        OceanZoneId::new(zone),
                        NavalAggression::Cautious,
                        &mut world.commands(),
                    );
                }
            }
            SetTransportCapacity { nation, value } => {
                world.nation_mut::<NationCapacities>(nation).transport = value;
            }
            SetDevelopment { tile, value } => {
                let state = &mut world.resource_mut::<MapMgr>()[tile];
                if state.edge_resources[0].is_some_and(|resource| {
                    matches!(
                        resource,
                        ResourceKind::Gold
                            | ResourceKind::Gems
                            | ResourceKind::Iron
                            | ResourceKind::Coal
                            | ResourceKind::Oil
                    )
                }) {
                    state.development.extractive = DevelopmentLevel::new(value);
                } else {
                    state.development.surface = DevelopmentLevel::new(value);
                }
                state.development.resource_visible_to_majors = MajorNationTable::from_fn(|_| true);
            }
            BuildDepot { tile } => {
                world.trigger(BuildTown::Scenario(tile, TownSite::Depot));
            }
            BuildPort { tile } => {
                world.trigger(BuildTown::Scenario(tile, TownSite::Port));
            }
            UnlockTechnology { nation, technology } => {
                world.trigger(ScenarioAdvance {
                    forced: nation,
                    technology,
                });
            }
            SetMarketPrice { commodity, value } => {
                world.resource_mut::<TradeMarket>().rows[commodity].price = i32::from(value);
            }
            SetMissionLevel {
                source,
                target,
                level,
            } => {
                let mut diplomacy = world.resource_mut::<DiplomacyState>();
                diplomacy.mission_levels[source][target] = level;
                diplomacy.mission_levels[target][source] = level;
            }
            SetTradePolicy {
                owner,
                target,
                score,
            } => {
                world.trigger(InitialTrade(owner, target, score));
            }
            SetTreaty {
                source,
                target,
                relationship,
            } => {
                world.trigger(InitialTreaty(source, target, relationship));
            }
            SetYear(year) => world.resource_mut::<TurnState>().economic_turn = i32::from(year) * 4,
            SetProvinceOwner { province, nation } => {
                world.trigger(ChangeProvinceOwner {
                    province,
                    new_owner: nation,
                });
            }
            SetZoneName { zone, ref name } => {
                world.resource_mut::<Ocean>().zones[usize::from(zone)]
                    .zone_mut()
                    .display_name
                    .clone_from(name);
            }
            SetCountryName { nation, ref name } => {
                world.nation_mut::<CountryName>(nation).0.clone_from(name)
            }
            SetStanding {
                source,
                target,
                value,
            } => {
                world.trigger(InitialStanding(source, target, value));
            }
            SetProvinceName { tile, ref name } => {
                if let Some(province) = world.resource::<MapMgr>()[tile].province {
                    let province = world.resource::<ProvinceEntities>()[province];
                    world
                        .entity_mut(province)
                        .insert(ProvinceName(name.clone()));
                }
            }
            SetCash { nation, value } => {
                world.nation_mut::<Treasury>(nation).0 = value;
            }
            SetFlag(index) => world.resource_mut::<TurnState>().selected_asset_set = index as i16,
            SetCapabilityTier { technology, value } => {
                world
                    .resource_mut::<TechnologyState>()
                    .scheduled_unlock_turn_by_technology[technology] =
                    value.wrapping_add(1).wrapping_mul(4) as i16;
            }
            SetNeedTarget {
                nation,
                resource,
                value,
            } => {
                // Only the excess over the supply before the rebuild goes to the alternate.
                let previous =
                    world.nation::<TransportNeeds>(nation).need_current_by_type[resource];
                if previous < value {
                    world.trigger(CountResourceYields(nation));
                }
                world.trigger(InitialTransport {
                    nation,
                    target: Some((resource, value, previous)),
                });
            }
            ClearNeedTargets { nation } => {
                world.trigger(CountResourceYields(nation));
                world.trigger(InitialTransport {
                    nation,
                    target: None,
                });
            }
            SetCouncilState { decade, state } => {
                world.resource_mut::<TurnState>().phase_state_by_decade[usize::from(decade)] =
                    state;
                if state == 2 {
                    world.resource_mut::<TurnState>().diplomacy_year_term_raw =
                        i16::from(decade) * 10 + 0x717;
                }
            }
        }
        world.flush();
    }
    world.trigger(ScriptComplete);
    world.flush();
}
