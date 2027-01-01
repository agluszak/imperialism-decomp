use crate::civilian_phase::CountResourceYields;
use crate::civilian_work::{TownSite, build_town};
use crate::diplomacy_phase::relationships::{set_nation_pair_relationship, set_relationship};
use crate::military::launch_ship;
use crate::military_phase::insert_land_unit;
use crate::recruitment::{NameLandUnits, insert_idle_civilian};
use crate::technology::ScenarioAdvance;
use crate::territory::change_province_owner;
use crate::trade::set_diplomacy_grant;
use crate::*;
use bevy_ecs::prelude::{Commands, Query, Res, ResMut, World};
use imperialism_model::*;

/// Applies the retail startup script before normal scenario turn flow begins.
pub fn apply_scenario_script(instructions: &[ScenarioInstruction], world: &mut World) {
    for instruction in instructions {
        apply_scenario_instruction(instruction, world);
    }
    world.run_system_cached(start_campaign).unwrap();
}

fn start_campaign(
    nations: Res<NationEntities>,
    mut progress: Query<&mut CampaignProgress>,
    mut commands: Commands,
) {
    for nation in nations.majors() {
        commands.trigger(NameLandUnits(nation.nation()));
        nations.write(nation, &mut progress).scenario_initialized = true;
    }
}

fn apply_scenario_instruction(instruction: &ScenarioInstruction, world: &mut World) {
    match instruction {
        ScenarioInstruction::SetLabor {
            nation,
            unskilled,
            skilled,
            professionals,
        } => {
            world.nation_mut::<Workforce>(*nation).set_population(
                *unskilled,
                *skilled,
                *professionals,
            );
            world.trigger(CountResourceYields(*nation));
        }
        ScenarioInstruction::SetProductionCapacity {
            nation,
            slot,
            value,
        } => {
            let slot = CityFacilitySlot::from_index(*slot as u8)
                .expect("scenario production-capacity slot");

            let delta =
                value.wrapping_sub(world.nation::<Production>(*nation).production_orders[slot]);
            world.nation_mut::<Production>(*nation).production_accum[slot] =
                world.nation_mut::<Production>(*nation).production_accum[slot].wrapping_add(delta);
            world.nation_mut::<Production>(*nation).production_orders[slot] = *value;
        }
        ScenarioInstruction::SetStockpile {
            nation,
            resource,
            value,
        } => {
            let stockpile = world.nation_mut::<Stockpile>(*nation).into_inner();
            stockpile[*resource] = *value;
            stockpile.verify_stocks();
        }
        ScenarioInstruction::CreateArmy {
            province,
            kind,
            count,
        } => {
            let owner = world
                .get::<ProvinceOwner>(world.resource::<ProvinceEntities>()[*province])
                .and_then(|owner| owner.0)
                .expect("scenario army province has an owner");
            for _ in 0..*count {
                insert_land_unit(
                    owner,
                    *kind,
                    Some(*province),
                    MilitaryOrderCode::Sleep,
                    world,
                );
            }
        }
        ScenarioInstruction::CreateCivilian { kind, tile } => {
            let owner = world.resource::<MapMgr>()[*tile]
                .owner_nation
                .and_then(TileOwnerTag::nation)
                .expect("scenario civilian tile has a nation owner");
            insert_idle_civilian(owner, *kind, CivilianLocation::OnMap(*tile), world);
        }
        ScenarioInstruction::CreateShips {
            nation,
            kind,
            zone,
            count,
        } => {
            world
                .nation_mut::<OutputCounts>(*nation)
                .ship_order_count_by_type[*kind] = world
                .nation_mut::<OutputCounts>(*nation)
                .ship_order_count_by_type[*kind]
                .wrapping_add(*count as i16);
            for _ in 0..*count {
                launch_ship(
                    nation.nation(),
                    *kind,
                    OceanZoneId::new(*zone),
                    NavalAggression::Cautious,
                    &mut world.commands(),
                );
            }
            world.flush();
        }
        ScenarioInstruction::SetTransportCapacity { nation, value } => {
            world.nation_mut::<NationCapacities>(*nation).transport = *value;
        }
        ScenarioInstruction::SetDevelopment { tile, value } => {
            let state = &mut world.resource_mut::<MapMgr>()[*tile];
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
                state.development.extractive = DevelopmentLevel::new(*value);
            } else {
                state.development.surface = DevelopmentLevel::new(*value);
            }
            state.development.resource_visible_to_majors = MajorNationTable::from_fn(|_| true);
        }
        ScenarioInstruction::BuildDepot { tile } => {
            let nation = scenario_tile_major(world.resource::<MapMgr>(), *tile);
            build_town(*tile, nation, TownSite::Depot, world);
        }
        ScenarioInstruction::BuildPort { tile } => {
            let nation = scenario_tile_major(world.resource::<MapMgr>(), *tile);
            build_town(*tile, nation, TownSite::Port, world);
        }
        ScenarioInstruction::UnlockTechnology { nation, technology } => {
            world.trigger(ScenarioAdvance {
                forced: *nation,
                technology: *technology,
            });
            // The very next instruction may create a ship or alter the stores.
            world.flush();
        }
        ScenarioInstruction::SetMarketPrice { commodity, value } => {
            world.resource_mut::<TradeMarket>().rows[*commodity].price = i32::from(*value);
        }
        ScenarioInstruction::SetMissionLevel {
            source,
            target,
            level,
        } => {
            world.access(|mut diplomacy: ResMut<DiplomacyState>| {
                diplomacy.mission_levels[*source][*target] = *level;
                diplomacy.mission_levels[*target][*source] = *level;
            });
        }
        ScenarioInstruction::SetTradePolicy {
            owner,
            target,
            score,
        } => {
            if owner.nation() != *target {
                world.nation_mut::<TradePolicies>(*owner).0[*target] = *score;
            }
            world.access(
                |nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut foreign_policies: Query<&mut ForeignPolicies>,
                 credits: Query<&Credit>| {
                    if score.get() == 300 {
                        let _ = set_diplomacy_grant(
                            *owner,
                            *target,
                            None,
                            &nations,
                            &mut treasuries,
                            &mut foreign_policies,
                            &credits,
                        );
                    }
                },
            )
        }
        ScenarioInstruction::SetTreaty {
            source,
            target,
            relationship,
        } => {
            world.access(
                |turn: Res<TurnState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 mut rivals: Query<&mut Rivals>,
                 consortiums: Query<&Consortium>,
                 mut pending: ResMut<PendingWorkState>| {
                    set_nation_pair_relationship(
                        *source,
                        *target,
                        *relationship,
                        false,
                        &turn,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &mut rivals,
                        &consortiums,
                        &mut pending,
                    )
                },
            );
            if *relationship == DiplomaticRelationship::JoinedEmpire {
                *world.nation_mut::<CountryStatus>(*target) = CountryStatus::ColonyOf(*source);
            }
        }
        ScenarioInstruction::SetYear(year) => {
            world.resource_mut::<TurnState>().economic_turn = i32::from(*year) * 4
        }
        ScenarioInstruction::SetProvinceOwner { province, nation } => {
            change_province_owner(*province, *nation, world);
        }
        ScenarioInstruction::SetZoneName { zone, name } => {
            let mut ocean = world.resource_mut::<Ocean>();
            let context = ocean
                .zones
                .get_mut(usize::from(*zone))
                .expect("scenario zone exists");
            match context {
                ZoneKind::Zone(zone) => zone.display_name.clone_from(name),
                ZoneKind::PortZone(port) => port.zone.display_name.clone_from(name),
            }
        }
        ScenarioInstruction::SetCountryName { nation, name } => {
            world.nation_mut::<CountryName>(*nation).0.clone_from(name)
        }
        ScenarioInstruction::SetStanding {
            source,
            target,
            value,
        } => world.access(
            |mut diplomacy: ResMut<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                set_relationship(
                    *source,
                    *target,
                    *value,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                )
            },
        ),
        ScenarioInstruction::SetProvinceName { tile, name } => {
            if let Some(province) = world.resource::<MapMgr>()[*tile].province {
                let province = world.resource::<ProvinceEntities>()[province];
                world
                    .entity_mut(province)
                    .insert(ProvinceName(name.clone()));
            }
        }
        ScenarioInstruction::SetCash { nation, value } => {
            world.nation_mut::<Treasury>(*nation).0 = *value;
        }
        ScenarioInstruction::SetFlag(index) => {
            world.resource_mut::<TurnState>().selected_asset_set = *index as i16
        }
        ScenarioInstruction::SetCapabilityTier { technology, value } => {
            world
                .resource_mut::<TechnologyState>()
                .scheduled_unlock_turn_by_technology[*technology] =
                value.wrapping_add(1).wrapping_mul(4) as i16;
        }
        ScenarioInstruction::SetNeedTarget {
            nation,
            resource,
            value,
        } => {
            // The alternate resource gets only the excess over the pre-rebuild supply.
            let current = world.nation::<TransportNeeds>(*nation).need_current_by_type[*resource];
            if current < *value {
                world.trigger(CountResourceYields(*nation));
            }
            let entity = world.resource::<NationEntities>().nation(*nation).unwrap();
            let mut city = world.entity_mut(entity);
            let (mut needs, mut capacities) = city
                .get_components_mut::<(&mut TransportNeeds, &mut NationCapacities)>()
                .unwrap();
            let alternate = match resource {
                ResourceKind::Cotton => Some(ResourceKind::Wool),
                ResourceKind::Livestock => Some(ResourceKind::Fish),
                _ => None,
            };
            let mut target = *value;
            if let Some(alternate) = alternate
                && current < target
            {
                needs.update_need_target(alternate, target - current, &mut capacities);
                target = current;
            }
            needs.update_need_target(*resource, target, &mut capacities);
        }
        ScenarioInstruction::ClearNeedTargets { nation } => {
            world.trigger(CountResourceYields(*nation));
            let entity = world.resource::<NationEntities>().nation(*nation).unwrap();
            let mut city = world.entity_mut(entity);
            let (mut needs, mut capacities) = city
                .get_components_mut::<(&mut TransportNeeds, &mut NationCapacities)>()
                .unwrap();
            for resource in all_resources() {
                needs.update_need_target(resource, 0, &mut capacities);
            }
        }
        ScenarioInstruction::SetCouncilState { decade, state } => {
            world.resource_mut::<TurnState>().phase_state_by_decade[usize::from(*decade)] = *state;
            if *state == 2 {
                world.resource_mut::<TurnState>().diplomacy_year_term_raw =
                    i16::from(*decade) * 10 + 0x717;
            }
        }
    }
}

fn scenario_tile_major(map: &MapMgr, tile: TileId) -> MajorNationId {
    map[tile]
        .owner_nation
        .and_then(TileOwnerTag::nation)
        .and_then(MajorNationId::from_nation)
        .expect("scenario construction tile belongs to a major nation")
}
