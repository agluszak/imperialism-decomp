use crate::civilian_phase::rebuild_nation_resource_yields;
use crate::civilian_work::{queue_depot_construction, queue_port_construction};
use crate::diplomacy_phase::relationships::{set_nation_pair_relationship, set_relationship};
use crate::military::insert_named_ship;
use crate::military_phase::insert_land_unit;
use crate::recruitment::{UnnamedUnits, insert_idle_civilian, name_land_units};
use crate::technology::apply_scenario_technology;
use crate::territory::change_province_owner;
use crate::trade::set_diplomacy_grant;
use crate::*;
use bevy_ecs::prelude::{Query, Res, ResMut, World};

/// One semantic operation from a retail `Scenario/sN.scn` startup script.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScenarioInstruction {
    SetLabor {
        nation: MajorNationId,
        unskilled: i16,
        skilled: i16,
        professionals: i16,
    },
    SetProductionCapacity {
        nation: MajorNationId,
        slot: u16,
        value: i16,
    },
    SetStockpile {
        nation: MajorNationId,
        resource: ResourceKind,
        value: i16,
    },
    CreateArmy {
        province: ProvinceId,
        kind: MilitaryUnitKind,
        count: u32,
    },
    CreateCivilian {
        kind: CivilianUnitKind,
        tile: TileId,
    },
    CreateShips {
        nation: MajorNationId,
        kind: ShipType,
        zone: u16,
        count: u32,
    },
    SetTransportCapacity {
        nation: MajorNationId,
        value: i16,
    },
    SetDevelopment {
        tile: TileId,
        value: u8,
    },
    BuildDepot {
        tile: TileId,
    },
    BuildPort {
        tile: TileId,
    },
    UnlockTechnology {
        nation: MajorNationId,
        technology: Technology,
    },
    SetMarketPrice {
        commodity: TradeCommodity,
        value: i16,
    },
    SetMissionLevel {
        source: NationId,
        target: NationId,
        level: DiplomaticMissionLevel,
    },
    SetTradePolicy {
        owner: MajorNationId,
        target: NationId,
        score: TradePolicyScore,
    },
    SetTreaty {
        source: NationId,
        target: NationId,
        relationship: DiplomaticRelationship,
    },
    SetYear(i16),
    SetProvinceOwner {
        province: ProvinceId,
        nation: NationId,
    },
    SetZoneName {
        zone: u16,
        name: String,
    },
    SetCountryName {
        nation: NationId,
        name: String,
    },
    SetStanding {
        source: NationId,
        target: NationId,
        value: i16,
    },
    SetProvinceName {
        tile: TileId,
        name: String,
    },
    SetCash {
        nation: MajorNationId,
        value: i32,
    },
    SetFlag(u16),
    SetCapabilityTier {
        technology: Technology,
        value: i32,
    },
    SetNeedTarget {
        nation: MajorNationId,
        resource: ResourceKind,
        value: i16,
    },
    ClearNeedTargets {
        nation: MajorNationId,
    },
    SetCouncilState {
        decade: u8,
        state: u8,
    },
}

/// Applies the retail startup script before normal scenario turn flow begins.
pub fn apply_scenario_script(instructions: &[ScenarioInstruction], world: &mut World) {
    for instruction in instructions {
        apply_scenario_instruction(instruction, world);
    }
    world.access(
        |mut rng: ResMut<RngState>, mut nations: ResMut<Nations>, mut units: UnnamedUnits| {
            for nation in MajorNationId::all() {
                name_land_units(nation.nation(), &mut rng, &mut nations, &mut units);
                nations.major_mut(nation).economy.scenario_initialized = true;
            }
        },
    )
}

fn apply_scenario_instruction(instruction: &ScenarioInstruction, world: &mut World) {
    match instruction {
        ScenarioInstruction::SetLabor {
            nation,
            unskilled,
            skilled,
            professionals,
        } => {
            world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 development: Query<&Development>,
                 diplomacy: Res<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 patrols: SeaPatrols| {
                    nations.city_mut(*nation).population.set_population(
                        *unskilled,
                        *skilled,
                        *professionals,
                    );
                    rebuild_nation_resource_yields(
                        *nation,
                        &turn,
                        &map,
                        &provinces,
                        &development,
                        &diplomacy,
                        &mut nations,
                        &patrols,
                    );
                },
            );
        }
        ScenarioInstruction::SetProductionCapacity {
            nation,
            slot,
            value,
        } => {
            let slot = CityFacilitySlot::from_index(*slot as u8)
                .expect("scenario production-capacity slot");
            let mut nations = world.resource_mut::<Nations>();
            let city = nations.city_mut(*nation);
            let delta = value.wrapping_sub(city.production_orders[slot]);
            city.production_accum[slot] = city.production_accum[slot].wrapping_add(delta);
            city.production_orders[slot] = *value;
        }
        ScenarioInstruction::SetStockpile {
            nation,
            resource,
            value,
        } => {
            let mut nations = world.resource_mut::<Nations>();
            let stockpile = &mut nations.city_mut(*nation).stockpile;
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
            let mut nations = world.resource_mut::<Nations>();
            let city = nations.city_mut(*nation);
            city.ship_order_count_by_type[*kind] =
                city.ship_order_count_by_type[*kind].wrapping_add(*count as i16);
            for _ in 0..*count {
                insert_named_ship(
                    ShipRecord {
                        ship_type: *kind,
                        location: OceanZoneId::new(*zone),
                        aggression: NavalAggression::Cautious,
                        nation: nation.nation(),
                        name: String::new(),
                        strength: crate::city::ship_stock_cap(*kind),
                        experience: 0,
                        selection: ShipSelection::Available,
                    },
                    world,
                );
            }
        }
        ScenarioInstruction::SetTransportCapacity { nation, value } => {
            world
                .resource_mut::<Nations>()
                .major_mut(*nation)
                .economy
                .capacities
                .transport = *value;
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
            queue_depot_construction(*tile, nation, world);
            world.access(|mut nations: ResMut<Nations>| {
                if !nations.major(nation).economy.diplomacy_eligible {
                    nations.major_mut(nation).common.treasury += 2_000;
                }
            })
        }
        ScenarioInstruction::BuildPort { tile } => {
            let nation = scenario_tile_major(world.resource::<MapMgr>(), *tile);
            queue_port_construction(*tile, nation, world);
            world.access(|mut nations: ResMut<Nations>| {
                if !nations.major(nation).economy.diplomacy_eligible {
                    nations.major_mut(nation).common.treasury += 3_000;
                }
            })
        }
        ScenarioInstruction::UnlockTechnology { nation, technology } => {
            apply_scenario_technology(*technology, *nation, world);
        }
        ScenarioInstruction::SetMarketPrice { commodity, value } => {
            world.resource_mut::<TradeMarketState>().rows[*commodity].price = i32::from(*value);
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
                world
                    .resource_mut::<Nations>()
                    .major_mut(*owner)
                    .common
                    .trade_policy_by_nation[*target] = *score;
            }
            world.access(|mut nations: ResMut<Nations>| {
                if score.get() == 300 {
                    let _ = set_diplomacy_grant(*owner, *target, None, &mut nations);
                }
            })
        }
        ScenarioInstruction::SetTreaty {
            source,
            target,
            relationship,
        } => {
            world.access(
                |turn: Res<TurnState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut pending: ResMut<PendingWorkState>| {
                    set_nation_pair_relationship(
                        *source,
                        *target,
                        *relationship,
                        false,
                        &turn,
                        &mut diplomacy,
                        &mut nations,
                        &mut pending,
                    )
                },
            );
            if *relationship == DiplomaticRelationship::JoinedEmpire {
                world
                    .resource_mut::<Nations>()
                    .set_country_status(*target, CountryStatus::ColonyOf(*source));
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
        ScenarioInstruction::SetCountryName { nation, name } => world
            .resource_mut::<Nations>()
            .common_mut(*nation)
            .expect("scenario country exists")
            .display_name
            .clone_from(name),
        ScenarioInstruction::SetStanding {
            source,
            target,
            value,
        } => world.access(
            |mut diplomacy: ResMut<DiplomacyState>, nations: Res<Nations>| {
                set_relationship(*source, *target, *value, &mut diplomacy, &nations)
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
            world
                .resource_mut::<Nations>()
                .major_mut(*nation)
                .common
                .treasury = *value;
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
        } => world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             development: Query<&Development>,
             diplomacy: Res<DiplomacyState>,
             mut nations: ResMut<Nations>,
             patrols: SeaPatrols| {
                apply_scenario_need_target(
                    *nation,
                    *resource,
                    *value,
                    &turn,
                    &map,
                    &provinces,
                    &development,
                    &diplomacy,
                    &mut nations,
                    &patrols,
                )
            },
        ),
        ScenarioInstruction::ClearNeedTargets { nation } => {
            world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 development: Query<&Development>,
                 diplomacy: Res<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 patrols: SeaPatrols| {
                    rebuild_nation_resource_yields(
                        *nation,
                        &turn,
                        &map,
                        &provinces,
                        &development,
                        &diplomacy,
                        &mut nations,
                        &patrols,
                    )
                },
            );
            for resource in crate::all_resources() {
                world
                    .resource_mut::<Nations>()
                    .major_mut(*nation)
                    .economy
                    .update_need_target(resource, 0);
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

fn apply_scenario_need_target(
    nation: MajorNationId,
    resource: ResourceKind,
    mut value: i16,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
    patrols: &SeaPatrols,
) {
    let current = nations.major(nation).economy.need_current_by_type[resource];
    if current < value {
        rebuild_nation_resource_yields(
            nation,
            turn,
            map,
            provinces,
            development,
            diplomacy,
            nations,
            patrols,
        );
    }
    if matches!(resource, ResourceKind::Cotton | ResourceKind::Livestock) {
        let mapped = if resource == ResourceKind::Cotton {
            ResourceKind::Wool
        } else {
            ResourceKind::Fish
        };
        if current < value {
            nations
                .major_mut(nation)
                .economy
                .update_need_target(mapped, value - current);
            value = current;
        }
    }
    nations
        .major_mut(nation)
        .economy
        .update_need_target(resource, value);
}

fn scenario_tile_major(map: &MapMgr, tile: TileId) -> MajorNationId {
    map[tile]
        .owner_nation
        .and_then(TileOwnerTag::nation)
        .and_then(MajorNationId::from_nation)
        .expect("scenario construction tile belongs to a major nation")
}
