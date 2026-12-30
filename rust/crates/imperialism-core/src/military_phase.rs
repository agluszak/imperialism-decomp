//! Military maintenance and order-preparation (`TSimMgr::DoMilitary`).

use crate::military::{ActionClassScores, PROVINCE_UNIT_ORDER_WEIGHT, accumulate_unit_priority};
use crate::*;

const ATTACK_MISSION_READINESS_THRESHOLD: f32 = 1.0;

const HEATMAP_NEIGHBOR_DIFFUSION: f32 = 0.2;

impl GameState {
    /// Retail `TSimMgr::DoMilitary` sequence: rebuild the strategic heatmap,
    /// grow militia, then pay maintenance, select advisory missions, and issue
    /// orders in major-nation order. Army map-context records are released
    /// before navy preparation and execution. The caller owns any returned
    /// naval-battle continuation.
    pub fn do_military(&mut self) -> Option<NavyOrdersContinuation> {
        self.apply_military_orders();
        self.clean_up_army_stacks();
        self.prepare_to_carry_out_navy_orders();
        // Windows retail reads preference slot 1 before a player-involved encounter,
        // and its settings initialization forcibly clears that slot. The live turn
        // path therefore always resolves naval combat strategically. Keep the recovered
        // tactical branch is entered only by the interactive navy-order path.
        self.carry_out_navy_orders_without_tactical_battles()
    }

    /// Semantic effects of `TArmyMgr::CleanUpStacks`. Core's battle reports are
    /// the copied map-context records; dropping them also drops their owned side
    /// arrays. The C++ transient flag is derived here from whether records exist.
    fn clean_up_army_stacks(&mut self) {
        self.battle_reports.clear();
    }

    /// Heatmap, militia, pay, advisory selection, and mission `GiveOrders`.
    /// Does not execute navy `CarryOutOrders`.
    pub(crate) fn apply_military_orders(&mut self) {
        self.recompute_tile_strategic_score_heatmap();
        for nation in NationId::all() {
            if !self.nation_is_eligible_for_optional_phase(nation) {
                continue;
            }
            self.grow_militia(nation);
        }
        for nation in MajorNationId::all() {
            if !self.nation_is_eligible_for_optional_phase(nation.nation()) {
                continue;
            }
            self.pay_for_military(nation);
            if self.nations.major(nation).auto.is_none() {
                self.nations.majors[&nation].economy.army_movement_budget =
                    i32::from(self.nations.majors[&nation].economy.capacities.transport) / 5;
            } else {
                self.select_and_queue_advisory_map_missions_for(nation);
                self.give_auto_great_power_army_orders(nation.nation());
            }
        }
    }

    /// Retail `TAutoGreatPower::MoveArmy` / mission `GiveOrders`.
    #[cfg(feature = "oracle")]
    pub(crate) fn do_army_movement(&mut self, nation: MajorNationId) {
        self.give_auto_great_power_army_orders(nation.nation());
    }

    fn give_auto_great_power_army_orders(&mut self, nation: NationId) {
        let mission_ids: Vec<_> = self.missions.keys().copied().collect();
        for mission_id in mission_ids {
            let Some(mission) = self.missions.get(&mission_id) else {
                continue;
            };
            if mission.nation != nation {
                continue;
            }
            match &mission.data {
                MissionData::DefendProvince { province, army } => {
                    let province = *province;
                    let units: Vec<_> = army.units.iter().rev().copied().collect();
                    self.redeploy_units_not_stationed_in(&units, province);
                }
                MissionData::AttackProvince(attack) => {
                    let attack = attack.clone();
                    self.give_attack_province_orders(nation, &attack);
                }
                MissionData::Invade { .. } => {
                    self.give_navy_mission_orders(mission_id);
                    let attack = match &self.missions[&mission_id].data {
                        MissionData::Invade { attack, .. } => attack.clone(),
                        _ => continue,
                    };
                    let Some(major) = MajorNationId::from_nation(nation) else {
                        continue;
                    };
                    if self.map.provinces[attack.target_province].explored_by_majors()[major] {
                        self.give_attack_province_orders(nation, &attack);
                    }
                }
                MissionData::ControlSeaZone(_)
                | MissionData::Escort(_)
                | MissionData::ScatteredShips(_)
                | MissionData::BlockadePort { .. }
                | MissionData::Beachhead(_) => {
                    self.give_navy_mission_orders(mission_id);
                }
            }
        }
    }

    fn give_attack_province_orders(&mut self, nation: NationId, attack: &AttackMissionState) {
        let Some(present) = attack.present_province else {
            return;
        };

        let mut projected = ActionClassScores::default();
        for id in attack.army.units.iter().rev() {
            let Some(unit) = self.military_units.get(id) else {
                continue;
            };
            if unit.stationed_province() == Some(present) {
                accumulate_unit_priority(unit, &mut projected, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
            }
        }
        let required = attack.army.required_equipage_bits.map(f32::from_bits);
        let projected = projected.components();
        let mut weighted = 0.0;
        let mut total = 0.0;
        for index in 0..5 {
            weighted += (required[index] * projected[index]).sqrt();
            total += required[index];
        }
        if weighted / total > ATTACK_MISSION_READINESS_THRESHOLD
            && let Some(owner) = self.map.provinces[attack.target_province].owner()
        {
            if self.war_stamp_stale(nation, owner) {
                let units: Vec<_> = attack.army.units.iter().rev().copied().collect();
                self.redeploy_units_stationed_in(&units, present, attack.target_province);
            } else if !self.at_war(nation, owner)
                && let Some(major) = MajorNationId::from_nation(nation)
                && self.nations.majors[&major]
                    .economy
                    .diplomacy_policy_by_nation[owner]
                    != Some(DiplomacyPolicy::DeclareWar)
            {
                self.post_policy(major, owner, DiplomacyPolicy::DeclareWar);
            }
        }

        let units: Vec<_> = attack.army.units.iter().rev().copied().collect();
        self.redeploy_units_not_stationed_in(&units, present);
    }

    fn redeploy_units_not_stationed_in(&mut self, units: &[MilitaryUnitId], province: ProvinceId) {
        for id in units {
            let Some(unit) = self.military_units.get_mut(id) else {
                continue;
            };
            if unit.stationed_province() != Some(province) {
                unit.order.set(MilitaryOrderCode::Redeploy, Some(province));
            }
        }
    }

    fn redeploy_units_stationed_in(
        &mut self,
        units: &[MilitaryUnitId],
        present: ProvinceId,
        target: ProvinceId,
    ) {
        for id in units {
            let Some(unit) = self.military_units.get_mut(id) else {
                continue;
            };
            if unit.stationed_province() == Some(present) {
                unit.order.set(MilitaryOrderCode::Redeploy, Some(target));
            }
        }
    }

    /// Retail optional screens require a present nation. Only great-power
    /// protectorates are excluded; the same status on a minor is allowed.
    pub fn nation_is_eligible_for_optional_phase(&self, nation: NationId) -> bool {
        let Some(common) = self.nations.common(nation) else {
            return false;
        };
        if MajorNationId::from_nation(nation).is_none() {
            return true;
        }
        !matches!(common.status(), CountryStatus::ProtectorateOf(_))
    }

    pub(crate) fn recompute_tile_strategic_score_heatmap(&mut self) {
        let mut resource_weights = ResourceTable::<i32>::default();
        for resource in 0_i16..=16 {
            let commodity = TradeCommodity::from_retail(resource)
                .expect("manufactured heatmap weights use trade commodities");
            resource_weights[commodity.resource()] = self.market.rows[commodity].base_price;
        }
        for (resource, value) in ResourceKind::PRECIOUS_METALS {
            resource_weights[resource] = value;
        }
        let advanced_production_unlocked = self.technology.advanced_production_unlocked();

        let mut region_scores = ProvinceTable::from_fn(|_| 200);
        for province in ProvinceId::all() {
            for &tile in &self.map.provinces[province].linked_tiles {
                for resource in self.map[tile].edge_resources.iter().flatten() {
                    if *resource == ResourceKind::Oil && !advanced_production_unlocked {
                        continue;
                    }
                    region_scores[province] += i32::from(crate::city::resource_yield_at_offset(
                        *resource,
                        self.map[tile].development.packed_byte(),
                    )) * resource_weights[*resource];
                }
            }
        }

        for province in ProvinceId::all() {
            region_scores[province] +=
                (i32::from(self.map.provinces[province].development_stage().retail()) + 3) * 1000;
        }

        for nation in NationId::all() {
            let Some(home) = self.nations.home_tile(nation) else {
                continue;
            };
            let Some(capitol) = self.map[home].province else {
                continue;
            };
            region_scores[capitol] += if MajorNationId::from_nation(nation).is_some() {
                10_000
            } else {
                8_000
            };
        }

        for province in ProvinceId::all() {
            let mut city_score = region_scores[province];
            for &adjacent in self.map.provinces[province].adjacency().iter().rev() {
                city_score = (region_scores[adjacent] as f32 * HEATMAP_NEIGHBOR_DIFFUSION
                    + city_score as f32) as i32;
            }
            self.map.provinces[province].set_city_score(city_score);
        }

        let total: i32 = self
            .map
            .provinces
            .as_array()
            .iter()
            .map(ProvinceState::city_score)
            .sum();
        self.map.city_score_total = total / PROVINCE_COUNT as i32;
    }

    fn grow_militia(&mut self, nation: NationId) {
        if !is_recruit_quarter_tick_gate(self.turn.economic_turn) {
            return;
        }
        let threshold = if MajorNationId::from_nation(nation).is_some() {
            4
        } else {
            3
        };
        let owned = self
            .nations
            .common(nation)
            .expect("eligible militia nation is present")
            .owned_regions()
            .to_vec();
        for province in owned {
            let garrison = self
                .stationed_units(province)
                .filter(|unit| unit.unit_type.tactical_category() == ArmyUnitCategory::Garrison)
                .count();
            if garrison < threshold {
                self.add_militia(nation, province);
            }
        }
    }

    pub(crate) fn insert_land_unit(
        &mut self,
        nation: NationId,
        unit_type: MilitaryUnitKind,
        province: Option<ProvinceId>,
        order_code: MilitaryOrderCode,
    ) {
        let id = self.unit_ids.next_military();
        let mut unit = MilitaryUnitState::spawn(nation, unit_type, province, order_code);
        if unit_type.tactical_category() == ArmyUnitCategory::Generals {
            unit.name =
                crate::mapped_flavor_text::generate_ethnic_name(&mut self.rng.zone_status, nation);
        }
        self.military_units.insert(id, unit);
    }

    pub(crate) fn add_militia(&mut self, nation: NationId, province: ProvinceId) {
        let unit_type = self.militia_kind(nation);
        self.insert_land_unit(nation, unit_type, Some(province), MilitaryOrderCode::Sleep);
    }

    pub(crate) fn militia_kind(&self, nation: NationId) -> MilitaryUnitKind {
        let Some(major) = MajorNationId::from_nation(nation) else {
            return MilitaryUnitKind::Minutemen;
        };
        let abilities = &self.technology.military_unit_ability_active_by_nation[major];
        if abilities[MilitaryUnitKind::Conscripts] {
            MilitaryUnitKind::Conscripts
        } else if abilities[MilitaryUnitKind::Militia] {
            MilitaryUnitKind::Militia
        } else {
            MilitaryUnitKind::Minutemen
        }
    }
}

pub(crate) fn is_recruit_quarter_tick_gate(tick: i32) -> bool {
    let quarter_index = (tick + ((tick >> 31) & 3)) >> 2;
    if quarter_index & 1 == 0 {
        return false;
    }
    let sign = tick >> 31;
    let mut mod4 = tick;
    mod4 ^= sign;
    mod4 -= sign;
    mod4 &= 3;
    mod4 ^= sign;
    mod4 -= sign;
    mod4 == 2
}

pub(crate) fn strategic_combat_class(kind: MilitaryUnitKind) -> StrategicCombatClass {
    use StrategicCombatClass::*;

    const CLASS: MilitaryUnitTable<StrategicCombatClass> = MilitaryUnitTable::from_array([
        First, Second, First, First, Third, Second, Second, First, First, Second, First, First,
        Third, Second, Second, First, First, Second, First, First, Third, Third, Second, First,
        First, Second, Third, Second, Second, Second,
    ]);
    CLASS[kind]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;

    #[test]
    fn heatmap_on_an_empty_map_is_the_undeveloped_mean() {
        let mut state = game_state();
        state.recompute_tile_strategic_score_heatmap();
        for province in state.map.provinces.as_array() {
            assert_eq!(province.city_score(), 3200);
        }
        assert_eq!(state.map.city_score_total, 3200);
    }

    #[test]
    fn militia_quarter_gate_matches_retail_odd_quarter_mod_four() {
        assert!(!is_recruit_quarter_tick_gate(0));
        assert!(!is_recruit_quarter_tick_gate(2));
        assert!(is_recruit_quarter_tick_gate(6));
        assert!(!is_recruit_quarter_tick_gate(10));
        assert!(is_recruit_quarter_tick_gate(14));
    }

    #[test]
    fn grow_militia_on_the_quarter_gate_inserts_sleeping_minutemen() {
        let mut state = game_state();
        state.turn.economic_turn = 6;
        let nation = NationId::new(0);
        let province = ProvinceId::new(3);
        state
            .nations
            .append_owned_region_during_construction(nation, province);
        let _ = state.do_military();
        assert_eq!(state.military_units.len(), 1);
        let (_, unit) = state.military_units.first().expect("militia was created");
        assert_eq!(unit.nation, nation);
        assert_eq!(unit.unit_type, MilitaryUnitKind::Minutemen);
        assert_eq!(unit.stationed_province, Some(province));
        assert_eq!(unit.order.code, MilitaryOrderCode::Sleep);
        assert_eq!(unit.strength, 500);
        assert_eq!(
            state.nations.majors[&MajorNationId::new(0)]
                .economy
                .army_movement_budget,
            0
        );
    }

    #[test]
    fn auto_great_power_defend_orders_redeploy_units_off_the_held_province() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        let hold = ProvinceId::new(0);
        let away = ProvinceId::new(1);
        let id = state.unit_ids.next_military();
        state.military_units.insert(
            id,
            MilitaryUnitState::spawn(
                nation.nation(),
                MilitaryUnitKind::Minutemen,
                Some(away),
                MilitaryOrderCode::Idle,
            ),
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionState {
                nation: nation.nation(),
                data: MissionData::DefendProvince {
                    province: hold,
                    army: ArmyMissionState {
                        required_equipage_bits: [0; 5],
                        units: [id].into_iter().collect(),
                    },
                },
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );

        let _ = state.do_military();

        assert_eq!(
            state.military_units[&id].order.code,
            MilitaryOrderCode::Redeploy
        );
        assert_eq!(state.military_units[&id].order.target, Some(hold));
    }

    fn set_owned_province(state: &mut GameState, province: u16, owner: u8, adjacent: &[u16]) {
        crate::test_support::seed_province(state, province, owner, adjacent);
        state.nations.append_owned_region_during_construction(
            NationId::new(owner),
            ProvinceId::new(province),
        );
    }

    fn add_armor(state: &mut GameState, nation: NationId, province: ProvinceId) {
        let id = state.unit_ids.next_military();
        state.military_units.insert(
            id,
            MilitaryUnitState::new(
                nation,
                MilitaryUnitKind::Armor,
                Some(province),
                MilitaryOrder::at(MilitaryOrderCode::Idle, Some(province)),
                nation,
                0,
                true,
                String::new(),
                500,
                MilitaryEra::First,
                0,
                0,
            ),
        );
    }

    #[test]
    fn auto_great_power_queues_a_direct_attack_on_a_flagged_neighbor() {
        let mut state = game_state();
        let attacker = MajorNationId::new(0);
        let defender = MajorNationId::new(1);
        state.nations.majors[&attacker].auto = Some(AutoGreatPowerState::default());
        set_owned_province(&mut state, 0, 0, &[1]);
        set_owned_province(&mut state, 1, 1, &[0]);
        state.nations.majors[&attacker]
            .economy
            .candidate_nation_flags[defender.nation()] = 1;
        for _ in 0..20 {
            add_armor(&mut state, attacker.nation(), ProvinceId::new(0));
        }

        let _ = state.do_military();

        assert_eq!(state.missions.len(), 1);
        let (_, mission) = state.missions.first().expect("attack mission was queued");
        assert_eq!(mission.nation, attacker.nation());
        assert_eq!(mission.marker, 1);
        assert_eq!(mission.path_nation, Some(defender.nation()));
        assert_eq!(mission.state, 2);
        match &mission.data {
            MissionData::AttackProvince(attack) => {
                assert_eq!(attack.target_province, ProvinceId::new(1));
                assert_eq!(attack.present_province, None);
                assert_eq!(attack.amassing_province, None);
            }
            other => panic!("expected a direct attack mission, got {other:?}"),
        }
        assert_eq!(
            state.nations.majors[&attacker]
                .auto
                .as_ref()
                .unwrap()
                .province_targets[ProvinceId::new(1)],
            AiTargetState::MissionQueued
        );
    }

    fn overseas_candidate(owner: u8, adjacency: &[u16]) -> GameState {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let target = ProvinceId::new(0);
        set_owned_province(&mut state, 0, owner, adjacency);
        state.map.provinces[target].set_city_score(100);
        state.map.city_score_total = 100;
        state.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                secondary_neighbors: vec![target],
                ..Default::default()
            });
            2
        ];
        let major = state.nations.major_mut(nation);
        major.auto = Some(AutoGreatPowerState {
            zone_targets: vec![AiTargetState::Unmarked; 2],
            ..Default::default()
        });
        major.economy.candidate_nation_flags[NationId::new(owner)] = 1;
        state.diplomacy.standings[nation.nation()][NationId::new(owner)] = 1;
        state
    }

    #[test]
    fn overseas_advice_uses_the_newest_zone_and_marks_only_the_province() {
        let mut state = overseas_candidate(1, &[]);
        let nation = MajorNationId::new(0);
        let owner = NationId::new(1);
        let target = ProvinceId::new(0);
        state.diplomacy.standings[nation.nation()][owner] = 100;
        state.select_and_queue_advisory_map_missions_for(nation);
        assert!(state.missions.is_empty());
        assert_eq!(
            state
                .nations
                .major(nation)
                .auto
                .as_ref()
                .unwrap()
                .province_targets[target],
            AiTargetState::Candidate
        );

        state.diplomacy.standings[nation.nation()][owner] = 1;
        state.select_and_queue_advisory_map_missions_for(nation);
        let mission = state.missions.first().unwrap().1;
        let MissionData::Invade {
            attack,
            beachhead: Some(navy),
        } = &mission.data
        else {
            panic!("expected an invasion")
        };
        assert_eq!(mission.marker, 3);
        assert_eq!(mission.path_nation, Some(owner));
        assert_eq!(attack.target_province, target);
        assert_eq!(navy.target_zone, Some(OceanZoneId::new(1)));
        let auto = state.nations.major(nation).auto.as_ref().unwrap();
        assert_eq!(auto.province_targets[target], AiTargetState::MissionQueued);
        assert_eq!(auto.zone_targets, [AiTargetState::Unmarked; 2]);
    }

    #[test]
    fn second_degree_link_keeps_a_candidate_but_blocks_an_overseas_attack() {
        let mut state = overseas_candidate(0, &[1]);
        let nation = MajorNationId::new(0);
        set_owned_province(&mut state, 1, 1, &[0]);
        state.select_and_queue_advisory_map_missions_for(nation);
        assert!(state.missions.is_empty());
        let target = ProvinceId::new(0);
        assert_eq!(
            state
                .nations
                .major(nation)
                .auto
                .as_ref()
                .unwrap()
                .province_targets[target],
            AiTargetState::Candidate
        );
        state.ocean.zones.clear();
        state.queue_province_defense(nation, target);
        assert!(
            matches!(state.missions.first().unwrap().1.data, MissionData::DefendProvince { province, .. } if province == target)
        );
    }

    #[test]
    fn human_great_power_does_not_queue_advisory_missions() {
        let mut state = game_state();
        let attacker = MajorNationId::new(0);
        let defender = MajorNationId::new(1);
        state.nations.majors[&attacker].auto = None;
        set_owned_province(&mut state, 0, 0, &[1]);
        set_owned_province(&mut state, 1, 1, &[0]);
        state.nations.majors[&attacker]
            .economy
            .candidate_nation_flags[defender.nation()] = 1;
        for _ in 0..20 {
            add_armor(&mut state, attacker.nation(), ProvinceId::new(0));
        }

        let _ = state.do_military();

        assert!(state.missions.is_empty());
    }
}
