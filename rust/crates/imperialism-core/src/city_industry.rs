use crate::navy_orders::NAVY_DESCRIPTORS;
use crate::{OutputCounts, RngState, ShipType, ShipTypeTable};

impl ShipType {
    /// TShip::GetTypeCargoHold, shared by production reports and merchant allocation.
    pub fn cargo_hold(self) -> i16 {
        NAVY_DESCRIPTORS[self].resource_weight as i16
    }

    pub(crate) fn firepower(self) -> i16 {
        NAVY_DESCRIPTORS[self].resolve_weight as i16
    }
}

impl OutputCounts {
    pub(crate) fn merchant_capacity(&self) -> i16 {
        self.ship_order_count_by_type
            .iter()
            .map(|(ship_type, &count)| ship_type.cargo_hold() * count)
            .sum()
    }

    pub fn average_descriptor_weight_times_ten(&self) -> i32 {
        self.weighted_average_times_ten(false)
    }

    pub fn average_allocation_weight_times_ten(&self) -> i32 {
        self.weighted_average_times_ten(true)
    }

    pub fn allocate_random_resource_counts(
        &mut self,
        max_weight: i16,
        output_counts: &mut ShipTypeTable<i16>,
        rng: &mut RngState,
    ) -> i32 {
        let mut allocated_weight = 0_i32;
        let mut remaining: i32 = self
            .ship_order_count_by_type
            .iter()
            .filter(|(ship_type, _)| ship_type.firepower() == 0)
            .map(|(_, &count)| i32::from(count))
            .sum();
        let max_weight = i32::from(max_weight);

        while remaining > 0 && allocated_weight < max_weight {
            let mut roll = rng.next_crt_rand() % remaining + 1;
            let selected = self
                .ship_order_count_by_type
                .iter()
                .find_map(|(ship_type, &count)| {
                    if ship_type.firepower() != 0 {
                        return None;
                    }
                    roll -= i32::from(count);
                    (roll < 1).then_some(ship_type)
                })
                .expect("positive unblocked ship order count selects a ship type");
            let weight = i32::from(selected.cargo_hold());
            if max_weight < weight && weight - 1 < rng.next_crt_rand() % max_weight {
                break;
            }

            output_counts[selected] += 1;
            self.ship_order_count_by_type[selected] -= 1;
            allocated_weight += weight;
            remaining -= 1;
        }

        if allocated_weight >= max_weight {
            max_weight
        } else {
            allocated_weight
        }
    }

    fn weighted_average_times_ten(&self, allocation_column: bool) -> i32 {
        let mut weighted_sum = 0_i32;
        let mut total_count = 0_i32;
        for (ship_type, &count) in &self.ship_order_count_by_type {
            let weight = if allocation_column {
                i32::from(ship_type.cargo_hold())
            } else {
                NAVY_DESCRIPTORS[ship_type].descriptor_weight
            };
            weighted_sum += weight * i32::from(count);
            total_count += i32::from(count);
        }

        if total_count == 0 {
            return i32::from(allocation_column);
        }
        let scaled = weighted_sum * 10;
        if allocation_column {
            (scaled + total_count / 2) / total_count
        } else {
            scaled / total_count
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::city;
    use crate::{RetailCrtRng, RetailLcg};

    #[test]
    fn computes_both_retail_weighted_average_variants() {
        let mut state = city();
        assert_eq!(state.output_counts.average_descriptor_weight_times_ten(), 0);
        assert_eq!(state.output_counts.average_allocation_weight_times_ten(), 1);

        state.output_counts.ship_order_count_by_type[ShipType::Trader] = 1;
        state.output_counts.ship_order_count_by_type[ShipType::Indiaman] = 2;
        assert_eq!(
            state.output_counts.average_descriptor_weight_times_ten(),
            10
        );
        assert_eq!(
            state.output_counts.average_allocation_weight_times_ten(),
            33
        );
    }

    #[test]
    fn allocation_skips_blocked_rows_and_consumes_the_exact_crt_stream() {
        let mut state = city();
        state.output_counts.ship_order_count_by_type[ShipType::Trader] = 3;
        state.output_counts.ship_order_count_by_type[ShipType::Frigate] = 100;
        let mut output = ShipTypeTable::default();
        let mut rng = RngState {
            crt_rand: RetailCrtRng::from_state(1),
            map_generation: RetailLcg::from_state(2),
            zone_status: RetailLcg::from_state(3),
        };

        assert_eq!(
            state
                .output_counts
                .allocate_random_resource_counts(5, &mut output, &mut rng),
            5
        );
        assert_eq!(output[ShipType::Trader], 3);
        assert_eq!(output[ShipType::Frigate], 0);
        assert_eq!(
            state.output_counts.ship_order_count_by_type[ShipType::Trader],
            0
        );
        assert_eq!(
            state.output_counts.ship_order_count_by_type[ShipType::Frigate],
            100
        );
        assert_eq!(rng.crt_rand, RetailCrtRng::from_state(415_139_642));
        assert_eq!(rng.map_generation, RetailLcg::from_state(2));
        assert_eq!(rng.zone_status, RetailLcg::from_state(3));
    }

    #[test]
    fn zero_budget_leaves_counts_and_rng_untouched() {
        let mut state = city();
        state.output_counts.ship_order_count_by_type[ShipType::Trader] = 1;
        let mut output = ShipTypeTable::default();
        let mut rng = RngState {
            crt_rand: RetailCrtRng::from_state(1),
            map_generation: RetailLcg::from_state(2),
            zone_status: RetailLcg::from_state(3),
        };
        assert_eq!(
            state
                .output_counts
                .allocate_random_resource_counts(0, &mut output, &mut rng),
            0
        );
        assert_eq!(
            state.output_counts.ship_order_count_by_type[ShipType::Trader],
            1
        );
        assert_eq!(rng.crt_rand, RetailCrtRng::from_state(1));
    }
}
