use crate::*;
use bevy_ecs::prelude::Component;
use enum_map::EnumMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const STRIKE_RESOURCES: [ResourceKind; 3] = [
    ResourceKind::Hardware,
    ResourceKind::Clothing,
    ResourceKind::Furniture,
];

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LaborPool {
    pub low: i16,
    pub medium: i16,
    pub high: i16,
}

impl LaborPool {
    pub const fn new(low: i16, medium: i16, high: i16) -> Self {
        Self { low, medium, high }
    }

    pub(crate) const fn strength(self) -> i16 {
        self.high
            .wrapping_mul(2)
            .wrapping_add(self.medium)
            .wrapping_mul(2)
            .wrapping_add(self.low)
    }

    /// Mirrors `TLaborPool::TransferToLowSkillFirst`.
    pub fn transfer_low_skill_first(&mut self, destination: &mut Self, amount: i16) -> bool {
        let mut remaining = amount;
        transfer_band(&mut self.low, &mut destination.low, &mut remaining);
        transfer_band(&mut self.medium, &mut destination.medium, &mut remaining);
        transfer_band(&mut self.high, &mut destination.high, &mut remaining);
        remaining == 0
    }

    /// Mirrors `TLaborPool::TransferToHighSkillFirst`.
    pub fn transfer_high_skill_first(&mut self, destination: &mut Self, amount: i16) -> bool {
        let mut remaining = amount;
        transfer_band(&mut self.high, &mut destination.high, &mut remaining);
        transfer_band(&mut self.medium, &mut destination.medium, &mut remaining);
        transfer_band(&mut self.low, &mut destination.low, &mut remaining);
        remaining == 0
    }

    const fn band(self, band: SkillBand) -> i16 {
        match band {
            SkillBand::Low => self.low,
            SkillBand::Medium => self.medium,
            SkillBand::High => self.high,
        }
    }

    fn band_mut(&mut self, band: SkillBand) -> &mut i16 {
        match band {
            SkillBand::Low => &mut self.low,
            SkillBand::Medium => &mut self.medium,
            SkillBand::High => &mut self.high,
        }
    }
}

impl From<[i16; 3]> for LaborPool {
    fn from([low, medium, high]: [i16; 3]) -> Self {
        Self::new(low, medium, high)
    }
}

impl From<LaborPool> for [i16; 3] {
    fn from(value: LaborPool) -> Self {
        [value.low, value.medium, value.high]
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(i16)]
#[serde(rename_all = "snake_case")]
pub enum SkillBand {
    Low = 1,
    Medium = 2,
    High = 4,
}

impl SkillBand {
    const fn weight(self) -> i16 {
        self as i16
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FoodOutcome {
    pub substitution_count: i16,
    pub starvation_count: i16,
}

impl CityCondition {
    /// Mirrors `TPopulationMgr::Eat` and records the two city summary fields
    /// updated by the original routine.
    pub fn record_meal(
        &mut self,
        workforce: &mut Workforce,
        stockpile: &mut Stockpile,
    ) -> FoodOutcome {
        let outcome = workforce.consume_food(stockpile);
        self.food_substitution_count = outcome.substitution_count;
        self.starvation_population_loss = outcome.starvation_count;
        outcome
    }

    /// Mirrors `TPopulationMgr::StartProductionPhase`.
    pub fn start_production_phase(
        &mut self,
        workforce: &mut Workforce,
        stockpile: &mut Stockpile,
    ) -> FoodOutcome {
        workforce.production_labor = workforce.baseline_labor;
        let outcome = self.record_meal(workforce, stockpile);
        workforce.strength = workforce.production_labor.strength();
        workforce.extra = 0;
        outcome
    }
}

impl Workforce {
    /// Mirrors `TPopulationMgr::PretendToEat` without mutating either input.
    pub fn forecast_food_from(
        &self,
        nation_need_targets: &ResourceTable<i16>,
        stockpile: &Stockpile,
    ) -> FoodOutcome {
        self.forecast_food(nation_need_targets, stockpile[ResourceKind::Food])
    }

    /// Mirrors `TPopulationMgr::Strike` and returns whether any of the three
    /// rotated resources was short.
    pub fn strike(&mut self, stockpile: &mut Stockpile) -> bool {
        let baseline = self.baseline_labor;
        let skilled = i32::from(baseline.medium) + i32::from(baseline.high);
        let mut cycles = (skilled / 10) as i16;
        let mut consumption = StrikePhaseTable::from_array([0; 4]);

        while cycles != 0 {
            let amount = &mut consumption[self.strike_phase];
            *amount += 1;
            self.strike_phase = self.strike_phase.next();
            cycles -= 1;
        }

        let mut shortage = false;
        for (resource, amount) in STRIKE_RESOURCES.into_iter().zip(consumption.into_array()) {
            if stockpile[resource] < amount {
                stockpile[resource] = 0;
                stockpile.verify_stocks();
                shortage = true;
            } else {
                stockpile.wrapping_add_and_verify(resource, amount.wrapping_neg());
            }
        }
        shortage
    }
}

impl Workforce {
    pub fn count_float(&self) -> f32 {
        self.accumulator.get()
    }

    /// Mirrors the one-argument `TPopulationMgr::SetPopulation` overload. The
    /// original only replaces the low-skill bands and leaves the others alone.
    pub fn set_untrained_population(&mut self, count: i16) {
        self.baseline_labor.low = count;
        self.production_labor.low = count;
        self.strength = count;
        self.count = count;
        self.accumulator = crate::PopulationAccumulator::from_count(count);
        self.pending_labor_delta = LaborPool::default();
        self.strike_phase = crate::StrikePhase::default();
    }

    /// Mirrors the three-argument `TPopulationMgr::SetPopulation` overload.
    pub fn set_population(&mut self, low: i16, medium: i16, high: i16) {
        let labor = LaborPool::new(low, medium, high);
        self.baseline_labor = labor;
        self.production_labor = labor;
        self.strength = labor.strength();
        self.count = medium + high + low;
        self.accumulator = crate::PopulationAccumulator::from_count(self.count);
        self.pending_labor_delta = LaborPool::default();
        self.strike_phase = crate::StrikePhase::default();
    }

    /// Mirrors the retail growth table and its signed penalty constants. The
    /// recovered constants are negative, so retry ticks increase this result.
    pub fn growth_rate(&self, penalty_ticks: i16) -> f32 {
        let base = if self.count < 10 {
            1.2_f32
        } else if self.count < 15 {
            1.03_f32
        } else if self.count < 20 {
            1.02_f32
        } else if self.count < 30 {
            1.015_f32
        } else if self.count < 40 {
            1.012_f32
        } else if self.count < 60 {
            1.011_f32
        } else if self.count < 80 {
            1.01_f32
        } else if self.count < 400 {
            1.005_f32
        } else {
            return 1.0_f32;
        };

        if penalty_ticks < 20 {
            (f64::from(base) - f64::from(penalty_ticks) * -0.001_f64) as f32
        } else {
            (f64::from(base) - -0.02_f64) as f32
        }
    }

    /// Values `TPopulationMgr::PredictedNeeds` writes for `resource`.
    ///
    /// Grain, fruit, and livestock are rebuilt from current population plus the
    /// city's population-growth order. Hardware, clothing, and furniture are
    /// cleared. Other slots keep their stored table entry.
    pub fn predicted_need_after_refresh(&self, resource: ResourceKind, order_quantity: i16) -> i16 {
        if STRIKE_RESOURCES.contains(&resource) {
            return 0;
        }
        let supported = self.count + order_quantity;
        match resource {
            ResourceKind::Grain => ((i32::from(supported) + 1) / 2) as i16,
            ResourceKind::Fruit => ((i32::from(supported) + 2) / 4) as i16,
            ResourceKind::Livestock => supported / 4,
            _ => self.predicted_need_by_resource[resource],
        }
    }

    /// Mirrors `TPopulationMgr::PredictedNeeds`; the order quantity is the
    /// city's trailing order slot 9 contribution to supported population.
    pub fn refresh_predicted_needs(&mut self, order_quantity: i16) -> &mut ResourceTable<i16> {
        for resource in STRIKE_RESOURCES {
            self.predicted_need_by_resource[resource] = 0;
        }
        self.predicted_need_by_resource[ResourceKind::Grain] =
            self.predicted_need_after_refresh(ResourceKind::Grain, order_quantity);
        self.predicted_need_by_resource[ResourceKind::Fruit] =
            self.predicted_need_after_refresh(ResourceKind::Fruit, order_quantity);
        self.predicted_need_by_resource[ResourceKind::Livestock] =
            self.predicted_need_after_refresh(ResourceKind::Livestock, order_quantity);
        &mut self.predicted_need_by_resource
    }

    /// Mirrors `TPopulationMgr::RemovePopulation`, including its unusual use
    /// of the post-band remainder in the strength adjustments.
    pub fn remove_population(&mut self, starting_band: SkillBand, amount: i16) {
        let mut remaining = amount;
        let mut band = Some(starting_band);

        while let Some(current) = band {
            let available = self.baseline_labor.band(current);
            if remaining <= available {
                *self.baseline_labor.band_mut(current) = available - remaining;
                let production = self.production_labor.band_mut(current);
                *production -= remaining;
                self.strength -= remaining * current.weight();
                remaining = 0;
                break;
            }

            remaining -= available;
            *self.baseline_labor.band_mut(current) = 0;
            *self.production_labor.band_mut(current) = 0;
            self.strength -= remaining * current.weight();
            band = match current {
                SkillBand::Low => Some(SkillBand::Medium),
                SkillBand::Medium => Some(SkillBand::High),
                SkillBand::High => None,
            };
        }

        let removed = amount - remaining;
        self.count -= removed;
        self.accumulator.remove(removed);
    }

    pub fn make_unavailable(&mut self, band: SkillBand, amount: i16) {
        let production = self.production_labor.band_mut(band);
        *production -= amount;
        self.strength -= amount * band.weight();
    }

    pub fn add_untrained(&mut self, count: i16) {
        self.baseline_labor.low += count;
        self.production_labor.low += count;
        self.count += count;
    }

    pub fn add_expert(&mut self, count: i16) {
        self.baseline_labor.high += count;
        self.production_labor.high += count;
        self.count += count;
        self.strength += count * 4;
    }

    fn consume_food(&mut self, stocks: &mut crate::Stockpile) -> FoodOutcome {
        let pending = self.pending_labor_delta;
        let production = &mut self.production_labor;
        production.low += pending.low;
        production.medium += pending.medium;
        production.high += pending.high;

        let mut food = FoodRemainders::from_supplies(stocks);
        let mut unmet = food.consume_normal_needs(self);
        let mut substituted = 0;

        if unmet != 0 {
            let canned = stocks[ResourceKind::Food];
            if unmet < canned {
                stocks.wrapping_add_and_verify(ResourceKind::Food, unmet.wrapping_neg());
                unmet = 0;
            } else {
                unmet -= canned;
                stocks[ResourceKind::Food] = 0;
                stocks.verify_stocks();
            }

            if unmet != 0 {
                let before = unmet;
                food.substitute_surpluses(&mut unmet);
                substituted = before - unmet;
            }
        }

        food.write_back(stocks);

        let starvation = if unmet != 0 {
            let mut lost = LaborPool::default();
            self.baseline_labor
                .transfer_low_skill_first(&mut lost, unmet);
            self.count -= unmet;
            self.accumulator.remove(unmet);
            unmet.max(0)
        } else {
            0
        };

        self.production_labor = self.baseline_labor;
        if substituted != 0 {
            let production = &mut self.production_labor;
            let pending = &mut self.pending_labor_delta;
            production.transfer_low_skill_first(pending, substituted);
        }

        FoodOutcome {
            substitution_count: substituted,
            starvation_count: starvation,
        }
    }

    fn forecast_food(&self, available: &ResourceTable<i16>, canned_food: i16) -> FoodOutcome {
        let mut food = FoodRemainders::from_supplies(available);
        let mut unmet = food.consume_normal_needs(self);
        let mut substitution = 0;

        if unmet != 0 {
            if unmet < canned_food {
                unmet = 0;
            } else {
                unmet -= canned_food;
            }
            if unmet != 0 {
                let before = unmet;
                food.substitute_surpluses(&mut unmet);
                substitution = before - unmet;
            }
        }

        FoodOutcome {
            substitution_count: substitution,
            starvation_count: unmet.max(0),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct FoodRemainders {
    grain: i16,
    fruit: i16,
    animal: i16,
    original_fish: i16,
    original_livestock: i16,
}

impl FoodRemainders {
    fn from_supplies(stocks: &impl std::ops::Index<ResourceKind, Output = i16>) -> Self {
        Self {
            grain: stocks[ResourceKind::Grain],
            fruit: stocks[ResourceKind::Fruit],
            animal: stocks[ResourceKind::Fish] + stocks[ResourceKind::Livestock],
            original_fish: stocks[ResourceKind::Fish],
            original_livestock: stocks[ResourceKind::Livestock],
        }
    }

    fn consume_normal_needs(&mut self, population: &Workforce) -> i16 {
        // Eating and its forecast feed today's population. Only the city's
        // projected demand also includes workers ordered for next turn.
        let need = |kind| population.predicted_need_after_refresh(kind, 0);
        let mut unmet = 0;
        consume_need(&mut self.grain, need(ResourceKind::Grain), &mut unmet);
        consume_need(&mut self.fruit, need(ResourceKind::Fruit), &mut unmet);
        consume_need(&mut self.animal, need(ResourceKind::Livestock), &mut unmet);
        unmet
    }

    fn substitute_surpluses(&mut self, unmet: &mut i16) {
        consume_surplus(&mut self.grain, unmet);
        if *unmet != 0 {
            consume_surplus(&mut self.fruit, unmet);
        }
        if *unmet != 0 {
            consume_surplus(&mut self.animal, unmet);
        }
    }

    fn write_back(self, stocks: &mut crate::Stockpile) {
        stocks[ResourceKind::Grain] = self.grain;
        stocks.verify_stocks();
        stocks[ResourceKind::Fruit] = self.fruit;
        stocks.verify_stocks();

        if self.animal == 0 {
            stocks[ResourceKind::Livestock] = 0;
            stocks.verify_stocks();
            stocks[ResourceKind::Fish] = 0;
            stocks.verify_stocks();
            return;
        }

        let mut livestock = if self.animal & 1 != 0 {
            self.animal / 2 + 1
        } else {
            self.animal / 2
        };
        let mut fish = if self.animal & 1 != 0 {
            livestock - 1
        } else {
            livestock
        };
        if self.original_livestock < livestock {
            let shift = livestock - self.original_livestock;
            livestock -= shift;
            fish += shift;
        } else if self.original_fish < fish {
            let shift = fish - self.original_fish;
            fish -= shift;
            livestock += shift;
        }
        stocks[ResourceKind::Livestock] = livestock;
        stocks.verify_stocks();
        stocks[ResourceKind::Fish] = fish;
        stocks.verify_stocks();
    }
}

fn consume_need(remaining: &mut i16, need: i16, unmet: &mut i16) {
    if *remaining < need {
        *unmet += need - *remaining;
        *remaining = 0;
    } else {
        *remaining -= need;
    }
}

fn consume_surplus(remaining: &mut i16, unmet: &mut i16) {
    let used = (*remaining).min(*unmet);
    *remaining -= used;
    *unmet -= used;
}

fn transfer_band(source: &mut i16, destination: &mut i16, remaining: &mut i16) {
    let moved = (*source).min(*remaining);
    *source -= moved;
    *destination += moved;
    *remaining -= moved;
}

/// The people of a city and the labor they can do.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Workforce {
    pub(crate) count: i16,
    pub(crate) accumulator: PopulationAccumulator,
    pub(crate) strength: i16,
    pub(crate) extra: i16,
    pub(crate) strike_phase: StrikePhase,
    pub(crate) baseline_labor: LaborPool,
    pub(crate) production_labor: LaborPool,
    pub(crate) pending_labor_delta: LaborPool,
    pub(crate) predicted_need_by_resource: ResourceTable<i16>,
}

impl Workforce {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        count: i16,
        accumulator: PopulationAccumulator,
        strength: i16,
        extra: i16,
        strike_phase: StrikePhase,
        baseline_labor: LaborPool,
        production_labor: LaborPool,
        pending_labor_delta: LaborPool,
        predicted_need_by_resource: ResourceTable<i16>,
    ) -> Self {
        Self {
            count,
            accumulator,
            strength,
            extra,
            strike_phase,
            baseline_labor,
            production_labor,
            pending_labor_delta,
            predicted_need_by_resource,
        }
    }

    /// Builds a fresh population whose baseline and production bands both equal
    /// `labor`, with no pending reassignment. Mirrors the retail
    /// `SetPopulation`-time state used when a city first appears.
    pub(crate) fn from_labor(labor: LaborPool) -> Self {
        let count = labor.low + labor.medium + labor.high;
        Self {
            count,
            accumulator: PopulationAccumulator::from_count(count),
            strength: labor.strength(),
            baseline_labor: labor,
            production_labor: labor,
            ..Self::default()
        }
    }

    pub const fn count(&self) -> i16 {
        self.count
    }

    pub const fn accumulator(&self) -> PopulationAccumulator {
        self.accumulator
    }

    pub const fn strength(&self) -> i16 {
        self.strength
    }

    pub const fn baseline_labor(&self) -> LaborPool {
        self.baseline_labor
    }

    pub const fn production_labor(&self) -> LaborPool {
        self.production_labor
    }

    /// TGreatPower::ComputeNationRuntimeAdvisoryMetricCase6 uses unassigned
    /// production labor and power plant output, with a signed 16-bit result.
    pub fn available_labor(&self) -> i16 {
        self.production_labor()
            .strength()
            .wrapping_add(self.extra())
    }

    /// Workers of one band that new orders can still take.
    pub fn available_workers(&self, band: SkillBand) -> i16 {
        self.production_labor
            .band(band)
            .min(self.strength / band.weight())
    }

    pub const fn extra(&self) -> i16 {
        self.extra
    }

    pub const fn strike_phase(&self) -> StrikePhase {
        self.strike_phase
    }

    pub const fn pending_labor_delta(&self) -> LaborPool {
        self.pending_labor_delta
    }

    pub const fn predicted_need_by_resource(&self) -> &ResourceTable<i16> {
        &self.predicted_need_by_resource
    }

    pub fn predicted_need(&self, resource: ResourceKind) -> i16 {
        self.predicted_need_by_resource[resource]
    }
}

/// A finite semantic population total.
///
/// The retail save stores its IEEE-754 bits, but core state exposes the value
/// itself. The retained bits preserve exact arithmetic between rule steps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PopulationAccumulator(u32);

impl PopulationAccumulator {
    pub fn new(value: f32) -> Option<Self> {
        value.is_finite().then_some(Self(value.to_bits()))
    }

    pub(crate) fn from_count(count: i16) -> Self {
        Self(f32::from(count).to_bits())
    }

    pub fn get(self) -> f32 {
        f32::from_bits(self.0)
    }

    pub const fn to_bits(self) -> u32 {
        self.0
    }

    pub(crate) fn remove(&mut self, amount: i16) {
        self.0 = (self.get() - f32::from(amount)).to_bits();
    }
}

impl Serialize for PopulationAccumulator {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.get().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PopulationAccumulator {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = f32::deserialize(deserializer)?;
        Self::new(value)
            .ok_or_else(|| serde::de::Error::custom("population accumulator must be finite"))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, enum_map::Enum, Eq, PartialEq, Serialize)]
#[repr(u8)]
pub enum StrikePhase {
    #[default]
    Clothing,
    Furniture,
    Hardware,
    Arms,
}

type StrikePhaseTable<T> = EnumMap<StrikePhase, T>;

impl StrikePhase {
    pub const fn from_retail(value: i16) -> Option<Self> {
        match value {
            0 => Some(Self::Clothing),
            1 => Some(Self::Furniture),
            2 => Some(Self::Hardware),
            3 => Some(Self::Arms),
            _ => None,
        }
    }
    pub const fn retail(self) -> i16 {
        match self {
            Self::Clothing => 0,
            Self::Furniture => 1,
            Self::Hardware => 2,
            Self::Arms => 3,
        }
    }
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::Clothing => Self::Furniture,
            Self::Furniture => Self::Hardware,
            Self::Hardware => Self::Arms,
            Self::Arms => Self::Clothing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn population() -> Workforce {
        Workforce {
            extra: 5,
            strike_phase: StrikePhase::Arms,
            pending_labor_delta: LaborPool::new(1, -1, 2),
            predicted_need_by_resource: ResourceTable::from_fn(|_| 9),
            ..Workforce::from_labor(LaborPool::new(4, 2, 1))
        }
    }

    fn city() -> CityState {
        CityState {
            population: Workforce {
                strike_phase: StrikePhase::default(),
                pending_labor_delta: LaborPool::default(),
                ..population()
            },
            ..CityState::inactive()
        }
    }

    fn stock_food(
        city: &mut CityState,
        canned: i16,
        grain: i16,
        fruit: i16,
        fish: i16,
        livestock: i16,
    ) {
        city.stockpile[ResourceKind::Food] = canned;
        city.stockpile[ResourceKind::Grain] = grain;
        city.stockpile[ResourceKind::Fruit] = fruit;
        city.stockpile[ResourceKind::Fish] = fish;
        city.stockpile[ResourceKind::Livestock] = livestock;
    }

    #[test]
    fn transfers_workers_in_the_requested_skill_order() {
        let mut source = LaborPool::new(2, 3, 4);
        let mut destination = LaborPool::default();
        assert!(source.transfer_low_skill_first(&mut destination, 4));
        assert_eq!(source, LaborPool::new(0, 1, 4));
        assert_eq!(destination, LaborPool::new(2, 2, 0));

        assert!(!source.transfer_high_skill_first(&mut destination, 8));
        assert_eq!(source, LaborPool::default());
        assert_eq!(destination, LaborPool::new(2, 3, 4));
    }

    #[test]
    fn initializes_all_population_bands() {
        let mut state = population();
        state.set_population(4, 2, 3);
        assert_eq!(state.baseline_labor, LaborPool::new(4, 2, 3));
        assert_eq!(state.production_labor, state.baseline_labor);
        assert_eq!(state.pending_labor_delta, LaborPool::default());
        assert_eq!(state.strength, 20);
        assert_eq!(state.count, 9);
        assert_eq!(state.count_float(), f32::from(state.count));
        assert_eq!(state.strike_phase, crate::StrikePhase::default());
    }

    #[test]
    fn uses_recovered_growth_thresholds_and_signed_penalties() {
        let mut state = population();
        state.count = 9;
        assert_eq!(state.growth_rate(0).to_bits(), 1.2_f32.to_bits());
        assert_eq!(state.growth_rate(19).to_bits(), 1_067_190_322);
        assert_eq!(state.growth_rate(20).to_bits(), 1.22_f32.to_bits());
        state.count = 399;
        assert_eq!(state.growth_rate(0).to_bits(), 1.005_f32.to_bits());
        state.count = 400;
        assert_eq!(state.growth_rate(19).to_bits(), 1.0_f32.to_bits());
    }

    #[test]
    fn refreshes_only_the_retail_predicted_need_slots() {
        let mut state = population();
        state.refresh_predicted_needs(2);
        assert_eq!(state.predicted_need_by_resource[ResourceKind::Clothing], 0);
        assert_eq!(state.predicted_need_by_resource[ResourceKind::Furniture], 0);
        assert_eq!(state.predicted_need_by_resource[ResourceKind::Hardware], 0);
        assert_eq!(state.predicted_need_by_resource[ResourceKind::Grain], 5);
        assert_eq!(state.predicted_need_by_resource[ResourceKind::Fruit], 2);
        assert_eq!(state.predicted_need_by_resource[ResourceKind::Livestock], 2);
        assert_eq!(state.predicted_need_by_resource[ResourceKind::Arms], 9);
    }

    #[test]
    fn city_screen_need_rebuilds_predicted_needs_without_mutating() {
        let state = population();
        assert_eq!(
            state.predicted_need_after_refresh(ResourceKind::Clothing, 2),
            0
        );
        assert_eq!(
            state.predicted_need_after_refresh(ResourceKind::Grain, 2),
            5
        );
        assert_eq!(
            state.predicted_need_after_refresh(ResourceKind::Fruit, 2),
            2
        );
        assert_eq!(
            state.predicted_need_after_refresh(ResourceKind::Livestock, 2),
            2
        );
        assert_eq!(state.predicted_need(ResourceKind::Clothing), 9);
        assert_eq!(state.predicted_need(ResourceKind::Grain), 9);
    }

    #[test]
    fn removes_population_across_skill_bands() {
        let mut state = population();
        state.remove_population(SkillBand::Low, 5);
        assert_eq!(state.baseline_labor, LaborPool::new(0, 1, 1));
        assert_eq!(state.production_labor, state.baseline_labor);
        assert_eq!(state.strength, 9);
        assert_eq!(state.count, 2);
        assert_eq!(state.count_float(), 2.0);
    }

    #[test]
    fn availability_and_additions_update_only_retail_fields() {
        let mut state = population();
        state.make_unavailable(SkillBand::Medium, 1);
        state.add_untrained(2);
        state.add_expert(1);
        assert_eq!(state.baseline_labor, LaborPool::new(6, 2, 2));
        assert_eq!(state.production_labor, LaborPool::new(6, 1, 2));
        assert_eq!(state.count, 10);
        assert_eq!(state.count_float(), 7.0);
        assert_eq!(state.strength, 14);
    }

    #[test]
    fn consumes_each_required_food_without_substitution() {
        let mut state = city();
        stock_food(&mut state, 2, 4, 2, 1, 0);
        assert_eq!(
            state
                .condition
                .record_meal(&mut state.population, &mut state.stockpile),
            FoodOutcome::default()
        );
        assert_eq!(state.stockpile[ResourceKind::Food], 2);
        assert_eq!(state.stockpile[ResourceKind::Grain], 0);
        assert_eq!(state.stockpile[ResourceKind::Fruit], 0);
        assert_eq!(state.stockpile[ResourceKind::Fish], 0);
        assert_eq!(state.stockpile[ResourceKind::Livestock], 0);
        assert_eq!(state.population.count, 7);
    }

    #[test]
    fn meals_and_forecasts_round_current_population_without_growth_orders() {
        for (count, grain, fruit, livestock) in [
            (1, 1, 0, 0),
            (2, 1, 1, 0),
            (3, 2, 1, 0),
            (4, 2, 1, 1),
            (i16::MAX, 16_384, 8_192, 8_191),
        ] {
            let mut state = city();
            state.population.set_population(count, 0, 0);
            state.orders.population_growth.quantity = 2;
            stock_food(&mut state, 0, grain, fruit, 0, livestock);
            let mut targets = ResourceTable::default();
            targets[ResourceKind::Grain] = grain;
            targets[ResourceKind::Fruit] = fruit;
            targets[ResourceKind::Fish] = livestock;
            assert_eq!(
                state
                    .population
                    .forecast_food_from(&targets, &state.stockpile),
                FoodOutcome::default()
            );
            assert_eq!(
                state
                    .condition
                    .record_meal(&mut state.population, &mut state.stockpile),
                FoodOutcome::default()
            );
            assert_eq!(state.stockpile, Stockpile::default());
        }
    }

    #[test]
    fn spends_canned_food_before_reassigning_workers() {
        let mut state = city();
        stock_food(&mut state, 2, 3, 2, 1, 0);
        assert_eq!(
            state
                .condition
                .record_meal(&mut state.population, &mut state.stockpile),
            FoodOutcome::default()
        );
        assert_eq!(state.stockpile[ResourceKind::Food], 1);
        assert_eq!(
            state.population.production_labor,
            state.population.baseline_labor
        );
        assert_eq!(state.population.pending_labor_delta, LaborPool::default());
    }

    #[test]
    fn substitutes_surplus_food_and_moves_low_skill_workers() {
        let mut state = city();
        stock_food(&mut state, 0, 3, 3, 1, 0);
        assert_eq!(
            state
                .condition
                .record_meal(&mut state.population, &mut state.stockpile),
            FoodOutcome {
                substitution_count: 1,
                starvation_count: 0,
            }
        );
        assert_eq!(state.condition.food_substitution_count, 1);
        assert_eq!(state.population.production_labor, LaborPool::new(3, 2, 1));
        assert_eq!(
            state.population.pending_labor_delta,
            LaborPool::new(1, 0, 0)
        );
    }

    #[test]
    fn starvation_removes_population_low_skill_first() {
        let mut state = city();
        assert_eq!(
            state
                .condition
                .record_meal(&mut state.population, &mut state.stockpile),
            FoodOutcome {
                substitution_count: 0,
                starvation_count: 7,
            }
        );
        assert_eq!(state.condition.starvation_population_loss, 7);
        assert_eq!(state.population.count, 0);
        assert_eq!(state.population.count_float(), 0.0);
        assert_eq!(state.population.baseline_labor, LaborPool::default());
        assert_eq!(state.population.production_labor, LaborPool::default());
    }

    #[test]
    fn forecasts_food_without_mutating_city_or_population() {
        let mut state = city();
        stock_food(&mut state, 0, 99, 99, 99, 99);
        let before = state.clone();
        let mut targets = ResourceTable::default();
        targets[ResourceKind::Grain] = 3;
        targets[ResourceKind::Fruit] = 3;
        targets[ResourceKind::Fish] = 1;
        assert_eq!(
            state
                .population
                .forecast_food_from(&targets, &state.stockpile),
            FoodOutcome {
                substitution_count: 1,
                starvation_count: 0,
            }
        );
        assert_eq!(state, before);
    }

    #[test]
    fn start_phase_recomputes_strength_after_food_reassignment() {
        let mut state = city();
        state.population.production_labor = LaborPool::new(99, 99, 99);
        state.population.pending_labor_delta = LaborPool::new(1, 0, 0);
        state.population.strength = -1;
        stock_food(&mut state, 0, 4, 2, 1, 0);
        state
            .condition
            .start_production_phase(&mut state.population, &mut state.stockpile);
        assert_eq!(
            state.population.production_labor,
            state.population.baseline_labor
        );
        assert_eq!(state.population.strength, 12);
        assert_eq!(state.population.extra, 0);
    }

    #[test]
    fn strike_rotates_skilled_consumption_and_reports_shortage() {
        let mut state = city();
        state.population.baseline_labor = LaborPool::new(0, 20, 0);
        state.population.strike_phase = crate::StrikePhase::Hardware;
        state.stockpile[ResourceKind::Hardware] = 1;
        state.stockpile[ResourceKind::Clothing] = 1;
        state.stockpile[ResourceKind::Furniture] = 0;
        assert!(state.population.strike(&mut state.stockpile));
        assert_eq!(state.population.strike_phase, crate::StrikePhase::default());
        assert_eq!(state.stockpile[ResourceKind::Hardware], 1);
        assert_eq!(state.stockpile[ResourceKind::Clothing], 1);
        assert_eq!(state.stockpile[ResourceKind::Furniture], 0);
    }
}
