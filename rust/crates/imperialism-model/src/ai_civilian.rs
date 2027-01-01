use crate::*;

impl InteriorCivilianState {
    pub fn next_railhead_resource(&self) -> Option<ResourceKind> {
        if self.railhead_target.is_some() {
            return None;
        }
        let priorities = &self.railhead_priority_by_resource;
        // The first resource wins equal priorities. Only zero is skipped.
        all_resources()
            .filter(|&resource| is_map_resource(resource) && priorities[resource] != 0)
            .min_by_key(|&resource| std::cmp::Reverse(priorities[resource]))
    }
}

pub fn is_map_resource(resource: ResourceKind) -> bool {
    !ResourceKind::CITY_PRODUCTION.contains(&resource)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn railhead_selection_skips_city_goods_and_preserves_resource_order_on_ties() {
        let mut interior = InteriorCivilianState::default();
        interior.railhead_priority_by_resource[ResourceKind::Steel] = 10;
        assert_eq!(interior.next_railhead_resource(), None);
        interior.railhead_priority_by_resource[ResourceKind::Gold] = -1;
        assert_eq!(interior.next_railhead_resource(), Some(ResourceKind::Gold));
        interior.railhead_priority_by_resource[ResourceKind::Fish] = 2;
        interior.railhead_priority_by_resource[ResourceKind::Horses] = 2;
        assert_eq!(
            interior.next_railhead_resource(),
            Some(ResourceKind::Horses)
        );
        interior.railhead_target = Some(TileId::new(1));
        assert_eq!(interior.next_railhead_resource(), None);
    }
}
