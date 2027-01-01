use crate::*;

impl MapMgr {
    pub fn provinces_are_adjacent(&self, a: ProvinceId, b: ProvinceId) -> bool {
        self.provinces[a].adjacency.contains(&b)
    }
}
