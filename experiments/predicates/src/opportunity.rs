//! Anonymous position information is separate from the sealed company identity.
use crate::hiring::{HiringPolicy, Industry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Position {
    pub role: String,
    pub responsibilities: Vec<String>,
    pub industry: Industry,
    pub working_arrangement: WorkingArrangement,
    pub compensation: AnnualBaseCompensation,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkingArrangement {
    Remote,
    Hybrid,
    OnSite,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnualBaseCompensation {
    pub currency: Currency,
    /// Whole currency units per year, base salary only.
    pub minimum: u32,
    pub maximum: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Currency {
    USD,
    CAD,
    GBP,
    EUR,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompanyIdentity {
    pub name: String,
    pub domain: String,
}

impl Position {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.role.trim().is_empty()
            || self.responsibilities.is_empty()
            || self
                .responsibilities
                .iter()
                .any(|item| item.trim().is_empty())
            || self.compensation.minimum > self.compensation.maximum
        {
            return Err("position needs a role, responsibilities and ordered compensation range");
        }
        Ok(())
    }

    /// Typed serialization canonicalizes JSON whitespace/key order, but preserves
    /// all field contents. Any description or query change requires new consent.
    pub fn offer_digest(&self, policy: HiringPolicy) -> Result<[u8; 32], serde_json::Error> {
        Ok(Sha256::new()
            .chain_update(b"introducer-anonymous-offer-v1")
            .chain_update(policy.digest())
            .chain_update(serde_json::to_vec(self)?)
            .finalize()
            .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_commits_to_position_and_query() {
        let position: Position =
            serde_json::from_str(include_str!("../demo/position.json")).unwrap();
        position.validate().unwrap();
        let policy: HiringPolicy =
            serde_json::from_str(include_str!("../demo/policy.json")).unwrap();
        let digest = position.offer_digest(policy).unwrap();
        let mut changed = position.clone();
        changed.compensation.minimum += 1;
        assert_ne!(digest, changed.offer_digest(policy).unwrap());
        let mut query = policy;
        query.minimum_experience_months += 1;
        assert_ne!(digest, position.offer_digest(query).unwrap());
        changed.compensation.minimum = changed.compensation.maximum + 1;
        assert!(changed.validate().is_err());
        let mut value = serde_json::to_value(position).unwrap();
        value["company_name"] = serde_json::json!("not an anonymous position field");
        assert!(serde_json::from_value::<Position>(value).is_err());
    }
}
