use crate::error::{ObolError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Actor {
    pub user_id: i64,
    pub rank_level: i16,
    pub is_staff: bool,
    pub capabilities: Vec<String>,
}

impl Actor {
    pub fn permitted(&self, cap: &str) -> bool {
        self.capabilities.iter().any(|c| c == "*" || c == cap)
    }

    pub fn require(&self, cap: &str) -> Result<()> {
        if self.permitted(cap) {
            Ok(())
        } else {
            Err(ObolError::Forbidden(format!("missing capability '{cap}'")))
        }
    }

    /// Central rank hierarchy check preventing lower-ranked moderators from
    /// modifying equal-or-higher-ranked accounts or toggling restricted capabilities.
    pub fn require_moderate_target(
        &self,
        cap: &str,
        target_id: i64,
        target_current_rank: i16,
        requested_new_rank: Option<i16>,
    ) -> Result<()> {
        self.require(cap)?;
        if self.user_id != target_id && target_current_rank >= self.rank_level && !self.permitted("*") {
            return Err(ObolError::Forbidden(
                "cannot moderate a user of equal or higher rank".into(),
            ));
        }
        if let Some(new_rank) = requested_new_rank {
            if new_rank > self.rank_level && !self.permitted("*") {
                return Err(ObolError::Forbidden(
                    "cannot promote a user above your own rank".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Fine-grained attribute capability map enforcing explicit RBAC permissions per account flag.
pub fn required_capability_for_attr(attr: &str) -> Option<&'static str> {
    match attr {
        "unlimited-download" | "bypass-bonus-scale" => Some("users:edit_ratio"),
        "admin-error-reporting" | "audit-trail-hidden" => Some("site:debug"),
        "enforce-mfa" => Some("users:mfa_manage"),
        "disable-ip-history" => Some("site:disable_ip_history"),
        "no-grant-gifts" | "feature-mirror-node" => Some("users:mod"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mod_cannot_demote_sysop_or_grant_unlimited_download() {
        let mod_actor = Actor {
            user_id: 2,
            rank_level: 800,
            is_staff: true,
            capabilities: vec!["users:mod".into()],
        };
        // Cannot demote rank 1000 sysop
        assert!(mod_actor
            .require_moderate_target("users:mod", 1, 1000, Some(100))
            .is_err());
        // Cannot promote user above 800
        assert!(mod_actor
            .require_moderate_target("users:mod", 3, 100, Some(900))
            .is_err());
        // Cannot toggle unlimited-download without users:edit_ratio
        let cap = required_capability_for_attr("unlimited-download").unwrap();
        assert!(mod_actor.require(cap).is_err());
    }
}
