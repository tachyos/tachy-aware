//! Optional v0.2 JSON boundary. Decode only signed-path inputs. No endpoint
//! can self-assert verification or send an authoritative RouteDecision.
use crate::{is_sha256, valid_identifier, ContractRef, RouteReject, RouteRequest, RouteScope};
use serde::{de::Error, Deserialize, Deserializer};

pub(super) fn unverified<'de, D: Deserializer<'de>>(decoder: D) -> Result<bool, D::Error> {
    if bool::deserialize(decoder)? {
        return Err(D::Error::custom("verification is local"));
    }
    Ok(false)
}

fn object<T: serde::de::DeserializeOwned>(json: &[u8]) -> Result<T, RouteReject> {
    if json.len() > 96 * 1024 || json.trim_ascii_start().first() != Some(&b'{') {
        return Err(RouteReject::InvalidRouteScope);
    }
    serde_json::from_slice(json).map_err(|_| RouteReject::InvalidRouteScope)
}

fn demand(value: &str) -> bool {
    valid_identifier(value)
        && ContractRef::parse_versioned(value, "tachy-data", "data-demand", "v1").is_ok()
}

impl RouteScope {
    /// Only validates the frame. Use verify() with independent current facts
    /// before selecting. Legacy unscoped or self-verified inputs are rejected.
    pub fn parse_v02(json: &[u8]) -> Result<Self, RouteReject> {
        let v: Self = object(json)?;
        if v.signer != "loom"
            || !valid_identifier(&v.signature_ref)
            || !demand(&v.demand_ref)
            || !is_sha256(&v.scope_digest)
            || v.subject_digest()? != v.scope_digest
        {
            return Err(RouteReject::InvalidRouteScope);
        }
        Ok(v)
    }
}
impl RouteRequest {
    pub fn parse_v02(json: &[u8]) -> Result<Self, RouteReject> {
        let v: Self = object(json)?;
        if !is_sha256(&v.namespace_digest)
            || !demand(&v.demand_ref)
            || ![
                &v.request_id,
                &v.tenant_id,
                &v.run_id,
                &v.model_revision,
                &v.layout_fingerprint,
                &v.environment_epoch,
            ]
            .iter()
            .all(|s| valid_identifier(s))
        {
            return Err(RouteReject::InvalidRouteScope);
        }
        Ok(v)
    }
}
