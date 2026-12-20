//! Test-only destination composition of native registration and unchanged Core admission.
//! Supplied commissioning/issuer policy remains a development fixture.
#![cfg(test)]
use crate::{
    codec::{self, Value as V},
    genesis_provider::GenesisAuthority,
    owner::{Gateway, Owner},
};
use nbsr_transport::{
    ActiveChannel, AdmissionPolicy, CoreV02Limits, DestinationAdmission, RouteGrantIssuer,
    decode_control_envelope, validate_route_grant_sign1,
};

pub struct GatewayRouteAdmission {
    destination: DestinationAdmission,
    issuers: Vec<RouteGrantIssuer>,
    owner: Owner,
    name_digest: [u8; 32],
    service: String,
}
impl GatewayRouteAdmission {
    pub fn new(
        provider: &GenesisAuthority<'_>,
        gateway: &Gateway,
        policy: AdmissionPolicy,
        issuers: Vec<RouteGrantIssuer>,
        supplied_gateway: &str,
    ) -> codec::Result<Self> {
        let owner = gateway.owner.clone().ok_or("registration required")?;
        let identity = provider.verified_service_name();
        if !owner.eligible
            || owner.binding.service != identity.service()
            || owner.binding.gateway != supplied_gateway
            || policy.authorized_services.len() != 1
            || issuers.is_empty()
        {
            return Err("application mapping");
        }
        let service = policy.authorized_services.keys().next().unwrap().clone();
        if service != identity.name() {
            return Err("canonical service mapping");
        }
        Ok(Self {
            destination: DestinationAdmission::new(policy).map_err(|_| "application policy")?,
            issuers,
            owner,
            name_digest: identity.digest(),
            service,
        })
    }
    /// Invoke only after complete request reception, under exclusive gateway/provider
    /// ownership. The existing Core verifier still validates exact PoP and policy.
    pub fn admit(
        &mut self,
        provider: &mut GenesisAuthority<'_>,
        gateway: &mut Gateway,
        raw: &[u8],
    ) -> codec::Result<ActiveChannel> {
        self.admit_inner(provider, gateway, raw, None)
    }
    pub fn admit_session(
        &mut self,
        provider: &mut GenesisAuthority<'_>,
        gateway: &mut Gateway,
        raw: &[u8],
        session: &mut nbsr_transport::ControlSession,
    ) -> codec::Result<ActiveChannel> {
        self.admit_inner(provider, gateway, raw, Some(session))
    }
    fn admit_inner(
        &mut self,
        provider: &mut GenesisAuthority<'_>,
        gateway: &mut Gateway,
        raw: &[u8],
        session: Option<&mut nbsr_transport::ControlSession>,
    ) -> codec::Result<ActiveChannel> {
        let envelope =
            decode_control_envelope(raw, CoreV02Limits::default()).map_err(|_| "Core envelope")?;
        let decoded = codec::decode_value(raw)?;
        let body = codec::get(codec::map(codec::get(codec::map(&decoded)?, 5)?)?, 2)?;
        let grant = match body {
            V::Bytes(bytes) if !bytes.is_empty() && bytes.len() <= 16384 => bytes.as_slice(),
            _ => return Err("RouteGrant bytes"),
        };
        let verified =
            validate_route_grant_sign1(grant, &self.issuers).map_err(|_| "RouteGrant signature")?;
        let payload = codec::decode_value(&verified.payload)?;
        let fields = codec::map(&payload)?;
        if codec::bytes(codec::get(fields, 2)?, 32, false)? != self.name_digest
            || codec::get(fields, 3)? != &V::Text(self.service.clone())
        {
            return Err("signed application service mapping");
        }
        let not_before = codec::uint(codec::get(fields, 11)?)?;
        let expires = codec::uint(codec::get(fields, 12)?)?;
        provider.application_admission(gateway, Some(&self.owner), |time| {
            if time.earliest < not_before || time.latest >= expires {
                return Err("application authority window");
            }
            match session {
                Some(session) => session
                    .accept_route_open(&envelope)
                    .map_err(|_| "destination session RouteGrant/PoP admission"),
                None => self
                    .destination
                    .admit_route_open(&envelope, &self.issuers, time.latest)
                    .map_err(|_| "destination RouteGrant/PoP admission"),
            }
        })
    }
    pub fn candidates(&self) -> usize {
        self.destination.candidate_channels()
    }
}
