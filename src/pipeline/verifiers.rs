use super::types::{DenialReason, ShieldRequest, ShieldVerdict};
use super::ShieldPipeline;
use crate::pow::PowVerdict;
use crate::timing::TimingVerdict;

impl ShieldPipeline {
    pub(super) fn verify_timing_and_pow(
        &self,
        req: &ShieldRequest<'_>,
        require_timing: bool,
        require_pow: bool,
    ) -> Result<Option<u64>, ShieldVerdict> {
        let mut elapsed_timing_ms = None;
        if require_timing {
            let Some(token) = req.timing_token else {
                return Err(ShieldVerdict::Deny(DenialReason::MissingTimingToken));
            };
            match self.timing.verify_token(token, req.now_ms) {
                TimingVerdict::Valid { elapsed_ms } => elapsed_timing_ms = Some(elapsed_ms),
                TimingVerdict::TooFast { elapsed_ms, min_ms } => {
                    return Err(ShieldVerdict::Deny(DenialReason::SubmissionTooFast {
                        elapsed_ms,
                        min_ms,
                    }));
                }
                TimingVerdict::Expired { .. } => {
                    return Err(ShieldVerdict::Deny(DenialReason::SubmissionTimingExpired));
                }
                TimingVerdict::SignatureMismatch | TimingVerdict::Malformed => {
                    return Err(ShieldVerdict::Deny(DenialReason::TimingSignatureInvalid));
                }
            }
        }

        if require_pow {
            let Some(token) = req.pow_challenge_token else {
                return Err(ShieldVerdict::Deny(DenialReason::MissingPowChallenge));
            };
            let Some(nonce) = req.pow_nonce else {
                return Err(ShieldVerdict::Deny(DenialReason::PowInvalidSolution));
            };
            match self.pow.verify_solution(token, nonce, req.now_ms) {
                PowVerdict::Verified { .. } => {}
                PowVerdict::InvalidSolution { .. } => {
                    return Err(ShieldVerdict::Deny(DenialReason::PowInvalidSolution));
                }
                PowVerdict::Expired { .. } => {
                    return Err(ShieldVerdict::Deny(DenialReason::PowExpired));
                }
                PowVerdict::Replayed => {
                    return Err(ShieldVerdict::Deny(DenialReason::PowReplayed));
                }
                PowVerdict::SignatureMismatch | PowVerdict::Malformed => {
                    return Err(ShieldVerdict::Deny(DenialReason::PowInvalidSolution));
                }
            }
        }
        Ok(elapsed_timing_ms)
    }
}
