//! Native development decryption ([KG-14], [TD-01]).
//!
//! The dealer backend supplies the operations so its share encoding, field arithmetic and
//! client key recovery can stay together.

use dkg::MAX_DKG_SIGNATURE_BYTES;
pub use dkg::insecure_dev::decryption::{
    Error, Partial, Tally, combine, partial_decrypt, verify_partial,
};

/// Adapter for the backend-neutral decryption interface ([TD-01], BA-06).
pub struct InsecureDev;

impl crate::Backend for InsecureDev {
    fn backend_id(&self) -> &str {
        "insecure-dev/v1"
    }

    fn partial_decrypt(
        &self,
        sealed_dsk: &protocol::sealed_secret::SealedSecret,
        passphrase: &[u8],
        tally: crate::Tally<'_>,
        sign: &dyn Fn(protocol::encoding::B256) -> Vec<u8>,
    ) -> Result<crate::Partial, Box<dyn std::error::Error>> {
        let partial = partial_decrypt(sealed_dsk, passphrase, dealer_tally(tally), sign)?;
        Ok(crate::Partial {
            party: partial.party,
            payload: partial.share,
            proof: partial.proof,
        })
    }

    fn verify_partial(
        &self,
        verification_key: &[u8],
        party: u16,
        tally: crate::Tally<'_>,
        partial: &crate::Partial,
    ) -> bool {
        if !valid_partial(partial) {
            return false;
        }
        let partial = dealer_partial(partial);
        verify_partial(verification_key, party, dealer_tally(tally), &partial)
    }

    fn combine(
        &self,
        public: &dkg::PublicOutputs,
        threshold: u8,
        tally: crate::Tally<'_>,
        partials: &[crate::Partial],
    ) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
        if partials.len() > public.verification_keys.len() {
            return Err(Box::new(Error::Threshold));
        }
        if let Some(partial) = partials.iter().find(|partial| !valid_partial(partial)) {
            return Err(Box::new(Error::InvalidPartial(partial.party)));
        }
        let partials: Vec<_> = partials.iter().map(dealer_partial).collect();
        Ok(combine(public, threshold, dealer_tally(tally), &partials)?)
    }
}

fn dealer_tally(tally: crate::Tally<'_>) -> Tally<'_> {
    Tally {
        session: tally.session,
        context: tally.context,
        entries: tally.entries,
        shape: tally.shape,
        report_invalid: tally.report_invalid,
    }
}

fn dealer_partial(partial: &crate::Partial) -> Partial {
    Partial {
        party: partial.party,
        share: partial.payload.clone(),
        proof: partial.proof.clone(),
    }
}

fn valid_partial(partial: &crate::Partial) -> bool {
    partial.payload.len() == 32 && partial.proof.len() <= MAX_DKG_SIGNATURE_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [DF-21] The size check admits the ABI fields of a WebAuthn assertion.
    #[test]
    fn admits_webauthn_sized_proofs_before_credential_verification() {
        // A WebAuthn assertion has six ABI head words, before the two dynamic fields.
        let mut partial = crate::Partial {
            party: 1,
            payload: vec![0; 32],
            proof: vec![0; 512],
        };
        assert!(valid_partial(&partial));
        partial.proof.resize(MAX_DKG_SIGNATURE_BYTES + 1, 0);
        assert!(!valid_partial(&partial));
    }
}
