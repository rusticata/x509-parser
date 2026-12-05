use crate::prelude::*;
use crate::signature_algorithm::RsaSsaPssParams;
use asn1_rs::{Any, BitString, DerParser};
use oid_registry::{
    OID_EC_P256, OID_NIST_EC_P384, OID_NIST_HASH_SHA256, OID_NIST_HASH_SHA384,
    OID_NIST_HASH_SHA512, OID_PKCS1_RSASSAPSS, OID_PKCS1_SHA1WITHRSA, OID_PKCS1_SHA256WITHRSA,
    OID_PKCS1_SHA384WITHRSA, OID_PKCS1_SHA512WITHRSA, OID_SHA1_WITH_RSA, OID_SIG_ECDSA_WITH_SHA256,
    OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ECDSA_WITH_SHA512, OID_SIG_ED25519,
};
// P-521 is only supported by aws-lc-rs
#[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
use oid_registry::OID_NIST_EC_P521;
// ML-DSA (FIPS 204) is only supported by aws-lc-rs
#[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
use oid_registry::{OID_SIG_ML_DSA_44, OID_SIG_ML_DSA_65, OID_SIG_ML_DSA_87};

// Since the `signature` object is similar in ring and in aws-lc-rs, we just use simple logic
// to determine which one to use.
// If both verify and verify-aws features are enabled, aws will be used.
#[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
use aws_lc_rs::signature;
#[cfg(all(
    feature = "verify",
    not(any(feature = "verify-aws", feature = "verify-aws-fips"))
))]
use ring::signature;

/// Verify the cryptographic signature of the raw data (can be a certificate, a CRL or a CSR).
///
/// `public_key` is the public key of the **signer**.
///
/// Not all algorithms are supported, this function is limited to what `aws_lc_rs` or `ring` supports.
pub fn verify_signature(
    public_key: &SubjectPublicKeyInfo,
    signature_algorithm: &AlgorithmIdentifier,
    signature_value: &BitString,
    raw_data: &[u8],
) -> Result<(), X509Error> {
    let AlgorithmIdentifier {
        algorithm: signature_algorithm,
        parameters: signature_algorithm_parameters,
    } = &signature_algorithm;

    // identify verification algorithm
    let verification_alg: &dyn signature::VerificationAlgorithm = if *signature_algorithm
        == OID_PKCS1_SHA1WITHRSA
        || *signature_algorithm == OID_SHA1_WITH_RSA
    {
        &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
    } else if *signature_algorithm == OID_PKCS1_SHA256WITHRSA {
        &signature::RSA_PKCS1_2048_8192_SHA256
    } else if *signature_algorithm == OID_PKCS1_SHA384WITHRSA {
        &signature::RSA_PKCS1_2048_8192_SHA384
    } else if *signature_algorithm == OID_PKCS1_SHA512WITHRSA {
        &signature::RSA_PKCS1_2048_8192_SHA512
    } else if *signature_algorithm == OID_PKCS1_RSASSAPSS {
        get_rsa_pss_verification_algo(signature_algorithm_parameters)
            .ok_or(X509Error::SignatureUnsupportedAlgorithm)?
    } else if *signature_algorithm == OID_SIG_ECDSA_WITH_SHA256 {
        get_ec_curve_sha(&public_key.algorithm, 256)
            .ok_or(X509Error::SignatureUnsupportedAlgorithm)?
    } else if *signature_algorithm == OID_SIG_ECDSA_WITH_SHA384 {
        get_ec_curve_sha(&public_key.algorithm, 384)
            .ok_or(X509Error::SignatureUnsupportedAlgorithm)?
    } else if *signature_algorithm == OID_SIG_ECDSA_WITH_SHA512 {
        get_ec_curve_sha(&public_key.algorithm, 512)
            .ok_or(X509Error::SignatureUnsupportedAlgorithm)?
    } else if *signature_algorithm == OID_SIG_ED25519 {
        &signature::ED25519
    } else {
        #[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
        {
            let verification_alg = get_ml_dsa_verification_algo(signature_algorithm)
                .ok_or(X509Error::SignatureUnsupportedAlgorithm)?;
            // RFC 9881 section 2: "The contents of the parameters component for each algorithm
            // MUST be absent."
            if signature_algorithm_parameters.is_some() || public_key.algorithm.parameters.is_some()
            {
                return Err(X509Error::InvalidAlgorithmIdentifier);
            }
            verification_alg
        }
        #[cfg(not(any(feature = "verify-aws", feature = "verify-aws-fips")))]
        return Err(X509Error::SignatureUnsupportedAlgorithm);
    };
    // get public key
    let key = signature::UnparsedPublicKey::new(
        verification_alg,
        public_key.subject_public_key.as_raw_slice(),
    );
    // verify signature
    key.verify(raw_data, signature_value.as_raw_slice())
        .or(Err(X509Error::SignatureVerificationError))
}

/// Get the verification algorithm for an ML-DSA signature (RFC 9881), if any.
#[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
fn get_ml_dsa_verification_algo(
    signature_algorithm: &asn1_rs::Oid,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    if *signature_algorithm == OID_SIG_ML_DSA_44 {
        Some(&signature::ML_DSA_44)
    } else if *signature_algorithm == OID_SIG_ML_DSA_65 {
        Some(&signature::ML_DSA_65)
    } else if *signature_algorithm == OID_SIG_ML_DSA_87 {
        Some(&signature::ML_DSA_87)
    } else {
        None
    }
}

/// Find the verification algorithm for the given EC curve and SHA digest size
///
/// Not all algorithms are supported, we are limited to what `aws_lc_rs`  or `ring`supports.
fn get_ec_curve_sha(
    pubkey_alg: &AlgorithmIdentifier,
    sha_len: usize,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    let curve_oid = pubkey_alg.parameters.as_ref()?.as_oid().ok()?;
    if curve_oid == OID_EC_P256 {
        match sha_len {
            256 => Some(&signature::ECDSA_P256_SHA256_ASN1),
            384 => Some(&signature::ECDSA_P256_SHA384_ASN1),
            _ => None,
        }
    } else if curve_oid == OID_NIST_EC_P384 {
        match sha_len {
            256 => Some(&signature::ECDSA_P384_SHA256_ASN1),
            384 => Some(&signature::ECDSA_P384_SHA384_ASN1),
            _ => None,
        }
    } else {
        #[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
        {
            if curve_oid == OID_NIST_EC_P521 {
                match sha_len {
                    256 => Some(&signature::ECDSA_P521_SHA256_ASN1),
                    384 => Some(&signature::ECDSA_P521_SHA384_ASN1),
                    512 => Some(&signature::ECDSA_P521_SHA512_ASN1),
                    _ => None,
                }
            } else {
                None
            }
        }
        #[cfg(not(any(feature = "verify-aws", feature = "verify-aws-fips")))]
        {
            None
        }
    }
}

/// Find the verification algorithm for the given RSA-PSS parameters
///
/// Not all algorithms are supported, we are limited to what `aws_lc_rs` or `ring` supports.
/// Notably, the SHA-1 hash algorithm is not supported.
fn get_rsa_pss_verification_algo(
    params: &Option<Any>,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    let params = params.as_ref()?;
    let (_, params) =
        RsaSsaPssParams::from_der_content(&params.header, params.data.clone()).ok()?;
    let hash_algo = params.hash_algorithm_oid();

    if *hash_algo == OID_NIST_HASH_SHA256 {
        Some(&signature::RSA_PSS_2048_8192_SHA256)
    } else if *hash_algo == OID_NIST_HASH_SHA384 {
        Some(&signature::RSA_PSS_2048_8192_SHA384)
    } else if *hash_algo == OID_NIST_HASH_SHA512 {
        Some(&signature::RSA_PSS_2048_8192_SHA512)
    } else {
        None
    }
}
