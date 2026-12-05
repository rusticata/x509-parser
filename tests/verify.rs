#![cfg(any(
    feature = "verify",
    feature = "verify-aws",
    feature = "verify-aws-fips"
))]

use x509_parser::parse_x509_certificate;

static CA_DER: &[u8] = include_bytes!("../assets/IGC_A.der");
static CA_LETSENCRYPT_X3: &[u8] = include_bytes!("../assets/lets-encrypt-x3-cross-signed.der");
static CERT_DER: &[u8] = include_bytes!("../assets/certificate.der");

#[test]
fn test_signature_verification() {
    // for a root CA, verify self-signature
    let (_, x509_ca) = parse_x509_certificate(CA_DER).expect("could not parse certificate");
    let res = x509_ca.verify_signature(None);
    eprintln!("Verification: {res:?}");
    assert!(res.is_ok());

    // for a standard certificate, first load the authority, then the certificate, and verify it
    let (_, x509_ca) =
        parse_x509_certificate(CA_LETSENCRYPT_X3).expect("could not parse certificate");
    let (_, x509_cert) = parse_x509_certificate(CERT_DER).expect("could not parse certificate");
    let res = x509_cert.verify_signature(Some(&x509_ca.tbs_certificate.subject_pki));
    eprintln!("Verification: {res:?}");
    assert!(res.is_ok());
}

static ED25519_DER: &[u8] = include_bytes!("../assets/ed25519.der");

#[test]
fn test_signature_verification_ed25519() {
    // this certificate is self-signed
    let (_, x509_ca) = parse_x509_certificate(ED25519_DER).expect("could not parse certificate");
    let res = x509_ca.verify_signature(None);
    eprintln!("Verification: {res:?}");
    assert!(res.is_ok());
}

static RSA_PSS_SELF_SIGNED_SHA256: &[u8] =
    include_bytes!("../assets/rsa-pss/self_signed_sha256.der");
static RSA_PSS_SELF_SIGNED_SHA384: &[u8] =
    include_bytes!("../assets/rsa-pss/self_signed_sha384.der");
static RSA_PSS_SELF_SIGNED_SHA512: &[u8] =
    include_bytes!("../assets/rsa-pss/self_signed_sha512.der");

#[test]
fn test_signature_verification_rsa_pss_sha256() {
    let (_, x509) =
        parse_x509_certificate(RSA_PSS_SELF_SIGNED_SHA256).expect("could not parse certificate");
    let res = x509.verify_signature(None);
    eprintln!("Verification: {res:?}");
    assert!(res.is_ok());
}

#[test]
fn test_signature_verification_rsa_pss_sha384() {
    let (_, x509) =
        parse_x509_certificate(RSA_PSS_SELF_SIGNED_SHA384).expect("could not parse certificate");
    let res = x509.verify_signature(None);
    eprintln!("Verification: {res:?}");
    assert!(res.is_ok());
}

#[test]
fn test_signature_verification_rsa_pss_sha512() {
    let (_, x509) =
        parse_x509_certificate(RSA_PSS_SELF_SIGNED_SHA512).expect("could not parse certificate");
    let res = x509.verify_signature(None);
    eprintln!("Verification: {res:?}");
    assert!(res.is_ok());
}

#[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
static P521_SELF_SIGNED_DER: &[u8] = include_bytes!("../assets/p521-selfsigned.der");

#[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
#[test]
fn test_signature_verification_p521() {
    let (_, x509_ca) =
        parse_x509_certificate(P521_SELF_SIGNED_DER).expect("could not parse certificate");
    let res = x509_ca.verify_signature(None);
    eprintln!("Verification: {res:?}");
    assert!(res.is_ok());
}

#[cfg(any(feature = "verify-aws", feature = "verify-aws-fips"))]
mod ml_dsa {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::error::X509Error;
    use x509_parser::parse_x509_certificate;
    use x509_parser::prelude::FromDer;
    use x509_parser::x509::AlgorithmIdentifier;

    static ML_DSA_44_SELF_SIGNED: &[u8] =
        include_bytes!("../assets/ml-dsa/ml-dsa-44-selfsigned.der");
    static ML_DSA_65_SELF_SIGNED: &[u8] =
        include_bytes!("../assets/ml-dsa/ml-dsa-65-selfsigned.der");
    static ML_DSA_87_SELF_SIGNED: &[u8] =
        include_bytes!("../assets/ml-dsa/ml-dsa-87-selfsigned.der");
    static ML_DSA_44_CSR: &[u8] = include_bytes!("../assets/ml-dsa/ml-dsa-44.csr");
    static ML_DSA_65_CSR: &[u8] = include_bytes!("../assets/ml-dsa/ml-dsa-65.csr");
    static ML_DSA_87_CSR: &[u8] = include_bytes!("../assets/ml-dsa/ml-dsa-87.csr");

    #[test]
    fn test_signature_verification_ml_dsa_certificates() {
        for der in [
            ML_DSA_44_SELF_SIGNED,
            ML_DSA_65_SELF_SIGNED,
            ML_DSA_87_SELF_SIGNED,
        ] {
            let (_, cert) = parse_x509_certificate(der).expect("could not parse certificate");
            let res = cert.verify_signature(None);
            eprintln!("Verification: {res:?}");
            assert!(res.is_ok());
        }
    }

    #[test]
    fn test_signature_verification_ml_dsa_csrs() {
        for der in [ML_DSA_44_CSR, ML_DSA_65_CSR, ML_DSA_87_CSR] {
            let (_, csr) = X509CertificationRequest::from_der(der).expect("could not parse CSR");
            let res = csr.verify_signature();
            eprintln!("Verification: {res:?}");
            assert!(res.is_ok());
        }
    }

    #[test]
    fn test_signature_verification_ml_dsa_tampered() {
        // The signature BIT STRING is the last element of the certificate, so flipping the final
        // byte corrupts the signature and nothing else.
        let mut der = ML_DSA_65_SELF_SIGNED.to_vec();
        *der.last_mut().unwrap() ^= 0x01;
        let (_, cert) = parse_x509_certificate(&der).expect("could not parse certificate");
        assert_eq!(
            cert.verify_signature(None),
            Err(X509Error::SignatureVerificationError)
        );
    }

    #[test]
    fn test_signature_verification_ml_dsa_key_of_another_parameter_set() {
        // An ML-DSA-65 signature checked against an ML-DSA-44 key is refused before the key
        // reaches the verifier.
        let (_, signed) = parse_x509_certificate(ML_DSA_65_SELF_SIGNED).unwrap();
        let (_, other) = parse_x509_certificate(ML_DSA_44_SELF_SIGNED).unwrap();
        assert_eq!(
            signed.verify_signature(Some(other.public_key())),
            Err(X509Error::SignatureVerificationError)
        );
    }

    #[test]
    fn test_signature_verification_ml_dsa_parameters_must_be_absent() {
        // RFC 9881 section 2: the AlgorithmIdentifier parameters MUST be absent.
        let (_, cert) = parse_x509_certificate(ML_DSA_44_SELF_SIGNED).unwrap();
        let null =
            asn1_rs::Any::from_tag_and_data(asn1_rs::Tag::Null, asn1_rs::Input::from_slice(&[]));
        let with_parameters =
            AlgorithmIdentifier::new(cert.signature_algorithm.algorithm.clone(), Some(null));
        assert_eq!(
            x509_parser::verify::verify_signature(
                cert.public_key(),
                &with_parameters,
                &cert.signature_value,
                cert.tbs_certificate.as_ref(),
            ),
            Err(X509Error::InvalidAlgorithmIdentifier)
        );
    }
}
