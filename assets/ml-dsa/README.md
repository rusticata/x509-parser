# ML-DSA test fixtures

A self-signed certificate and a CSR for each of ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204,
profiled for X.509 by RFC 9881), used by `tests/verify.rs`.

Generated with rcgen 0.14.11 (`PKCS_ML_DSA_44/65/87`, through aws-lc-rs) by this program:

```rust
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87};

fn main() {
    for (name, alg) in [("44", &PKCS_ML_DSA_44), ("65", &PKCS_ML_DSA_65), ("87", &PKCS_ML_DSA_87)] {
        let key = KeyPair::generate_for(alg).unwrap();
        let params = CertificateParams::new(vec![format!("ml-dsa-{name}.example")]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(format!("ml-dsa-{name}-selfsigned.der"), cert.der()).unwrap();
        let csr = params.serialize_request(&key).unwrap();
        std::fs::write(format!("ml-dsa-{name}.csr"), csr.der()).unwrap();
    }
}
```
