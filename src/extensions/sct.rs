//! Certificate transparency [RFC6962](https://datatracker.ietf.org/doc/html/rfc6962)
//!
//! Code borrowed from tls-parser crate (file <https://github.com/rusticata/tls-parser/blob/tls-parser-0.11.0/src/certificate_transparency.rs>)

use std::convert::TryInto;

use asn1_rs::{DerParser, Error, Input};
use nom::bytes::streaming::take;
use nom::combinator::{all_consuming, complete, map_parser};
use nom::multi::{length_data, many1};
use nom::number::streaming::{be_u16, be_u64, be_u8};
use nom::{Err, IResult, Parser as _};

use crate::error::X509Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCertificateTimestamp<'a> {
    pub version: CtVersion,
    pub id: CtLogID<'a>,
    pub timestamp: u64,
    pub extensions: CtExtensions<'a>,
    pub signature: DigitallySigned<'a>,
}

/// Certificate Transparency Version as defined in
/// [RFC6962 Section 3.2](https://datatracker.ietf.org/doc/html/rfc6962#section-3.2)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtVersion(pub u8);

impl CtVersion {
    pub const V1: CtVersion = CtVersion(0);
}

/// LogID as defined in
/// [RFC6962 Section 3.2](https://datatracker.ietf.org/doc/html/rfc6962#section-3.2)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtLogID<'a> {
    pub key_id: &'a [u8; 32],
}

/// CtExtensions as defined in
/// [RFC6962 Section 3.2](https://datatracker.ietf.org/doc/html/rfc6962#section-3.2)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtExtensions<'a>(pub &'a [u8]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigitallySigned<'a> {
    pub hash_alg_id: u8,
    pub sign_alg_id: u8,
    pub data: &'a [u8],
}

/// Parses a list of Signed Certificate Timestamp entries
pub fn parse_ct_signed_certificate_timestamp_list(
    input: Input,
) -> IResult<Input, Vec<SignedCertificateTimestamp>, X509Error> {
    let (rem, b) = <&[u8]>::parse_der(input).map_err(Err::convert)?;

    let (b, sct_len) = be_u16(b)?;
    let (_, sct_list) = all_consuming(map_parser(
        take(sct_len as usize),
        all_consuming(many1(complete(parse_ct_signed_certificate_timestamp))),
    ))
    .parse(b)
    .map_err(Err::convert)?;

    Ok((rem, sct_list))
}

/// Parses as single Signed Certificate Timestamp entry
pub fn parse_ct_signed_certificate_timestamp(
    i: &[u8],
) -> IResult<&[u8], SignedCertificateTimestamp<'_>, Error> {
    map_parser(
        length_data(be_u16),
        all_consuming(parse_ct_signed_certificate_timestamp_content),
    )
    .parse(i)
}

pub(crate) fn parse_ct_signed_certificate_timestamp_content(
    i: &[u8],
) -> IResult<&[u8], SignedCertificateTimestamp<'_>, Error> {
    let (i, version) = be_u8(i)?;
    let (i, id) = parse_log_id(i)?;
    let (i, timestamp) = be_u64(i)?;
    let (i, extensions) = parse_ct_extensions(i)?;
    let (i, signature) = parse_digitally_signed(i)?;
    let sct = SignedCertificateTimestamp {
        version: CtVersion(version),
        id,
        timestamp,
        extensions,
        signature,
    };
    Ok((i, sct))
}

// Safety: cannot fail, take() returns exactly 32 bytes
fn parse_log_id(i: &[u8]) -> IResult<&[u8], CtLogID<'_>, Error> {
    let (i, key_id) = take(32usize)(i)?;
    Ok((
        i,
        CtLogID {
            key_id: key_id
                .try_into()
                .expect("take(32) is in sync with key_id size"),
        },
    ))
}

fn parse_ct_extensions(i: &[u8]) -> IResult<&[u8], CtExtensions<'_>, Error> {
    let (i, ext_len) = be_u16(i)?;
    let (i, ext_data) = take(ext_len as usize)(i)?;
    Ok((i, CtExtensions(ext_data)))
}

fn parse_digitally_signed(i: &[u8]) -> IResult<&[u8], DigitallySigned<'_>, Error> {
    let (i, hash_alg_id) = be_u8(i)?;
    let (i, sign_alg_id) = be_u8(i)?;
    let (i, data) = length_data(be_u16).parse(i)?;
    let signed = DigitallySigned {
        hash_alg_id,
        sign_alg_id,
        data,
    };
    Ok((i, signed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sct_content() -> Vec<u8> {
        let mut content = vec![CtVersion::V1.0];
        content.extend_from_slice(&[0x11; 32]);
        content.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        content.extend_from_slice(&0u16.to_be_bytes());
        content.extend_from_slice(&[4, 3]);
        content.extend_from_slice(&4u16.to_be_bytes());
        content.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        content
    }

    fn serialized_sct(content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(content);
        out
    }

    fn sct_list_der(list: &[u8]) -> Vec<u8> {
        let mut content = Vec::new();
        content.extend_from_slice(&(list.len() as u16).to_be_bytes());
        content.extend_from_slice(list);
        let mut der = vec![0x04, content.len() as u8];
        der.extend_from_slice(&content);
        der
    }

    #[test]
    fn parse_valid_sct_list() {
        let serialized = serialized_sct(&sct_content());
        let der = sct_list_der(&serialized);

        let (rem, parsed) =
            parse_ct_signed_certificate_timestamp_list(Input::from(&der)).expect("valid SCT list");
        assert!(rem.is_empty());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].version, CtVersion::V1);
        assert_eq!(parsed[0].timestamp, 0x0102_0304_0506_0708);
        assert_eq!(parsed[0].signature.data, &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn reject_empty_sct_list() {
        let der = sct_list_der(&[]);
        assert!(parse_ct_signed_certificate_timestamp_list(Input::from(&der)).is_err());
    }

    #[test]
    fn reject_trailing_bytes_after_sct_list() {
        let serialized = serialized_sct(&sct_content());
        let mut content = Vec::new();
        content.extend_from_slice(&(serialized.len() as u16).to_be_bytes());
        content.extend_from_slice(&serialized);
        content.push(0);
        let mut der = vec![0x04, content.len() as u8];
        der.extend_from_slice(&content);

        assert!(parse_ct_signed_certificate_timestamp_list(Input::from(&der)).is_err());
    }

    #[test]
    fn reject_trailing_bytes_inside_sct_list() {
        let serialized = serialized_sct(&sct_content());
        let mut list = serialized;
        list.push(0);
        let der = sct_list_der(&list);

        // The list length includes the trailing byte, so the first SCT parses but
        // the list parser must reject the unconsumed byte.
        assert!(parse_ct_signed_certificate_timestamp_list(Input::from(&der)).is_err());
    }

    #[test]
    fn reject_trailing_bytes_inside_sct_entry() {
        let mut content = sct_content();
        content.push(0);
        let serialized = serialized_sct(&content);

        assert!(parse_ct_signed_certificate_timestamp(&serialized).is_err());
    }
}
