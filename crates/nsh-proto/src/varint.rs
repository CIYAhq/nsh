//! RFC 9000 Section 16 variable-length integer encoding and decoding.

use bytes::BufMut;

use crate::error::{ProtocolError, Result};

/// Maximum value representable in an RFC 9000 variable-length integer (`2^62 - 1`).
pub const VARINT_MAX: u64 = (1u64 << 62) - 1;

/// Maximum value encoded in 1 byte (`2^6 - 1 = 63`).
pub const VARINT_1B_MAX: u64 = (1u64 << 6) - 1;

/// Maximum value encoded in 2 bytes (`2^14 - 1 = 16_383`).
pub const VARINT_2B_MAX: u64 = (1u64 << 14) - 1;

/// Maximum value encoded in 4 bytes (`2^30 - 1 = 1_073_741_823`).
pub const VARINT_4B_MAX: u64 = (1u64 << 30) - 1;

/// Returns the canonical encoded length (1, 2, 4, or 8 bytes) of `val`,
/// or [`ProtocolError::VarintOverflow`] if `val > VARINT_MAX`.
#[inline]
pub fn varint_len(val: u64) -> Result<usize> {
    if val <= VARINT_1B_MAX {
        Ok(1)
    } else if val <= VARINT_2B_MAX {
        Ok(2)
    } else if val <= VARINT_4B_MAX {
        Ok(4)
    } else if val <= VARINT_MAX {
        Ok(8)
    } else {
        Err(ProtocolError::VarintOverflow(val))
    }
}

/// Encodes `val` as a canonical RFC 9000 variable-length integer into `buf`.
///
/// Returns the number of bytes written (1, 2, 4, or 8).
#[inline]
pub fn encode_varint(val: u64, buf: &mut impl BufMut) -> Result<usize> {
    if val <= VARINT_1B_MAX {
        buf.put_u8(val as u8);
        Ok(1)
    } else if val <= VARINT_2B_MAX {
        buf.put_u16((val as u16) | 0x4000);
        Ok(2)
    } else if val <= VARINT_4B_MAX {
        buf.put_u32((val as u32) | 0x8000_0000);
        Ok(4)
    } else if val <= VARINT_MAX {
        buf.put_u64(val | 0xC000_0000_0000_0000);
        Ok(8)
    } else {
        Err(ProtocolError::VarintOverflow(val))
    }
}

/// Decodes an RFC 9000 variable-length integer from the start of `input`.
///
/// Returns `(value, bytes_consumed)` on success, or [`ProtocolError::UnexpectedEof`]
/// if `input` does not contain enough bytes.
#[inline]
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize)> {
    let first = *input.first().ok_or(ProtocolError::UnexpectedEof)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if input.len() < len {
        return Err(ProtocolError::UnexpectedEof);
    }

    let mut val = u64::from(first & 0x3F);
    for &byte in &input[1..len] {
        val = (val << 8) | u64::from(byte);
    }
    Ok((val, len))
}

/// Convenience helper that decodes a varint and advances the slice cursor.
#[inline]
pub fn read_varint(cursor: &mut &[u8]) -> Result<u64> {
    let (val, len) = decode_varint(cursor)?;
    *cursor = &cursor[len..];
    Ok(val)
}

#[cfg(test)]
mod tests {
    use bytes::BytesMut;

    use super::*;

    #[test]
    fn rfc9000_test_vectors() {
        // RFC 9000 Appendix A.1 test vectors
        let cases: &[(&[u8], u64)] = &[
            (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 151_288_809_941_952_652),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ];

        for &(expected_bytes, value) in cases {
            let mut buf = BytesMut::new();
            let written = encode_varint(value, &mut buf).unwrap();
            assert_eq!(written, expected_bytes.len());
            assert_eq!(&buf[..], expected_bytes);

            let (decoded, consumed) = decode_varint(expected_bytes).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(consumed, expected_bytes.len());
        }

        // Non-minimal encoding allowed on decode per RFC 9000 §16 (37 in 2 bytes)
        let (decoded, consumed) = decode_varint(&[0x40, 0x25]).unwrap();
        assert_eq!(decoded, 37);
        assert_eq!(consumed, 2);
    }

    #[test]
    fn boundary_values_roundtrip() {
        let boundaries: &[(u64, usize)] = &[
            (0, 1),
            (1, 1),
            (VARINT_1B_MAX, 1),
            (VARINT_1B_MAX + 1, 2),
            (VARINT_2B_MAX, 2),
            (VARINT_2B_MAX + 1, 4),
            (VARINT_4B_MAX, 4),
            (VARINT_4B_MAX + 1, 8),
            (VARINT_MAX, 8),
        ];

        for &(val, expected_len) in boundaries {
            assert_eq!(varint_len(val).unwrap(), expected_len);
            let mut buf = Vec::new();
            let n = encode_varint(val, &mut buf).unwrap();
            assert_eq!(n, expected_len);
            assert_eq!(buf.len(), expected_len);

            let (decoded, consumed) = decode_varint(&buf).unwrap();
            assert_eq!(decoded, val);
            assert_eq!(consumed, expected_len);
        }
    }

    #[test]
    fn overflow_and_eof_errors() {
        let mut buf = Vec::new();
        assert_eq!(
            encode_varint(VARINT_MAX + 1, &mut buf),
            Err(ProtocolError::VarintOverflow(VARINT_MAX + 1))
        );
        assert_eq!(
            encode_varint(u64::MAX, &mut buf),
            Err(ProtocolError::VarintOverflow(u64::MAX))
        );
        assert_eq!(
            varint_len(VARINT_MAX + 1),
            Err(ProtocolError::VarintOverflow(VARINT_MAX + 1))
        );

        // Empty and truncated buffers
        assert_eq!(decode_varint(&[]), Err(ProtocolError::UnexpectedEof));
        assert_eq!(decode_varint(&[0x40]), Err(ProtocolError::UnexpectedEof));
        assert_eq!(decode_varint(&[0x80, 0x01, 0x02]), Err(ProtocolError::UnexpectedEof));
        assert_eq!(
            decode_varint(&[0xC0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
            Err(ProtocolError::UnexpectedEof)
        );
    }

    #[test]
    fn read_varint_advances_cursor() {
        let mut buf = Vec::new();
        encode_varint(42, &mut buf).unwrap();
        encode_varint(16_384, &mut buf).unwrap();
        encode_varint(VARINT_MAX, &mut buf).unwrap();

        let mut cursor = buf.as_slice();
        assert_eq!(read_varint(&mut cursor).unwrap(), 42);
        assert_eq!(read_varint(&mut cursor).unwrap(), 16_384);
        assert_eq!(read_varint(&mut cursor).unwrap(), VARINT_MAX);
        assert!(cursor.is_empty());
        assert_eq!(read_varint(&mut cursor), Err(ProtocolError::UnexpectedEof));
    }
}
