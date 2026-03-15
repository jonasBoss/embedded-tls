use crate::{
    TlsError,
    buffer::CryptoBuffer,
    handshake::LEGACY_VERSION,
    parse_buffer::ParseBuffer,
    parse_encode::{Encode, Parse},
};

/// `legacy_session_id` from [RFC8446 Section 4.1.4](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2)
///
/// `opaque legacy_session_id<0..32>;`
#[derive(Debug)]
pub struct SessionID;

impl<'a> Parse<'a> for SessionID {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
        let len = buf.read_u8()?;
        if !(0u8..=32).contains(&len) {
            warn!("Read `legacy_session_id` with `length > 32` : {}", len);
            return Err(TlsError::DecodeError);
        };
        buf.slice(len as usize)?;
        Ok(SessionID)
    }
}

impl Encode for SessionID {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        // "In compatibility mode (see Appendix D.4), this field MUST be non-empty, [...].
        // Otherwise, it MUST be set as a zero-length vector
        // (i.e., a zero-valued single byte length field)."
        buf.push(0)
    }
}

#[derive(Debug)]
pub struct LegacyVersion;

impl<'a> Parse<'a> for LegacyVersion {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
        buf.read_u16()?;
        Ok(LegacyVersion)
    }
}

impl Encode for LegacyVersion {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.push_u16(LEGACY_VERSION)
    }
}

/// `legacy_compression_methods` from [RFC8446 Section 4.1.4](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.2)
///
/// `opaque legacy_compression_methods<1..2^8-1>;`
#[derive(Debug)]
pub struct Compression;
impl<'a> Parse<'a> for Compression {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
        // "For every TLS 1.3 ClientHello, this vector MUST contain exactly one byte, set to zero.
        // If a TLS 1.3 ClientHello is received with any other value in this
        // field, the server MUST abort the handshake with an "illegal_parameter" alert."
        let len = buf.read_u8()?;
        let null = buf.read_u8()?;
        if len != 1 || null != 0 {
            return Err(TlsError::AbortHandshake(
                crate::alert::AlertLevel::Fatal,
                crate::alert::AlertDescription::IllegalParameter,
            ));
        }
        Ok(Compression)
    }
}

impl Encode for Compression {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.push(1)?; // len
        buf.push(0) // no compression
    }
}
