use crate::{
    TlsError,
    buffer::CryptoBuffer,
    handshake::LEGACY_VERSION,
    parse_buffer::{ParseBuffer, ParseError},
    parse_encode::{Encode, Parse},
};

#[derive(Debug)]
pub struct SessionID;

impl<'a> Parse<'a> for SessionID {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, ParseError> {
        let len = buf.read_u8()?;
        if !(0u8..=32).contains(&len) {
            return Err(ParseError::InvalidData);
        };
        buf.slice(len as usize)?;
        Ok(SessionID)
    }
}

impl Encode for SessionID {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.push(0)
    }
}

#[derive(Debug)]
pub struct LegacyVersion;

impl<'a> Parse<'a> for LegacyVersion {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, ParseError> {
        buf.read_u16()?;
        Ok(LegacyVersion)
    }
}

impl Encode for LegacyVersion {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.push_u16(LEGACY_VERSION)
    }
}

#[derive(Debug)]
pub struct Compression;
impl<'a> Parse<'a> for Compression {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, ParseError> {
        let len = buf.read_u8()?;
        let null = buf.read_u8()?;
        if len != 1 || null != 0 {
            return Err(ParseError::InvalidData);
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
