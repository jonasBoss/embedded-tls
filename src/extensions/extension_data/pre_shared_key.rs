use crate::buffer::CryptoBuffer;

use crate::TlsError;
use crate::parse_buffer::{ParseBuffer, ParseError};
use crate::parse_encode::{
    Encode, Local, Parse, Remote, StorageType, TypeTree, ZeroCopyList, make_zerocopy_list,
};

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PskIdentity<'a> {
    pub identity: &'a [u8],
    pub obfuscated_ticket_age: u32,
}

impl<'a> PskIdentity<'a> {
    pub(crate) fn external(identity: &'a [u8]) -> Self {
        Self {
            identity,
            // set this to zero as per RFC for externaly established identities
            obfuscated_ticket_age: 0,
        }
    }
}

impl<'a> Parse<'a> for PskIdentity<'a> {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
        let len = buf.read_u16()? as usize;
        Ok(Self {
            identity: buf.slice(len)?.as_slice(),
            obfuscated_ticket_age: buf.read_u32()?,
        })
    }
}

impl Encode for PskIdentity<'_> {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.with_u16_length(|buf| buf.extend_from_slice(self.identity))
            .map_err(|_| TlsError::EncodeError)?;
        buf.push_u32(self.obfuscated_ticket_age)
    }
}

make_zerocopy_list! {
    pub struct PskIdentityList<'a, Location>(PskIdentity<'a>);
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Binders<'a, Location>(Location::Binders<'a>)
where
    Location: StorageType;

impl<'a> Parse<'a> for Binders<'a, Remote> {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
        let len = buf.read_u16()? as usize;
        let mut buf = buf.slice(len)?;
        Ok(Self(ZeroCopyList::parse(&mut buf)?))
    }
}

impl<'a> Binders<'a, Remote> {
    #[allow(unused)] // todo: this will be required for the server
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> {
        self.0.iter().map(|s| s.0)
    }
    pub fn len(&self) -> usize {
        self.0.iter().count()
    }
}

impl<T: Iterator<Item = u8>> Encode for Binders<'_, Local<T>> {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.with_u16_length(|buf| {
            for len in self.0 {
                buf.push(len)?;
                for _ in 0..len {
                    buf.push(0)?;
                }
            }
            Ok(())
        })
    }
}

impl<'a, T: Iterator<Item = u8>> Binders<'a, Local<T>> {
    pub fn placeholders(iter: T) -> Self {
        Self(iter)
    }
}

// todo: create the impl with a macro. add debug, clone, eq, defmt::format to the macro
pub struct PreSharedKeyClientHello<'a, Location>
where
    Location: StorageType,
{
    pub identities: PskIdentityList<'a, Location::Left>,
    /// The list of binders must be the same lenght as the list of identities.
    /// For encoding these just reserve space in the buffer, as the binders are calculated seperately.
    pub binders: Binders<'a, <Location::Right as StorageType>::Left>,
}

impl<'a, T1: StorageType, T2: StorageType> PreSharedKeyClientHello<'a, TypeTree<T1, TypeTree<T2>>> {
    pub fn new(identities: PskIdentityList<'a, T1>, binders: Binders<'a, T2>) -> Self
    where
        PskIdentityList<'a, T1>: Encode,
        Binders<'a, T2>: Encode,
    {
        Self {
            identities,
            binders,
        }
    }
}

impl<'a> Parse<'a> for PreSharedKeyClientHello<'a, Remote> {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, TlsError> {
        let len = buf.read_u16()? as usize;
        let mut ident_buf = buf.slice(len)?;
        let len = buf.read_u16()? as usize;
        let mut bind_buf = buf.slice(len)?;
        let this = Self {
            identities: PskIdentityList::parse(&mut ident_buf)?,
            binders: Binders::parse(&mut bind_buf)?,
        };
        if this.binders.len() == this.identities.len() {
            Ok(this)
        } else {
            Err(ParseError::InvalidData.into())
        }
    }
}

impl<'a, T1: StorageType, T2: StorageType> Encode
    for PreSharedKeyClientHello<'a, TypeTree<T1, TypeTree<T2>>>
where
    PskIdentityList<'a, T1>: Encode,
    Binders<'a, T2>: Encode,
{
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        let Self {
            identities,
            binders,
        } = self;
        identities.encode(buf)?;
        binders.encode(buf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PreSharedKeyServerHello {
    pub selected_identity: u16,
}

impl Parse<'_> for PreSharedKeyServerHello {
    fn parse(buf: &mut ParseBuffer) -> Result<Self, TlsError> {
        Ok(Self {
            selected_identity: buf.read_u16()?,
        })
    }
}
impl Encode for PreSharedKeyServerHello {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        buf.push_u16(self.selected_identity)
            .map_err(|_| TlsError::EncodeError)
    }
}
