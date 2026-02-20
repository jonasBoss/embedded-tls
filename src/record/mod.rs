pub type Encrypted = bool;

mod local;
mod remote;

pub use local::ClientRecord as LocalClientRecord;
pub use local::RecordHeader as LocalRecordHeader;
pub use remote::RecordHeader as RemoteRecordHeader;
pub use remote::ServerRecord as RemoteServerRecord;

use crate::TlsCipherSuite;
use crate::TlsError;
use crate::content_types::ContentType;

pub trait RemoteRecord<'a>: Sized {
    type CipherSuite: TlsCipherSuite;

    fn content_type(&self) -> ContentType;
    fn decode(
        header: RemoteRecordHeader,
        data: &'a mut [u8],
        digest: &mut <Self::CipherSuite as TlsCipherSuite>::Hash,
    ) -> Result<Self, TlsError>;
}
