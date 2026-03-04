pub type Encrypted = bool;

mod local;
mod remote;

pub use local::ClientRecord as LocalClientRecord;
pub use local::RecordHeader as LocalRecordHeader;
pub use remote::RecordHeader as RemoteRecordHeader;
pub use remote::ServerRecord as RemoteServerRecord;
