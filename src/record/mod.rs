pub type Encrypted = bool;

mod local;
mod remote;

pub use local::ClientRecord;
pub use local::ClientRecordHeader;
pub use remote::RecordHeader;
pub use remote::ServerRecord;
