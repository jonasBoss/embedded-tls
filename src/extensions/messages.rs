use crate::{
    extensions::{
        extension_data::{
            key_share::{KeyShareClientHello, KeyShareServerHello},
            max_fragment_length::MaxFragmentLength,
            pre_shared_key::{PreSharedKeyClientHello, PreSharedKeyServerHello},
            psk_key_exchange_modes::PskKeyExchangeModes,
            server_name::{ServerNameList, ServerNameResponse},
            signature_algorithms::SignatureAlgorithms,
            signature_algorithms_cert::SignatureAlgorithmsCert,
            supported_groups::SupportedGroups,
            supported_versions::{SupportedVersionsClientHello, SupportedVersionsServerHello},
            unimplemented::Unimplemented,
        },
        extension_group_macro::{extension_group, extension_group2},
    },
    parse_encode::StorageType,
};

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with CH
extension_group! {
    pub enum ClientHelloExtension<'a, Location> {
        ServerName(ServerNameList<'a, Location>),
        SupportedVersions(SupportedVersionsClientHello<'a, Location>),
        SignatureAlgorithms(SignatureAlgorithms<'a, Location>),
        SupportedGroups(SupportedGroups<'a, Location>),
        KeyShare(KeyShareClientHello<'a, Location>),
        PreSharedKey(PreSharedKeyClientHello<'a, Location>),
        PskKeyExchangeModes(PskKeyExchangeModes<'a, Location>),
        SignatureAlgorithmsCert(SignatureAlgorithmsCert<'a, Location>),
        MaxFragmentLength(MaxFragmentLength),
        StatusRequest(Unimplemented<'a>),
        UseSrtp(Unimplemented<'a>),
        Heartbeat(Unimplemented<'a>),
        ApplicationLayerProtocolNegotiation(Unimplemented<'a>),
        SignedCertificateTimestamp(Unimplemented<'a>),
        ClientCertificateType(Unimplemented<'a>),
        ServerCertificateType(Unimplemented<'a>),
        Padding(Unimplemented<'a>),
        EarlyData(Unimplemented<'a>),
        Cookie(Unimplemented<'a>),
        CertificateAuthorities(Unimplemented<'a>),
        PostHandshakeAuth(Unimplemented<'a>)
    }
}

// mod macro_output {

//     use crate::{
//         extensions::{
//             ExtensionType,
//             extension_data::{
//                 server_name::ServerNameList, supported_versions::SupportedVersionsClientHello,
//             },
//         },
//         parse_encode::{Parse, Remote},
//     };

//     impl<'a> Parse<'a> for super::ClientHelloExtensions<'a, Remote> {
//         fn parse(
//             buf: &mut crate::parse_buffer::ParseBuffer<'a>,
//         ) -> Result<Self, crate::parse_buffer::ParseError> {
//             let mut server_name = None;
//             let mut supported_versions = None;

//             let len = buf.read_u16()? as usize;
//             let mut buf = buf.slice(len)?;

//             while buf.remaining() > 0 {
//                 let ext_type = ExtensionType::parse(&mut buf)?;
//                 let ext_len = buf.read_u16()? as usize;
//                 match ext_type {
//                     ExtensionType::ServerName => {
//                         if server_name.is_some() {
//                             return Err(crate::parse_buffer::ParseError::InvalidData);
//                         }
//                         server_name = Some(ServerNameList::parse(&mut buf.slice(ext_len)?)?);
//                     }
//                     ExtensionType::SupportedVersions => {
//                         if supported_versions.is_some() {
//                             return Err(crate::parse_buffer::ParseError::InvalidData);
//                         }
//                         supported_versions = Some(SupportedVersionsClientHello::parse(
//                             &mut buf.slice(ext_len)?,
//                         )?);
//                     }
//                     _ => return Err(crate::parse_buffer::ParseError::InvalidData),
//                 };
//             }

//             Ok(Self {
//                 server_name: server_name,
//                 supported_versions: supported_versions
//                     .ok_or(crate::parse_buffer::ParseError::InvalidData)?,
//             })
//         }
//     }
// }

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with SH
extension_group! {
    pub enum ServerHelloExtension<'a> {
        KeyShare(KeyShareServerHello<'a>),
        PreSharedKey(PreSharedKeyServerHello),
        Cookie(Unimplemented<'a>), // temporary so we don't trip up on HelloRetryRequests
        SupportedVersions(SupportedVersionsServerHello)
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with EE
extension_group! {
    pub enum EncryptedExtensionsExtension<'a, Location> {
        ServerName(ServerNameResponse),
        MaxFragmentLength(MaxFragmentLength),
        SupportedGroups(SupportedGroups<'a, Location>),
        UseSrtp(Unimplemented<'a>),
        Heartbeat(Unimplemented<'a>),
        ApplicationLayerProtocolNegotiation(Unimplemented<'a>),
        ClientCertificateType(Unimplemented<'a>),
        ServerCertificateType(Unimplemented<'a>),
        EarlyData(Unimplemented<'a>)
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with CR
extension_group! {
    pub enum CertificateRequestExtension<'a, Location> {
        StatusRequest(Unimplemented<'a>),
        SignatureAlgorithms(SignatureAlgorithms<'a, Location>),
        SignedCertificateTimestamp(Unimplemented<'a>),
        CertificateAuthorities(Unimplemented<'a>),
        OidFilters(Unimplemented<'a>),
        SignatureAlgorithmsCert(Unimplemented<'a>),
        CompressCertificate(Unimplemented<'a>)
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with CT
extension_group! {
    pub enum CertificateExtension<'a> {
        StatusRequest(Unimplemented<'a>),
        SignedCertificateTimestamp(Unimplemented<'a>)
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with NST
extension_group! {
    pub enum NewSessionTicketExtension<'a> {
        EarlyData(Unimplemented<'a>)
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with HRR
extension_group! {
    pub enum HelloRetryRequestExtension<'a> {
        KeyShare(Unimplemented<'a>),
        Cookie(Unimplemented<'a>),
        SupportedVersions(Unimplemented<'a>)
    }
}

use KeyShareClientHello as KeyShare;
use PreSharedKeyClientHello as PreSharedKey;
use ServerNameList as ServerName;
use SupportedVersionsClientHello as SupportedVersions;
use Unimplemented as StatusRequest;
use Unimplemented as UseSrtp;
use Unimplemented as Heartbeat;
use Unimplemented as ApplicationLayerProtocolNegotiation;
use Unimplemented as SignedCertificateTimestamp;
use Unimplemented as ClientCertificateType;
use Unimplemented as ServerCertificateType;
use Unimplemented as Padding;
use Unimplemented as EarlyData;
use Unimplemented as Cookie;
use Unimplemented as CertificateAuthorities;
use Unimplemented as PostHandshakeAuth;

extension_group2! {
    pub struct ClientHelloExtensions<'a, Location> {
        pub server_name: Option<ServerName<'a, Location>>,
        // For TLS 1.3 this is always required,
        // if we choose to implement older tls versions this must be optional
        pub supported_versions: SupportedVersions<'a, Location>,
        pub signature_algorithms: SignatureAlgorithms<'a, Location>,
        pub supported_groups: SupportedGroups<'a, Location>,
        // Technically, a ClientHello could omit key_share and wait for a HelloRetryRequest,
        // but in practice, it is mandatory for a standard 1-RTT connection.
        pub key_share: KeyShare<'a, Location>,
        pub psk_key_exchange_modes: Option<PskKeyExchangeModes<'a, Location>>,
        pub signature_algorithms_cert: Option<SignatureAlgorithmsCert<'a, Location>>,
        pub max_fragment_length: Option<MaxFragmentLength>,
        pub status_request: Option<StatusRequest<'a>>,
        pub use_srtp: Option<UseSrtp<'a>>,
        pub heartbeat: Option<Heartbeat<'a>>,
        pub alp_negotiation: Option<ApplicationLayerProtocolNegotiation<'a>>,
        pub signed_cert_timestamp: Option<SignedCertificateTimestamp<'a>>,
        pub client_cert_type: Option<ClientCertificateType<'a>>,
        pub server_cert_type: Option<ServerCertificateType<'a>>,
        pub padding: Option<Padding<'a>>,
        pub early_data: Option<EarlyData<'a>>,
        pub cookie: Option<Cookie<'a>>,
        pub certificate_authorities: Option<CertificateAuthorities<'a>>,
        pub post_handshake_auth: Option<PostHandshakeAuth<'a>>,
        // Section 4.2
        // When multiple extensions of different types are present, the
        // extensions MAY appear in any order, with the exception of
        // "pre_shared_key" which MUST be the last extension in
        // the ClientHello.
        pub psk: Option<PreSharedKey<'a, Location>>,
    }
}
