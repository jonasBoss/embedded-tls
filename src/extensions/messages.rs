#![allow(unused_variables)]

use crate::extensions::ExtensionType;
use crate::extensions::extension_data::{
    alpn::ProtocolNameList,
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
};
use crate::parse_encode::StorageType;
use embedded_tls_macros::extension_group;

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with SH
extension_group! {
    #[derive(Debug)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct ServerHelloExtension<'a> {
        // either key_share or psk are required
        #[extension_type = ExtensionType::KeyShare]
        pub key_share: Option<KeyShareServerHello<'a>>,
        // either key_share or psk are required
        #[extension_type = ExtensionType::PreSharedKey]
        pub psk: Option<PreSharedKeyServerHello>,
        #[extension_type = ExtensionType::Cookie]
        pub cookie: Option<Unimplemented<'a>>, // temporary so we don't trip up on HelloRetryRequests
        #[extension_type = ExtensionType::SupportedVersions]
        pub supported_versions: SupportedVersionsServerHello,
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with EE
extension_group! {
    pub struct EncryptedExtensionsExtension<'a, Location: StorageType> {
        #[extension_type=ExtensionType::ServerName]
        pub server_name: Option<ServerNameResponse>,
        #[extension_type=ExtensionType::MaxFragmentLength]
        pub max_fragment_length: Option<MaxFragmentLength>,
        #[extension_type=ExtensionType::SupportedGroups]
        pub supported_groups: Option<SupportedGroups<'a, Location>>,
        #[extension_type=ExtensionType::UseSrtp]
        pub use_srtp: Option<Unimplemented<'a>>,
        #[extension_type=ExtensionType::Heartbeat]
        pub heartbeat: Option<Unimplemented<'a>>,
        #[extension_type=ExtensionType::ApplicationLayerProtocolNegotiation]
        pub apl_negitiation: Option<ProtocolNameList<'a, Location>>,
        #[extension_type=ExtensionType::ClientCertificateType]
        pub client_cert_type: Option<Unimplemented<'a>>,
        #[extension_type=ExtensionType::ServerCertificateType]
        pub server_cert_type: Option<Unimplemented<'a>>,
        #[extension_type=ExtensionType::EarlyData]
        pub early_data: Option<Unimplemented<'a>>,
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with CR
extension_group! {
    pub struct CertificateRequestExtension<'a, Location: StorageType> {
        #[extension_type = ExtensionType::StatusRequest]
        pub status_request: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::SignatureAlgorithms]
        pub signature_algorithms: Option<SignatureAlgorithms<'a, Location>>,
        #[extension_type = ExtensionType::SignedCertificateTimestamp]
        pub signed_cert_timestamp: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::CertificateAuthorities]
        pub certificate_authorities: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::OidFilters]
        pub oid_filters: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::SignatureAlgorithmsCert]
        pub signature_algirithms_cert: Option<SignatureAlgorithmsCert<'a, Location>>,
        #[extension_type = ExtensionType::CompressCertificate]
        pub compress_certificate: Option<Unimplemented<'a>>,
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with NST
extension_group! {
    #[derive(Debug)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct NewSessionTicketExtension<'a> {
        #[extension_type = ExtensionType::EarlyData]
        pub early_data: Option<Unimplemented<'a>>
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with HRR
extension_group! {
    #[derive(Debug)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct HelloRetryRequestExtension<'a> {
        #[extension_type = ExtensionType::KeyShare]
        pub key_share: Option<KeyShareServerHello<'a>>,
        #[extension_type = ExtensionType::Cookie]
        pub cookie: Option<Unimplemented<'a>>, // temporary so we don't trip up on HelloRetryRequests
        #[extension_type = ExtensionType::SupportedVersions]
        pub supported_versions: SupportedVersionsServerHello,
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with CT
extension_group! {
    #[derive(Debug)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct CertificateExtension<'a> {
        #[extension_type = ExtensionType::StatusRequest]
        pub status_request: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::SignedCertificateTimestamp]
        pub signed_certificate_timestamp: Option<Unimplemented<'a>>
    }
}

// Source: https://www.rfc-editor.org/rfc/rfc8446#section-4.2 table, rows marked with CH
extension_group! {
    pub struct ClientHelloExtension<'a, Location: StorageType> {
        #[extension_type = ExtensionType::ServerName]
        pub server_name: Option<ServerNameList<'a, Location>>,
        // For TLS 1.3 this is always required,
        // if we choose to implement older tls versions this must be optional
        #[extension_type = ExtensionType::SupportedVersions]
        pub supported_versions: SupportedVersionsClientHello<'a, Location>,
        #[extension_type = ExtensionType::SignatureAlgorithms]
        pub signature_algorithms: SignatureAlgorithms<'a, Location>,
        #[extension_type = ExtensionType::SupportedGroups]
        pub supported_groups: SupportedGroups<'a, Location>,
        // Technically, a ClientHello could omit key_share and wait for a HelloRetryRequest,
        // but in practice, it is mandatory for a standard 1-RTT connection.
        #[extension_type = ExtensionType::KeyShare]
        pub key_share: KeyShareClientHello<'a, Location>,
        #[extension_type = ExtensionType::PskKeyExchangeModes]
        pub psk_key_exchange_modes: Option<PskKeyExchangeModes<'a, Location>>,
        #[extension_type = ExtensionType::SignatureAlgorithmsCert]
        pub signature_algorithms_cert: Option<SignatureAlgorithmsCert<'a, Location>>,
        #[extension_type = ExtensionType::MaxFragmentLength]
        pub max_fragment_length: Option<MaxFragmentLength>,
        #[extension_type = ExtensionType::StatusRequest]
        pub status_request: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::UseSrtp]
        pub use_srtp: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::Heartbeat]
        pub heartbeat: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::ApplicationLayerProtocolNegotiation]
        pub alp_negotiation: Option<ProtocolNameList<'a, Location>>,
        #[extension_type = ExtensionType::SignedCertificateTimestamp]
        pub signed_cert_timestamp: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::ClientCertificateType]
        pub client_cert_type: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::ServerCertificateType]
        pub server_cert_type: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::Padding]
        pub padding: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::EarlyData]
        pub early_data: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::Cookie]
        pub cookie: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::CertificateAuthorities]
        pub certificate_authorities: Option<Unimplemented<'a>>,
        #[extension_type = ExtensionType::PostHandshakeAuth]
        pub post_handshake_auth: Option<Unimplemented<'a>>,
        // Section 4.2
        // When multiple extensions of different types are present, the
        // extensions MAY appear in any order, with the exception of
        // "pre_shared_key" which MUST be the last extension in
        // the ClientHello.
        #[extension_type = ExtensionType::PreSharedKey]
        pub psk: Option<PreSharedKeyClientHello<'a, Location>>,
    }
}
