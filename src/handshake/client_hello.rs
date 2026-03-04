use core::marker::PhantomData;

use digest::{Digest, OutputSizeUser};
use p256::EncodedPoint;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::rand_core::RngCore;
use typenum::Unsigned;

use crate::TlsError;
use crate::cipher_suites::{CipherSuite as CipherSuiteEnum, CipherSuites};
use crate::config::{TlsCipherSuite, TlsConfig};
use crate::extensions::extension_data::key_share::{KeyShareClientHello, KeyShareEntry};
use crate::extensions::extension_data::pre_shared_key::{
    Binders, PreSharedKeyClientHello, PskIdentity, PskIdentityList,
};
use crate::extensions::extension_data::psk_key_exchange_modes::{
    PskKeyExchangeMode, PskKeyExchangeModes,
};
use crate::extensions::extension_data::server_name::{ServerName, ServerNameList};
use crate::extensions::extension_data::signature_algorithms::SignatureAlgorithms;
use crate::extensions::extension_data::supported_groups::{NamedGroup, SupportedGroups};
use crate::extensions::extension_data::supported_versions::{SupportedVersionsClientHello, TLS13};
use crate::extensions::messages::ClientHelloExtensions;
use crate::handshake::Random;
use crate::handshake::legacy::{Compression, LegacyVersion, SessionID};
use crate::key_schedule::{HashOutputSize, WriteKeySchedule};
use crate::parse_buffer::{ParseBuffer, ParseError};
use crate::parse_encode::{Encode, Local, Parse, Remote, StorageType};
use crate::{CryptoProvider, buffer::CryptoBuffer};

pub struct ClientHello<'config, CipherSuite>
where
    CipherSuite: TlsCipherSuite,
{
    pub(crate) config: &'config TlsConfig<'config>,
    random: Random,
    cipher_suite: PhantomData<CipherSuite>,
    pub(crate) secret: EphemeralSecret,
}

impl<'config, CipherSuite> ClientHello<'config, CipherSuite>
where
    CipherSuite: TlsCipherSuite,
{
    pub fn new<Provider>(config: &'config TlsConfig<'config>, mut provider: Provider) -> Self
    where
        Provider: CryptoProvider,
    {
        let mut random = [0; 32];
        provider.rng().fill_bytes(&mut random);

        Self {
            config,
            random,
            cipher_suite: PhantomData,
            secret: EphemeralSecret::random(&mut provider.rng()),
        }
    }

    pub(crate) fn encode(&self, buf: &mut CryptoBuffer<'_>) -> Result<(), TlsError> {
        let public_key = EncodedPoint::from(&self.secret.public_key());
        let public_key = public_key.as_ref();

        // Convert CipherSuite::CODE_POINT to CipherSuiteEnum
        let cs_bytes = CipherSuite::CODE_POINT.to_be_bytes();
        let mut cs_buf = ParseBuffer::new(&cs_bytes);
        let cipher_suite_enum =
            CipherSuiteEnum::parse(&mut cs_buf).map_err(|_| TlsError::EncodeError)?;

        let mut cipher_suites_iter = Some(cipher_suite_enum).into_iter();

        let mut supported_versions_iter = Some(TLS13).into_iter();
        let mut signature_schemes_iter = self.config.signature_schemes.iter().copied();
        let mut supported_groups_iter = self.config.named_groups.iter().copied();
        let mut psk_key_exchange_modes_iter = Some(PskKeyExchangeMode::PskDheKe).into_iter();
        let mut key_share_iter = Some(KeyShareEntry {
            group: NamedGroup::Secp256r1,
            opaque: public_key,
        })
        .into_iter();

        let mut server_name_iter = self
            .config
            .server_name
            .map(|name| ServerName::hostname(name))
            .into_iter();

        // Prepare PSK if present
        let mut psk_identities_iter;
        let mut psk_binders_iter;

        let psk_extension = if let Some((_, identities)) = &self.config.psk {
            psk_identities_iter = identities.iter().map(|&i| PskIdentity::external(i));
            psk_binders_iter = (0..identities.len())
                .map(|_| <CipherSuite::Hash as OutputSizeUser>::output_size() as u8);

            Some(PreSharedKeyClientHello {
                identities: PskIdentityList::new(&mut psk_identities_iter),
                binders: Binders::placeholders(&mut psk_binders_iter),
            })
        } else {
            None
        };

        let extensions = ClientHelloExtensions {
            server_name: if self.config.server_name.is_some() {
                Some(ServerNameList::new(&mut server_name_iter))
            } else {
                None
            },
            supported_versions: SupportedVersionsClientHello::new(&mut supported_versions_iter),
            signature_algorithms: SignatureAlgorithms::new(&mut signature_schemes_iter),
            supported_groups: SupportedGroups::new(&mut supported_groups_iter),
            key_share: KeyShareClientHello::new(&mut key_share_iter),
            psk_key_exchange_modes: Some(PskKeyExchangeModes::new(
                &mut psk_key_exchange_modes_iter,
            )),
            signature_algorithms_cert: None,
            max_fragment_length: self.config.max_fragment_length,
            status_request: None,
            use_srtp: None,
            heartbeat: None,
            alp_negotiation: None,
            signed_cert_timestamp: None,
            client_cert_type: None,
            server_cert_type: None,
            padding: None,
            early_data: None,
            cookie: None,
            certificate_authorities: None,
            post_handshake_auth: None,
            psk: psk_extension,
        };

        let client_hello = NewClientHello {
            legacy_version: LegacyVersion,
            random: &self.random,
            legacy_session_id: SessionID,
            cipher_suite: CipherSuites::new(&mut cipher_suites_iter),
            legacy_compression_methods: Compression,
            extensions,
        };

        client_hello.encode(buf)
    }

    pub fn finalize(
        &self,
        enc_buf: &mut [u8],
        transcript: &mut CipherSuite::Hash,
        write_key_schedule: &mut WriteKeySchedule<CipherSuite>,
    ) -> Result<(), TlsError> {
        // Special case for PSK which needs to:
        //
        // 1. Add the client hello without the binders to the transcript
        // 2. Create the binders for each identity using the transcript
        // 3. Add the rest of the client hello.
        //
        // This causes a few issues since lengths must be correctly inside the payload,
        // but won't actually be added to the record buffer until the end.
        if let Some((_, identities)) = &self.config.psk {
            let binders_len = identities.len() * (1 + HashOutputSize::<CipherSuite>::to_usize());

            let binders_pos = enc_buf.len() - binders_len;

            // NOTE: Exclude the binders_len itself from the digest
            transcript.update(&enc_buf[0..binders_pos - 2]);

            // Append after the client hello data. Sizes have already been set.
            let mut buf = CryptoBuffer::wrap(&mut enc_buf[binders_pos..]);
            // Create a binder and encode for each identity
            for _id in identities {
                let binder = write_key_schedule.create_psk_binder(transcript)?;
                binder.encode(&mut buf)?;
            }

            transcript.update(&enc_buf[binders_pos - 2..]);
        } else {
            transcript.update(enc_buf);
        }

        Ok(())
    }
}

pub struct NewClientHello<'a, Location: StorageType> {
    pub legacy_version: LegacyVersion,
    pub random: &'a [u8; 32],
    pub legacy_session_id: SessionID,
    pub cipher_suite: CipherSuites<'a, Location>,
    pub legacy_compression_methods: Compression,
    pub extensions: ClientHelloExtensions<'a, Location>,
}

impl<'a> Encode for NewClientHello<'a, Local> {
    fn encode(self, buf: &mut CryptoBuffer) -> Result<(), TlsError> {
        self.legacy_version.encode(buf)?;
        buf.extend_from_slice(self.random)
            .map_err(|_| TlsError::EncodeError)?;
        self.legacy_session_id.encode(buf)?;
        self.cipher_suite.encode(buf)?;
        self.legacy_compression_methods.encode(buf)?;
        self.extensions.encode(buf)?;
        Ok(())
    }
}

impl<'a> Parse<'a> for NewClientHello<'a, Remote> {
    fn parse(buf: &mut ParseBuffer<'a>) -> Result<Self, ParseError> {
        let legacy_version = LegacyVersion::parse(buf)?;
        let random_slice = buf.slice(32)?;
        let random: &'a [u8; 32] = random_slice
            .as_slice()
            .try_into()
            .map_err(|_| ParseError::InvalidData)?;
        let legacy_session_id = SessionID::parse(buf)?;
        let cipher_suite = CipherSuites::parse(buf)?;
        let legacy_compression_methods = Compression::parse(buf)?;
        let extensions = ClientHelloExtensions::parse(buf)?;

        Ok(Self {
            legacy_version,
            random,
            legacy_session_id,
            cipher_suite,
            legacy_compression_methods,
            extensions,
        })
    }
}
