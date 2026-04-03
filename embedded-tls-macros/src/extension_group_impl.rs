use unsynn::{quote, ToTokens, TokenStream, TokenTree};

use crate::{
    parse_tokenize::{Path, RemoteType, Struct},
    GenerationStruct,
};

pub struct ExtensionGroupInfo {
    pub extension_types: Vec<Path>,
}

impl ExtensionGroupInfo {
    pub fn extract_from_attributes<T>(s: &Struct<T>) -> Result<Self, crate::Error> {
        let mut extension_types = Vec::new();
        for field in s.iter_fields() {
            let path = field
                .attributes
                .extension_type
                .clone()
                .ok_or_else(|| crate::Error {
                    reason: "Missing `extension_type` attribute".into(),
                    at: TokenTree::Ident(field.name.clone()),
                })?;
            extension_types.push(path);
        }
        Ok(Self { extension_types })
    }
}

impl GenerationStruct {
    pub fn encode_extension_group_impl(&self) -> Result<TokenStream, crate::Error> {
        let info = ExtensionGroupInfo::extract_from_attributes(self)?;
        let generics = self.type_list_generic();
        let geneics_spread = generics.spread_non_nil();
        let name = &self.name;

        let where_bounds = self
            .iter_fields()
            .map(|field| field.ty.make_mandatory())
            .map(|ty| quote! {#ty : crate::parse_encode::Encode,})
            .chain(
                self.iter_location_generics()
                    .map(|loc| quote! {#loc : crate::parse_encode::StorageType, }),
            );
        let encode_exprs = self
            .iter_fields()
            .zip(info.extension_types)
            .map(|(field, ext_type)| {
                let f_name = &field.name;
                if field.ty.is_optional() {
                    quote! {
                        if let Some(field) = self.#f_name {
                            #ext_type.encode(buf)?;
                            buf.with_u16_length(|buf| field.encode(buf))?;
                        }
                    }
                } else {
                    quote! {
                        #ext_type.encode(buf)?;
                        buf.with_u16_length(|buf| self.#f_name.encode(buf))?;
                    }
                }
            });

        Ok(quote! {
            impl #geneics_spread crate::parse_encode::Encode for #name #generics
            where #{where_bounds}
            {
                fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
                    buf.with_u16_length(|buf|{
                        #{encode_exprs}
                        Ok(())
                    })
                }
            }
        })
    }

    pub fn parse_extension_group_impl(&self) -> Result<TokenStream, crate::Error> {
        let info = ExtensionGroupInfo::extract_from_attributes(self)?;
        let lt_genric = self.generics.has_lifetime().then_some(quote! {<'a>});
        let generics = self
            .generics
            .clone()
            .map_location(|_| RemoteType::default());
        let impl_generics = generics
            .clone()
            .map_location(|_| Option::<RemoteType>::None);
        let name = &self.name;
        let where_bounds = self
            .iter_fields()
            .map(|field| {
                field
                    .ty
                    .make_mandatory()
                    .map(|f_type| f_type.map_location(|_| RemoteType::default()))
            })
            .map(|ty| quote! { #ty: crate::parse_encode::Parse #lt_genric, });
        let field_declarations = self.iter_fields().map(|field| {
            let name = &field.name;
            quote! { let mut #name = None; }
        });

        let match_arms = self
            .iter_fields()
            .zip(info.extension_types)
            .map(|(field, ext_type)| {
                let ty = &field.ty.inner().ty;
                let field = &field.name;
                quote! {
                    #ext_type => {
                        if #field.is_some() {
                            warn!("Duplicate extension: `{}`", stringify!(#ty));
                            return Err(crate::TlsError::AbortHandshake(
                                crate::alert::AlertLevel::Fatal,
                                crate::alert::AlertDescription::IllegalParameter
                            ));
                        }
                        #field = Some(
                            #ty::parse(&mut ext_data)
                            .inspect_err(|e|warn!("Failed to parse extension data: {:?}", e))?
                        );
                    }
                }
            });
        let struct_construction = self.iter_fields().map(|field| {
            let name = &field.name;
            if field.ty.is_optional() {
                quote! { #name, }
            } else {
                quote! { #name: #name.ok_or(crate::TlsError::AbortHandshake(
                    crate::alert::AlertLevel::Fatal,
                    crate::alert::AlertDescription::MissingExtension
                ))?, }
            }
        });

        Ok(quote! {
            impl #impl_generics crate::parse_encode::Parse #lt_genric for #name #generics
            where #{ where_bounds }
            {
                fn parse(buf: &mut crate::parse_buffer::ParseBuffer #lt_genric) -> Result<Self, crate::TlsError> {
                    #{ field_declarations }

                    let len = buf.read_u16()? as usize;
                    let mut buf = buf.slice(len)?;

                    while buf.remaining() > 0 {
                        let extension_type = ExtensionType::parse(&mut buf);
                        let ext_len = buf.read_u16()? as usize;
                        let mut ext_data = buf.slice(ext_len)?;

                        let ext_type = match extension_type {
                            Ok(ext_type) => ext_type,
                            Err(crate::TlsError::AbortHandshake(_, _)) => extension_type?,
                            Err(_) => continue,
                        };

                        debug!("Read extension type {:?}", ext_type);
                        trace!("Extension data length: {}", ext_len);

                        match ext_type {
                            #{ match_arms }
                            #[allow(unreachable_patterns)]
                            other => {
                                warn!("Read unexpected ExtensionType: {:?}", other);
                                // Section 4.2.  Extensions
                                // If an implementation receives an extension
                                // which it recognizes and which is not specified for the message in
                                // which it appears, it MUST abort the handshake with an
                                // "illegal_parameter" alert.
                                return Err(crate::TlsError::AbortHandshake(
                                    crate::alert::AlertLevel::Fatal,
                                    crate::alert::AlertDescription::IllegalParameter
                                ));
                            }
                        }
                    }
                    Ok(Self {
                        #{ struct_construction }
                    })
                }
            }
        })
    }
}
