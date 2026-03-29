use unsynn::{quote, ToTokens, TokenIter, TokenStream, TokenTree};

use crate::{
    parse_tokenize::{Path, Struct},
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
            .map(|ty| quote! {#ty : Encode,});
        let encode_exprs = self
            .iter_fields()
            .zip(info.extension_types)
            .map(|(field, ext_type)| {
                let f_name = &field.name;
                if field.ty.is_optional() {
                    quote! {
                        if let Some(field) = self.#f_name {
                            buf.with_u16_length(|buf|{
                                #ext_type.encode(buf)?;
                                buf.with_u16_length(|buf| field.encode(buf))
                            })?;
                        }
                    }
                } else {
                    quote! {
                        buf.with_u16_length(|buf|{
                            #ext_type.encode(buf)?;
                            buf.with_u16_length(|buf| self.#f_name.encode(buf))
                        })?;
                    }
                }
            });

        Ok(quote! {
            impl #geneics_spread Encode for #name #generics
            where #{where_bounds}
            {
                fn encode(self, buf: &mut crate::buffer::CryptoBuffer) -> Result<(), crate::TlsError> {
                    #{encode_exprs}
                    Ok(())
                }
            }
        })
    }
}
