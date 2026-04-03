// the quote! macro uses recursion, long macros will hit this.
#![recursion_limit = "256"]

use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use unsynn::{Parse, ToTokens, TokenTree};

use crate::{
    impl_generation::GenerationStruct,
    parse_tokenize::{InputStruct, OutputStruct},
};

pub(crate) mod extension_group_impl;
pub(crate) mod impl_generation;
pub(crate) mod parse_tokenize;

#[derive(Debug, Clone)]
pub(crate) struct Error {
    pub reason: String,
    pub at: TokenTree,
}
impl std::error::Error for Error {}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Macro failed: because {}, found {:?} at {:?}",
            self.reason,
            self.at,
            self.at.span().start()
        )
    }
}

/// generate Parse, crate::parse_encode::Encode, and a builder method for a extension group.
///
/// # Usage
///
/// Structs may have no generics, a lifetime `<'a>`, or a lifetime with a generic location parameter `<'a, Location: StorageType>`.
/// The parse will fail if the struct's generics do not match exactly any of these generic patterns.
///
/// Fields need a `#[extension_type = ExtensionType::TypeA]` attribute.
/// Field types can be either `Type` or `Option<Type>`, with generics on the Type as above.
/// More complex field types should be simplified with type-aliases to this pattern.
///
/// # Example
/// ```ignore
/// extension_group! {
///     /// structs that fully own their data or have a sigle lifetime `<'a>`
///     pub sturct GroupWithLt<'a> {
///         #[extension_type = ExtensionType::TypeA]
///         extension_a : TypeA,
///         #[extension_type = ExtensionType::TypeB]
///         extension_b : Option<TypeB<'a>>,
///     }
///
///     /// structs that have a lifetime and a different data representation for local and crate::parse_encode::remote
///     /// In this case the local type gets a `Ecode` implementation and the remote type a `Parse` implementation
///     pub sturct GroupWithoutLt<'a, Location: StorageType> {
///         #[extension_type = ExtensionType::TypeB]
///         extension_b : TypeB<'a>,
///         #[extension_type = ExtensionType::TypeC]
///         extension_c : Option<TypeC<'a, Location>>,
///     }
/// }
/// ```
#[proc_macro]
pub fn extension_group(input: TokenStream) -> TokenStream {
    let tokens: TokenStream2 = input.clone().into();

    let parsed = match InputStruct::parse_all(&mut tokens.into_token_iter()) {
        Ok(s) => s,
        Err(e) => panic!("Failed to parse struct: {input}\n Error: {e}"),
    };
    let transformed = OutputStruct::from(parsed);
    let mut output = transformed.to_token_stream();
    let generation = GenerationStruct::from(transformed);
    output.extend(generation.new_impl());
    output.extend(generation.builder_impl());
    output.extend(generation.encode_extension_group_impl().unwrap());
    output.extend(generation.parse_extension_group_impl().unwrap());
    output.into()
}

#[cfg(test)]
mod tests {
    use crate::{
        impl_generation::GenerationStruct,
        parse_tokenize::{InputStruct, OutputStruct},
    };
    use rust_format::Formatter;
    use unsynn::{quote, Parse, ToTokenIter, ToTokens, TokenStream};

    fn assert_code_equal(a: TokenStream, b: TokenStream) {
        let left = rust_format::PrettyPlease::default()
            .format_tokens(a)
            .unwrap();
        let right = rust_format::PrettyPlease::default()
            .format_tokens(b)
            .unwrap();
        pretty_assertions::assert_str_eq!(left, right);
    }

    fn test_input() -> TokenStream {
        quote! {
            /// some documentation
            pub(crate) struct MyStruct<'a, Location: StorageType> {
                #[extension_type = SomeEnum::Type1]
                field1: Type1<'a, Location>,
                /// more documentation
                #[extension_type = SomeEnum::Type2]
                field2: Type2,
                #[extension_type = SomeEnum::Type3]
                field3: Option<Type3<'a, Location>>,
                #[extension_type = SomeEnum::Type4]
                field4: Option<Type4<'a>>,
                #[extension_type = path::SomeEnum::Type12]
                field5: Type5<'a, Location>
            }
        }
    }

    #[test]
    fn test_struct_generation() {
        let parsed = InputStruct::parse(&mut test_input().to_token_iter()).unwrap();
        let transformed = OutputStruct::from(parsed);

        let generated = transformed.to_token_stream();
        let expected = quote! {
            /// some documentation
            pub(crate) struct MyStruct<'a, Location: StorageType> {
                field1: Type1<'a, Location::Left>,
                /// more documentation
                field2: Type2,
                field3: Option<Type3<'a, <Location::Right as StorageType>::Left>>,
                field4: Option<Type4<'a>>,
                field5: Type5<'a, <<Location::Right as StorageType>::Right as StorageType>::Left>
            }
        };
        assert_code_equal(expected, generated);
    }

    #[test]
    fn new_impl_generation() {
        let parsed = InputStruct::parse(&mut test_input().to_token_iter()).unwrap();
        let transformed = GenerationStruct::from(OutputStruct::from(parsed));

        let generated = transformed.new_impl();
        let expected = quote! {
            impl<'a, E1, E3> MyStruct<'a, crate::parse_encode::TypeTree<E1, crate::parse_encode::TypeTree<crate::parse_encode::Nil, crate::parse_encode::TypeTree<E3, crate::parse_encode::Nil>>>>
            where
                E1: crate::parse_encode::StorageType,
                Type1<'a, E1>: crate::parse_encode::Encode,
                Type2: crate::parse_encode::Encode,
                E3: crate::parse_encode::StorageType,
                Type5<'a, E3>: crate::parse_encode::Encode,
            {
                pub fn new(
                    field1: Type1<'a, E1>,
                    field2: Type2,
                    field5: Type5<'a, E3>,
                ) -> Self {
                    Self { field1, field2, field5, field3: None, field4: None, }
                }
            }
        };
        assert_code_equal(expected, generated);
    }

    #[test]
    fn builder_impl_generation() {
        let parsed = InputStruct::parse(&mut test_input().to_token_iter()).unwrap();
        let transformed = GenerationStruct::from(OutputStruct::from(parsed));

        let generated = transformed.builder_impl();
        let expected = quote! {
            impl<'a, E1, E2, E3> MyStruct<'a, crate::parse_encode::TypeTree<E1, crate::parse_encode::TypeTree<E2, crate::parse_encode::TypeTree<E3, crate::parse_encode::Nil>>>>
            where
                E1: crate::parse_encode::StorageType,
                E2: crate::parse_encode::StorageType,
                E3: crate::parse_encode::StorageType,
            {
                pub fn field3<New>(
                    self,
                    new_field3: impl ::core::convert::Into<Option<Type3<'a, New>>>
                ) -> MyStruct<'a, crate::parse_encode::TypeTree<E1, crate::parse_encode::TypeTree<New, crate::parse_encode::TypeTree<E3, crate::parse_encode::Nil>>>>
                where
                    Type3<'a, New> : crate::parse_encode::Encode,
                    New: crate::parse_encode::StorageType,
                {
                    let Self { field1, field2, field3, field4, field5, } = self;
                    MyStruct { field1, field2, field4, field5, field3: new_field3.into() }
                }
                pub fn field4 (
                    self,
                    new_field4:  impl ::core::convert::Into<Option<Type4<'a>>>
                ) -> MyStruct<'a, crate::parse_encode::TypeTree<E1, crate::parse_encode::TypeTree<E2, crate::parse_encode::TypeTree<E3, crate::parse_encode::Nil>>>>
                where Type4<'a>: crate::parse_encode::Encode,
                {
                    let Self { field1, field2, field3, field4, field5, } = self;
                    MyStruct { field1, field2, field3, field5, field4: new_field4.into() }
                }
            }
        };
        assert_code_equal(expected, generated);
    }

    #[test]
    fn encode_extension_group_impl_generation() {
        let parsed = InputStruct::parse(&mut test_input().to_token_iter()).unwrap();
        let transformed = GenerationStruct::from(OutputStruct::from(parsed));

        let generated = transformed.encode_extension_group_impl().unwrap();
        let expected = quote! {
            impl<'a, E1, E2, E3> crate::parse_encode::Encode for MyStruct<'a, crate::parse_encode::TypeTree<E1, crate::parse_encode::TypeTree<E2, crate::parse_encode::TypeTree<E3, crate::parse_encode::Nil>>>>
            where
                Type1<'a, E1>: crate::parse_encode::Encode,
                Type2: crate::parse_encode::Encode,
                Type3<'a, E2>: crate::parse_encode::Encode,
                Type4<'a>: crate::parse_encode::Encode,
                Type5<'a, E3>: crate::parse_encode::Encode,
                E1: crate::parse_encode::StorageType,
                E2: crate::parse_encode::StorageType,
                E3: crate::parse_encode::StorageType,
            {
                fn encode(
                    self,
                    buf: &mut crate::buffer::CryptoBuffer,
                ) -> Result<(), crate::TlsError> {
                    buf.with_u16_length(|buf| {
                        SomeEnum::Type1.encode(buf)?;
                        buf.with_u16_length(|buf| self.field1.encode(buf))?;
                        SomeEnum::Type2.encode(buf)?;
                        buf.with_u16_length(|buf| self.field2.encode(buf))?;
                        if let Some(field) = self.field3 {
                            SomeEnum::Type3.encode(buf)?;
                            buf.with_u16_length(|buf| field.encode(buf))?;
                        }
                        if let Some(field) = self.field4 {
                            SomeEnum::Type4.encode(buf)?;
                            buf.with_u16_length(|buf| field.encode(buf))?;
                        }
                        path::SomeEnum::Type12.encode(buf)?;
                        buf.with_u16_length(|buf| self.field5.encode(buf))?;
                        Ok(())
                    })
                }
            }
        };
        assert_code_equal(expected, generated);
    }

    #[test]
    fn parse_extension_group_impl_generation() {
        let parsed = InputStruct::parse(&mut test_input().to_token_iter()).unwrap();
        let transformed = GenerationStruct::from(OutputStruct::from(parsed));

        let generated = transformed.parse_extension_group_impl().unwrap();
        // this is a string so we don't need to bump the recursion limit for the tests
        let expected = r#"
            impl<'a> crate::parse_encode::Parse<'a> for MyStruct<'a, crate::parse_encode::Remote>
            where
                Type1<'a, crate::parse_encode::Remote>: crate::parse_encode::Parse<'a>,
                Type2: crate::parse_encode::Parse<'a>,
                Type3<'a, crate::parse_encode::Remote>: crate::parse_encode::Parse<'a>,
                Type4<'a>: crate::parse_encode::Parse<'a>,
                Type5<'a, crate::parse_encode::Remote>: crate::parse_encode::Parse<'a>,
            {
                fn parse(
                    buf: &mut crate::parse_buffer::ParseBuffer<'a>,
                ) -> Result<Self, crate::TlsError> {
                    let mut field1 = None;
                    let mut field2 = None;
                    let mut field3 = None;
                    let mut field4 = None;
                    let mut field5 = None;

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
                            SomeEnum::Type1 => {
                                if field1.is_some() {
                                    warn!("Duplicate extension: `{}`", stringify!(Type1));
                                    return Err(
                                        crate::TlsError::AbortHandshake(
                                            crate::alert::AlertLevel::Fatal,
                                            crate::alert::AlertDescription::IllegalParameter,
                                        ),
                                    );
                                }
                                field1 = Some(
                                    Type1::parse(&mut ext_data)
                                        .inspect_err(|e| {
                                            warn!("Failed to parse extension data: {:?}", e)
                                        })?,
                                );
                            }
                            SomeEnum::Type2 => {
                                if field2.is_some() {
                                    warn!("Duplicate extension: `{}`", stringify!(Type2));
                                    return Err(
                                        crate::TlsError::AbortHandshake(
                                            crate::alert::AlertLevel::Fatal,
                                            crate::alert::AlertDescription::IllegalParameter,
                                        ),
                                    );
                                }
                                field2 = Some(
                                    Type2::parse(&mut ext_data)
                                        .inspect_err(|e| {
                                            warn!("Failed to parse extension data: {:?}", e)
                                        })?,
                                );
                            }
                            SomeEnum::Type3 => {
                                if field3.is_some() {
                                    warn!("Duplicate extension: `{}`", stringify!(Type3));
                                    return Err(
                                        crate::TlsError::AbortHandshake(
                                            crate::alert::AlertLevel::Fatal,
                                            crate::alert::AlertDescription::IllegalParameter,
                                        ),
                                    );
                                }
                                field3 = Some(
                                    Type3::parse(&mut ext_data)
                                        .inspect_err(|e| {
                                            warn!("Failed to parse extension data: {:?}", e)
                                        })?,
                                );
                            }
                            SomeEnum::Type4 => {
                                if field4.is_some() {
                                    warn!("Duplicate extension: `{}`", stringify!(Type4));
                                    return Err(
                                        crate::TlsError::AbortHandshake(
                                            crate::alert::AlertLevel::Fatal,
                                            crate::alert::AlertDescription::IllegalParameter,
                                        ),
                                    );
                                }
                                field4 = Some(
                                    Type4::parse(&mut ext_data)
                                        .inspect_err(|e| {
                                            warn!("Failed to parse extension data: {:?}", e)
                                        })?,
                                );
                            }
                            path::SomeEnum::Type12 => {
                                if field5.is_some() {
                                    warn!("Duplicate extension: `{}`", stringify!(Type5));
                                    return Err(
                                        crate::TlsError::AbortHandshake(
                                            crate::alert::AlertLevel::Fatal,
                                            crate::alert::AlertDescription::IllegalParameter,
                                        ),
                                    );
                                }
                                field5 = Some(
                                    Type5::parse(&mut ext_data)
                                        .inspect_err(|e| {
                                            warn!("Failed to parse extension data: {:?}", e)
                                        })?,
                                );
                            }
                            #[allow(unreachable_patterns)]
                            other => {
                                warn!("Read unexpected ExtensionType: {:?}", other);
                                return Err(
                                    crate::TlsError::AbortHandshake(
                                        crate::alert::AlertLevel::Fatal,
                                        crate::alert::AlertDescription::IllegalParameter,
                                    ),
                                );
                            }
                        }
                    }

                    Ok(Self {
                        field1: field1
                            .ok_or(
                                crate::TlsError::AbortHandshake(
                                    crate::alert::AlertLevel::Fatal,
                                    crate::alert::AlertDescription::MissingExtension,
                                ),
                            )?,
                        field2: field2
                            .ok_or(
                                crate::TlsError::AbortHandshake(
                                    crate::alert::AlertLevel::Fatal,
                                    crate::alert::AlertDescription::MissingExtension,
                                ),
                            )?,
                        field3,
                        field4,
                        field5: field5
                            .ok_or(
                                crate::TlsError::AbortHandshake(
                                    crate::alert::AlertLevel::Fatal,
                                    crate::alert::AlertDescription::MissingExtension,
                                ),
                            )?,
                    })
                }
            }
        "#
        .into_token_stream();
        assert_code_equal(expected, generated);
    }
}
