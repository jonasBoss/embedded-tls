use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use unsynn::{Parse, ToTokens};

use crate::location_struct::{InputLocationGenerics, MaybeLocationStruct};

pub(crate) mod common;
pub(crate) mod location_struct;

#[proc_macro]
pub fn make_location_dependent_struct(input: TokenStream) -> TokenStream {
    let tokens: TokenStream2 = input.into();
    let _location_struct = match MaybeLocationStruct::<InputLocationGenerics>::parse_all(
        &mut tokens.into_token_iter(),
    ) {
        Ok(s) => s,
        Err(e) => todo!("{e}"),
    };

    TokenStream::new()
}

#[cfg(test)]
mod tests {
    use crate::{common::*, location_struct::*};
    use unsynn::{Parse, ToTokenIter, ToTokens};

    fn eq_ignore_whitespace(a: &str, b: &str) -> bool {
        let a_chars = a.chars().filter(|c| !c.is_whitespace());
        let b_chars = b.chars().filter(|c| !c.is_whitespace());

        a_chars.eq(b_chars)
    }

    #[test]
    fn test_struct_generation() {
        let input = r#"
            pub(crate) struct MyStruct<'a, Location: StorageType> {
                field1: Type1<'a, Location>,
                field2: Type2,
                field3: Option<Type3<'a, Location>>,
                field4: Option<Type4<'a>>,
                field5: Type5<'a, Location>
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();
        let parsed =
            MaybeLocationStruct::<InputLocationGenerics>::parse(&mut input.to_token_iter())
                .unwrap();
        let transformed = MaybeLocationStruct::<OutputLocationGenerics>::from(parsed);
        let generated = transformed.tokens_to_string();
        let expected = r#"
            pub(crate) struct MyStruct <'a , Location: StorageType> {
                field1: Type1<'a , Location::Trunc>,
                field2: Type2,
                field3: Option< Type3<'a, <Location::Next as StorageType>::Trunc>>,
                field4: Option<Type4<'a>> ,
                field5: Type5<'a, <<Location::Next as StorageType>::Next as StorageType>::Trunc>
            }"#;
        assert!(
            eq_ignore_whitespace(expected, &generated),
            "expected: {expected}\r\ngot: {generated}"
        )
    }

    #[test]
    fn test_struct_multiple_fields() {
        let input = r#"
            pub struct MyStruct<'a, Location: StorageType> {
                field1: Type1,
                pub(crate) field2: Type2<'a>,
                pub(super) field3: Option<Type3<'a, Location>>,
                pub field4: Option<Type4>,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let parsed =
            MaybeLocationStruct::<InputLocationGenerics>::parse(&mut input.clone().to_token_iter())
                .unwrap();
        let returned = parsed.tokens_to_string();
        let input = input.to_string();
        assert!(
            eq_ignore_whitespace(&input, &returned),
            "input: {input}\r\noutput: {returned}"
        );

        let MaybeLocationStruct {
            data: MaybeLocationStructData::WithLocation(StructData { fields, .. }),
            ..
        } = &parsed
        else {
            panic!("parsed into wrong structure")
        };

        assert!(
            matches!(
                &fields.content[0].value,
                StructField {
                    vis: None,
                    field_type: MaybeOptionalType::Mandatory(MandatoryType {
                        generics: MaybeLocationGenerics::WithoutLocation(None),
                        ..
                    }),
                    ..
                }
            ),
            "{:#?}",
            &fields.content[0].value
        );
        assert!(matches!(
            &fields.content[1].value,
            StructField {
                vis: Some(Visibility::Crate { .. }),
                field_type: MaybeOptionalType::Mandatory(MandatoryType {
                    generics: MaybeLocationGenerics::WithoutLocation(Some(Generics { .. })),
                    ..
                }),
                ..
            }
        ));
        assert!(matches!(
            &fields.content[2].value,
            StructField {
                vis: Some(Visibility::Super { .. }),
                field_type: MaybeOptionalType::Optional(OptionalType {
                    generics: MaybeLocationGenerics::WithLocation(_),
                    ..
                }),
                ..
            }
        ));
        assert!(matches!(
            &fields.content[3].value,
            StructField {
                vis: Some(Visibility::Pub { .. }),
                field_type: MaybeOptionalType::Optional(OptionalType {
                    generics: MaybeLocationGenerics::WithoutLocation(None),
                    ..
                }),
                ..
            }
        ));
    }
}
