use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use unsynn::{Parse, ToTokens};

use crate::parse_tokenize::{InputStruct, OutputStruct};

pub(crate) mod impl_generation;
pub(crate) mod parse_tokenize;

/// generate Parse, Encode, and a builder method for a struct.
#[proc_macro]
pub fn make_location_dependent_struct(input: TokenStream) -> TokenStream {
    let tokens: TokenStream2 = input.clone().into();

    let parsed = match InputStruct::parse_all(&mut tokens.into_token_iter()) {
        Ok(s) => s,
        Err(e) => panic!("Failed to parse struct: {input}\n Error: {e}"),
    };
    let transformed = OutputStruct::from(parsed);
    let output = transformed.to_token_stream();
    output.into()
}

#[cfg(test)]
mod tests {
    use crate::{
        impl_generation::GenerationStruct,
        parse_tokenize::{InputStruct, OutputStruct},
    };
    use unsynn::{Parse, ToTokenIter, ToTokens};

    fn eq_ignore_whitespace(a: &str, b: &str) -> bool {
        let a_chars = a.chars().filter(|c| !c.is_whitespace());
        let b_chars = b.chars().filter(|c| !c.is_whitespace());

        a_chars.eq(b_chars)
    }

    #[test]
    fn test_struct_generation() {
        let input = r#"
            /// some documentation
            pub(crate) struct MyStruct<'a, Location: StorageType> {
                field1: Type1<'a, Location>,
                /// more documentation
                field2: Type2,
                field3: Option<Type3<'a, Location>>,
                field4: Option<Type4<'a>>,
                field5: Type5<'a, Location>
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();
        let parsed = InputStruct::parse(&mut input.to_token_iter()).unwrap();
        let transformed = OutputStruct::from(parsed);
        let generated = transformed.tokens_to_string();
        let expected = r#"
            #[doc="some documentation"]
            pub(crate) struct MyStruct<'a, Location: StorageType> {
                field1: Type1<'a, Location::Trunc>,
                #[doc="more documentation"]
                field2: Type2,
                field3: Option<Type3<'a, <Location::Next as StorageType>::Trunc>>,
                field4: Option<Type4<'a>>,
                field5: Type5<'a, <<Location::Next as StorageType>::Next as StorageType>::Trunc>
            }"#;
        assert!(
            eq_ignore_whitespace(expected, &generated),
            "expected: {expected}\r\ngot: {generated}"
        )
    }

    #[test]
    fn new_impl_generation() {
        let input = r#"
            /// some documentation
            pub(crate) struct MyStruct<'a, Location: StorageType> {
                field1: Type1<'a, Location>,
                /// more documentation
                field2: Type2,
                field3: Option<Type3<'a, Location>>,
                field4: Option<Type4<'a>>,
                field5: Type5<'a, Location>
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();
        let parsed = InputStruct::parse(&mut input.to_token_iter()).unwrap();
        let transformed = GenerationStruct::from(parsed);
        let generated = transformed.new_impl().to_string();
        let expected = r#"
            impl<'a, E1, E3> MyStruct<'a, Local<E1, Local<Nil, Local<E3, Nil>>>>
            where
                Type1<'a, Local<E1, Nil>>: Encode,
                Type2: Encode,
                Type5<'a, Local<E3, Nil>>: Encode,
            {
                pub fn new(
                    field1: Type1<'a, Local<E1, Nil>>,
                    field2: Type2,
                    field5: Type5<'a, Local<E3, Nil>>,
                ) -> Self {
                    Self { field1, field2, field5, field3: None, field4: None, }
                }
            }
        "#;
        assert!(
            eq_ignore_whitespace(expected, &generated),
            "expected: {expected}\r\ngot: {generated}"
        )
    }
}
