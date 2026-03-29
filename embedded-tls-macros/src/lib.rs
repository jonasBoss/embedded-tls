use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;
use unsynn::{Parse, ToTokens};

use crate::{
    impl_generation::GenerationStruct,
    parse_tokenize::{InputStruct, OutputStruct},
};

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
    let mut output = transformed.to_token_stream();
    let generation = GenerationStruct::from(transformed);
    output.extend(generation.new_impl());
    output.extend(generation.builder_impl());
    output.into()
}

#[cfg(test)]
mod tests {
    use crate::{
        impl_generation::GenerationStruct,
        parse_tokenize::{InputStruct, OutputStruct},
    };
    use rust_format::Formatter;
    use unsynn::{Parse, ToTokenIter, ToTokens, TokenStream};

    fn assert_code_equal(a: &str, b: TokenStream) {
        let left = rust_format::PrettyPlease::default().format_str(a).unwrap();
        let right = rust_format::PrettyPlease::default()
            .format_tokens(b)
            .unwrap();
        pretty_assertions::assert_str_eq!(left, right);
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
        let generated = transformed.to_token_stream();
        let expected = r#"
            /// some documentation
            pub(crate) struct MyStruct<'a, Location: StorageType> {
                field1: Type1<'a, Location::Trunc>,
                /// more documentation
                field2: Type2,
                field3: Option<Type3<'a, <Location::Next as StorageType>::Trunc>>,
                field4: Option<Type4<'a>>,
                field5: Type5<'a, <<Location::Next as StorageType>::Next as StorageType>::Trunc>
            }"#;
        assert_code_equal(expected, generated);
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
        let transformed = GenerationStruct::from(OutputStruct::from(parsed));
        let generated = transformed.new_impl();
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
        assert_code_equal(expected, generated);
    }

    #[test]
    fn builder_impl_generation() {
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
        let transformed = GenerationStruct::from(OutputStruct::from(parsed));
        let generated = transformed.builder_impl();
        let expected = r#"
            impl<'a, E1, E2, E3> MyStruct<'a, Local<E1, Local<E2, Local<E3, Nil>>>> {
                pub fn field3<New>(self, field3: Type3<'a, Local<New, Nil>>)
                -> MyStruct<'a, Local<E1, Local<New, Local<E3, Nil>>>> {
                    let Self { field1, field2, field3, field4, field5, } = self;
                    MyStruct { field1, field2, field4, field5, field3: Some (field3) }
                }
                pub fn field4 (self, field4: Type4<'a>)
                -> MyStruct<'a, Local<E1, Local<E2, Local<E3, Nil>>>> {
                    let Self { field1, field2, field3, field4, field5, } = self;
                    MyStruct { field1, field2, field3, field5, field4: Some (field4) }
                }
            }
            "#;
        assert_code_equal(expected, generated);
    }
}
