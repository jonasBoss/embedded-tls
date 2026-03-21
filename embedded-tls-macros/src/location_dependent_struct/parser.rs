use unsynn::{
    unsynn, BraceGroupContaining, Colon, Comma, CommaDelimitedVec, Gt, Ident, LifetimeTick, Lt,
    ParenthesisGroupContaining, TokenStream,
};

// common rust tokens/items
unsynn! {
    pub keyword Pub = "pub";
    pub keyword Crate = "crate";
    pub keyword Super = "super";
    pub keyword StructKw = "struct";

    /// Visibility `pub`, `pub(crate)` or `pub(super)`
    pub enum Visibility {
        Crate(Pub, ParenthesisGroupContaining<Crate>),
        Super(Pub, ParenthesisGroupContaining<Super>),
        Pub(Pub),
    }

    pub operator Hash = "#";
    /// a attribute `#[...]`
    pub struct Attribute {
        pub hash: Hash,
        pub content: unsynn::BracketGroupContaining<TokenStream>,
    }
}

// location generics
unsynn! {
    pub keyword A = "a";
    pub keyword LocationKw = "Location";

    /// Generic parameters on a type: `<'a, Location>` or `<'a>`
    pub enum MaybeLocationGenerics {
        WithLocation(LocationGenerics),
        WithoutLocation(Generics),
    }

    pub struct TickA {
        tick: LifetimeTick,
        a: A,
    }

    /// `<'a, Location>`
    pub struct LocationGenerics {
        pub lt: Lt,
        pub lifetime: TickA,
        pub comma: Comma,
        pub location_kw: LocationKw,
        pub gt: Gt,
    }

    /// `<'a>`
    pub struct Generics {
        pub lt: Lt,
        pub lifetime: TickA,
        pub gt: Gt,
    }
}

// optional types
unsynn! {
    pub keyword OptionKw = "Option";
    /// a field type: `Option<InnerType>` or `Type`
    pub enum MaybeOptionalType<Generics> {
        // Optional wraps the type in Option<...>
        Optional(OptionalType<Generics>),
        // Mandatory is just the type, possibly with generics
        Mandatory(MandatoryType<Generics>),
    }

    pub struct OptionalType<Generics> {
        pub option_kw: OptionKw,
        pub lt: Lt,
        pub type_name: Ident,
        pub generics: Option<Generics>,
        pub gt: Gt,
    }

    pub struct MandatoryType<Generics> {
        pub type_name: Ident,
        pub generics: Option<Generics>,
    }
}

// structs
unsynn! {
    /// a named struct field e.g.: `pub(crate) my_field: FieldType`
    /// Uses NonEmptyOption for visibility to ensure proper token checking
    pub struct StructField<Generics> {
        pub vis: Option<Visibility>,
        pub name: Ident,
        pub colon: Colon,
        pub field_type: MaybeOptionalType<Generics>,
    }

    pub struct StructMetadata {
        pub attributes: Vec<Attribute>,
        pub vis: Option<Visibility>,
        pub struct_kw: StructKw,
        pub name: Ident,
    }

    pub struct Struct {
        pub meta: StructMetadata,
        pub data: MaybeLocationStructData,
    }

    pub enum MaybeLocationStructData {
        WithLocation(LocationStructData),
        WithoutLocation(StructData),
    }

    pub struct LocationStructData {
        pub generics: LocationGenerics,
        pub fields: BraceGroupContaining<CommaDelimitedVec<StructField<MaybeLocationGenerics>>>,
    }

    pub struct StructData {
        pub generics: Option<Generics>,
        pub fields: BraceGroupContaining<CommaDelimitedVec<StructField<Generics>>>,
    }
}

// ============================================================================
// HELPER FUNCTIONS FOR USAGE AND TESTING
// ============================================================================

/// Parse a TokenStream into a Struct
#[allow(dead_code)]
pub fn parse_struct(input: proc_macro2::TokenStream) -> Result<Struct, String> {
    use unsynn::{Parse, ToTokenIter};
    let mut tokens = input.to_token_iter();
    Struct::parse(&mut tokens).map_err(|e| format!("Parse error: {}", e))
}

#[cfg(test)]
mod tests {
    use unsynn::{Parse, ToTokenIter};

    use super::*;

    #[test]
    fn test_generics_with_location() {
        let input = r#"<'a, Location>"#.parse::<proc_macro2::TokenStream>().unwrap();
        LocationGenerics::parse(&mut input.to_token_iter()).unwrap();
    }

    #[test]
    fn test_visibility_modifier() {
        let input = r#"pub"#.parse::<proc_macro2::TokenStream>().unwrap();
        let p = Visibility::parse(&mut input.to_token_iter()).unwrap();
        assert!(matches!(p, Visibility::Pub(_)));
        let input = r#"pub(crate)"#.parse::<proc_macro2::TokenStream>().unwrap();
        let p = Visibility::parse(&mut input.to_token_iter()).unwrap();
        assert!(matches!(p, Visibility::Crate(_, _)));
        let input = r#"pub(super)"#.parse::<proc_macro2::TokenStream>().unwrap();
        Visibility::parse(&mut input.to_token_iter()).unwrap();
    }

    #[test]
    fn test_simple_struct() {
        let input = r#"
            pub struct MyStruct<'a, Location> {
                field: Type,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(result.is_ok(), "Failed to parse simple struct");
    }

    #[test]
    fn test_struct_with_attributes() {
        let input = r#"
            #[derive(Debug)]
            pub struct MyStruct<'a, Location> {
                field: Type,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(result.is_ok(), "Failed to parse struct with attributes");
    }

    #[test]
    fn test_struct_with_optional_field() {
        let input = r#"
            pub struct MyStruct<'a, Location> {
                field: Option<Type<'a, Location>>,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(result.is_ok(), "Failed to parse struct with optional field");
    }

    #[test]
    fn test_struct_with_lifetime_only() {
        let input = r#"
            pub struct MyStruct<'a, Location> {
                field: Option<Type<'a>>,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(
            result.is_ok(),
            "Failed to parse struct with lifetime-only generics"
        );
    }

    #[test]
    fn test_complex_struct() {
        let input = r#"
            #[derive(Debug)]
            #[cfg_attr(feature = "defmt", derive(defmt::Format))]
            pub struct EncryptedExtensionsExtension<'a, Location> {
                pub server_name: Option<ServerName>,
                pub max_fragment_length: Option<MaxFragmentLength>,
                pub supported_groups: Option<SupportedGroups<'a, Location>>,
                pub use_srtp: Option<UseSrtp<'a>>,
                pub heartbeat: Option<Heartbeat<'a>>,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(
            result.is_ok(),
            "Failed to parse complex struct with multiple attributes and fields"
        );
    }

    #[test]
    fn test_struct_multiple_attributes() {
        let input = r#"
            #[derive(Debug)]
            #[derive(Clone)]
            pub struct MyStruct<'a, Location> {
                field1: Type1,
                field2: Option<Type2<'a>>,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(
            result.is_ok(),
            "Failed to parse struct with multiple attributes"
        );
    }

    #[test]
    fn test_struct_without_visibility() {
        let input = r#"
            struct MyStruct<'a, Location> {
                field: Type,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(
            result.is_ok(),
            "Failed to parse struct without visibility modifier"
        );
    }

    #[test]
    fn test_struct_without_attributes() {
        let input = r#"
            pub struct MyStruct<'a, Location> {
                field: Type,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(result.is_ok(), "Failed to parse struct without attributes");
    }

    #[test]
    fn test_struct_empty_fields() {
        let input = r#"
            pub struct MyStruct<'a, Location> {
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(result.is_ok(), "Failed to parse struct with empty fields");
    }

    #[test]
    fn test_struct_multiple_fields() {
        let input = r#"
            pub struct MyStruct<'a, Location> {
                field1: Type1,
                pub(crate) field2: Type2<'a>,
                pub(super) field3: Option<Type3<'a, Location>>,
                pub field4: Option<Type4>,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let Struct {
            data: MaybeLocationStructData::WithLocation(LocationStructData { fields, .. }),
            ..
        } = Struct::parse(&mut input.to_token_iter()).unwrap()
        else {
            panic!("parsed into wrong structure")
        };

        assert!(matches!(
            &fields.content[0].value,
            StructField {
                vis: _,
                field_type: MaybeOptionalType::Mandatory(MandatoryType { generics: None, .. }),
                ..
            }
        ));

        assert!(matches!(
            &fields.content[1].value,
            StructField {
                vis: _,
                field_type: MaybeOptionalType::Mandatory(MandatoryType {
                    generics: Some(MaybeLocationGenerics::WithoutLocation(_)),
                    ..
                }),
                ..
            }
        ));
        assert!(matches!(
            &fields.content[2].value,
            StructField {
                vis: _,
                field_type: MaybeOptionalType::Optional(OptionalType {
                    generics: Some(MaybeLocationGenerics::WithLocation(_)),
                    ..
                }),
                ..
            }
        ));
        assert!(matches!(
            &fields.content[3].value,
            StructField {
                vis: _,
                field_type: MaybeOptionalType::Optional(OptionalType { generics: None, .. }),
                ..
            }
        ));
    }
}
