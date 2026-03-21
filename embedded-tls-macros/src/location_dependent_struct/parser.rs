use unsynn::{unsynn, Ident, TokenStream};

// ============================================================================
// GRAMMAR SPECIFICATION
// ============================================================================
//
// [#\[:meta\]]*
// :vis? struct :ident <'a, loc> {
//     [
//          [ :vis? :ident \: :ident [[<'a, loc>] || [<'a>]]?] ||
//          [ :vis? :ident \: Option<:ident [[<'a, loc>] || [<'a>]]?]>
//     ,]*
// }
//
// PARSING DETAILS:
//   - Attributes: zero or more #[...] attributes
//   - Visibility: optional (pub, pub(crate), pub(super))
//   - Struct name: identifier
//   - Generic params: <'a, Location> (location param always present)
//   - Fields: comma-delimited, optionally wrapped in Option<...>
//   - Field type: optionally location-dependent (with lifetime and Location)
//
// ============================================================================

unsynn! {
    // ========================================================================
    // KEYWORDS
    // ========================================================================

    pub keyword Pub = "pub";
    pub keyword Crate = "crate";
    pub keyword Super = "super";
    pub keyword Struct = "struct";
    pub keyword OptionKw = "Option";

    // ========================================================================
    // OPERATORS
    // ========================================================================

    pub operator Hash = "#";
    pub operator Lt = "<";
    pub operator Gt = ">";
    pub operator Colon = ":";
    pub operator Comma = ",";

    // ========================================================================
    // VISIBILITY MODIFIER
    // ========================================================================

    pub enum Visibility {
        Pub(Pub),
        Crate(Crate),
        Super(Super),
    }

    // ========================================================================
    // GENERIC PARAMETERS FOR TYPES
    // ========================================================================

    // Generic parameters on a type: <'a, Location> or <'a>
    pub enum TypeGenerics {
        // <'lifetime, LocationType>
        WithLocation(TypeGenericsWithLocation),
        // <'lifetime>
        WithoutLocation(TypeGenericsWithoutLocation),
    }

    pub struct TypeGenericsWithLocation {
        pub lt: Lt,
        pub lifetime: Ident,
        pub comma: Comma,
        pub location_type: Ident,
        pub gt: Gt,
    }

    pub struct TypeGenericsWithoutLocation {
        pub lt: Lt,
        pub lifetime: Ident,
        pub gt: Gt,
    }

    // ========================================================================
    // FIELD TYPE - WITH OR WITHOUT OPTION
    // ========================================================================

    pub enum FieldType {
        // Optional wraps the type in Option<...>
        Optional(OptionalFieldType),
        // Mandatory is just the type, possibly with generics
        Mandatory(MandatoryFieldType),
    }

    pub struct OptionalFieldType {
        pub option_kw: OptionKw,
        pub lt: Lt,
        pub type_name: Ident,
        pub generics: ::std::option::Option<TypeGenerics>,
        pub gt: Gt,
    }

    pub struct MandatoryFieldType {
        pub type_name: Ident,
        pub generics: ::std::option::Option<TypeGenerics>,
    }

    // ========================================================================
    // STRUCT FIELD
    // ========================================================================

    pub struct StructField {
        pub vis: ::std::option::Option<Visibility>,
        pub name: Ident,
        pub colon: Colon,
        pub field_type: FieldType,
    }

    // ========================================================================
    // STRUCT GENERIC PARAMETERS <'a, Location>
    // ========================================================================

    pub struct StructGenericParams {
        pub lt: Lt,
        pub lifetime: Ident,
        pub comma: Comma,
        pub location_type: Ident,
        pub gt: Gt,
    }

    // ========================================================================
    // ATTRIBUTE (for #[...])
    // ========================================================================

    pub struct Attribute {
        pub hash: Hash,
        pub content: unsynn::BracketGroupContaining<TokenStream>,
    }

    // ========================================================================
    // MAIN STRUCT DEFINITION
    // ========================================================================

    pub struct LocationDependentStruct {
        pub attributes: ::std::vec::Vec<Attribute>,
        pub vis: ::std::option::Option<Visibility>,
        pub struct_kw: Struct,
        pub name: Ident,
        pub generics: StructGenericParams,
        pub fields: unsynn::BraceGroupContaining<unsynn::CommaDelimitedVec<StructField>>,
    }
}

// ============================================================================
// HELPER FUNCTIONS FOR USAGE AND TESTING
// ============================================================================

/// Parse a TokenStream into a LocationDependentStruct
#[allow(dead_code)]
pub fn parse_struct(input: proc_macro2::TokenStream) -> Result<LocationDependentStruct, String> {
    use unsynn::{Parse, ToTokenIter};

    let mut tokens = input.to_token_iter();
    LocationDependentStruct::parse(&mut tokens).map_err(|e| format!("Parse error: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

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
                field2: Type2<'a>,
                field3: Option<Type3<'a, Location>>,
                field4: Option<Type4>,
            }
        "#
        .parse::<proc_macro2::TokenStream>()
        .unwrap();

        let result = parse_struct(input);
        assert!(
            result.is_ok(),
            "Failed to parse struct with multiple different field types"
        );
    }
}
