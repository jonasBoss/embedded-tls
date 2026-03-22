use unsynn::{
    unsynn, BraceGroupContaining, Colon, CommaDelimitedVec, Gt, Ident, Lt,
    ParenthesisGroupContaining, TokenStream,
};

unsynn! {
    pub keyword Pub = "pub";
    pub keyword Crate = "crate";
    pub keyword Super = "super";
    pub keyword StructKw = "struct";
    pub keyword As = "as";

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

// optional types
unsynn! {
    keyword OptionKw = "Option";

    /// a field type: `Option<InnerType<Generics>>` or `Type<Generics>`
    pub enum MaybeOptionalType<Generics> {
        // Optional wraps the type in Option<...>
        Optional(OptionalType<Generics>),
        // Mandatory is just the type, possibly with generics
        Mandatory(MandatoryType<Generics>),
    }

    /// a `Option<TypeName<Generics>>`
    pub struct OptionalType<Generics> {
        option_kw: OptionKw,
        lt: Lt,
        pub type_name: Ident,
        pub generics: Generics,
        gt: Gt,
    }

    /// a `TypeName<Generics>`
    pub struct MandatoryType<Generics> {
        pub type_name: Ident,
        pub generics: Generics,
    }
}

impl<Generics> OptionalType<Generics> {
    pub fn new(type_name: Ident, generics: Generics) -> Self {
        Self {
            option_kw: OptionKw::default(),
            lt: Lt::default(),
            type_name,
            generics,
            gt: Gt::default(),
        }
    }
}

unsynn! {
    /// the metadata of a struct.
    /// This parses/tokenizes everything up to the generics section of a struct definition
    ///
    /// # Example
    /// ```ignore
    /// #[attribute]
    /// pub(super) struct MyStruct
    /// ```
    pub struct StructMetadata {
        pub attributes: Vec<Attribute>,
        pub vis: Option<Visibility>,
        pub struct_kw: StructKw,
        pub name: Ident,
    }

    /// the data of a struct.
    /// This parses/tokenizes a struct definition starting from the generics section
    ///
    /// # Example
    /// ```ignore
    /// <SGen> {
    ///     pub field_a: MyType<FGen>,
    ///     field_b: Option<MyOtherType<FGen>>
    /// }
    /// ```
    ///
    /// # Generics
    /// - `SGen`: Type for parsing/tokenizing the Generics of the struct
    /// - `FGen`: Type for Parsing/tokenizing the Generics of the fields
    ///
    pub struct StructData<SGen, FGen> {
        pub generics: SGen,
        pub fields: BraceGroupContaining<CommaDelimitedVec<StructField<FGen>>>,
    }

    /// a named struct field e.g.: `pub(crate) my_field: FieldType`
    pub struct StructField<Generics> {
        pub vis: Option<Visibility>,
        pub name: Ident,
        pub colon: Colon,
        pub field_type: MaybeOptionalType<Generics>,
    }
}
