//! This module defines all grammer for parsing and tokenizing structs

use unsynn::{
    quote, unsynn, Assign, BraceGroupContaining, Colon, Comma, CommaDelimitedVec, Gt, Ident,
    LifetimeTick, Lt, ParenthesisGroupContaining, Parser, PathSep, PathSepDelimitedVec, ToTokens,
    TokenStream, TokenTree, TrailingDelimiter,
};

unsynn! {
    pub keyword Pub = "pub";
    pub keyword Crate = "crate";
    pub keyword Super = "super";
    pub keyword StructKw = "struct";
    pub keyword OptionKw = "Option";
    pub operator Hash = "#";

    pub keyword A = "a";
    pub keyword LocationKw = "Location";
    pub keyword StorageTypeTrait = "StorageType";
    pub keyword RightKw = "Right";
    pub keyword LeftKw = "Left";
    pub keyword NilTypeKw = "Nil";
    pub keyword TreeTypeKw = "TypeTree";
    pub keyword RemoteTypeKw = "Remote";
    pub keyword ParseEncodeKw = "parse_encode";
    pub keyword ExtensionTypeKw = "extension_type";

    #[derive(Clone, Default)]
    pub struct NilType(Crate, PathSep, ParseEncodeKw, PathSep, NilTypeKw);
    #[derive(Clone, Default)]
    pub struct TreeType(Crate, PathSep, ParseEncodeKw, PathSep, TreeTypeKw);
    #[derive(Clone, Default)]
    pub struct RemoteType(Crate, PathSep, ParseEncodeKw, PathSep, RemoteTypeKw);

    #[derive(Clone)]
    pub struct Visibility(Option<_Visibility>);
    #[derive(Clone)]
    enum _Visibility {
        Crate(Pub, ParenthesisGroupContaining<Crate>),
        Super(Pub, ParenthesisGroupContaining<Super>),
        Pub(Pub),
    }

    #[derive(Clone)]
    pub struct Path(PathSepDelimitedVec<Ident>);

    /// a attribute `#[...]`
    #[derive(Clone)]
    pub struct Attribute {
        pub hash: Hash,
        pub content: unsynn::BracketGroupContaining<AttributeData>,
    }

    #[derive(Clone)]
    pub enum AttributeData {
        ExtensionType((ExtensionTypeKw, Assign), Path),
        Other(TokenStream)
    }

    #[derive(Default, Clone)]
    pub struct TickA(LifetimeTick, A);

    /// parse and tokenize generics like `<'a, Location>`, `<'a>` or no generics.
    ///
    /// For simplicity this only supports these three variants of generics.
    /// If a input struct has more complex field types type-aliases must be used.
    #[derive(Clone)]
    pub struct Generics<Location>(Option<_Generics<Location>>);
    #[derive(Clone)]
    pub enum _Generics<Location> {
        Location{ start: (Lt, TickA, Comma), inner: Location, end: Gt},
        Lifetime((Lt, TickA, Gt)),
    }

    /// parse and tokenize `Location : StorageType`
    #[derive(Clone)]
    pub struct LocationWithBound(LocationKw, Colon, StorageTypeTrait);

    #[derive(Clone)]
    pub struct FieldType<Location>{
        pub ty: Ident,
        pub generics: Generics<Location>
    }

    /// parse and tokenize as `Option<T>` or `T`
    #[derive(Clone)]
    pub enum MaybeOptional<T>{
        Optional{option: OptionKw, lt: Lt, inner: T, gt: Gt},
        Mandatory{inner: T},
    }

    /// a struct field like `pub name : Option<Type<'a, Location>>`
    #[derive(Clone)]
    pub struct StructField<Location>{
        pub attributes: Attributes,
        pub vis: Visibility,
        pub name: Ident,
        pub colon: Colon,
        pub ty: MaybeOptional<FieldType<Location>>,
    }

    /// parse and tokenize the struct definition for macro input/output
    pub struct Struct<Location> {
        pub attributes: Vec<Attribute>,
        pub vis: Visibility,
        pub struct_kw: StructKw,
        pub name: Ident,
        pub generics: Generics<LocationWithBound>,
        pub body: BraceGroupContaining<CommaDelimitedVec<StructField<Location>>>
    }

    /// [`LocationAsStorageType`]`::Trunc`
    #[derive(Default, Clone)]
    pub struct LocationAsStorageTypeTrunc{
        pub base_type: LocationAsStorageType,
        pub path_sep: PathSep,
        pub trunc: LeftKw,
    }

    #[derive(Clone)]
    pub enum NilOrIdent{
        Nil(NilType),
        Ident(Ident),
    }
}

/// custom attribute parser, that will extract some of the attributes and will not tokenize them again.
#[derive(Debug, Clone)]
pub struct Attributes {
    pub extension_type: Option<Path>,
    pub tokenize: Vec<Attribute>,
}
impl Parser for Attributes {
    fn parser(tokens: &mut unsynn::TokenIter) -> unsynn::Result<Self> {
        let data = Vec::<Attribute>::parser(tokens)?;
        let mut extension_type = None;
        let mut tokenize = Vec::new();
        for attribute in data {
            match attribute.content.content {
                AttributeData::ExtensionType((kw, _), path) => {
                    if extension_type.is_some() {
                        return unsynn::Error::other(
                            Some(TokenTree::Ident(kw.0.into_inner())),
                            tokens,
                            "Duplicate `extension_type` attribute is not allowed".into(),
                        );
                    }
                    extension_type = Some(path);
                }
                AttributeData::Other(_) => tokenize.push(attribute),
            }
        }
        Ok(Self {
            extension_type,
            tokenize,
        })
    }
}
impl ToTokens for Attributes {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        self.tokenize.to_tokens(tokens);
    }
}

/// `Location` or `<Location::Next as StorageType>` or ...
/// depending on depth
#[derive(Debug, Default, Clone)]
pub struct LocationAsStorageType {
    pub depth: usize,
}
impl ToTokens for LocationAsStorageType {
    fn to_tokens(&self, tokens: &mut unsynn::TokenStream) {
        let mut location = LocationKw::default().to_token_stream();
        let next = RightKw::default();
        let storage_type = StorageTypeTrait::default();
        for _ in 0..self.depth {
            location = quote!(<#location::#next as #storage_type>);
        }
        tokens.extend(location);
    }
}
impl Parser for LocationAsStorageType {
    fn parser(_tokens: &mut unsynn::TokenIter) -> unsynn::Result<Self> {
        unimplemented!("there is no need to parse this")
    }
}

/// the macro input
pub type InputStruct = Struct<LocationKw>;
pub type OutputStruct = Struct<LocationAsStorageTypeTrunc>;
impl From<InputStruct> for OutputStruct {
    fn from(value: InputStruct) -> Self {
        let InputStruct {
            attributes,
            vis,
            struct_kw,
            name,
            generics,
            body,
        } = value;

        let mut location_generics = LocationAsStorageTypeTrunc::default();
        let fields = body.content.into_iter().map(|delimited| {
            delimited.value.map_location(|_| {
                let new_generics = location_generics.clone();
                location_generics.inc_depth();
                new_generics
            })
        });
        let fields = CommaDelimitedVec::<_, TrailingDelimiter::Forbidden, _, _>::from_iter(fields);
        OutputStruct {
            attributes,
            vis,
            name,
            struct_kw,
            generics,
            body: BraceGroupContaining::new(fields.into()),
        }
    }
}

impl<T> Struct<T> {
    pub fn iter_fields(&self) -> impl Iterator<Item = &StructField<T>> {
        self.body.content.iter().map(|delimited| &delimited.value)
    }
}

impl<T> MaybeOptional<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> MaybeOptional<U> {
        match self {
            MaybeOptional::Optional {
                option,
                lt,
                inner,
                gt,
            } => MaybeOptional::Optional {
                option,
                lt,
                inner: f(inner),
                gt,
            },
            MaybeOptional::Mandatory { inner } => MaybeOptional::Mandatory { inner: f(inner) },
        }
    }
    pub fn inner(&self) -> &T {
        match self {
            MaybeOptional::Optional { inner, .. } => inner,
            MaybeOptional::Mandatory { inner } => inner,
        }
    }
    pub fn is_optional(&self) -> bool {
        matches!(self, MaybeOptional::Optional { .. })
    }
    pub fn make_mandatory(&self) -> Self
    where
        T: Clone,
    {
        match self.clone() {
            MaybeOptional::Optional { inner, .. } => MaybeOptional::Mandatory { inner },
            MaybeOptional::Mandatory { inner } => MaybeOptional::Mandatory { inner },
        }
    }
}

impl<T> Generics<T> {
    pub fn map_location<U>(self, f: impl FnOnce(T) -> U) -> Generics<U> {
        Generics(self.0.map(|inner| match inner {
            _Generics::Location { start, inner, end } => _Generics::Location {
                start,
                inner: f(inner),
                end,
            },
            _Generics::Lifetime(lt) => _Generics::Lifetime(lt),
        }))
    }
    pub fn has_location(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|gen| matches!(gen, _Generics::Location { .. }))
    }
    pub fn has_lifetime(&self) -> bool {
        self.0.is_some()
    }
    pub fn get_location(&self) -> Option<T>
    where
        T: Clone,
    {
        let mut inner = None;
        self.clone().map_location(|gen| inner = Some(gen));
        inner
    }
}

impl<T> FieldType<T> {
    pub fn map_location<U>(self, f: impl FnOnce(T) -> U) -> FieldType<U> {
        let FieldType { ty, generics } = self;
        let generics = generics.map_location(f);
        FieldType { ty, generics }
    }
}

impl LocationAsStorageTypeTrunc {
    /// increment the depth
    pub fn inc_depth(&mut self) {
        self.base_type.depth += 1;
    }
}

impl<T> StructField<T> {
    pub fn map_location<U>(self, f: impl FnOnce(T) -> U) -> StructField<U> {
        let Self {
            attributes,
            vis,
            name,
            colon,
            ty,
        } = self;
        let ty = ty.map(|field_type| field_type.map_location(f));
        StructField {
            attributes,
            vis,
            name,
            colon,
            ty,
        }
    }
    pub fn get_location(&self) -> Option<T>
    where
        T: Clone,
    {
        self.ty.inner().generics.get_location()
    }
}

impl NilOrIdent {
    pub fn ident(&self) -> Option<&Ident> {
        match self {
            NilOrIdent::Nil(_) => None,
            NilOrIdent::Ident(ident) => Some(ident),
        }
    }
}
