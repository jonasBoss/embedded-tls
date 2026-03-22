use unsynn::{quote, unsynn, Colon, Comma, Gt, Ident, LifetimeTick, Lt, Parser, PathSep, ToTokens};

use crate::common::{StructData, StructMetadata};

// location generics
unsynn! {
    keyword A = "a";
    keyword LocationKw = "Location";
    keyword TruncKw = "Trunc";
    pub keyword NextKw = "Next";
    keyword StorageTypeTrait = "StorageType"; // todo: make this a fully qualified path
    keyword NilType = "Nil"; // todo: make this a fully qualified path
    keyword LocalTypeKw = "Local"; // todo: make this a fully qualified path

    /// Generic parameters on a type: `<'a, #LocationGenerics>` or `<'a>` or nothing
    pub enum MaybeLocationGenerics<LocationGenerics> {
        WithLocation(LocationGenerics),
        WithoutLocation(Option<Generics>),
    }

    /// `'a`
    struct TickA {
        tick: LifetimeTick,
        a: A,
    }

    /// `<'a, Location>`
    pub struct InputLocationGenerics {
        lt: Lt,
        lifetime: TickA,
        comma: Comma,
        location_kw: LocationKw,
        gt: Gt,
    }

    pub struct OutputLocationGenerics {
        start: (Lt, TickA, Comma),
        pub location_trunc: LocationAsStorageTypeTrunc,
        gt: Gt,
    }

    /// `<'a, Location: StorageType>`
    pub struct LocationGenericsWithBound(Lt, TickA, Comma, LocationKw, Colon, StorageTypeTrait, Gt);

    /// `<'a>`
    pub struct Generics(Lt, TickA, Gt);

    /// parse a struct definition that may have a generic `Location` parameter
    pub struct MaybeLocationStruct<LocationGenerics = InputLocationGenerics> {
        pub meta: StructMetadata,
        pub data: MaybeLocationStructData<LocationGenerics>,
    }

    pub enum MaybeLocationStructData<LocationGenerics> {
        /// a struct that parses with `<'a, Location>` in the generics
        WithLocation(StructData<LocationGenericsWithBound, MaybeLocationGenerics<LocationGenerics>>),
        /// a struct that has no `Location` in the generics
        WithoutLocation(StructData<Option<Generics>, Option<Generics>>),
    }
}

/// `Location` or `<Location::Next as StorageType>` or ...
/// depending on depth
#[derive(Debug)]
pub struct LocationAsStorageType {
    pub depth: usize,
}
impl ToTokens for LocationAsStorageType {
    fn to_tokens(&self, tokens: &mut unsynn::TokenStream) {
        let mut location = LocationKw::default().to_token_stream();
        let next = NextKw::default();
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

unsynn! {
    /// [`LocationAsStorageType`]`::Trunc`
    pub struct LocationAsStorageTypeTrunc{
        pub base_type: LocationAsStorageType,
        path_sep: PathSep,
        trunc: TruncKw,
    }

    pub enum NilOrIdent{
        Nil(NextKw),
        Ident(Ident),
    }
}

/// `Local<Nil>` or `Local<E1, Nil>` or `Local<E1, Local<E2, Nil>>`
/// depending on the provided generics
pub struct LocalTypeList {
    pub list: Vec<NilOrIdent>,
}
impl ToTokens for LocalTypeList {
    fn to_tokens(&self, tokens: &mut unsynn::TokenStream) {
        let local = LocalTypeKw::default();
        let nil = NilType::default();
        if self.list.is_empty() {
            tokens.extend(quote! { #local<#nil> });
            return;
        }
        let mut local = quote! {#nil};
        for item in self.list.iter().rev() {
            local = quote! { #local<#item, #local> }
        }
        tokens.extend(local);
    }
}
impl Parser for LocalTypeList {
    fn parser(_tokens: &mut unsynn::TokenIter) -> unsynn::Result<Self> {
        unimplemented!()
    }
}
