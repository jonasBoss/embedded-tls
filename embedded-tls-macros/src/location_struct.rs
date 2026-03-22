use unsynn::{
    quote, unsynn, BraceGroupContaining, Colon, Comma, CommaDelimitedVec, Gt, Ident, LifetimeTick,
    Lt, Parser, PathSep, ToTokens, TrailingDelimiter::Forbidden,
};

use crate::common::{
    MandatoryType, MaybeOptionalType, OptionalType, StructData, StructField, StructMetadata,
};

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
    #[derive(Default)]
    struct TickA {
        tick: LifetimeTick,
        a: A,
    }

    /// `<'a, Location>`
    #[derive(Default)]
    pub struct InputLocationGenerics {
        lt: Lt,
        lifetime: TickA,
        comma: Comma,
        location_kw: LocationKw,
        gt: Gt,
    }

    #[derive(Default)]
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
#[derive(Debug, Default)]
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
    #[derive(Default)]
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

impl InputLocationGenerics {
    pub fn to_output(self, depth: usize) -> OutputLocationGenerics {
        OutputLocationGenerics::from_depth(depth)
    }
}
impl OutputLocationGenerics {
    pub fn from_depth(depth: usize) -> Self {
        Self {
            location_trunc: LocationAsStorageTypeTrunc {
                base_type: LocationAsStorageType { depth },
                ..Default::default()
            },
            ..Default::default()
        }
    }
}

impl MaybeOptionalType<MaybeLocationGenerics<InputLocationGenerics>> {
    pub fn is_location_dependent(&self) -> bool {
        use MaybeLocationGenerics::*;
        use MaybeOptionalType::*;
        match self {
            Optional(OptionalType {
                generics: WithLocation(_),
                ..
            }) => true,
            Mandatory(MandatoryType {
                generics: WithLocation(_),
                ..
            }) => true,
            _ => false,
        }
    }

    fn to_output_generics(
        self,
        depth: usize,
    ) -> MaybeOptionalType<MaybeLocationGenerics<OutputLocationGenerics>> {
        use MaybeLocationGenerics::*;
        use MaybeOptionalType::*;
        match self {
            Optional(OptionalType {
                type_name,
                generics: WithLocation(generics),
                ..
            }) => Optional(OptionalType::new(
                type_name,
                WithLocation(generics.to_output(depth)),
            )),
            Mandatory(MandatoryType {
                type_name,
                generics: WithLocation(generics),
            }) => Mandatory(MandatoryType {
                type_name,
                generics: WithLocation(generics.to_output(depth)),
            }),
            Optional(OptionalType {
                type_name,
                generics: WithoutLocation(generics),
                ..
            }) => Optional(OptionalType::new(type_name, WithoutLocation(generics))),
            Mandatory(MandatoryType {
                type_name,
                generics: WithoutLocation(generics),
            }) => Mandatory(MandatoryType {
                type_name,
                generics: WithoutLocation(generics),
            }),
        }
    }
}

impl From<StructData<LocationGenericsWithBound, MaybeLocationGenerics<InputLocationGenerics>>>
    for StructData<LocationGenericsWithBound, MaybeLocationGenerics<OutputLocationGenerics>>
{
    fn from(
        value: StructData<LocationGenericsWithBound, MaybeLocationGenerics<InputLocationGenerics>>,
    ) -> Self {
        let StructData { generics, fields } = value;
        let mut new_fields = Vec::new();
        let mut depth = 0;
        for field in fields.content {
            let StructField {
                vis,
                name,
                colon,
                field_type,
            } = field.value;
            let new_type;
            if field_type.is_location_dependent() {
                new_type = field_type.to_output_generics(depth);
                depth += 1;
            } else {
                new_type = field_type.to_output_generics(0);
            }
            new_fields.push(StructField {
                vis,
                name,
                colon,
                field_type: new_type,
            });
        }
        let new_fields = CommaDelimitedVec::<_, Forbidden, _, _>::from_iter(new_fields);
        return StructData {
            generics,
            fields: BraceGroupContaining::new(new_fields.into()),
        };
    }
}

impl From<MaybeLocationStruct> for MaybeLocationStruct<OutputLocationGenerics> {
    fn from(value: MaybeLocationStruct) -> Self {
        let MaybeLocationStruct { meta, data } = value;
        let struct_data = match data {
            MaybeLocationStructData::WithLocation(struct_data) => struct_data,
            MaybeLocationStructData::WithoutLocation(struct_data) => {
                return MaybeLocationStruct {
                    meta,
                    data: MaybeLocationStructData::WithoutLocation(struct_data),
                }
            }
        };
        MaybeLocationStruct {
            meta,
            data: MaybeLocationStructData::WithLocation(struct_data.into()),
        }
    }
}
