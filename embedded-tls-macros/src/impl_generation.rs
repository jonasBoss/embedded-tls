use unsynn::{
    quote, unsynn, BraceGroupContaining, Colon, Comma, CommaDelimitedVec, Ident, Span, ToTokens,
    TokenStream, TrailingDelimiter,
};

use crate::parse_tokenize::*;

unsynn! {
    keyword EncodeTrait = "Encode";
    keyword NoneKw = "None";
}

pub type GenerationStruct = Struct<LocalTypeList>;

impl GenerationStruct {
    pub fn new_impl(&self) -> TokenStream {
        let generics = self.type_list_with_optional_as_nil();
        let generics_spread = generics.spread_non_nil();
        let name = &self.name;
        let where_bound = self.iter_mandatory_fields().map(|field| {
            (
                field.ty.clone(),
                Colon::new(),
                EncodeTrait::default(),
                Comma::default(),
            )
        });
        let args = self.iter_mandatory_fields().map(|field| {
            (
                field.name.clone(),
                Colon::default(),
                field.ty.clone(),
                Comma::default(),
            )
        });
        quote! {
            impl #generics_spread #name #generics
            where #{where_bound} {
                pub fn new(#{ args }) -> Self {
                    Self {
                        #{ self.iter_mandatory_fields().map(|field| (field.name.clone(), Comma::new())) }
                        #{ self.iter_optional_fields().map(|field| (field.name.clone(), Colon::new(), NoneKw::default(), Comma::new()))}
                    }
                }
            }
        }
    }

    /// get the generic Local type for the struct.
    /// `<'a, Local<E1, Local<E2, Local<E3>>>`
    fn type_list_generic(&self) -> Generics<LocalTypeList> {
        self.generics.clone().map_location(|_| {
            let mut list = Vec::new();
            for field in self.iter_location_fields().cloned() {
                field.map_location(|local_type_list| list.extend_from_slice(&local_type_list.list));
            }
            LocalTypeList { list }
        })
    }

    /// get the generic Local type for the struct where all generics for optional fields are nil.
    /// `<'a, Local<E1, Local<Nil, Local<E3>>>`
    fn type_list_with_optional_as_nil(&self) -> Generics<LocalTypeList> {
        let list = self.type_list_generic();
        list.map_location(|mut list| {
            for (nil, field) in list.list.iter_mut().zip(self.iter_location_fields()) {
                if field.ty.is_optional() {
                    *nil = NilOrIdent::Nil(NilType::default())
                }
            }
            list
        })
    }

    fn iter_location_fields(&self) -> impl Iterator<Item = &StructField<LocalTypeList>> {
        self.iter_fields()
            .filter(|field| field.ty.inner().generics.has_location())
    }

    fn iter_mandatory_fields(&self) -> impl Iterator<Item = &StructField<LocalTypeList>> {
        self.iter_fields().filter(|field| !field.ty.is_optional())
    }
    fn iter_optional_fields(&self) -> impl Iterator<Item = &StructField<LocalTypeList>> {
        self.iter_fields().filter(|field| field.ty.is_optional())
    }
}

/// `Local<Nil>` or `Local<E1, Nil>` or `Local<E1, Local<E2, Nil>>`
/// depending on the provided generics
#[derive(Clone, Default)]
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
        let mut last = quote! {#nil};
        for item in self.list.iter().rev() {
            last = quote! { #local<#item, #last> }
        }
        tokens.extend(last);
    }
}

impl Generics<LocalTypeList> {
    /// spread `<'a, Local<E1, Local<Nil, Local<E3, Local<E4>>>>>` as `<'a, E1, E3, E4>`
    fn spread_non_nil(&self) -> Generics<CommaDelimitedVec<Ident, TrailingDelimiter::Forbidden>> {
        self.clone().map_location(|list| {
            let idents = list
                .list
                .iter()
                .filter_map(|nil_or_ident| nil_or_ident.ident())
                .cloned();
            CommaDelimitedVec::from_iter(idents)
        })
    }
}

impl From<InputStruct> for GenerationStruct {
    fn from(value: InputStruct) -> Self {
        let mut nr = 0;
        let fields = value.iter_fields().cloned().map(|field| {
            field.map_location(|_| {
                nr += 1;
                LocalTypeList {
                    list: vec![NilOrIdent::Ident(Ident::new(
                        &format!("E{nr}"),
                        Span::call_site(),
                    ))],
                }
            })
        });
        let fields = CommaDelimitedVec::<_, TrailingDelimiter::Forbidden, _, _>::from_iter(fields);
        let InputStruct {
            attributes,
            vis,
            struct_kw,
            name,
            generics,
            body: _,
        } = value;
        GenerationStruct {
            attributes,
            vis,
            struct_kw,
            name,
            generics,
            body: BraceGroupContaining::new(fields.into()),
        }
    }
}
