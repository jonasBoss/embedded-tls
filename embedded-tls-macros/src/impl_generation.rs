use unsynn::{
    quote, unsynn, BraceGroupContaining, Colon, Comma, CommaDelimitedVec, Gt, Ident, Lt, Span,
    ToTokens, TokenStream, TrailingDelimiter,
};

use crate::parse_tokenize::*;

unsynn! {
    keyword EncodeTrait = "Encode";
    keyword NoneKw = "None";
}

pub type GenerationStruct = Struct<LocalTypeList>;

impl GenerationStruct {
    /// generate the `pub fn new(...) -> Struct` function
    pub fn new_impl(&self) -> TokenStream {
        let generics = self.type_list_with_optional_as_nil();
        let generics_spread = generics.spread_non_nil();
        let name = &self.name;
        // todo: we probably don't need the where bounds
        let where_bound = self.iter_mandatory_fields().map(|StructField { ty, .. }| {
            quote! {
                #ty : crate::parse_encode::Encode,
            }
        });
        let args = self
            .iter_mandatory_fields()
            .map(|StructField { name, ty, .. }| {
                quote! {
                    #name : #ty,
                }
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

    pub fn builder_impl(&self) -> TokenStream {
        let generics = self.type_list_generic();
        let generics_spread = generics.spread_non_nil();
        let name = &self.name;
        quote! {
            impl #generics_spread #name #generics {
                #{ self.iter_builder_methods() }
            }
        }
    }

    fn builder_method(&self, idx: usize) -> TokenStream {
        let field = self.field(idx);
        if !field.ty.is_optional() {
            // only optional fields get a builder method.
            return TokenStream::new();
        }
        let new = Ident::new("New", Span::call_site());
        let generics = self.type_list_generic().replace_at(idx, new.clone());
        let name = &field.name;
        let new_name = format!("new_{name}");
        let ty = field.ty.make_mandatory().map(|field_type| {
            field_type.map_location(|list| LocalTypeList {
                list: vec![(list.list[0].0, NilOrIdent::Ident(new.clone()))],
            })
        });
        let new_generic = ty
            .inner()
            .generics
            .has_location()
            .then_some((Lt::new(), new, Gt::new()));
        let struct_name = &self.name;
        let field_names = self
            .iter_fields()
            .map(|StructField { name, .. }| quote! { #name,});
        let field_names_except_this = self
            .iter_fields()
            .enumerate()
            .filter_map(|(i, StructField { name, .. })| (i != idx).then_some(quote! {#name,}));
        quote! {
            pub fn #name #new_generic(
                self,
                #new_name: impl ::core::convert::Into<Option<#ty>>
            ) -> #struct_name #generics
            where #ty : crate::parse_encode::Encode,
            {
                let Self {
                    #{ field_names }
                } = self;
                #struct_name {
                    #{ field_names_except_this }
                    #name: #new_name.into()
                }
            }
        }
    }

    fn iter_builder_methods<'a>(&'a self) -> impl Iterator<Item = TokenStream> + 'a {
        (0..self.nr_fields()).map(|idx| self.builder_method(idx))
    }

    /// get the generic Local type for the struct.
    /// `<'a, Local<E1, Local<E2, Local<E3>>>`
    pub fn type_list_generic(&self) -> Generics<LocalTypeList> {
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
            for (idx, nil_or_ident) in list.list.iter_mut() {
                if self.field(*idx).ty.is_optional() {
                    *nil_or_ident = NilOrIdent::Nil(NilType::default())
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

    /// get a field by index.
    ///
    /// # panics
    /// when index is out of range
    fn field(&self, idx: usize) -> &StructField<LocalTypeList> {
        &self.body.content[idx].value
    }

    fn nr_fields(&self) -> usize {
        self.body.content.len()
    }
}

/// `Local<Nil>` or `Local<E1, Nil>` or `Local<E1, Local<E2, Nil>>`
/// depending on the provided generics
#[derive(Clone, Default)]
pub struct LocalTypeList {
    /// stores the generic parameter fo all location dependent fields, together with their field index.
    pub list: Vec<(usize, NilOrIdent)>,
}
impl ToTokens for LocalTypeList {
    fn to_tokens(&self, tokens: &mut unsynn::TokenStream) {
        let local = LocalType::default();
        let nil = NilType::default();
        if self.list.is_empty() {
            tokens.extend(quote! { #local<#nil> });
            return;
        }
        let mut last = quote! {#nil};
        for (_, item) in self.list.iter().rev() {
            last = quote! { #local<#item, #last> }
        }
        tokens.extend(last);
    }
}

impl Generics<LocalTypeList> {
    /// spread `<'a, Local<E1, Local<Nil, Local<E3, Local<E4>>>>>` as `<'a, E1, E3, E4>`
    pub fn spread_non_nil(
        &self,
    ) -> Generics<CommaDelimitedVec<Ident, TrailingDelimiter::Forbidden>> {
        self.clone().map_location(|list| {
            let idents = list
                .list
                .iter()
                .filter_map(|(_, nil_or_ident)| nil_or_ident.ident())
                .cloned();
            CommaDelimitedVec::from_iter(idents)
        })
    }

    fn replace_at(self, idx: usize, new: Ident) -> Self {
        self.map_location(|mut list| {
            if let Some((_, nil_or_ident)) = list.list.iter_mut().find(|(i, _)| *i == idx) {
                *nil_or_ident = NilOrIdent::Ident(new)
            }
            list
        })
    }
}

impl From<OutputStruct> for GenerationStruct {
    fn from(value: OutputStruct) -> Self {
        let mut nr = 0;
        let fields = value
            .iter_fields()
            .cloned()
            .enumerate()
            .map(|(idx, field)| {
                field.map_location(|_| {
                    nr += 1;
                    LocalTypeList {
                        list: vec![(
                            idx,
                            NilOrIdent::Ident(Ident::new(&format!("E{nr}"), Span::call_site())),
                        )],
                    }
                })
            });
        let fields = CommaDelimitedVec::<_, TrailingDelimiter::Forbidden, _, _>::from_iter(fields);
        let OutputStruct {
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
