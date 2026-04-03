use unsynn::{
    quote, unsynn, BraceGroupContaining, Colon, Comma, CommaDelimitedVec, Ident, Span, ToTokens,
    TokenStream, TrailingDelimiter,
};

use crate::parse_tokenize::*;

unsynn! {
    keyword EncodeTrait = "Encode";
    keyword NoneKw = "None";
}

pub type GenerationStruct = Struct<IndexedGeneric>;

impl GenerationStruct {
    /// generate the `pub fn new(...) -> Struct` function
    pub fn new_impl(&self) -> TokenStream {
        let generics = self.type_list_with_optional_as_nil();
        let generics_spread = generics.spread_non_nil();
        let name = &self.name;
        // todo: we probably don't need the where bounds
        let where_bound = self.iter_mandatory_fields().map(|field| {
            let ty = &field.ty;
            let generic = field
                .get_location()
                .map(|generic| quote! { #generic : crate::parse_encode::StorageType, });
            quote! {
                #generic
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
        let bounds = self
            .iter_location_generics()
            .map(|gen| quote! {#gen: crate::parse_encode::StorageType,});
        quote! {
            impl #generics_spread #name #generics
            where #{bounds}
            {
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
        let ty = field
            .ty
            .make_mandatory()
            .map(|field_type| field_type.map_location(|list| IndexedGeneric(list.0, new.clone())));
        let generic_bound = ty
            .inner()
            .generics
            .has_location()
            .then_some(quote! { New : crate::parse_encode::StorageType, });
        let new_generics = generic_bound.is_some().then_some(quote! {<New>});
        let struct_name = &self.name;
        let field_names = self
            .iter_fields()
            .map(|StructField { name, .. }| quote! { #name,});
        let field_names_except_this = self
            .iter_fields()
            .enumerate()
            .filter_map(|(i, StructField { name, .. })| (i != idx).then_some(quote! {#name,}));
        quote! {
            pub fn #name #new_generics(
                self,
                #new_name: impl ::core::convert::Into<Option<#ty>>
            ) -> #struct_name #generics
            where
                #ty : crate::parse_encode::Encode,
                #generic_bound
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
    pub fn type_list_generic(&self) -> Generics<TreeTypeTree> {
        self.generics.clone().map_location(|_| {
            let mut list = Vec::new();
            for field in self.iter_location_fields().cloned() {
                field.map_location(|generic| list.push((generic.0, NilOrIdent::Ident(generic.1))));
            }
            TreeTypeTree { list }
        })
    }

    /// get the generic Local type for the struct where all generics for optional fields are nil.
    /// `<'a, TreeType<E1, TreeType<Nil, TreeType<E3>>>`
    fn type_list_with_optional_as_nil(&self) -> Generics<TreeTypeTree> {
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

    fn iter_location_fields(&self) -> impl Iterator<Item = &StructField<IndexedGeneric>> {
        self.iter_fields()
            .filter(|field| field.ty.inner().generics.has_location())
    }

    pub fn iter_location_generics(&self) -> impl Iterator<Item = IndexedGeneric> + '_ {
        self.iter_fields().filter_map(|field| field.get_location())
    }

    fn iter_mandatory_fields(&self) -> impl Iterator<Item = &StructField<IndexedGeneric>> {
        self.iter_fields().filter(|field| !field.ty.is_optional())
    }

    fn iter_optional_fields(&self) -> impl Iterator<Item = &StructField<IndexedGeneric>> {
        self.iter_fields().filter(|field| field.ty.is_optional())
    }

    /// get a field by index.
    ///
    /// # panics
    /// when index is out of range
    fn field(&self, idx: usize) -> &StructField<IndexedGeneric> {
        &self.body.content[idx].value
    }

    fn nr_fields(&self) -> usize {
        self.body.content.len()
    }
}

/// `TreeType<Nil>` or `TreeType<E1, Nil>` or `TreeType<E1, TreeType<E2, Nil>>`
/// depending on the provided generics
#[derive(Clone, Default)]
pub struct TreeTypeTree {
    /// stores the generic parameter fo all location dependent fields, together with their field index.
    pub list: Vec<(usize, NilOrIdent)>,
}
impl ToTokens for TreeTypeTree {
    fn to_tokens(&self, tokens: &mut unsynn::TokenStream) {
        let local = TreeType::default();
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

/// a generic parameter with a ident
#[derive(Clone)]
pub struct IndexedGeneric(usize, Ident);
impl ToTokens for IndexedGeneric {
    fn to_tokens(&self, tokens: &mut TokenStream) {
        self.1.to_tokens(tokens);
    }
}

impl Generics<TreeTypeTree> {
    /// spread `<'a, TreeType<E1, TreeType<Nil, TreeType<E3, TreeType<E4>>>>>` as `<'a, E1, E3, E4>`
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
                    IndexedGeneric(idx, Ident::new(&format!("E{nr}"), Span::call_site()))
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
