//! Implementation for the [`crate::parse_tokenize::Struct`] type.

use unsynn::{BraceGroupContaining, CommaDelimitedVec, DelimitedVec, TrailingDelimiter::Forbidden};

use crate::parse_tokenize::{
    FieldType, InputStruct, LocationAsStorageTypeTrunc, OutputStruct, StructField,
};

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
        let fields = CommaDelimitedVec::<_, Forbidden, _, _>::from_iter(fields);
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
