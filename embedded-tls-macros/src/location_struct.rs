use unsynn::{unsynn, Comma, Gt, LifetimeTick, Lt};

use crate::common::{StructData, StructMetadata};

// location generics
unsynn! {
    keyword A = "a";
    keyword LocationKw = "Location";

    /// Generic parameters on a type: `<'a, Location>` or `<'a>` or nothing
    pub enum MaybeLocationGenerics {
        WithLocation(LocationGenerics),
        WithoutLocation(Option<Generics>),
    }

    /// `'a`
    struct TickA {
        tick: LifetimeTick,
        a: A,
    }

    /// `<'a, Location>`
    pub struct LocationGenerics {
        lt: Lt,
        lifetime: TickA,
        comma: Comma,
        location_kw: LocationKw,
        gt: Gt,
    }

    /// `<'a>`
    pub struct Generics(Lt, TickA, Gt);

    /// parse a struct definition that may have a generic `Location` parameter
    pub struct MaybeLocationStruct {
        pub meta: StructMetadata,
        pub data: MaybeLocationStructData,
    }

    pub enum MaybeLocationStructData {
        /// a struct that parses with `<'a, Location>` in the generics
        WithLocation(StructData<LocationGenerics, MaybeLocationGenerics>),
        /// a struct that has no `Location` in the generics
        WithoutLocation(StructData<Option<Generics>, Option<Generics>>),
    }
}
