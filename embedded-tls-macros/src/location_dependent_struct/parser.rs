use unsynn::{unsynn, Ident, TokenStream};

// in here i want to have a parser that parses the following structure:
//
// [#\[:meta\]]*
// :vis? struct :ident <'a, loc> {
//     [
//          [ :vis? :ident \: :ident [[<'a, loc>] || [<'a>]]?] ||
//          [ :vis? :ident \: Option<:ident [[<'a, loc>] || [<'a>]]?]>
//     ,]*
// }
//
// note on the snytax used above:
//   `?` := the previous item is optional
//   `:` := the following is a macro_rules designator
//   `[]` := a grouping
//   `*` := the previous item can be repeated zero or more times.
//   `||` := or
//   `\` := escape character
//
//
// I have already defined the structs that the parser sould produce below. you may wrap them in a unsynn! macro if needed.
// 
// example structure that should be parsed:
//
// #[derive(Debug)]
// #[cfg_attr(feature = "defmt", derive(defmt::Format))]
// pub struct EncryptedExtensionsExtension<'a, Location> {
//     pub server_name: Option<ServerName>,
//     pub max_fragment_length: Option<MaxFragmentLength>,
//     pub supported_groups: Option<SupportedGroups<'a, Location>>,
//     pub use_srtp: Option<UseSrtp<'a>>,
//     pub heartbeat: Option<Heartbeat<'a>>,
//     pub apl_negitiation: Option<ApplicationLayerProtocolNegotiation<'a, Location>>,
//     pub client_cert_type: Option<ClientCertificateType<'a>>,
//     pub server_cert_type: Option<ServerCertificateType<'a>>,
//     pub early_data: Option<EarlyData<'a>>,
// }

pub struct LocationDependentStruct {
    attributes: TokenStream, // no need to parse the attributes, we will just produce the tokens again.
    vis: Option<Visibility>,
    name: Ident,
    fields: MaybeOptionalField,
}

pub enum Visibility {
    Pub,
    Crate,
    Super,
}

pub enum MaybeOptionalField {
    Optional(StructField),
    Mandatory(StructField),
}

pub struct StructField {
    name: Ident,
    type_: MaybeLocationDependentType,
}

pub enum MaybeLocationDependentType {
    WithLocation(LocationDependentType),
    WithoutLocation(Type),
}

pub struct LocationDependentType {
    name: Ident,
}

pub struct Type {
    name: Ident,
    has_lifetime: bool,
}
