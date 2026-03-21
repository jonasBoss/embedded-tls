use proc_macro::TokenStream;
use proc_macro2::TokenStream as TokenStream2;

mod location_dependent_struct;

#[proc_macro]
pub fn make_location_dependent_struct(input: TokenStream) -> TokenStream {
    let _tokens: TokenStream2 = input.into();

    TokenStream::new()
}
