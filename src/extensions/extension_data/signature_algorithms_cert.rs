use crate::extensions::extension_data::signature_algorithms::SignatureScheme;

use crate::parse_encode::make_zerocopy_list;

make_zerocopy_list! {
    pub struct SignatureAlgorithmsCert<'a, Location>(SignatureScheme);
}
