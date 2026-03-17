/// Helper trait for converting `Option<T>` to `Result<T>` or `Result<Option<T>>`
pub trait MaybeOk<R> {
    fn maybe_ok_or<E>(self, err: E) -> Result<R, E>;
}

impl<R> MaybeOk<Option<R>> for Option<R> {
    fn maybe_ok_or<E>(self, _: E) -> Result<Option<R>, E> {
        Ok(self)
    }
}

impl<R> MaybeOk<R> for Option<R> {
    fn maybe_ok_or<E>(self, err: E) -> Result<R, E> {
        self.ok_or(err)
    }
}

/// Macro for building structs that use the StorageType abstraction with a type-list chain.
///
/// This macro generates structs similar to TestStruct2, with:
/// - A struct definition with proper `StorageType` bounds
/// - Parse implementation for `Remote` storage
/// - Encode implementation for `Local` storage
/// - Constructor for Local types with mandatory fields
/// - Builder methods for optional fields
///
/// The macro tracks field positions in the `StorageType` chain and generates appropriate
/// constructor and builder methods.
///
/// # Example
///
/// ```ignore
/// storage_group! {
///     pub struct MyStruct<'a, Location> {
///         field_a: ListA<'a, Location::Trunc>,
///         field_b: ListB<'a, <Location::Next as StorageType>::Trunc>,
///         field_c: Option<ListA<'a, <<Location::Next as StorageType>::Next as StorageType>::Trunc>>,
///     }
/// }
/// ```
///
/// This generates:
/// - Struct with `Location: StorageType` bound
/// - `new(field_a, field_b)` constructor with mandatory fields
/// - `.with_field_c(value)` builder method for optional field
/// - Parse/Encode implementations
macro_rules! storage_group {
    // Entry point: parse struct definition and separate fields
    (
        $(#[$attr:meta])*
        $vis:vis struct $name:ident<'a, Location> {
            $($body:tt)*
        }
    ) => {
        storage_group!(
            @collect_fields
            [ $(#[$attr])* $vis $name ],
            @mandatory [],
            @optional [],
            @field_list [],
            @to_parse $($body)*
        );
    };

    // Collect optional field (Option<...>) - MUST come before the generic rule
    (
        @collect_fields
        [ $($meta:tt)* ],
        @mandatory [ $($mand:tt)* ],
        @optional [ $($opt:tt)* ],
        @field_list [ $($fl:tt)* ],
        @to_parse
        $field:ident : Option<$field_type:ty>
        $(, $($rest:tt)*)?
    ) => {
        storage_group!(
            @collect_fields
            [ $($meta)* ],
            @mandatory [ $($mand)* ],
            @optional [ $($opt)* ($field, $field_type) ],
            @field_list [ $($fl)* ($field, $field_type, true) ],
            @to_parse $($($rest)*)?
        );
    };

    // Collect mandatory field (not Option<...>)
    (
        @collect_fields
        [ $($meta:tt)* ],
        @mandatory [ $($mand:tt)* ],
        @optional [ $($opt:tt)* ],
        @field_list [ $($fl:tt)* ],
        @to_parse
        $field:ident : $field_type:ty
        $(, $($rest:tt)*)?
    ) => {
        storage_group!(
            @collect_fields
            [ $($meta)* ],
            @mandatory [ $($mand)* ($field, $field_type) ],
            @optional [ $($opt)* ],
            @field_list [ $($fl)* ($field, $field_type, false) ],
            @to_parse $($($rest)*)?
        );
    };

    // Done collecting, generate code
    (
        @collect_fields
        [ $(#[$attr:meta])* $vis:vis $name:ident ],
        @mandatory [ $($mand:tt)* ],
        @optional [ $($opt:tt)* ],
        @field_list [ $($fl:tt)* ],
        @to_parse
    ) => {
        storage_group!(
            @generate
            [ $(#[$attr])* $vis $name ],
            @mandatory [ $($mand)* ],
            @optional [ $($opt)* ]
        );
    };

    // Generate the struct and all implementations
    (
        @generate
        [ $(#[$attr:meta])* $vis:vis $name:ident ],
        @mandatory [
            $( ($mand_name:ident, $mand_type:ty) )*
        ],
        @optional [
            $( ($opt_name:ident, $opt_type:ty) )*
        ]
    ) => {
        // Struct definition with all fields
        $(#[$attr])*
        $vis struct $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
        {
            $( $mand_name: $mand_type, )*
            $( $opt_name: Option<$opt_type>, )*
        }

        // Parse implementation for Remote storage
        impl<'a> $crate::parse_encode::Parse<'a> for $name<'a, $crate::test_encode::Remote> {
            fn parse(buf: &mut $crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, $crate::TlsError> {
                Ok(Self {
                    $( $mand_name: <$mand_type as $crate::parse_encode::Parse>::parse(buf)?, )*
                    $( $opt_name: None, )*
                })
            }
        }

        // Encode implementation for all storage types
        impl<'a, Location> $crate::parse_encode::Encode for $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
            $( $mand_type: $crate::parse_encode::Encode, )*
            $( $opt_type: $crate::parse_encode::Encode, )*
        {
            fn encode(self, buf: &mut $crate::buffer::CryptoBuffer) -> Result<(), $crate::TlsError> {
                $( self.$mand_name.encode(buf)?; )*
                $( if let Some(field) = self.$opt_name { field.encode(buf)?; } )*
                Ok(())
            }
        }

        // Constructor for types with mandatory fields
        impl<'a, Location> $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
        {
            $vis fn new($( $mand_name: $mand_type, )*) -> Self {
                Self {
                    $( $mand_name, )*
                    $( $opt_name: None, )*
                }
            }
        }

        // Builder methods for optional fields
        $(
            impl<'a, Location> $name<'a, Location>
            where
                Location: $crate::test_encode::StorageType,
            {
                #[allow(dead_code)]
                $vis fn $opt_name(mut self, value: $opt_type) -> Self {
                    self.$opt_name = Some(value);
                    self
                }
            }
        )*
    };
}

pub(crate) use storage_group;
