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

macro_rules! storage_group {
    // Entry point: parse struct definition and separate fields
    (
        $(#[$attr:meta])*
        $vis:vis struct $name:ident<'a, Location> {
            $($body:tt)*
        }
        @generics( $($generics:ident),* )
    ) => {
        storage_group!(
            @collect_fields
            [ $(#[$attr])* $vis $name ],
            @field_vis [],
            @field_name [],
            @field_type [],
            @prev_loc_type [ Location ],
            @to_parse $($body)*
        );
    };

    // Collect optional field (Option<...>) - MUST come before the generic rule
    (
        @collect_fields
        [ $($meta:tt)* ],
        @field_vis [ $($f_vis:tt)* ],
        @field_name [ $($f_name:ident)* ],
        @field_type [ $({ $($f_t:tt)+ })* ],
        @prev_loc_type [ $($p_loc_t:tt)* ],
        @to_parse
        $vis:vis $field:ident : Option< $type:ident<'a, Location>>
        $(, $($rest:tt)*)?
    ) => {
        storage_group!(
            @collect_fields
            [ $($meta)* ],
            @field_vis [ $($f_vis)* $vis ],
            @field_name [ $($f_name)* $field ],
            @field_type [ $({ $($f_t)+ })* { Option< $type<'a, < $($p_loc_t)* ::Next as StorageType >::Trunc > > } ],
            @prev_loc_type [< $($p_loc_t)* ::Next as StorageType >],
            @to_parse $($($rest)*)?
        );
    };
    // Collect mandatory field exact same as above but without the option
    (
        @collect_fields
        [ $($meta:tt)* ],
        @field_vis [ $($f_vis:tt)* ],
        @field_name [ $($f_name:ident)* ],
        @field_type [ $({ $($f_t:tt)+ })* ],
        @prev_loc_type [ $($p_loc_t:tt)* ],
        @to_parse
        $vis:vis $field:ident : $type:ident<'a, Location>
        $(, $($rest:tt)*)?
    ) => {
        storage_group!(
            @collect_fields
            [ $($meta)* ],
            @field_vis [ $($f_vis)* $vis ],
            @field_name [ $($f_name)* $field ],
            @field_type [ $({ $($f_t)+ })* { $type<'a, < $($p_loc_t)* ::Next as StorageType >::Trunc > } ],
            @prev_loc_type [< $($p_loc_t)* ::Next as StorageType >],
            @to_parse $($($rest)*)?
        );
    };
    // Done collecting, generate code
    (
        @collect_fields
        [ $(#[$attr:meta])* $vis:vis $name:ident ],
        @field_vis [ $($f_vis:tt)* ],
        @field_name [ $($f_name:ident)* ],
        @field_type [ $({ $($f_t:tt)+ })* ],
        @prev_loc_type [ $($p_loc_t:tt)* ],
        @to_parse
    ) => {
        // Struct definition with all fields
        $(#[$attr])*
        $vis struct $name<'a, Location>
        where
            Location: $crate::test_encode::StorageType,
        {
            $( $f_vis $f_name: $($f_t)+, )*
        }

        // // Parse implementation for Remote storage
        // impl<'a> $crate::parse_encode::Parse<'a> for $name<'a, $crate::test_encode::Remote> {
        //     fn parse(buf: &mut $crate::parse_buffer::ParseBuffer<'a>) -> Result<Self, $crate::TlsError> {
        //         Ok(Self {
        //             $( $mand_name: <$mand_type as $crate::parse_encode::Parse>::parse(buf)?, )*
        //             $( $opt_name: None, )*
        //         })
        //     }
        // }

        // // Encode implementation for all storage types
        // impl<'a, Location> $crate::parse_encode::Encode for $name<'a, Location>
        // where
        //     Location: $crate::test_encode::StorageType,
        //     $( $mand_type: $crate::parse_encode::Encode, )*
        //     $( $opt_type: $crate::parse_encode::Encode, )*
        // {
        //     fn encode(self, buf: &mut $crate::buffer::CryptoBuffer) -> Result<(), $crate::TlsError> {
        //         $( self.$mand_name.encode(buf)?; )*
        //         $( if let Some(field) = self.$opt_name { field.encode(buf)?; } )*
        //         Ok(())
        //     }
        // }

        // // Constructor for types with mandatory fields
        // impl<'a, Location> $name<'a, Location>
        // where
        //     Location: $crate::test_encode::StorageType,
        // {
        //     $vis fn new($( $mand_name: $mand_type, )*) -> Self {
        //         Self {
        //             $( $mand_name, )*
        //             $( $opt_name: None, )*
        //         }
        //     }
        // }

        // // Builder methods for optional fields
        // $(
        //     impl<'a, Location> $name<'a, Location>
        //     where
        //         Location: $crate::test_encode::StorageType,
        //     {
        //         #[allow(dead_code)]
        //         $vis fn $opt_name(mut self, value: $opt_type) -> Self {
        //             self.$opt_name = Some(value);
        //             self
        //         }
        //     }
        // )*
    };
}

pub(crate) use storage_group;
