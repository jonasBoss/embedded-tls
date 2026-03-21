use unsynn::unsynn;

// in here i want to have a parser that parses the following structure:
//
// :vis? struct :ident <'a, loc> {
//     [ :vis? :ident : :ident [[<'a, loc>] || [<'a>]]? ]*
// }
//
// note on the snytax:
//   `?` := the previous item is optional
//   `:` := the following is a macro_rules designator
//   `[]` := a grouping
//   `*` := the previous item can be repeated zero or more times.
//   `||` := or
//

unsynn! {
    keyword Location = "loc";

}
