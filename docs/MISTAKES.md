# Mistake log

Failures and near-misses mined from loop runs, kept as rejected-vs-corrected
preference pairs so the same mistake is not repeated. Newest first.

## 2027-01-01 — IPv4-compatible prefix narrowed a broad scope target

The IPv4-compatible prefix embeds the
IPv4 space in the low 32 bits alone, yet
its half-space and range spellings read
neither as unspecified nor as a /1 in
the IPv6 space, so each passed as one
scoped target.

- Rejected: "::8000:0/97",
  "::128.0.0.0/97" and the embedded
  range spellings accepted as scoped
  authorizations.
- Corrected: a network or range
  covering at least half the embedded
  IPv4 space reads as broad, while an
  owned embedded address, range or
  network, the loopback and a query,
  path or userinfo value naming the
  same span stay scoped. Pinned by
  `test_ipv4_compatible_prefix_does_not_narrow_a_broad_target`.

Rule: an authority counts in the address
space it embeds, compatible prefix or
not.

## 2027-01-01 — Code and key material names leaked clean

A code name naming credential material
and a key name naming it carry the same
literal as a password or private_key
assignment, in snake or camel spelling,
yet neither held an assignment keyword,
so each leaked clean.

- Rejected: a full-length literal
  assigned to recovery_code, backupCode,
  access_code, authCode,
  verification_code, secret_code,
  recovery_key, hmacKey, consumer_key,
  jwtKey or auth_key reported as no
  secret.
- Corrected: code and key names naming
  credential material are assignment
  keywords in every spelling the scan
  reads, while an ordinary code, a
  public key, a path or hint variable,
  a short or placeholder value, a
  loader call and prose stay clean and
  no value reaches the evidence. Pinned
  by
  `test_secret_scan_flags_code_and_key_material_names`.

Rule: a credential is judged by the
material it carries, whatever code or
key name carries it.

## 2027-01-01 — 6to4 prefix narrowed a broad scope target

The 6to4 prefix embeds the IPv4 space in
the 32 bits after it, yet none of those
spellings read as unspecified or as a /1
in the IPv6 space, so each passed as one
scoped target.

- Rejected: "2002::", "2002::/16",
  "2002:8000::/17" and the embedded range
  spellings accepted as scoped
  authorizations.
- Corrected: an embedded unspecified
  address, a network covering at least
  half the embedded IPv4 space and an
  embedded range doing the same read as
  broad, while an owned embedded address,
  range or network and a query, path or
  userinfo value naming the same span
  stay scoped. Pinned by
  `test_6to4_prefix_does_not_narrow_a_broad_target`.

Rule: an authority counts in the address
space it embeds, transition prefix or not.

## 2027-01-01 — Name/value pair secrets leaked clean

A config entry carries the credential
split across a name/value pair, with the
credential name itself a quoted value, so
no separator follows it and the
assignment pattern never saw the same
literal beside it.

- Rejected: a full-length literal in an
  entry naming api_key, password or token
  beside its value, in either order,
  reported as no secret.
- Corrected: name/value pair secrets
  flag, while a path, count, hint or
  identifier name, an ordinary variable
  name, a short or placeholder value, an
  env reference, a loader call, a value
  belonging to the next entry and prose
  stay clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_name_value_pair_secrets`.

Rule: a credential is judged by the
material it carries, paired name or
assignment.

## 2027-01-01 — IPv4-translated prefix narrowed a broad scope target

The IPv4-translated prefix embeds the
IPv4 space in its last 32 bits, yet the
mapped-address read does not see this
prefix and none of those spellings read
as unspecified or as a /1 in the IPv6
space, so each passed as one scoped
target.

- Rejected: "::ffff:0:0:0",
  "::ffff:0:0:0/96",
  "::ffff:0:8000:0/97" and the embedded
  range spellings accepted as scoped
  authorizations.
- Corrected: an embedded unspecified
  address, a network covering at least
  half the embedded IPv4 space and an
  embedded range doing the same read as
  broad, while an owned embedded address,
  range or network, a mapped owned
  address and a query, path or userinfo
  value naming the same span stay scoped.
  Pinned by
  `test_ipv4_translated_prefix_does_not_narrow_a_broad_target`.

Rule: an authority counts in the address
space it embeds, translation prefix or not.

## 2027-01-01 — XML element secrets leaked clean

An XML config carries the credential as
element text, with no separator after
the name, so the assignment pattern
never saw the same literal.

- Rejected: a full-length literal inside
  api_key, password, token or secret
  elements, namespaced, attributed or
  CDATA-wrapped, reported as no secret.
- Corrected: XML element secrets flag,
  while a path, count or hint element, a
  short or placeholder value, an env
  reference, a mismatched closing tag
  and prose stay clean and no value
  reaches the evidence. Pinned by
  `test_secret_scan_flags_xml_element_secrets`.

Rule: a credential is judged by the
material it carries, element text or
assignment.

## 2027-01-01 — NAT64 prefix narrowed a broad scope target

The well-known NAT64 prefix embeds the
IPv4 space in its last 32 bits, yet none
of those spellings read as unspecified or
as a /1 in the IPv6 space, so each passed
as one scoped target.

- Rejected: "64:ff9b::", "64:ff9b::/96",
  "64:ff9b::8000:0/97" and the embedded
  range spellings accepted as scoped
  authorizations.
- Corrected: an embedded unspecified
  address, a network covering at least
  half the embedded IPv4 space and an
  embedded range doing the same read as
  broad, while an owned embedded address,
  range or network and a query, path or
  userinfo value naming the same span
  stay scoped. Pinned by
  `test_nat64_prefix_does_not_narrow_a_broad_target`.

Rule: an authority counts in the address
space it embeds, translation prefix or not.

## 2027-01-01 — Typed assignment names leaked clean

A typed declaration puts the type between
the name and the value, carrying the same
literal as the plain assignment, yet the
separator had to follow the name itself,
so the type let each leak clean.

- Rejected: a full-length literal assigned
  through api_key: str, password: string,
  a &'static str secret or a string-typed
  apiKey reported as no secret.
- Corrected: typed assignment names flag,
  while a comparison, a path, count or
  hint name, a short or placeholder value,
  a loader call and prose stay clean and
  no value reaches the evidence. Pinned by
  `test_secret_scan_flags_typed_assignment_names`.

Rule: a credential is judged by the
material it carries, typed or untyped.

## 2026-12-31 — IPv4-mapped IPv6 narrowed a broad scope target

An IPv4-mapped IPv6 authority names the
same span as its dotted spelling, yet none
of those spellings read as unspecified or
as a /1 in the IPv6 space, so each passed
as one scoped target.

- Rejected: "::ffff:0.0.0.0",
  "::ffff:0.0.0.0/96", "::ffff:128.0.0.0/97"
  and the mapped range spellings accepted
  as scoped authorizations.
- Corrected: a mapped unspecified address,
  a mapped network covering at least half
  the IPv4 space and a mapped range doing
  the same read as broad, while a mapped
  owned address, range or network and a
  query, path or userinfo value naming the
  same span stay scoped. Pinned by
  `test_ipv4_mapped_ipv6_does_not_narrow_a_broad_target`.

Rule: an authority counts in the address
space it names, mapped spelling or not.

## 2026-12-31 — Subscript assignment names leaked clean

A secret name behind a subscript carries
the same literal as the plain assignment,
yet the separator had to follow the name
itself, so the closing bracket let each
leak clean.

- Rejected: a full-length literal assigned
  through config["api_key"],
  os.environ['API_KEY'] or
  settings["password"] reported as no
  secret.
- Corrected: subscript assignment names
  flag, while a comparison, a path or
  count subscript, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_subscript_assignment_names`.

Rule: a credential is judged by the
material it carries, plain or subscripted.

## 2026-12-31 — UTF-8 percent encoding narrowed a broad scope target

A host parser decodes percent-encoded bytes
as UTF-8 before it reads the host, so the
ideographic full stop, the fullwidth
wildcard, letter, slash and colon, the
zero-width space and the soft hyphen in
that spelling name the same broad span as
the plain one, yet only single-byte percent
spellings decoded and each passed as a
named target.

- Rejected: "github%e3%80%82io",
  "%ef%bc%8a.com", "github%e2%80%8b.io",
  "git%c2%adhub.io" and
  "128.0.0.0%ef%bc%8f1" accepted as scoped
  authorizations.
- Corrected: valid UTF-8 percent-encoded
  runs are decoded and read through the
  same normalization as the literal
  spellings, while a scoped authority in
  the same encoding, an overlong spelling
  and a query, path or userinfo value
  naming a broad span stay scoped. Pinned
  by
  `test_utf8_percent_encoded_authority_does_not_narrow_a_broad_target`.

Rule: an authority counts after the UTF-8
decoding a host parser applies, never only
in the plain spelling.

## 2026-12-31 — Plural assignment names leaked clean

A plural name holds the same literal as
the singular one, usually as the first
entry of a list or tuple spelling, yet the
separator had to follow the singular name
and the quote had to follow the separator,
so each leaked clean.

- Rejected: a full-length literal assigned
  to tokens, passwords, api_keys, secrets,
  passphrases, private_keys, secret_keys,
  password_hashes, mnemonics or
  session_keys, plain or in a list or
  tuple, reported as no secret.
- Corrected: plural material names flag,
  while a count, a path or file variable,
  a short or placeholder value, a loader
  call and prose stay clean and no value
  reaches the evidence. Pinned by
  `test_secret_scan_flags_plural_assignment_names`.

Rule: a credential is judged by the
material it carries, singular or plural.

## 2026-12-30 — Invisible format characters narrowed a broad target

IDNA nameprep maps the soft hyphen, the
combining grapheme joiner, the Mongolian
vowel separators, the zero-width space,
joiner and non-joiner, the word joiner, the
variation selectors and the byte-order mark
to nothing, so a broad span carrying one
encodes to exactly the plain span, yet the
host read kept the invisible character glued
to a label and each passed as a named target.

- Rejected: "github\u200b.io",
  "git\u00adhub.io", "*.co\u200b.uk" and
  "128.0.0.0\u200b/1" accepted as scoped
  authorizations.
- Corrected: exactly the characters nameprep
  drops are removed before the authority is
  read, so those spellings are overly broad,
  while a scoped authority carrying the same
  characters and a query, path or userinfo
  value naming a broad span stay scoped.
  Pinned by
  `test_invisible_format_characters_do_not_narrow_a_broad_target`.

Rule: a character the host encoding drops
never narrows the span the authority names.

## 2026-12-30 — Other string spellings read as clean secrets

A backtick template or raw string, a
triple-quoted string and a prefixed string
carry the same literal as a plain quoted
assignment, and the separator is spelled
":=" in Go-style declarations and "=>" in
hash-style mappings, yet only the plain
quote after ":" or "=" was read, so each
leaked clean.

- Rejected: a secret assigned in backticks,
  triple quotes or a prefixed string, or
  behind ":=" or "=>", reported as no secret.
- Corrected: every string spelling and both
  assignment separators flag, while a
  comparison, a short or placeholder value,
  an interpolation slot, a loader call and
  prose stay clean, and the value never
  reaches the evidence. Pinned by
  `test_secret_scan_flags_other_string_and_assignment_spellings`.

Rule: the string spelling around a literal
never changes the secret inside it.

## 2026-12-29 — Delimiter after the prefix narrowed a broad network

A network target kept its prefix only in the
full spelling, so a query, fragment or path
after the prefix ("128.0.0.0/1?x=1",
"8000::/1#frag", "128.0.0.0/1/path") made the
network parse fail while the host alone read
as one scoped address, and the half-internet
span passed the gate the bare "/1" already
failed.

- Rejected: "128.0.0.0/1?x=1",
  "128.0.0.0/1#frag", "128.0.0.0/1/path",
  "https://128.0.0.0/1?x=1", "8000::/1#frag"
  and "[8000::]/1?x=1" accepted as scoped
  authorizations.
- Corrected: the network is read from the
  authority-plus-prefix segment, cut at the
  first delimiter, so those spellings are
  overly broad, while an owned range carrying
  the same delimiters and a query or path
  value naming a broad network stay scoped.
  Pinned by
  `test_delimiter_after_prefix_does_not_narrow_a_broad_network`.

Rule: a delimiter after the prefix never
narrows the span the prefix names.

## 2026-12-29 — Digest auth header read as clean

A pasted Authorization header in the Digest
scheme carried a response hash of the
password with the server nonce, replayable
credential material, yet no secret shape saw
it, beside the Bearer, Basic, Token, ApiKey,
Negotiate and NTLM spellings already covered.

- Rejected: a Digest Authorization header
  carrying a full-length hex response
  reported as no secret.
- Corrected: a Digest header with a
  full-length hex response flags while a
  bare challenge naming the scheme and nonce,
  a short response, a placeholder response
  and prose stay clean, and the value never
  reaches the evidence. Pinned by
  `test_secret_scan_flags_digest_auth_response`.

Rule: every Authorization scheme carries its
credential material in the open, whatever the
scheme is called.

## 2026-12-29 — Query delimiter narrowed a broad scope target

The scope gate read the host up to "/" only, so
a query or fragment glued onto the last label
("https://github.io?x=1", "*.co.uk#frag") turned
a bare suffix or a wildcard over one into an
apparently named domain and passed, though the
authority ends at the delimiter and the span is
the same suffix already rejected bare.

- Rejected: "https://github.io?x=1",
  "https://github.io#frag", "*.co.uk?x=1" and
  "com?x=1" accepted as scoped authorizations.
- Corrected: the authority ends at the first
  path, query or fragment delimiter, so those
  spellings are overly broad, while a
  registrable domain carrying a query and a
  query value naming a suffix stay scoped.
  Pinned by
  `test_query_or_fragment_does_not_narrow_a_broad_target`.

Rule: a delimiter after the authority never
narrows the span the authority names.

## 2026-12-29 — Negotiate and NTLM headers read as clean

A pasted Authorization header in the Negotiate
or NTLM scheme carried base64 ticket or
challenge-response credential material, yet no
secret shape saw it, beside the Bearer, Basic,
Token and ApiKey spellings already covered.

- Rejected: a Negotiate/NTLM Authorization
  header carrying a real value reported as no
  secret.
- Corrected: a Negotiate/NTLM header value
  flags while a bare challenge with no value, a
  documentation placeholder, a short value and
  prose stay clean, and the value never reaches
  the evidence. Pinned by
  `test_secret_scan_flags_negotiate_and_ntlm_auth_schemes`.

Rule: every Authorization scheme carries its
credential material in the open, whatever the
scheme is called.

## 2026-12-29 — Bare suffix scope and Token/ApiKey header read as clean

A bare public or shared suffix as the whole
authorization target ("com", "co.uk",
"github.io") passed the scope gate though the
wildcard spelling over the same suffix was
already rejected, and a pasted Authorization
header in the Token or ApiKey scheme carried
the credential itself yet no secret shape saw
it, beside the Bearer and Basic spellings
already covered.

- Rejected: "com", "co.uk" and "github.io"
  accepted as scoped authorizations, and a
  Token/ApiKey Authorization header carrying a
  real value reported as no secret.
- Corrected: a bare suffix target is overly
  broad while a registrable domain under it and
  a single intranet label stay scoped, and a
  Token/ApiKey header value flags while a
  documentation placeholder, a short value and
  prose naming a token stay clean. Pinned by
  `test_bare_public_suffix_is_not_a_scoped_authorization`
  and
  `test_secret_scan_flags_token_and_apikey_auth_schemes`.

Rule: dropping the wildcard does not narrow a
suffix, and every Authorization scheme carries
its credential in the open.

## 2026-12-29 — Basic credentials and public-suffix cookie Domain read as clean

A pasted Basic Authorization header is only
base64-encoded, yet no secret shape saw it, and a
cookie Domain naming a public suffix itself
("com", "co.uk", "github.io") passed the cookie
audit though browsers reject such a cookie
outright.

- Rejected: a Basic header carrying a real
  user:password pair reported as no secret, and
  a hardened cookie with Domain=com reported
  with no finding.
- Corrected: a Basic value flags only when it
  decodes to a real user:password pair (the
  documentation sample pair, a bare username and
  prose stay clean), and a public-suffix Domain
  flags while a registrable domain under the
  same suffix, localhost and intranet names stay
  accepted. Pinned by
  `test_secret_scan_flags_basic_auth_credentials`
  and `test_public_suffix_cookie_domain_flagged`.

Rule: encoding is not protection, and a
well-formed attribute naming a suffix nobody
owns scopes nothing.

## 2026-12-25 — Recycling symbol for type-4 plastics gobuster clause dropped

A gobuster status stated with its items
separated by a recycling symbol for type-4
plastics, or its count after one beside the
status key, matched no clause, so the row
dropped whole and the auto spelling routed
away from gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a gobuster row
  stating a recycling symbol for type-4
  plastics item or status-key separator
  clause.
- Corrected: the recycling symbol for type-4
  plastics spelling states the same clause,
  in the named and auto spellings alike,
  while garbage, empty, commented-out and
  log-buried spellings still invent nothing,
  and a doubled, leading or trailing one, a
  doubled one after the key, an unknown,
  repeated or non-numeric item, a phrase
  belonging to another count, an unquoted
  phrase after one beside its count, address
  punctuation in a word value or a count of
  the wrong length states no clause, and one
  opening or closing a recycling symbol for
  type-4 plastics-bracketed group, phrase or
  count still opens or closes it.
  Pinned by
  `test_recycling_symbol_for_type_4_plastics_gobuster_clause_keeps_findings`.

Rule: which quote or bracket spelling a
stated status clause was copied in never
decides whether the finding exists.



## 2026-12-25 — Recycling symbol for type-5 plastics gobuster clause dropped

A gobuster status stated with its items
separated by a recycling symbol for type-5
plastics, or its count after one beside the
status key, matched no clause, so the row
dropped whole and the auto spelling routed
away from gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a gobuster row
  stating a recycling symbol for type-5
  plastics item or status-key separator
  clause.
- Corrected: the recycling symbol for type-5
  plastics spelling states the same clause,
  in the named and auto spellings alike,
  while garbage, empty, commented-out and
  log-buried spellings still invent nothing,
  and a doubled, leading or trailing one, a
  doubled one after the key, an unknown,
  repeated or non-numeric item, a phrase
  belonging to another count, an unquoted
  phrase after one beside its count, address
  punctuation in a word value or a count of
  the wrong length states no clause, and one
  opening or closing a recycling symbol for
  type-5 plastics-bracketed group, phrase or
  count still opens or closes it.
  Pinned by
  `test_recycling_symbol_for_type_5_plastics_gobuster_clause_keeps_findings`.

Rule: which quote or bracket spelling a
stated status clause was copied in never
decides whether the finding exists.



## 2026-12-25 — Recycling symbol for type-2 plastics gobuster clause dropped

A gobuster status stated with its items
separated by a recycling symbol for type-2
plastics, or its count after one beside the
status key, matched no clause, so the row
dropped whole and the auto spelling routed
away from gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a gobuster row
  stating a recycling symbol for type-2
  plastics item or status-key separator
  clause.
- Corrected: the recycling symbol for type-2
  plastics spelling states the same clause,
  in the named and auto spellings alike,
  while garbage, empty, commented-out and
  log-buried spellings still invent nothing,
  and a doubled, leading or trailing one, a
  doubled one after the key, an unknown,
  repeated or non-numeric item, a phrase
  belonging to another count, an unquoted
  phrase after one beside its count, address
  punctuation in a word value or a count of
  the wrong length states no clause, and one
  opening or closing a recycling symbol for
  type-2 plastics-bracketed group, phrase or
  count still opens or closes it.
  Pinned by
  `test_recycling_symbol_for_type_2_plastics_gobuster_clause_keeps_findings`.

Rule: which quote or bracket spelling a
stated status clause was copied in never
decides whether the finding exists.



## 2026-12-25 — Recycling symbol for type-3 plastics gobuster clause dropped

A gobuster status stated with its items
separated by a recycling symbol for type-3
plastics, or its count after one beside the
status key, matched no clause, so the row
dropped whole and the auto spelling routed
away from gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a gobuster row
  stating a recycling symbol for type-3
  plastics item or status-key separator
  clause.
- Corrected: the recycling symbol for type-3
  plastics spelling states the same clause,
  in the named and auto spellings alike,
  while garbage, empty, commented-out and
  log-buried spellings still invent nothing,
  and a doubled, leading or trailing one, a
  doubled one after the key, an unknown,
  repeated or non-numeric item, a phrase
  belonging to another count, an unquoted
  phrase after one beside its count, address
  punctuation in a word value or a count of
  the wrong length states no clause, and one
  opening or closing a recycling symbol for
  type-3 plastics-bracketed group, phrase or
  count still opens or closes it.
  Pinned by
  `test_recycling_symbol_for_type_3_plastics_gobuster_clause_keeps_findings`.

Rule: which quote or bracket spelling a
stated status clause was copied in never
decides whether the finding exists.



## 2026-12-25 — Universal recycling symbol gobuster clause dropped

A gobuster status stated with its items
separated by a universal recycling symbol,
or its count after one beside the status
key, matched no clause, so the row dropped
whole and the auto spelling routed away from
gobuster, while the straight-quote spelling
was kept.

- Rejected: zero findings for a gobuster row
  stating a universal recycling symbol item or
  status-key separator clause.
- Corrected: the universal recycling symbol
  spelling states the same clause, in the
  named and auto spellings alike, while
  garbage, empty, commented-out and log-
  buried spellings still invent nothing, and
  a doubled, leading or trailing one, a
  doubled one after the key, an unknown,
  repeated or non-numeric item, a phrase
  belonging to another count, an unquoted
  phrase after one beside its count, address
  punctuation in a word value or a count of
  the wrong length states no clause, and one
  opening or closing a universal recycling
  symbol-bracketed group, phrase or count
  still opens or closes it.
  Pinned by
  `test_universal_recycling_symbol_gobuster_clause_keeps_findings`.

Rule: which quote or bracket spelling a
stated status clause was copied in never
decides whether the finding exists.



## 2026-12-25 — Recycling symbol for type-1 plastics gobuster clause dropped

A gobuster status stated with its items
separated by a recycling symbol for type-1
plastics, or its count after one beside the
status key, matched no clause, so the row
dropped whole and the auto spelling routed
away from gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a gobuster row
  stating a recycling symbol for type-1
  plastics item or status-key separator
  clause.
- Corrected: the recycling symbol for type-1
  plastics spelling states the same clause,
  in the named and auto spellings alike,
  while garbage, empty, commented-out and
  log-buried spellings still invent nothing,
  and a doubled, leading or trailing one, a
  doubled one after the key, an unknown,
  repeated or non-numeric item, a phrase
  belonging to another count, an unquoted
  phrase after one beside its count, address
  punctuation in a word value or a count of
  the wrong length states no clause, and one
  opening or closing a recycling symbol for
  type-1 plastics-bracketed group, phrase or
  count still opens or closes it.
  Pinned by
  `test_recycling_symbol_for_type_1_plastics_gobuster_clause_keeps_findings`.

Rule: which quote or bracket spelling a
stated status clause was copied in never
decides whether the finding exists.



## 2026-12-24 — West syriac cross gobuster clause dropped

A gobuster status stated with its
items separated by a west syriac cross, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a west syriac cross
  item or status-key separator
  clause.
- Corrected: the west syriac cross spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  west syriac cross-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_west_syriac_cross_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — East syriac cross gobuster clause dropped

A gobuster status stated with its
items separated by an east syriac cross, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an east syriac cross
  item or status-key separator
  clause.
- Corrected: the east syriac cross spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  east syriac cross-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_east_syriac_cross_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Music natural sign gobuster clause dropped

A gobuster status stated with its
items separated by a music natural sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a music natural sign
  item or status-key separator
  clause.
- Corrected: the music natural sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  music natural sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_music_natural_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Music sharp sign gobuster clause dropped

A gobuster status stated with its
items separated by a music sharp sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a music sharp sign
  item or status-key separator
  clause.
- Corrected: the music sharp sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  music sharp sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_music_sharp_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Beamed sixteenth notes gobuster clause dropped

A gobuster status stated with its
items separated by beamed sixteenth
notes, or its count after one
beside the status key, matched no
clause, so the row dropped whole
and the auto spelling routed away
from gobuster, while the
straight-quote spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a beamed
  sixteenth notes item or status-key
  separator clause.
- Corrected: the beamed sixteenth
  notes spelling states the same
  clause, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a beamed
  sixteenth notes-bracketed group,
  phrase or count still opens or
  closes it. Pinned by
  `test_beamed_sixteenth_notes_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Music flat sign gobuster clause dropped

A gobuster status stated with its
items separated by a music flat sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a music flat sign
  item or status-key separator
  clause.
- Corrected: the music flat sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  music flat sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_music_flat_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Eighth note gobuster clause dropped

A gobuster status stated with its
items separated by an eighth note, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an eighth note
  item or status-key separator
  clause.
- Corrected: the eighth note spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  eighth note-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_eighth_note_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Beamed eighth notes gobuster clause dropped

A gobuster status stated with its
items separated by beamed eighth
notes, or its count after one
beside the status key, matched no
clause, so the row dropped whole
and the auto spelling routed away
from gobuster, while the
straight-quote spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a beamed
  eighth notes item or status-key
  separator clause.
- Corrected: the beamed eighth
  notes spelling states the same
  clause, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a beamed
  eighth notes-bracketed group,
  phrase or count still opens or
  closes it. Pinned by
  `test_beamed_eighth_notes_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Hot springs gobuster clause dropped

A gobuster status stated with its
items separated by a hot springs, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a hot springs
  item or status-key separator
  clause.
- Corrected: the hot springs spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  hot springs-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_hot_springs_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Quarter note gobuster clause dropped

A gobuster status stated with its
items separated by a quarter note, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a quarter note
  item or status-key separator
  clause.
- Corrected: the quarter note spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  quarter note-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_quarter_note_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-24 — Black diamond suit gobuster clause dropped

A gobuster status stated with its
items separated by a black diamond suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black diamond suit
  item or status-key separator
  clause.
- Corrected: the black diamond suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black diamond suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_diamond_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White club suit gobuster clause dropped

A gobuster status stated with its
items separated by a white club suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white club suit
  item or status-key separator
  clause.
- Corrected: the white club suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white club suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_club_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White spade suit gobuster clause dropped

A gobuster status stated with its
items separated by a white spade suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white spade suit
  item or status-key separator
  clause.
- Corrected: the white spade suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white spade suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_spade_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black heart suit gobuster clause dropped

A gobuster status stated with its
items separated by a black heart suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black heart suit
  item or status-key separator
  clause.
- Corrected: the black heart suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black heart suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_heart_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White diamond suit gobuster clause dropped

A gobuster status stated with its
items separated by a white diamond suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white diamond suit
  item or status-key separator
  clause.
- Corrected: the white diamond suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white diamond suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_diamond_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black club suit gobuster clause dropped

A gobuster status stated with its
items separated by a black club suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black club suit
  item or status-key separator
  clause.
- Corrected: the black club suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black club suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_club_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black spade suit gobuster clause dropped

A gobuster status stated with its
items separated by a black spade suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black spade suit
  item or status-key separator
  clause.
- Corrected: the black spade suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black spade suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_spade_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White heart suit gobuster clause dropped

A gobuster status stated with its
items separated by a white heart suit, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white heart suit
  item or status-key separator
  clause.
- Corrected: the white heart suit spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white heart suit-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_heart_suit_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black chess knight gobuster clause dropped

A gobuster status stated with its
items separated by a black chess knight, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black chess knight
  item or status-key separator
  clause.
- Corrected: the black chess knight spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black chess knight-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_chess_knight_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black chess pawn gobuster clause dropped

A gobuster status stated with its
items separated by a black chess pawn, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black chess pawn
  item or status-key separator
  clause.
- Corrected: the black chess pawn spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black chess pawn-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_chess_pawn_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black chess rook gobuster clause dropped

A gobuster status stated with its
items separated by a black chess rook, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black chess rook
  item or status-key separator
  clause.
- Corrected: the black chess rook spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black chess rook-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_chess_king_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black chess bishop gobuster clause dropped

A gobuster status stated with its
items separated by a black chess bishop, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black chess bishop
  item or status-key separator
  clause.
- Corrected: the black chess bishop spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black chess bishop-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_chess_queen_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black chess king gobuster clause dropped

A gobuster status stated with its
items separated by a black chess king, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black chess king
  item or status-key separator
  clause.
- Corrected: the black chess king spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black chess king-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_chess_king_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Black chess queen gobuster clause dropped

A gobuster status stated with its
items separated by a black chess queen, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black chess queen
  item or status-key separator
  clause.
- Corrected: the black chess queen spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black chess queen-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_chess_queen_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White chess knight gobuster clause dropped

A gobuster status stated with its
items separated by a white chess knight, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white chess knight
  item or status-key separator
  clause.
- Corrected: the white chess knight spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white chess knight-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_chess_knight_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White chess pawn gobuster clause dropped

A gobuster status stated with its
items separated by a white chess pawn, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white chess pawn
  item or status-key separator
  clause.
- Corrected: the white chess pawn spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white chess pawn-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_chess_pawn_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White chess rook gobuster clause dropped

A gobuster status stated with its
items separated by a white chess rook, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white chess rook
  item or status-key separator
  clause.
- Corrected: the white chess rook spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white chess rook-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_chess_rook_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White chess bishop gobuster clause dropped

A gobuster status stated with its
items separated by a white chess bishop, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white chess bishop
  item or status-key separator
  clause.
- Corrected: the white chess bishop spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white chess bishop-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_chess_bishop_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White chess king gobuster clause dropped

A gobuster status stated with its
items separated by a white chess king, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white chess king
  item or status-key separator
  clause.
- Corrected: the white chess king spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white chess king-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_chess_king_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — White chess queen gobuster clause dropped

A gobuster status stated with its
items separated by a white chess queen, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white chess queen
  item or status-key separator
  clause.
- Corrected: the white chess queen spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white chess queen-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_chess_queen_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Aquarius gobuster clause dropped

A gobuster status stated with its
items separated by a aquarius, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a aquarius
  item or status-key separator
  clause.
- Corrected: the aquarius spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  aquarius-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_aquarius_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Pisces gobuster clause dropped

A gobuster status stated with its
items separated by a pisces, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a pisces
  item or status-key separator
  clause.
- Corrected: the pisces spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  pisces-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_pisces_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Sagittarius gobuster clause dropped

A gobuster status stated with its
items separated by a sagittarius, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a sagittarius
  item or status-key separator
  clause.
- Corrected: the sagittarius spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  sagittarius-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_sagittarius_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Capricorn gobuster clause dropped

A gobuster status stated with its
items separated by a capricorn, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a capricorn
  item or status-key separator
  clause.
- Corrected: the capricorn spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  capricorn-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_capricorn_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Libra gobuster clause dropped

A gobuster status stated with its
items separated by a libra, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a libra
  item or status-key separator
  clause.
- Corrected: the libra spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  libra-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_libra_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Scorpius gobuster clause dropped

A gobuster status stated with its
items separated by a scorpius, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a scorpius
  item or status-key separator
  clause.
- Corrected: the scorpius spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  scorpius-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_scorpius_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Leo gobuster clause dropped

A gobuster status stated with its
items separated by a leo, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a leo
  item or status-key separator
  clause.
- Corrected: the leo spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  leo-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_leo_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Virgo gobuster clause dropped

A gobuster status stated with its
items separated by a virgo, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a virgo
  item or status-key separator
  clause.
- Corrected: the virgo spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  virgo-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_virgo_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Gemini gobuster clause dropped

A gobuster status stated with its
items separated by a gemini, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a gemini
  item or status-key separator
  clause.
- Corrected: the gemini spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  gemini-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_gemini_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Cancer gobuster clause dropped

A gobuster status stated with its
items separated by a cancer, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a cancer
  item or status-key separator
  clause.
- Corrected: the cancer spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  cancer-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_cancer_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Aries gobuster clause dropped

A gobuster status stated with its
items separated by a aries, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a aries
  item or status-key separator
  clause.
- Corrected: the aries spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  aries-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_aries_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Taurus gobuster clause dropped

A gobuster status stated with its
items separated by a taurus, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a taurus
  item or status-key separator
  clause.
- Corrected: the taurus spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  taurus-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_taurus_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Neptune gobuster clause dropped

A gobuster status stated with its
items separated by a neptune, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a neptune
  item or status-key separator
  clause.
- Corrected: the neptune spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  neptune-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_neptune_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Pluto gobuster clause dropped

A gobuster status stated with its
items separated by a pluto, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a pluto
  item or status-key separator
  clause.
- Corrected: the pluto spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  pluto-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_pluto_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Saturn gobuster clause dropped

A gobuster status stated with its
items separated by a saturn, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a saturn
  item or status-key separator
  clause.
- Corrected: the saturn spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  saturn-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_saturn_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Uranus gobuster clause dropped

A gobuster status stated with its
items separated by a uranus, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a uranus
  item or status-key separator
  clause.
- Corrected: the uranus spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  uranus-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_uranus_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Male sign gobuster clause dropped

A gobuster status stated with its
items separated by a male sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a male sign
  item or status-key separator
  clause.
- Corrected: the male sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  male-sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_male_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Jupiter gobuster clause dropped

A gobuster status stated with its
items separated by a jupiter, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a jupiter
  item or status-key separator
  clause.
- Corrected: the jupiter spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  jupiter-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_jupiter_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-24 — Overly broad scope target passed the authorization gate

A record naming a bare wildcard, an
unspecified address or a /0 network as
its only target validated clean, so the
gate meant to keep testing inside an
owned, named scope passed a record that
authorizes every host there is.

- Rejected: `*`, `https://*`, `0.0.0.0/0`
  or `::/0` as an in-scope target
  validates with no problems.
- Corrected: an overly broad target is
  named as a validation problem, while a
  wildcard subdomain of a named domain
  and a real network range stay scoped
  and keep passing. Pinned by
  `test_overly_broad_targets_are_not_a_scoped_authorization`
  and
  `test_scoped_wildcard_and_network_targets_still_pass`.

Rule: a target that names every host
scopes nothing and never passes the
authorization gate.

## 2026-12-24 — Context boost matched substrings, not words

Correlation boosted priority by
substring, so "secretary" read as a
secret and "republic" as public
exposure: an archive page outranked a
real unauthenticated finding.

- Rejected: a "Secretary archive page"
  over "republic records" earns the
  secret and public boosts.
- Corrected: whole-word stems earn the
  boosts, keeping the inflections that
  name the same exposure ("publicly",
  "credentials", "privileged"). Pinned
  by
  `test_context_boost_matches_whole_words_not_substrings`.

Rule: a boost keyword inside a longer
unrelated word states no exposure.

## 2026-12-24 — Documentation secret stand-ins flagged as leaks

Placeholder suppression covered keyword
assignments only, so a template
connection string carrying the literal
password "password" and a sample bearer
header flagged as leaked secrets. A
first fix also suppressed EXAMPLE-
bearing provider shapes and broke the
evidence redaction gate, which reads
shapes, not documentation intent; the
full suite caught it.

- Rejected: template credential values
  report as possible secrets, or a
  provider key shape goes unflagged
  because it looks like documentation.
- Corrected: a placeholder URL password
  and a placeholder bearer slot stay
  clean, the same shapes with
  real-looking values still flag, and a
  provider key shape flags wherever it
  sits. Pinned in
  `test_secret_scan_ignores_documentation_placeholders`.

Rule: a template value that carries no
secret material is not a leaked
literal, but a key shape is a shape
wherever it sits.

## 2026-12-23 — Female sign gobuster clause dropped

A gobuster status stated with its
items separated by a female sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a female sign
  item or status-key separator
  clause.
- Corrected: the female sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  female-sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_female_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Earth gobuster clause dropped

A gobuster status stated with its
items separated by an earth, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an earth
  item or status-key separator
  clause.
- Corrected: the earth spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  earth-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_earth_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Last quarter moon gobuster clause dropped

A gobuster status stated with its
items separated by a last quarter moon, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a last quarter moon
  item or status-key separator
  clause.
- Corrected: the last quarter moon spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  last-quarter-moon-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_last_quarter_moon_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Mercury gobuster clause dropped

A gobuster status stated with its
items separated by a mercury, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a mercury
  item or status-key separator
  clause.
- Corrected: the mercury spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  mercury-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_mercury_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White sun with rays gobuster clause dropped

A gobuster status stated with its
items separated by a white sun with rays, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white sun with rays
  item or status-key separator
  clause.
- Corrected: the white sun with rays spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-sun-with-rays-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_sun_with_rays_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — First quarter moon gobuster clause dropped

A gobuster status stated with its
items separated by a first quarter moon, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a first quarter moon
  item or status-key separator
  clause.
- Corrected: the first quarter moon spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  first-quarter-moon-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_first_quarter_moon_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White smiling face gobuster clause dropped

A gobuster status stated with its
items separated by a white smiling face, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white smiling face
  item or status-key separator
  clause.
- Corrected: the white smiling face spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-smiling-face-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_smiling_face_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Black smiling face gobuster clause dropped

A gobuster status stated with its
items separated by a black smiling face, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black smiling face
  item or status-key separator
  clause.
- Corrected: the black smiling face spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black-smiling-face-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_smiling_face_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Wheel of dharma gobuster clause dropped

A gobuster status stated with its
items separated by a wheel of dharma, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a wheel of dharma
  item or status-key separator
  clause.
- Corrected: the wheel of dharma spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  wheel-of-dharma-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_wheel_of_dharma_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White frowning face gobuster clause dropped

A gobuster status stated with its
items separated by a white frowning face, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white frowning face
  item or status-key separator
  clause.
- Corrected: the white frowning face spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-frowning-face-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_frowning_face_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for mountain gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for mountain, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for mountain
  item or status-key separator
  clause.
- Corrected: the trigram for mountain spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-mountain-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_mountain_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for earth gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for earth, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for earth
  item or status-key separator
  clause.
- Corrected: the trigram for earth spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-earth-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_earth_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for wind gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for wind, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for wind
  item or status-key separator
  clause.
- Corrected: the trigram for wind spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-wind-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_wind_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for water gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for water, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for water
  item or status-key separator
  clause.
- Corrected: the trigram for water spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-water-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_water_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for fire gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for fire, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for fire
  item or status-key separator
  clause.
- Corrected: the trigram for fire spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-fire-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_fire_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for thunder gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for thunder, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for thunder
  item or status-key separator
  clause.
- Corrected: the trigram for thunder spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-thunder-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_thunder_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for heaven gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for heaven, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for heaven
  item or status-key separator
  clause.
- Corrected: the trigram for heaven spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-heaven-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_heaven_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Trigram for lake gobuster clause dropped

A gobuster status stated with its
items separated by a trigram for lake, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a trigram for lake
  item or status-key separator
  clause.
- Corrected: the trigram for lake spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  trigram-for-lake-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_trigram_for_lake_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Peace symbol gobuster clause dropped

A gobuster status stated with its
items separated by a peace symbol, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a peace symbol
  item or status-key separator
  clause.
- Corrected: the peace symbol spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  peace-symbol-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_peace_symbol_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Yin yang gobuster clause dropped

A gobuster status stated with its
items separated by a yin yang, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a yin yang
  item or status-key separator
  clause.
- Corrected: the yin yang spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  yin-yang-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_yin_yang_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Adi shakti gobuster clause dropped

A gobuster status stated with its
items separated by an adi shakti, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an adi shakti
  item or status-key separator
  clause.
- Corrected: the adi shakti spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  adi-shakti-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_adi_shakti_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Hammer and sickle gobuster clause dropped

A gobuster status stated with its
items separated by a hammer and sickle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a hammer and sickle
  item or status-key separator
  clause.
- Corrected: the hammer and sickle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  hammer-and-sickle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_hammer_and_sickle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Star and crescent gobuster clause dropped

A gobuster status stated with its
items separated by a star and crescent, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a star and crescent
  item or status-key separator
  clause.
- Corrected: the star and crescent spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  star-and-crescent-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_star_and_crescent_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Farsi symbol gobuster clause dropped

A gobuster status stated with its
items separated by a farsi symbol, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a farsi symbol
  item or status-key separator
  clause.
- Corrected: the farsi symbol spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  farsi-symbol-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_farsi_symbol_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Cross of lorraine gobuster clause dropped

A gobuster status stated with its
items separated by a cross of lorraine, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a cross of lorraine
  item or status-key separator
  clause.
- Corrected: the cross of lorraine spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  cross-of-lorraine-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_cross_of_lorraine_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Cross of Jerusalem gobuster clause dropped

A gobuster status stated with its
items separated by a cross of Jerusalem, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a cross of Jerusalem
  item or status-key separator
  clause.
- Corrected: the cross of Jerusalem spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  cross-of-Jerusalem-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_cross_of_jerusalem_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Orthodox cross gobuster clause dropped

A gobuster status stated with its
items separated by an orthodox cross, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an orthodox cross
  item or status-key separator
  clause.
- Corrected: the orthodox cross spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  orthodox-cross-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_orthodox_cross_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Chi-rho gobuster clause dropped

A gobuster status stated with its
items separated by a chi-rho, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a chi-rho
  item or status-key separator
  clause.
- Corrected: the chi-rho spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  chi-rho-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_chi_rho_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Caduceus gobuster clause dropped

A gobuster status stated with its
items separated by a caduceus, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a caduceus
  item or status-key separator
  clause.
- Corrected: the caduceus spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  caduceus-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_caduceus_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Ankh gobuster clause dropped

A gobuster status stated with its
items separated by an ankh, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an ankh
  item or status-key separator
  clause.
- Corrected: the ankh spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  ankh-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_ankh_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Radioactive sign gobuster clause dropped

A gobuster status stated with its
items separated by a radioactive sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a radioactive sign
  item or status-key separator
  clause.
- Corrected: the radioactive sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  radioactive-sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_radioactive_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Biohazard sign gobuster clause dropped

A gobuster status stated with its
items separated by a biohazard sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a biohazard sign
  item or status-key separator
  clause.
- Corrected: the biohazard sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  biohazard-sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_biohazard_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Skull and crossbones gobuster clause dropped

A gobuster status stated with its
items separated by a skull and crossbones, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a skull and crossbones
  item or status-key separator
  clause.
- Corrected: the skull and crossbones spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  skull-and-crossbones-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_skull_and_crossbones_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Caution sign gobuster clause dropped

A gobuster status stated with its
items separated by a caution sign, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a caution sign
  item or status-key separator
  clause.
- Corrected: the caution sign spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  caution-sign-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_caution_sign_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White right pointing index gobuster clause dropped

A gobuster status stated with its
items separated by a white right pointing index, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white right pointing index
  item or status-key separator
  clause.
- Corrected: the white right pointing index spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-right-pointing-index-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_right_pointing_index_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White down pointing index gobuster clause dropped

A gobuster status stated with its
items separated by a white down pointing index, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white down pointing index
  item or status-key separator
  clause.
- Corrected: the white down pointing index spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-down-pointing-index-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_down_pointing_index_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White left pointing index gobuster clause dropped

A gobuster status stated with its
items separated by a white left pointing index, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white left pointing index
  item or status-key separator
  clause.
- Corrected: the white left pointing index spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-left-pointing-index-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_left_pointing_index_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White up pointing index gobuster clause dropped

A gobuster status stated with its
items separated by a white up pointing index, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white up pointing index
  item or status-key separator
  clause.
- Corrected: the white up pointing index spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-up-pointing-index-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_up_pointing_index_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Black left pointing index gobuster clause dropped

A gobuster status stated with its
items separated by a black left pointing index, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black left pointing index
  item or status-key separator
  clause.
- Corrected: the black left pointing index spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black-left-pointing-index-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_left_pointing_index_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Black right pointing index gobuster clause dropped

A gobuster status stated with its
items separated by a black right pointing index, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black right pointing index
  item or status-key separator
  clause.
- Corrected: the black right pointing index spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black-right-pointing-index-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_right_pointing_index_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Shamrock gobuster clause dropped

A gobuster status stated with its
items separated by a shamrock, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a shamrock
  item or status-key separator
  clause.
- Corrected: the shamrock spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  shamrock-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_shamrock_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Reversed rotated floral heart bullet gobuster clause dropped

A gobuster status stated with its
items separated by a reversed rotated floral heart bullet, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a reversed rotated floral heart bullet
  item or status-key separator
  clause.
- Corrected: the reversed rotated floral heart bullet spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  reversed-rotated-floral-heart-bullet-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_reversed_rotated_floral_heart_bullet_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White shogi piece gobuster clause dropped

A gobuster status stated with its
items separated by a white shogi piece, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white shogi piece
  item or status-key separator
  clause.
- Corrected: the white shogi piece spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  white-shogi-piece-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_shogi_piece_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Black shogi piece gobuster clause dropped

A gobuster status stated with its
items separated by a black shogi piece, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black shogi piece
  item or status-key separator
  clause.
- Corrected: the black shogi piece spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black-shogi-piece-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_shogi_piece_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Umbrella with rain drops gobuster clause dropped

A gobuster status stated with its
items separated by an umbrella with rain drops, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an umbrella with rain drops
  item or status-key separator
  clause.
- Corrected: the umbrella with rain drops spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  umbrella-with-rain-drops-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_umbrella_with_rain_drops_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Hot beverage gobuster clause dropped

A gobuster status stated with its
items separated by a hot beverage, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a hot beverage
  item or status-key separator
  clause.
- Corrected: the hot beverage spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  hot-beverage-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_hot_beverage_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Ballot box with x gobuster clause dropped

A gobuster status stated with its
items separated by a ballot box with x, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a ballot box with x
  item or status-key separator
  clause.
- Corrected: the ballot box with x spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  ballot-box-with-x-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_ballot_box_with_x_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Saltire gobuster clause dropped

A gobuster status stated with its
items separated by a saltire, or
its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a saltire
  item or status-key
  separator clause.
- Corrected: the saltire spelling
  states the same
  clause, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and
  log-buried spellings still
  invent nothing, and a doubled,
  leading or trailing one, a
  doubled one after the key, an
  unknown, repeated or
  non-numeric item, a phrase
  belonging to another count, an
  unquoted phrase after one
  beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  saltire-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_saltire_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Ballot box gobuster clause dropped

A gobuster status stated with its
items separated by a ballot box, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a ballot box
  item or status-key separator
  clause.
- Corrected: the ballot box spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  ballot-box-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_ballot_box_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Ballot box with check gobuster clause dropped

A gobuster status stated with its
items separated by a ballot box
with check, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a ballot box
  with check item or status-key
  separator clause.
- Corrected: the ballot box with
  check spelling states the same
  clause, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and
  log-buried spellings still
  invent nothing, and a doubled,
  leading or trailing one, a
  doubled one after the key, an
  unknown, repeated or
  non-numeric item, a phrase
  belonging to another count, an
  unquoted phrase after one
  beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  ballot-box-with-check-bracketed
  group, phrase
  or count still opens or closes
  it. Pinned by
  `test_ballot_box_with_check_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Black telephone gobuster clause dropped

A gobuster status stated with its
items separated by a black telephone, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black telephone
  item or status-key separator
  clause.
- Corrected: the black telephone spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black-telephone-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_telephone_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — White telephone gobuster clause dropped

A gobuster status stated with its
items separated by a white telephone, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white telephone
  item or status-key separator
  clause.
- Corrected: the white telephone spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  white-telephone-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_telephone_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Conjunction gobuster clause dropped

A gobuster status stated with its
items separated by a conjunction, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a conjunction
  item or status-key separator
  clause.
- Corrected: the conjunction spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  conjunction-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_conjunction_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Opposition gobuster clause dropped

A gobuster status stated with its
items separated by an opposition, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an opposition
  item or status-key separator
  clause.
- Corrected: the opposition spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  opposition-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_opposition_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Ascending node gobuster clause dropped

A gobuster status stated with its
items separated by an ascending node, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an ascending node
  item or status-key separator
  clause.
- Corrected: the ascending node spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  ascending-node-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_ascending_node_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-23 — Descending node gobuster clause dropped

A gobuster status stated with its
items separated by a descending node, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a descending node
  item or status-key separator
  clause.
- Corrected: the descending node spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  descending-node-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_descending_node_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Thunderstorm gobuster clause dropped

A gobuster status stated with its
items separated by a thunderstorm, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a thunderstorm
  item or status-key separator
  clause.
- Corrected: the thunderstorm spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  thunderstorm-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_thunderstorm_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Sun gobuster clause dropped

A gobuster status stated with its
items separated by a sun, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a sun
  item or status-key separator
  clause.
- Corrected: the sun spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  sun-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_sun_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Comet gobuster clause dropped

A gobuster status stated with its
items separated by a comet, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a comet
  item or status-key separator
  clause.
- Corrected: the comet spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  comet-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_comet_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Lightning gobuster clause dropped

A gobuster status stated with its
items separated by a lightning, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lightning
  item or status-key separator
  clause.
- Corrected: the lightning spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  lightning-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lightning_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Umbrella gobuster clause dropped

A gobuster status stated with its
items separated by an umbrella, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an umbrella
  item or status-key separator
  clause.
- Corrected: the umbrella spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  umbrella-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_umbrella_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Snowman gobuster clause dropped

A gobuster status stated with its
items separated by a snowman, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a snowman
  item or status-key separator
  clause.
- Corrected: the snowman spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  snowman-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_snowman_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Black sun with rays gobuster clause dropped

A gobuster status stated with its
items separated by a black sun with rays, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black sun with rays
  item or status-key separator
  clause.
- Corrected: the black sun with rays spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black sun with rays-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_sun_with_rays_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Cloud gobuster clause dropped

A gobuster status stated with its
items separated by a cloud, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a cloud
  item or status-key separator
  clause.
- Corrected: the cloud spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  cloud-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_cloud_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Black medium small square gobuster clause dropped

A gobuster status stated with its
items separated by a black medium small square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black medium small square
  item or status-key separator
  clause.
- Corrected: the black medium small square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black medium small square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_medium_small_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Lower right triangle gobuster clause dropped

A gobuster status stated with its
items separated by a lower right triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lower right triangle
  item or status-key separator
  clause.
- Corrected: the lower right triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  lower right triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lower_right_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Black medium square gobuster clause dropped

A gobuster status stated with its
items separated by a black medium square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black medium square
  item or status-key separator
  clause.
- Corrected: the black medium square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black medium square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_medium_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White medium small square gobuster clause dropped

A gobuster status stated with its
items separated by a white medium small square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white medium small square
  item or status-key separator
  clause.
- Corrected: the white medium small square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white medium small square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_medium_small_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Lower left triangle gobuster clause dropped

A gobuster status stated with its
items separated by a lower left triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lower left triangle
  item or status-key separator
  clause.
- Corrected: the lower left triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  lower left triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lower_left_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White medium square gobuster clause dropped

A gobuster status stated with its
items separated by a white medium square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white medium square
  item or status-key separator
  clause.
- Corrected: the white medium square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white medium square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_medium_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Upper left triangle gobuster clause dropped

A gobuster status stated with its
items separated by an upper left triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an upper left triangle
  item or status-key separator
  clause.
- Corrected: the upper left triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  upper left triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_upper_left_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Upper right triangle gobuster clause dropped

A gobuster status stated with its
items separated by an upper right triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an upper right triangle
  item or status-key separator
  clause.
- Corrected: the upper right triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  upper right triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_upper_right_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White circle with lower right quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white circle with lower right quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white circle with lower right quadrant
  item or status-key separator
  clause.
- Corrected: the white circle with lower right quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white circle with lower right quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_circle_with_lower_right_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White circle with upper right quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white circle with upper right quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white circle with upper right quadrant
  item or status-key separator
  clause.
- Corrected: the white circle with upper right quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white circle with upper right quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_circle_with_upper_right_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White circle with upper left quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white circle with upper left quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white circle with upper left quadrant
  item or status-key separator
  clause.
- Corrected: the white circle with upper left quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white circle with upper left quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_circle_with_upper_left_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White circle with lower left quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white circle with lower left quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white circle with lower left quadrant
  item or status-key separator
  clause.
- Corrected: the white circle with lower left quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white circle with lower left quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_circle_with_lower_left_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White square with lower right quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white square with lower right quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white square with lower right quadrant
  item or status-key separator
  clause.
- Corrected: the white square with lower right quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white square with lower right quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_square_with_lower_right_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White square with upper right quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white square with upper right quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white square with upper right quadrant
  item or status-key separator
  clause.
- Corrected: the white square with upper right quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white square with upper right quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_square_with_upper_right_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White square with upper left quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white square with upper left quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white square with upper left quadrant
  item or status-key separator
  clause.
- Corrected: the white square with upper left quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white square with upper left quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_square_with_upper_left_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White square with lower left quadrant gobuster clause dropped

A gobuster status stated with its
items separated by a white square with lower left quadrant, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white square with lower left quadrant
  item or status-key separator
  clause.
- Corrected: the white square with lower left quadrant spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white square with lower left quadrant-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_square_with_lower_left_quadrant_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Up-pointing triangle with right half black gobuster clause dropped

A gobuster status stated with its
items separated by an up-pointing triangle with right half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an up-pointing triangle with right half black
  item or status-key separator
  clause.
- Corrected: the up-pointing triangle with right half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  up-pointing triangle with right half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_up_pointing_triangle_with_right_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Large circle gobuster clause dropped

A gobuster status stated with its
items separated by a large circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a large circle
  item or status-key separator
  clause.
- Corrected: the large circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  large circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_large_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White up-pointing triangle with dot gobuster clause dropped

A gobuster status stated with its
items separated by a white up-pointing triangle with dot, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white up-pointing triangle with dot
  item or status-key separator
  clause.
- Corrected: the white up-pointing triangle with dot spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white up-pointing triangle with dot-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_up_pointing_triangle_with_dot_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Up-pointing triangle with left half black gobuster clause dropped

A gobuster status stated with its
items separated by an up-pointing triangle with left half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an up-pointing triangle with left half black
  item or status-key separator
  clause.
- Corrected: the up-pointing triangle with left half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  up-pointing triangle with left half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_up_pointing_triangle_with_left_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Square with lower right diagonal half black gobuster clause dropped

A gobuster status stated with its
items separated by a square with lower right diagonal half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with lower right diagonal half black
  item or status-key separator
  clause.
- Corrected: the square with lower right diagonal half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with lower right diagonal half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_lower_right_diagonal_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — White square with vertical bisecting line gobuster clause dropped

A gobuster status stated with its
items separated by a white square with vertical bisecting line, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white square with vertical bisecting line
  item or status-key separator
  clause.
- Corrected: the white square with vertical bisecting line spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white square with vertical bisecting line-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_square_with_vertical_bisecting_line_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Square with right half black gobuster clause dropped

A gobuster status stated with its
items separated by a square with right half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with right half black
  item or status-key separator
  clause.
- Corrected: the square with right half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with right half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_right_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Square with upper left diagonal half black gobuster clause dropped

A gobuster status stated with its
items separated by a square with upper left diagonal half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with upper left diagonal half black
  item or status-key separator
  clause.
- Corrected: the square with upper left diagonal half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with upper left diagonal half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_upper_left_diagonal_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Black upper right triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black upper right triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black upper right triangle
  item or status-key separator
  clause.
- Corrected: the black upper right triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black upper right triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_upper_right_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Square with left half black gobuster clause dropped

A gobuster status stated with its
items separated by a square with left half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with left half black
  item or status-key separator
  clause.
- Corrected: the square with left half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with left half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_left_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Black lower left triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black lower left triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black lower left triangle
  item or status-key separator
  clause.
- Corrected: the black lower left triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black lower left triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_lower_left_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Black upper left triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black upper left triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black upper left triangle
  item or status-key separator
  clause.
- Corrected: the black upper left triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black upper left triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_upper_left_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Lower half circle gobuster clause dropped

A gobuster status stated with its
items separated by a lower half circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lower half circle
  item or status-key separator
  clause.
- Corrected: the lower half circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  lower half circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lower_half_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Black lower right triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black lower right triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black lower right triangle
  item or status-key separator
  clause.
- Corrected: the black lower right triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black lower right triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_lower_right_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Lower left quadrant circular arc gobuster clause dropped

A gobuster status stated with its
items separated by a lower left quadrant circular arc, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lower left quadrant circular arc
  item or status-key separator
  clause.
- Corrected: the lower left quadrant circular arc spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  lower left quadrant circular arc-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lower_left_quadrant_circular_arc_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Upper half circle gobuster clause dropped

A gobuster status stated with its
items separated by an upper half circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an upper half circle
  item or status-key separator
  clause.
- Corrected: the upper half circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  upper half circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_upper_half_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Upper right quadrant circular arc gobuster clause dropped

A gobuster status stated with its
items separated by an upper right quadrant circular arc, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an upper right quadrant circular arc
  item or status-key separator
  clause.
- Corrected: the upper right quadrant circular arc spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  upper right quadrant circular arc-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_upper_right_quadrant_circular_arc_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Lower right quadrant circular arc gobuster clause dropped

A gobuster status stated with its
items separated by a lower right quadrant circular arc, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lower right quadrant circular arc
  item or status-key separator
  clause.
- Corrected: the lower right quadrant circular arc spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  lower right quadrant circular arc-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lower_right_quadrant_circular_arc_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Lower half inverse white circle gobuster clause dropped

A gobuster status stated with its
items separated by a lower half inverse white circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lower half inverse white circle
  item or status-key separator
  clause.
- Corrected: the lower half inverse white circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  lower half inverse white circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lower_half_inverse_white_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Upper left quadrant circular arc gobuster clause dropped

A gobuster status stated with its
items separated by an upper left quadrant circular arc, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an upper left quadrant circular arc
  item or status-key separator
  clause.
- Corrected: the upper left quadrant circular arc spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  upper left quadrant circular arc-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_upper_left_quadrant_circular_arc_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Inverse white circle gobuster clause dropped

A gobuster status stated with its
items separated by an inverse white circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an inverse white circle
  item or status-key separator
  clause.
- Corrected: the inverse white circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  inverse white circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_inverse_white_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Upper half inverse white circle gobuster clause dropped

A gobuster status stated with its
items separated by an upper half inverse white circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an upper half inverse white circle
  item or status-key separator
  clause.
- Corrected: the upper half inverse white circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing an
  upper half inverse white circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_upper_half_inverse_white_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Right half black circle gobuster clause dropped

A gobuster status stated with its
items separated by a right half black circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a right half black circle
  item or status-key separator
  clause.
- Corrected: the right half black circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  right half black circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_right_half_black_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Inverse bullet gobuster clause dropped

A gobuster status stated with its
items separated by an inverse bullet, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating an inverse bullet
  item or status-key separator
  clause.
- Corrected: the inverse bullet spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  inverse bullet-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_inverse_bullet_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Circle with all but upper left quadrant black gobuster clause dropped

A gobuster status stated with its
items separated by a circle with all but upper left quadrant black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a circle with all but upper left quadrant black
  item or status-key separator
  clause.
- Corrected: the circle with all but upper left quadrant black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  circle with all but upper left quadrant black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_circle_with_all_but_upper_left_quadrant_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Left half black circle gobuster clause dropped

A gobuster status stated with its
items separated by a left half black circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a left half black circle
  item or status-key separator
  clause.
- Corrected: the left half black circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  left half black circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_left_half_black_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.



## 2026-12-22 — Circle with upper half black gobuster clause dropped

A gobuster status stated with its
items separated by a circle with upper half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a circle with upper half black
  item or status-key separator
  clause.
- Corrected: the circle with upper half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  circle with upper half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_circle_with_upper_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — Circle with upper right quadrant black gobuster clause dropped

A gobuster status stated with its
items separated by a circle with upper right quadrant black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a circle with upper right quadrant black
  item or status-key separator
  clause.
- Corrected: the circle with upper right quadrant black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  circle with upper right quadrant black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_circle_with_upper_right_quadrant_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — Circle with right half black gobuster clause dropped

A gobuster status stated with its
items separated by a circle with right half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a circle with right half black
  item or status-key separator
  clause.
- Corrected: the circle with right half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  circle with right half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_circle_with_right_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — Circle with lower half black gobuster clause dropped

A gobuster status stated with its
items separated by a circle with lower half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a circle with lower half black
  item or status-key separator
  clause.
- Corrected: the circle with lower half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  circle with lower half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_circle_with_lower_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — Dotted circle gobuster clause dropped

A gobuster status stated with its
items separated by a dotted circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a dotted circle
  item or status-key separator
  clause.
- Corrected: the dotted circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  dotted circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_dotted_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — Circle with vertical fill gobuster clause dropped

A gobuster status stated with its
items separated by a circle with vertical fill, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a circle with vertical fill
  item or status-key separator
  clause.
- Corrected: the circle with vertical fill spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  circle with vertical fill-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_circle_with_vertical_fill_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — White-left-pointing-pointer gobuster clause dropped

A gobuster status stated with its
items separated by a white left-pointing pointer, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white left-pointing pointer
  item or status-key separator
  clause.
- Corrected: the white left-pointing pointer spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white left-pointing pointer-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_left_pointing_pointer_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — Lozenge gobuster clause dropped

A gobuster status stated with its
items separated by a lozenge, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a lozenge
  item or status-key separator
  clause.
- Corrected: the lozenge spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  lozenge-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_lozenge_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — White-left-pointing-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white left-pointing small triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white left-pointing small triangle
  item or status-key separator
  clause.
- Corrected: the white left-pointing small triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white left-pointing small triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_left_pointing_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-22 — Black-left-pointing-pointer gobuster clause dropped

A gobuster status stated with its
items separated by a black left-pointing pointer, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black left-pointing pointer
  item or status-key separator
  clause.
- Corrected: the black left-pointing pointer spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black left-pointing pointer-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_left_pointing_pointer_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-21 — White-down-pointing-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white down-pointing small triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white down-pointing small triangle
  item or status-key separator
  clause.
- Corrected: the white down-pointing small triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white down-pointing small triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_down_pointing_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-left-pointing-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white left-pointing triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white left-pointing triangle
  item or status-key separator
  clause.
- Corrected: the white left-pointing triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white left-pointing triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_left_pointing_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-right-pointing-pointer gobuster clause dropped

A gobuster status stated with its
items separated by a white right-pointing pointer, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white right-pointing pointer
  item or status-key separator
  clause.
- Corrected: the white right-pointing pointer spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white right-pointing pointer-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_right_pointing_pointer_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-down-pointing-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black down-pointing small triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black down-pointing small triangle
  item or status-key separator
  clause.
- Corrected: the black down-pointing small triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black down-pointing small triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_down_pointing_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-right-pointing-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white right-pointing small triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white right-pointing small triangle
  item or status-key separator
  clause.
- Corrected: the white right-pointing small triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white right-pointing small triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_right_pointing_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-right-pointing-pointer gobuster clause dropped

A gobuster status stated with its
items separated by a black right-pointing pointer, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black right-pointing pointer
  item or status-key separator
  clause.
- Corrected: the black right-pointing pointer spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black right-pointing pointer-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_right_pointing_pointer_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-up-pointing-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white up-pointing small triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white up-pointing small triangle
  item or status-key separator
  clause.
- Corrected: the white up-pointing small triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white up-pointing small triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_up_pointing_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-right-pointing-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white right-pointing triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white right-pointing triangle
  item or status-key separator
  clause.
- Corrected: the white right-pointing triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white right-pointing triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_right_pointing_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-parallelogram gobuster clause dropped

A gobuster status stated with its
items separated by a white parallelogram, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white parallelogram
  item or status-key separator
  clause.
- Corrected: the white parallelogram spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white parallelogram-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_parallelogram_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-up-pointing-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black up-pointing small triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black up-pointing small triangle
  item or status-key separator
  clause.
- Corrected: the black up-pointing small triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black up-pointing small triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_up_pointing_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-vertical-rectangle gobuster clause dropped

A gobuster status stated with its
items separated by a white vertical rectangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white vertical rectangle
  item or status-key separator
  clause.
- Corrected: the white vertical rectangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white vertical rectangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_vertical_rectangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-parallelogram gobuster clause dropped

A gobuster status stated with its
items separated by a black parallelogram, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black parallelogram
  item or status-key separator
  clause.
- Corrected: the black parallelogram spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black parallelogram-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_parallelogram_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-21 — White-rectangle gobuster clause dropped

A gobuster status stated with its
items separated by a white rectangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white rectangle
  item or status-key separator
  clause.
- Corrected: the white rectangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white rectangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_rectangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-vertical-rectangle gobuster clause dropped

A gobuster status stated with its
items separated by a black vertical rectangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black vertical rectangle
  item or status-key separator
  clause.
- Corrected: the black vertical rectangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black vertical rectangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_vertical_rectangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.


## 2026-12-21 — Square-with-orthogonal-crosshatch-fill gobuster clause dropped

A gobuster status stated with its
items separated by a square with orthogonal crosshatch fill, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with orthogonal crosshatch fill
  item or status-key separator
  clause.
- Corrected: the square with orthogonal crosshatch fill spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with orthogonal crosshatch fill-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_square with orthogonal crosshatch fill_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Square-with-upper-left-to-lower-right-fill gobuster clause dropped

A gobuster status stated with its
items separated by a square with upper left to lower right fill, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with upper left to lower right fill
  item or status-key separator
  clause.
- Corrected: the square with upper left to lower right fill spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with upper left to lower right fill-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_square with upper left to lower right fill_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Square-with-horizontal-fill gobuster clause dropped

A gobuster status stated with its
items separated by a square with horizontal fill, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with horizontal fill
  item or status-key separator
  clause.
- Corrected: the square with horizontal fill spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with horizontal fill-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_horizontal_fill_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Square-with-vertical-fill gobuster clause dropped

A gobuster status stated with its
items separated by a square with vertical fill, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with vertical fill
  item or status-key separator
  clause.
- Corrected: the square with vertical fill spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with vertical fill-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_vertical_fill_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Square-with-upper-right-to-lower-left-fill gobuster clause dropped

A gobuster status stated with its
items separated by a square with upper right to lower left fill, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with upper right to lower left fill
  item or status-key separator
  clause.
- Corrected: the square with upper right to lower left fill spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with upper right to lower left fill-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_upper_right_to_lower_left_fill_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Square-with-diagonal-crosshatch-fill gobuster clause dropped

A gobuster status stated with its
items separated by a square with diagonal crosshatch fill, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a square with diagonal crosshatch fill
  item or status-key separator
  clause.
- Corrected: the square with diagonal crosshatch fill spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  square with diagonal crosshatch fill-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_square_with_diagonal_crosshatch_fill_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-left-pointing-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black left-pointing triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black left-pointing triangle
  item or status-key separator
  clause.
- Corrected: the black left-pointing triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black left-pointing triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_left_pointing_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-diamond-containing-black-small-diamond gobuster clause dropped

A gobuster status stated with its
items separated by a white diamond containing black small diamond, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white diamond containing black small diamond
  item or status-key separator
  clause.
- Corrected: the white diamond containing black small diamond spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white diamond containing black small diamond-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_diamond_containing_black_small_diamond_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-left-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black left-small-triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black left-small-triangle
  item or status-key separator
  clause.
- Corrected: the black left-small-triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black left-small-triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_left_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-right-pointing-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black right-pointing-triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black right-pointing-triangle
  item or status-key separator
  clause.
- Corrected: the black right-pointing-triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black right-pointing-triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_right_pointing_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-down-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black down-triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black down-triangle
  item or status-key separator
  clause.
- Corrected: the black down-triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black down-triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_down_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-right-small-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black right-small-triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black right-small-triangle
  item or status-key separator
  clause.
- Corrected: the black right-small-triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black right-small-triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_right_small_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-up-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white up-triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white up-triangle
  item or status-key separator
  clause.
- Corrected: the white up-triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white up-triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white up-triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-down-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a white down-triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white down-triangle
  item or status-key separator
  clause.
- Corrected: the white down-triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white down-triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white down-triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-diamond gobuster clause dropped

A gobuster status stated with its
items separated by a white diamond, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white diamond
  item or status-key separator
  clause.
- Corrected: the white diamond spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white diamond-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white diamond_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-up-triangle gobuster clause dropped

A gobuster status stated with its
items separated by a black up-triangle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black up-triangle
  item or status-key separator
  clause.
- Corrected: the black up-triangle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black up-triangle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_up_triangle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Fisheye gobuster clause dropped

A gobuster status stated with its
items separated by a fisheye, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a fisheye
  item or status-key separator
  clause.
- Corrected: the fisheye spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  fisheye-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_fisheye_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-star gobuster clause dropped

A gobuster status stated with its
items separated by a white star, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white star
  item or status-key separator
  clause.
- Corrected: the white star spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white star-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_star_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Bullseye gobuster clause dropped

A gobuster status stated with its
items separated by a bullseye, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a bullseye
  item or status-key separator
  clause.
- Corrected: the bullseye spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  bullseye-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_bullseye_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Circle-with-left-half-black gobuster clause dropped

A gobuster status stated with its
items separated by a circle with left half black, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a circle with left half black
  item or status-key separator
  clause.
- Corrected: the circle with left half black spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  circle with left half black-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_circle_with_left_half_black_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-circle gobuster clause dropped

A gobuster status stated with its
items separated by a black circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black circle
  item or status-key separator
  clause.
- Corrected: the black circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-circle gobuster clause dropped

A gobuster status stated with its
items separated by a white circle, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white circle
  item or status-key separator
  clause.
- Corrected: the white circle spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white circle-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_circle_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-square gobuster clause dropped

A gobuster status stated with its
items separated by a black square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black square
  item or status-key separator
  clause.
- Corrected: the black square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Star gobuster clause dropped

A gobuster status stated with its
items separated by a star, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a star
  item or status-key separator
  clause.
- Corrected: the star spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  star-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_star_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-bullet gobuster clause dropped

A gobuster status stated with its
items separated by a white bullet, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white bullet
  item or status-key separator
  clause.
- Corrected: the white bullet spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white bullet-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_bullet_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-diamond gobuster clause dropped

A gobuster status stated with its
items separated by a black diamond, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black diamond
  item or status-key separator
  clause.
- Corrected: the black diamond spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black diamond-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_diamond_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-small-square gobuster clause dropped

A gobuster status stated with its
items separated by a white small square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white small square
  item or status-key separator
  clause.
- Corrected: the white small square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white small square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_small_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-small-square gobuster clause dropped

A gobuster status stated with its
items separated by a black small square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black small square
  item or status-key separator
  clause.
- Corrected: the black small square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black small square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_black_small_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Hyphen-bullet gobuster clause dropped

A gobuster status stated with its
items separated by a hyphen bullet, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a hyphen bullet
  item or status-key separator
  clause.
- Corrected: the hyphen bullet spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  hyphen bullet-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_hyphen_bullet_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Hyphenation-point gobuster clause dropped

A gobuster status stated with its
items separated by a hyphenation point, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a hyphenation point
  item or status-key separator
  clause.
- Corrected: the hyphenation point spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  hyphenation point-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_hyphenation_point_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-square gobuster clause dropped

A gobuster status stated with its
items separated by a white square, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white square
  item or status-key separator
  clause.
- Corrected: the white square spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white square-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_square_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Bullet gobuster clause dropped

A gobuster status stated with its
items separated by a bullet, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a bullet
  item or status-key separator
  clause.
- Corrected: the bullet spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  bullet-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_bullet_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Middle-dot gobuster clause dropped

A gobuster status stated with its
items separated by a middle dot, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a middle dot
  item or status-key separator
  clause.
- Corrected: the middle dot spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  middle dot-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_middle_dot_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Prime gobuster clause dropped

A gobuster status stated with its
items separated by a prime, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a prime
  item or status-key separator
  clause.
- Corrected: the prime spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  prime-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_prime_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Halfwidth-corner-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a halfwidth corner bracket,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a halfwidth corner bracket
  item or status-key separator
  clause.
- Corrected: the halfwidth corner bracket spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  halfwidth-corner-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_halfwidth_corner_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-tortoise-shell-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a white tortoise shell bracket,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white tortoise shell bracket
  item or status-key separator
  clause.
- Corrected: the white tortoise shell bracket spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-tortoise-shell-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_tortoise_shell_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-corner-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a white corner bracket,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white corner bracket
  item or status-key separator
  clause.
- Corrected: the white corner bracket spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-corner-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_white_corner_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Reason-phrase patterns recompiled per clause

A plain gobuster row took over a
second to read and the test suite
stopped finishing, because one
pattern per reason phrase and
quoting pair outnumbers the
standard pattern cache, so building
them through re.match recompiled
every pattern on every clause read.

- Rejected: every clause read
  recompiling every reason-phrase
  pattern, so each added quoting
  pair slowed every row.
- Corrected: compiled patterns are
  kept and reused, and a quoting
  pair whose opener the text does
  not start with is never tried,
  while a quoted phrase still
  states its phrase. Pinned by
  `test_reason_phrase_patterns_compile_once`.

Rule: a pattern built from a fixed
set is compiled once and kept,
never rebuilt per read.

## 2026-12-21 — Corner-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a corner
bracket, opening or closing, or
its count after one beside the
status key, matched no clause, so
the row dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a corner
  bracket item or status-key
  separator clause.
- Corrected: the corner bracket
  spelling states the same clause,
  in the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  corner-bracketed group, phrase
  or count still opens or closes
  it. Pinned by
  `test_corner_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — White-lenticular-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a white
lenticular bracket, opening or
closing, or its count after one
beside the status key, matched no
clause, so the row dropped whole
and the auto spelling routed away
from gobuster, while the
straight-quote spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a white
  lenticular bracket item or
  status-key separator clause.
- Corrected: the white lenticular
  bracket spelling states the same
  clause, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  white-lenticular-bracketed
  group, phrase or count still
  opens or closes it. Pinned by
  `test_white_lenticular_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Low-quote gobuster clause dropped

A gobuster status stated with its
items separated by a low quote,
single or double, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a low quote
  item or status-key separator
  clause.
- Corrected: the low quote spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  low-quoted
  group, phrase or count still
  opens or closes it. Pinned by
  `test_low_quote_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Tortoise-shell-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a tortoise
shell bracket,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a tortoise
  shell bracket
  item or status-key separator
  clause.
- Corrected: the tortoise
  shell bracket spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  tortoise-shell-bracketed
  group, phrase or count still
  opens or closes it. Pinned by
  `test_tortoise_shell_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Black-lenticular-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a black
lenticular bracket,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a black
  lenticular bracket
  item or status-key separator
  clause.
- Corrected: the black lenticular
  bracket spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  black-lenticular-bracketed
  group, phrase or count still
  opens or closes it. Pinned by
  `test_black_lenticular_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Double-angle-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a double
angle bracket,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a double
  angle bracket
  item or status-key separator
  clause.
- Corrected: the double angle
  bracket spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a
  double-angle-bracketed
  group, phrase or count still
  opens or closes it. Pinned by
  `test_double_angle_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Angle-bracket gobuster clause dropped

A gobuster status stated with its
items separated by a angle bracket,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a angle bracket
  item or status-key separator
  clause.
- Corrected: the angle bracket spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a angle-bracketed
  group, phrase or count still
  opens or closes it. Pinned by
  `test_angle_bracket_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-21 — Single-guillemet gobuster clause dropped

A gobuster status stated with its
items separated by a single guillemet quote,
opening or closing, or its count
after one beside the status key,
matched no clause, so the row
dropped whole and the auto
spelling routed away from
gobuster, while the straight-quote
spelling was kept.

- Rejected: zero findings for a
  gobuster row stating a single guillemet quote
  item or status-key separator
  clause.
- Corrected: the single guillemet quote spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing one, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, and one
  opening or closing a single-guillemet-quoted
  group, phrase or count still
  opens or closes it. Pinned by
  `test_single_guillemet_gobuster_clause_keeps_findings`.

Rule: which quote or bracket
spelling a stated status clause
was copied in never decides
whether the finding exists.

## 2026-12-20 — Curly-quote gobuster clause dropped

A gobuster status stated with its
items separated by a curly or
guillemet quote, opening or closing,
or its count after one beside the
status key, matched no clause, so
the row dropped whole and the auto
spelling routed away from gobuster,
while the straight-quote spelling
was kept.

- Rejected: zero findings for a
  gobuster row stating a curly or
  guillemet quote item or status-key
  separator clause.
- Corrected: the curly quote
  spelling states the same clause,
  in the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or trailing
  curly quote, a doubled one after
  the key, an unknown, repeated or
  non-numeric item, a phrase
  belonging to another count, an
  unquoted phrase after one beside
  its count, address punctuation in
  a word value or a count of the
  wrong length states no clause,
  and one opening or closing a
  curly-quoted group, phrase or
  count still opens or closes it.
  Pinned by
  `test_curly_quote_gobuster_clause_keeps_findings`.

Rule: which quote spelling a stated
status clause was copied in never
decides whether the finding exists.

## 2026-12-20 — Bracket/brace closer gobuster clause dropped

A gobuster status stated with its
items separated by a bracket or
brace closer, or its count after
one beside the status key, matched
no clause, so the row dropped
whole and the auto spelling routed
away from gobuster, while the
opener spelling was kept. The prior
publish also carried a line over
the length limit, so its CI and
lint runs failed on that line
alone while the tests passed.

- Rejected: zero findings for a
  gobuster row stating a bracket
  or brace closer item or
  status-key separator clause, and
  a publish whose lint gate was
  red on one overlong line.
- Corrected: the closer spelling
  states the same clause, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing closer, a doubled one
  after the key, an unknown,
  repeated or non-numeric item, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  a count of the wrong length
  states no clause, one closing a
  bracketed group, phrase or count
  still closes it, and a paren
  closer still closes the clause
  and states no separator. The
  separator set is named once, so
  the overlong line cannot return
  by adding a separator. Pinned by
  `test_bracket_brace_closer_gobuster_clause_keeps_findings`.

Rule: which bracket spelling a
stated status clause was copied in
never decides whether the finding
exists, and no publish leaves the
lint gate red.

## 2026-12-20 — Reason-phrase and extra-field gobuster clause dropped

A gobuster status stated with its
reason phrase, or with a known numeric
extra field beside it, matched no
clause, so the row dropped whole and
the auto spelling routed away from
gobuster, while the bare count was
kept.

- Rejected: zero findings for a gobuster
  row stating a reason-phrase or
  extra-field status clause.
- Corrected: the phrase belonging to
  the stated count and a known numeric
  extra field state the same clause, in
  the named and auto spellings alike,
  while garbage, empty, commented-out
  and log-buried spellings still invent
  nothing, and a phrase belonging to
  another count, an unknown field, a
  non-numeric or repeated extra value
  or other text inside the clause
  states no clause. Pinned by
  `test_reason_phrase_and_extra_field_gobuster_clause_keeps_findings`.

Rule: which words a stated status was
copied beside never decides whether
the finding exists.

## 2026-12-20 — Underscore/camel key and arrow-separator gobuster clause dropped

A gobuster status stated under an
underscore or camel-case key variant,
or after an arrow, semicolon or comma
separator, matched no clause, so the
row dropped whole and the auto
spelling routed away from gobuster,
while the plain spelling was kept.

- Rejected: zero findings for a gobuster
  row stating an underscore or
  camel-case key variant, or an arrow,
  semicolon or comma separator clause.
- Corrected: the key and separator
  spellings state the same clause, in
  the named and auto spellings alike,
  while garbage, empty, commented-out
  and log-buried spellings still invent
  nothing, and an unknown key variant,
  a doubled or reversed separator or
  other text inside the clause states
  no clause. Pinned by
  `test_underscore_camel_key_and_arrow_separator_gobuster_clause_keeps_findings`.

Rule: which key or separator spelling
a stated status clause was copied in
never decides whether the finding
exists.

## 2026-12-20 — Compound-separator gobuster clause dropped

A gobuster status stated after a
compound separator, or after a hyphen,
pipe or slash instead of a colon,
matched no clause, so the row dropped
whole and the auto spelling routed away
from gobuster, while the plain colon
spelling was kept.

- Rejected: zero findings for a gobuster
  row stating a compound, hyphen, pipe
  or slash separator status clause.
- Corrected: the separator spelling
  states the same clause, in the named
  and auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled or reversed
  separator, a count of the wrong
  length or other text inside the
  clause states no clause. Pinned by
  `test_compound_separator_gobuster_clause_keeps_findings`.

Rule: which separator spelling a stated
status clause was copied in never
decides whether the finding exists.

## 2026-12-20 — Status key-variant gobuster clause dropped

A gobuster status stated under a
status-code or http-status key variant
instead of the plain status word
matched no clause, so the row dropped
whole and the auto spelling routed away
from gobuster, while the plain spelling
was kept.

- Rejected: zero findings for a gobuster
  row stating a status-code or
  http-status key variant clause.
- Corrected: the key spelling states
  the same clause, in the named and
  auto spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and
  an unknown key variant, a count of
  the wrong length or other text inside
  the clause states no clause. Pinned
  by
  `test_status_key_variant_gobuster_clause_keeps_findings`.

Rule: which key spelling a stated
status clause was copied in never
decides whether the finding exists.

## 2026-12-20 — Quote- and angle-wrapped gobuster status clause dropped

A gobuster status clause itself stated
quoted, backticked or angle-wrapped
matched no clause, so the row dropped
whole and the auto spelling routed away
from gobuster, while the plain
parenthesised and bracketed clause
spellings were kept.

- Rejected: zero findings for a gobuster
  row stating a quoted, backticked or
  angle-wrapped status clause.
- Corrected: a matching pair wrapping the
  whole clause states the same clause,
  however many pairs wrap it and however
  they combine, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and a
  mismatched or unbalanced clause pair,
  other text inside the wrapping pair or
  a different word states no clause.
  Pinned by
  `test_quote_angle_wrapped_gobuster_status_clause_keeps_findings`.

Rule: which quoting spelling a stated
status clause was copied in never
decides whether the finding exists.

## 2026-12-20 — Equals, space and quoted-key gobuster clause dropped

A gobuster status stated after an equals
sign or a space instead of a colon, or
with the status word itself quoted or
wrapped, matched no clause, so the row
dropped whole and the auto spelling
routed away from gobuster, while the
plain colon spelling was kept.

- Rejected: zero findings for a gobuster
  row stating an equals, space or
  quoted-key status clause.
- Corrected: the separator spelling and
  the wrapping spelling of the status
  word state the same clause, in the
  named and auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and another separator, no
  separator, a mismatched word pair, a
  count of the wrong length or other
  text inside the clause states no
  clause. Pinned by
  `test_equals_space_and_quoted_key_gobuster_clause_keeps_findings`.

Rule: which separator spelling a stated
status clause was copied in never
decides whether the finding exists.

## 2026-12-20 — Nested-wrapped gobuster status dropped

A gobuster status stated wrapped in
nested matching pairs inside the clause
matched no count, so the row dropped
whole, while the same nested spelling in
a judged ffuf count field and the singly
wrapped clause spelling were kept.

- Rejected: zero findings for a gobuster
  row stating a nested-wrapped status.
- Corrected: however many matching pairs
  wrap the stated count inside the clause,
  it states that count, in the named and
  auto spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and a
  mismatched or unbalanced pair, a count
  of the wrong length, an unknown word or
  a wrapped token beside other text states
  no count. Pinned by
  `test_nested_wrapped_gobuster_status_keeps_findings`.

Rule: how many wrapping pairs a stated
status was copied in never decides
whether the finding exists.

## 2026-12-20 — Wrapped gobuster status clause dropped

A gobuster status clause itself stated
bracketed, braced or wrapped in further
matching pairs matched no clause, so the
row dropped whole and the auto spelling
routed away from gobuster, while the
plain parenthesised clause was kept.

- Rejected: zero findings for a gobuster
  row stating a wrapped status clause.
- Corrected: a matching pair wrapping the
  whole clause states the same clause,
  however many pairs wrap it, in the named
  and auto spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and a
  mismatched or unbalanced clause pair,
  other text inside the clause or a
  different word states no clause. Pinned
  by
  `test_wrapped_gobuster_status_clause_keeps_findings`.

Rule: which wrapping spelling a stated
status clause was copied in never
decides whether the finding exists.

## 2026-12-20 — Backtick- and angle-wrapped severities and statuses buried

A severity or status stated backtick- or
angle-wrapped, copied from markdown or a
placeholder, matched no word or count, so
nuclei and Nikto findings were buried at
the default, the ffuf route was buried at
info with no status stated and the
gobuster row dropped whole, while the
plain and quoted spellings were kept.

- Rejected: info severity for a backtick-
  wrapped high and an angle-wrapped
  critical severity, info with no status
  for a wrapped ffuf status, and zero
  findings for a gobuster row stating a
  wrapped status.
- Corrected: a matching backtick or angle
  pair wrapping the whole judged token
  states that word or count, however many
  pairs wrap it, in the named and auto
  spellings alike, while garbage, empty,
  commented-out and log-buried spellings
  still invent nothing, and a mismatched
  spelling, an empty pair, an unknown
  word or a wrapped token beside other
  text keeps the default. Pinned by
  `test_backtick_and_angle_wrapped_severity_and_status_keep_findings`.

Rule: which wrapping spelling a stated
severity or status was copied in never
decides whether the finding exists.

## 2026-12-20 — Dingbat circled-digit statuses dropped or buried

A status stated in dingbat circled digits
-- negative, sans-serif or negative
sans-serif -- matched no count, so the
gobuster row dropped whole and the ffuf
route was buried at info with no status
stated, while the plain, circled and
double-circled spellings were kept at
medium.

- Rejected: zero findings for a gobuster
  row stated with a dingbat circled
  status, and info severity with no
  status for the same ffuf route.
- Corrected: a dingbat circled digit
  states the digit it circles in a judged
  count field, alone or mixed with plain
  or circled digits, in the named and
  auto spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and a
  dingbat ten stating two digits at once
  stays unjudged. Pinned by
  `test_dingbat_circled_digit_status_keeps_findings`.

Rule: which digit spelling a stated
status was copied in never decides
whether the finding exists.

## 2026-12-18 — Concatenated Nuclei objects dropped every finding

The Nuclei importer parsed one whole
document or single lines only, so several
pretty-printed objects concatenated in one
file parsed neither way and every genuine
finding in the file was dropped, while each
object alone was kept.

- Rejected: no finding for
  {"template-id": "exposed-panel", ...}
  pretty-printed, then
  {"template-id": "missing-hsts", ...}
  pretty-printed in the same file.
- Corrected: concatenated documents state
  the same rows as their separate spellings,
  garbage or a broken object beside real
  rows invents nothing and loses nothing,
  and an object buried inside a garbage
  line is not a stated row. Pinned by
  `test_nuclei_concatenated_objects_keep_every_finding`.

Rule: how many documents share one file
never decides whether a stated finding
exists.

## 2026-12-18 — Byte-order mark dropped the imported finding

A UTF-8 byte-order mark saved at the head
of the file stopped the Nuclei, ffuf and
Nikto parsers from ever seeing the finding
stated right after it, and auto-detection
misrouted ffuf output, while the same
output without the mark was kept.

- Rejected: no finding for the mark ahead
  of a Nuclei row, an ffuf results object
  or a Nikto row, JSON or text alike.
- Corrected: the mark is an encoding
  artifact, not content, so the finding
  after it reads exactly as stated, and a
  mark alone or ahead of garbage invents
  nothing. Pinned by
  `test_bom_prefixed_imports_keep_the_finding`.

Rule: file encoding artifacts never decide
whether a stated finding exists.

## 2026-12-18 — Nuclei top-level JSON list dropped every finding

The Nuclei importer read its input line by
line only, so findings stated as one
top-level JSON list never parsed as rows and
every genuine finding in the list was
dropped, compact or pretty-printed alike.

- Rejected: no finding for
  [{"template-id": "missing-hsts", ...},
  {"template-id": "exposed-panel", ...}].
- Corrected: a top-level list states the
  same rows as the JSONL spelling, garbage
  entries and an empty list invent nothing,
  and a real row beside garbage is kept.
  Pinned by
  `test_nuclei_top_level_list_keeps_every_finding`.

Rule: rows stated as one list are still the
same rows, never zero findings.

## 2026-12-18 — Nuclei pretty-printed object dropped the finding

The Nuclei importer read its input line by
line only, so one finding pretty-printed
across lines never parsed as a row on any
single line and was dropped whole, while
the same finding on one line was kept.

- Rejected: no finding for the indented,
  multi-line spelling of
  {"template-id": "exposed-panel", ...}.
- Corrected: a whole-document object states
  the same one row as its one-line spelling,
  plain JSONL still reads row by row, and
  garbage lines invent nothing. Pinned by
  `test_nuclei_pretty_printed_object_keeps_the_finding`.

Rule: whitespace layout never decides
whether a stated finding exists.

## 2026-12-18 — Bare and top-level import rows dropped the finding

The ffuf importer required a results
container and the Nikto importer a
vulnerabilities/findings container, so ffuf
rows stated as a top-level list or one bare
row and a Nikto finding stated bare were
dropped whole; auto-detect also routed ffuf
rows to Nikto, mislabelling or losing them.

- Rejected: no finding for
  [{"url": "/admin", "status": 200, ...}],
  {"url": "/admin", "status": 200, ...} and
  {"msg": "Real", "url": "/x", ...}.
- Corrected: a bare row or top-level list
  states the same findings as the container
  spelling, a garbage container alias does
  not shadow the bare row, an explicit empty
  container is trusted, and auto-detect
  routes status-bearing rows to ffuf. Pinned
  by
  `test_bare_and_top_level_import_rows_keep_the_finding`.

Rule: one finding stated without its
container is still one finding, never zero.

## 2026-12-18 — Unicode-digit and lowercase status buried the route

A ffuf status stated in fullwidth or other
Unicode decimal digits passed isdigit() yet
failed the ASCII 2xx check, so a discovered
route sat at info under a non-ASCII title;
gobuster status lines in lowercase, padded
or Unicode digits matched nothing, and
auto-detect routed lowercase lines away.

- Rejected: info severity for status
  "２００", "٢٠٠" and "२००", and no finding
  for "/admin (status: 200)".
- Corrected: Unicode decimal digits read as
  the count they state, gobuster status
  matching is case-insensitive and padded,
  and superscript digits or a non-3-digit
  status stay unjudged. Pinned by
  `test_unicode_digit_and_lowercase_status_still_flag`.

Rule: a stated count is judged in whatever
digits or case it is stated, and a non-count
is never respelled into one.

## 2026-12-18 — Single-object import containers dropped the finding

The Nikto and ffuf importers iterated their
container directly, so vulnerabilities,
findings or results holding one finding as a
bare object was walked by key, every row read
as a string, and the genuine finding was
dropped; a garbage vulnerabilities value also
shadowed a real findings list.

- Rejected: no finding for
  {"vulnerabilities": {"msg": "Real", ...}},
  {"findings": {...}} and
  {"results": {"url": "/admin", ...}}.
- Corrected: a bare object container states
  the same finding as a one-element list, and
  a non-container alias is missing so the next
  spelling is judged. Pinned by
  `test_single_dict_import_containers_keep_the_finding`.

Rule: one finding stated as an object is
still one finding, never zero.

## 2026-12-18 — Non-integer ffuf status and length repr-coerced, padded status missed

The ffuf importer interpolated status and
length directly and tested str(status) for the
2xx severity, so status ["200"], true and
200.0 and length {"n": 1}, [5] and 12.5 became
repr titles and evidence, while a padded
" 200 " failed the 2xx check and buried a
discovered route at info.

- Rejected: titles "Discovered route returned
  HTTP ['200']", "... HTTP True" and
  "... HTTP 200.0", evidence with repr length,
  and info severity for status " 200 ".
- Corrected: only a real count names a status
  or length — an int or a digit string with
  padding and leading zeros normalised — and
  anything else is missing, never respelled.
  Pinned by
  `test_ffuf_non_integer_status_and_length_invent_no_repr_finding`.

Rule: a value the output never stated as a
count is unjudged, and a stated count is
judged however it is padded.

## 2026-12-18 — Non-string ffuf url invented repr evidence

The ffuf importer interpolated url/input
directly, so url 123 and ["/admin"] and input
{"FUZZ": "admin"} became repr evidence, and a
non-string url shadowed a real input spelling.

- Rejected: evidence "123 status=200",
  "['/admin'] status=200" and
  "{'FUZZ': 'admin'} status=200" for
  non-string url/input values.
- Corrected: only a real string names the
  route; a non-string alias is missing and the
  next spelling is judged, falling back to the
  generic discovered path. Pinned by
  `test_ffuf_non_string_url_invents_no_repr_finding`.

Rule: a value the output never stated as text
is unjudged, never respelled into a finding.

## 2026-12-18 — Non-string Nuclei fields invented repr findings

The Nuclei importer wrapped name/template in
str() and interpolated the target, so name 123
and true, template ["tpl"] and 456, and target
{"u": 1}, ["h"] and 1011 became repr titles
and evidence, a non-string first alias
shadowed a real later spelling, and an empty
evidence fell back to a repr of the whole row.

- Rejected: titles "123", "True", "789" and
  evidence "['tpl'] {'u': 1}", "456 ['h']",
  "789 1011" for non-string name, template
  and target values.
- Corrected: only a real string names a title,
  template, severity or target; a non-string
  alias is missing and the next spelling is
  judged, falling back to the generic title
  with no invented evidence. Pinned by
  `test_nuclei_non_string_name_template_target_invent_no_repr_finding`.

Rule: a value the output never stated as text
is unjudged, never respelled into a finding.

## 2026-12-18 — Padded self-signed verdict missed

The self-signed check lowercased without
stripping, so " yes ", " YES", "True " and
" 1" stated the verdict yet went unflagged.

- Rejected: no finding for padded truthy
  self_signed spellings.
- Corrected: whitespace and case are
  normalised before judging; "no", " false ",
  false, 0 and containers stay unflagged,
  while true and 1 still flag. Pinned by
  `test_tls_padded_self_signed_still_flagged`.

Rule: padding around a stated verdict is
formatting, not a different verdict.

## 2026-12-18 — Non-string Nikto title/url invented repr findings

The Nikto importer wrapped title and url in
str(), so msg 123, ["a"] and true became repr
titles, url {"u": 1} and 456 became repr
evidence, and a non-string first alias
shadowed a real later spelling.

- Rejected: titles "123", "['a']", "True" and
  evidence "{'u': 1}", "456" for non-string
  msg/url values.
- Corrected: only a real string names a title
  or location; a non-string alias is missing
  and the next spelling is judged, falling
  back to the generic title. Pinned by
  `test_nikto_non_string_title_and_url_invent_no_repr_finding`.

Rule: a value the output never stated as text
is unjudged, never respelled into a finding.

## 2026-12-18 — Non-integer key size invented a small-key finding

The key-size reader wrapped every value in
str() and read the first digits back out, so
[512], {"bits": 512} and 512.9 flagged a small
key the snapshot never stated as a size.

- Rejected: "Certificate key is too small"
  for key_size [512], {"bits": 512}, 512.0
  and 512.9 beside an RSA key algorithm.
- Corrected: only a genuine integer or a
  string names a key size; a non-integer,
  non-string alias is missing and the next
  spelling is judged, while a real 512-bit
  integer or "512 bits" string still flags.
  Pinned by
  `test_tls_non_integer_key_size_invents_no_small_key_finding`.

Rule: digits inside another type are not a
stated size; a value keeps its type or is
ignored.

## 2026-12-18 — Non-string certificate dates invented expiry findings

The expiry and start-date readers wrapped
every value in str(), so 123, a list, an
object and true became unparseable text
inventing a parse finding, and the number
20200101 became an expired certificate
nobody stated.

- Rejected: parse findings for not_after
  123, ["2020-01-01"], {"date": "2020-01-01"}
  and true; "Certificate expired" for
  not_after 20200101; a start-date parse
  finding for not_before ["2999-01-01"].
- Corrected: only a real string names a
  date; a non-string alias is missing and
  the next spelling is judged, while real
  expired, future and unparseable strings
  still flag. Pinned by
  `test_tls_non_string_dates_invent_no_expiry_finding`.

Rule: a date the snapshot never stated as
text is unjudged, never respelled into an
expiry verdict.

## 2026-12-18 — Non-string SAN entries invented coverage findings

The SAN reader wrapped every list entry in
str(), so 123, null and true became the names
"123", "none" and "true", and a nested list
became its element — a snapshot naming no SAN
at all invented a high-severity "Hostname not
covered" finding, and a nested list naming
the hostname invented coverage instead. A
non-string, non-list SAN value was respelled
the same way.

- Rejected: high SAN-coverage finding for
  sans [123, null, true] beside a real
  hostname; invented coverage for
  sans [["example.com"]].
- Corrected: only real strings name SANs;
  non-string entries are ignored, a spelling
  holding only non-strings does not shadow a
  later spelling naming real SANs, and a real
  uncovered SAN still flags. Pinned by
  `test_tls_non_string_san_entries_invent_no_coverage_finding`.

Rule: a list entry keeps its type or is
ignored; it is never respelled into a name
that then passes or fails a check.

## 2026-12-18 — Coerced protocol and algorithm values invented findings

The TLS audit wrapped protocols,
signature_algorithm and key_algorithm in
str(), so an object {"tlsv1.0": true} or a
nested list [["tls1.0"]] flagged a weak
protocol nobody enabled, a list or object
signature flagged a weak hash, and a list or
object key algorithm set a size threshold
the snapshot never stated.

- Rejected: weak-protocol, weak-signature
  and small-key findings whose evidence was
  the coerced spelling of a non-string value.
- Corrected: only real strings are judged —
  non-string protocol entries are ignored, a
  non-string algorithm alias is missing and
  the next spelling is judged, and valid
  values still flag. Pinned by
  `test_tls_non_string_algorithm_and_protocol_values_unjudged`.

Rule: coercion is not evidence; a value the
snapshot never stated as text cannot be the
text a finding quotes.

## 2026-12-18 — Cache save failure crashed the analysis

Cache save() called mkdir/write_text with no
OSError guard, and put() calls save(), so an
unwritable cache path (a file where a
directory belongs, a read-only directory)
raised out of the engine and crashed the
whole analysis after its findings were
already computed — persistence, an
optimisation, took down the work itself.

- Rejected: FileExistsError from put(), no
  findings returned for a completed analysis.
- Corrected: save() catches OSError, the
  in-memory entry still serves the run, and
  the failure is counted as save_failures in
  stats so the degradation is visible, not
  silent. Pinned by
  `test_cache_save_failure_degrades_not_crashes`.

Rule: an optimisation that cannot persist
degrades and says so; it never crashes the
analysis it was only meant to speed up.

## 2026-12-18 — Non-string TLS hostname invented a SAN finding

The TLS snapshot audit wrapped the hostname
in str(), so a null hostname read as "None"
and a list as "['example.com']" — neither
covered by any SAN, so a snapshot naming no
host at all invented a high-severity
"Hostname not covered" finding, with the
coerced spelling as its evidence.

- Rejected: high SAN-coverage finding for
  hostname null/list/dict/bool/number beside
  a sound SAN list.
- Corrected: only a real string names a
  hostname; anything else is missing and the
  coverage check stays unjudged, while a real
  uncovered hostname still flags. Pinned by
  `test_tls_non_string_hostname_invents_no_san_finding`.

Rule: a field keeps its type or is missing;
it is never respelled into a value that then
fails a check nobody ran.

## 2026-12-18 — Cache coerced null text and bool scores

The cache row loader wrapped text fields in
str() and numbers in float(), so evidence
null exported as "None", a dict remediation
as its repr, and score/confidence true read
as 1.0 at full certainty — values no
analyser wrote, where the model and the CLI
loader both reject those shapes by name.

- Rejected: "None"/repr text and bool-as-1.0
  certainty served from cache as if triaged.
- Corrected: only a real string is text
  (anything else reads empty) and a bool
  number takes the field default; real
  strings and numbers load exactly as
  before. Pinned by
  `test_cache_text_and_bool_fields_not_coerced`.

Rule: a cached value keeps its type or
takes the default; it is never respelled
into a value nobody recorded.

## 2026-12-18 — Cache invented a finding from an unreadable row

A cache entry holding a non-object row
("junk", 123, null) or an object with no
usable module/title loaded as an invented
"Cached finding" from module "cache",
counted as a hit — so the real analysis
never re-ran and the report carried a
finding no analyser ever made.

- Rejected: each unreadable row above
  became the same fabricated info finding,
  even beside a valid row.
- Corrected: the corrupt entry is evicted
  and reported as a miss, so the caller
  re-analyses and overwrites it with real
  findings; valid entries still hit exactly
  as before. Pinned by
  `test_cache_unreadable_row_is_miss_not_invented_finding`.

Rule: a cache that cannot read its own row
misses and recomputes; it never invents
the finding it failed to store.

## 2026-12-18 — Non-object findings row silently dropped

The report loader filtered findings rows
with isinstance(row, dict), so a report
carrying ["junk-row", {real finding}]
loaded as one finding with exit 0 and
nothing said — the dropped row could have
been the high severity one, mistyped.

- Rejected: unreadable rows vanished
  quietly and the summary undercounted
  the report as if complete.
- Corrected: the first non-object row is
  rejected by position with exit 2
  (findings[0] must be an object, got
  'junk-row'); object rows load exactly
  as before. Pinned by
  `test_cli_ai_loader_non_object_rows_named`.

Rule: a row the loader cannot read is
named, never dropped quietly.

## 2026-12-18 — Unguarded loaders crashed on missing or malformed files

Only the ai loader guarded its read.
password-policy and analyze's password
policy file parsed JSON unguarded, and
authorize/authz/evidence/disclosure
caught bad JSON but not a missing file;
headers, manifest, import and analyze's
snapshot files had no guard at all.
Every one crashed with a bare traceback
and exit 1 on a typo'd path.

- Rejected: uncaught FileNotFoundError /
  JSONDecodeError out of the CLI for the
  most ordinary input mistake there is.
- Corrected: shared named loaders give
  every command the same contract — a
  missing/unreadable file or malformed
  JSON is a named error with exit 2;
  valid inputs score exactly as before.
  Pinned by
  `test_cli_missing_and_malformed_files_exit_clean`.

Rule: every loader shape error is a named
exit 2, never a traceback or a silent empty.

## 2026-12-18 — CLI loader coerced null text fields to "None"

The report loader wrapped text fields in
str() before the model saw them, so title
null rendered as "None", module ["cors"] as
"['cors']" and remediation 123 as "123" —
bypassing the model's own by-name text
validation, one field over from the severity
fix.

- Rejected: null and non-string text values
  were silently coerced into their spellings
  and exported as if stated.
- Corrected: null is missing and takes the
  field default (report/Finding/empty), a
  real string passes through, and a
  non-string value is rejected by name with
  exit 2. Pinned by
  `test_cli_ai_loader_text_null_defaults_and_non_string_named`.

Rule: never str()-coerce a field the model
validates — pass it through or name it.

## 2026-12-18 — CLI loader crashed on malformed or wrong-shape report

The JSON parse sat outside the loader's
try block: malformed JSON, a list or scalar
top level and findings null each crashed
with a bare traceback, while findings as a
string or object silently loaded as zero
findings.

- Rejected: uncaught JSONDecodeError /
  AttributeError / TypeError out of the CLI,
  and silent empty loads for wrong-shape
  findings.
- Corrected: malformed JSON, non-object top
  level and non-list findings are named
  errors with exit 2 (missing file included);
  findings null/missing is the empty default.
  Pinned by
  `test_cli_ai_loader_malformed_and_wrong_shape_clean_exit_2`.

Rule: every loader shape error is a named
exit 2, never a traceback or a silent empty.

## 2026-12-18 — CLI loader crashed on null or invented severity

The report loader coerced severity with
str() before the model saw it: null became
"None", a blank stayed "", and 123 or
["high"] became their spellings, so each
crashed the CLI with a bare traceback —
while a genuinely missing severity already
defaulted to info.

- Rejected: null, blank, non-string and
  invented severities all raised uncaught
  ValueError out of the loader.
- Corrected: null/blank/missing takes the
  info default, a real string still folds
  case, and an invented or non-string value
  is rejected by name with exit 2 instead of
  silently downgrading to info. Pinned by
  `test_cli_ai_loader_severity_null_blank_and_invented`.

Rule: missing takes the default, invention
is named — a stated severity is never
silently rewritten.

## 2026-12-18 — Text-field mutation crashed far from the write

Post-init validation covered severity,
effort, numbers and lists, but not the text
fields: module=123, title=None and
evidence=["x"] assigned cleanly, exported
verbatim, then crashed sorting and
correlation on .lower() far from the bad
write; remediation=42 exported as a number.

- Rejected: non-string text assigned and
  exported as if triaged, crashing later.
- Corrected: module, title, evidence and
  remediation reject non-strings by name at
  assignment — construction included — the
  old value survives, and valid text (blank
  included) still mutates. Pinned by
  `test_text_field_mutation_rejects_non_strings`.

Rule: validate every field at every write,
text included; a type error belongs at the
assignment, not downstream.

## 2026-12-18 — Post-init mutation bypassed finding validation

Validation lived only in `__post_init__`, so
a finding mutated afterwards reached
correlation unchecked: severity "HIGH" or
"bogus" crashed it with a bare KeyError,
NaN confidence exported as certainty at
priority 10, score 999 stayed off-scale,
confidence 5 exported verbatim, and
bare-string sources exploded into one
source per character on export.

- Rejected: each mutated spelling above
  crashed correlation or exported garbage
  as if triaged.
- Corrected: every assignment to a
  validated field goes through the same
  canonicalisation as construction — case
  folds, invention and non-finite numbers
  are rejected by name at assignment,
  score/confidence clamp to scale, a bare
  string stays one source. Pinned by
  `test_post_init_mutation_cannot_bypass_finding_validation`.

Rule: an invariant checked only at
construction is a suggestion; validate at
every write.

## 2026-12-18 — Compact and week dates rewrote the disclosure record

`_parse_date` trusted `fromisoformat`,
which also accepts the compact and week
spellings, despite the stated YYYY-MM-DD
contract: "20261201" and "2026-W49-2"
parsed silently, and bare "2026-W49"
became its Monday — a disclosure date the
record never stated, potentially days from
the day its author meant.

- Rejected: compact, week and bare-week
  forms (and a compact timestamp) were
  accepted and rewritten as calendar dates.
- Corrected: the YYYY-MM-DD shape,
  optionally with a full time, is gated
  before parsing; every other spelling is
  rejected by name, and real timestamps
  still parse. Pinned by
  `test_disclosure_rejects_compact_and_week_date_forms`.

Rule: a parser accepting a spelling is not
the contract accepting it; gate the shape,
then parse.

## 2026-12-18 — Severity case crashed, invented effort exported

The finding model rejected severity "High"
outright — crashing any hand-written findings
file the CLI loaded — while accepting any
remediation_effort verbatim: "banana", empty,
null and 123 all exported as-is, and
correlation silently priced the invented
values as medium. Cache and importer loaders
already folded severity case; the model
boundary did neither fold nor validation.

- Rejected: "High" raised unknown severity,
  effort "banana"/None/123 exported verbatim
  and priced as medium.
- Corrected: severity and effort fold case
  and whitespace to the canonical value, an
  invented value is rejected by name, a
  missing effort is the medium default, and
  the cache loader folds an invented effort
  to medium instead of crashing. Pinned by
  `test_severity_case_folds_and_effort_is_validated`
  and `test_cache_folds_unknown_severities`.

Rule: presentation folds, invention is
rejected by name — never exported.

## 2026-12-18 — Blank secret-shape names flagged nothing

Evidence findings treated a secret_shapes
list of blank names as recorded shapes: [""]
under a clean verdict flagged a contradiction
naming nothing, while a bare "" meant no
shapes at all. Blank problem entries became
findings with empty evidence, and a shape
listed twice was named twice in the evidence
text.

- Rejected: clean verdict plus ["", "  "]
  produced a high finding containing ",   ;",
  blank problems produced empty-evidence
  findings, duplicates repeated.
- Corrected: blank shape names and blank
  problems record nothing, shape names are
  trimmed and deduplicated in order, and a
  needs-review entry with only blank names
  still flags with the generic wording.
  Pinned by
  `test_evidence_findings_blank_and_duplicate_shape_names`.

Rule: a blank name records nothing; the
same shape twice is one shape.

## 2026-12-18 — NaN confidence clamped to full certainty

The finding model clamped confidence with
min/max, and NaN keeps the bound, so a NaN
confidence read as 1.0 — garbage scored as
full certainty. A NaN score poisoned
priority, sorting and JSON output the same
way, an out-of-range score inflated priority
past every real finding, and the CLI loader
upgraded a recorded 0 confidence to the 0.6
default while passing JSON NaN literals
straight through. The cache loader already
guarded all of this; the model boundary did
not.

- Rejected: NaN confidence reported 1.0,
  NaN score produced NaN priority and invalid
  JSON, score 99 outranked every honest
  finding, and recorded 0 confidence loaded
  as 0.6.
- Corrected: non-finite or boolean score,
  confidence and priority are rejected by
  name, finite values clamp to the 0-10 /
  0-1 scales, and the CLI loader falls back
  to defaults for non-finite row values while
  keeping a recorded 0. Pinned by
  `test_non_finite_numbers_rejected_by_name`
  and
  `test_cli_ai_explain_survives_non_finite_and_bare_string_rows`.

Rule: a number that is not a number never
scores as certainty.

## 2026-12-18 — Bare-string sources exploded into characters

A finding built with a bare-string sources
or references serialized as one entry per
character, the report draft numbered a
bare-string steps value one character per
step, and the CLI loader exploded sources
with list() before the model ever saw it.
The cache loader and evidence findings
already treated a bare string as one entry;
these paths iterated it.

- Rejected: sources "cors" exported as
  ['c', 'o', 'r', 's'], a reference URL
  exported character by character, and a
  one-line reproduction exported as a dozen
  one-letter steps.
- Corrected: a bare string is one source,
  reference or step everywhere, non-string
  entries are dropped, and a non-list steps
  value is rejected by name. Pinned by
  `test_bare_string_sources_and_references_are_one_entry`
  and
  `test_report_draft_bare_string_steps_is_one_step`.

Rule: a string is one entry, never a list
of its characters.

## 2026-12-17 — Clean verdict silenced recorded secret shapes

Evidence findings keyed only on the
redaction verdict: an entry claiming clean
while still recording secret shapes produced
no finding, an unknown or missing verdict
read as clean the same way, and malformed
secret_shapes under a clean verdict were
never even validated. Verification
recomputed the verdict, but the findings
path trusted it.

- Rejected: clean, unknown and missing
  verdicts beside recorded shapes each
  returned an empty finding list, and a
  clean verdict hid malformed shapes.
- Corrected: recorded shapes are a high
  finding whatever verdict is claimed, with
  the contradiction named; shapes are
  validated under every verdict; an unknown
  or missing verdict with no shapes is
  rejected by name. Honest manifests are
  unchanged and nothing double-reports.
  Pinned by
  `test_evidence_findings_forged_clean_verdict_still_flags_shapes`.

Rule: recorded evidence outranks the
verdict recorded beside it — a claim of
clean never silences what the record itself
shows.

## 2026-12-17 — Scope edge tests never collected by CI

Eight scope-validation edge tests were
written as bare pytest-style functions in a
suite CI runs with unittest discovery, so
they never ran anywhere: blank targets,
truthy non-true authorization, bare-string
targets and the rest were asserted on
paper only, and a regression in any of them
would have shipped green.

- Rejected: the eight functions sat
  uncollected while the suite reported
  success without them.
- Corrected: the file is a unittest
  TestCase in the repo's test style, so
  discovery and CI run all eight; each
  passed as written, so no behaviour was
  bent to fit them. Pinned by
  `ScopeValidationEdgeTests` in
  `tests/test_scope_validation_edges.py`.

Rule: a test that no runner collects is
not coverage — match the suite's runner
or the assertion does not exist.

## 2026-12-17 — Redaction verdict trusted from the manifest

Manifest verification recomputed hashes and
summary fields but trusted each entry's
redaction verdict: flipping a needs-review
entry to clean, clearing its secret_shapes
and setting share_ready true verified with
no problems, so the custody record vouched
for an unredacted capture. The reverse
forgery, dressing a clean capture up as
needs-review, passed the same way.

- Rejected: the flipped verdict, cleared
  shapes and share_ready true (each alone
  and together) returned an empty problem
  list against the secret-bearing items.
- Corrected: redaction, secret_shapes and
  share_ready are recomputed by rebuilding
  the manifest from the supplied items and
  every disagreement is named, while an
  honest manifest still verifies clean.
  Pinned by
  `test_verify_recomputes_redaction_and_share_ready`.

Rule: a verdict is recomputed from the
evidence, never trusted from the record
that carries it.

## 2026-12-17 — Scope, kind, source and problems edits verified clean

The same verification ignored the manifest
scope, each entry's kind and source, and
the recorded problems list, so re-labelling
the authorized scope, rewriting where a
capture came from, inventing a problem or
clearing the recorded ones all verified
clean; the scope was even fed back into the
rebuild, so the manifest vouched for itself.

- Rejected: scope, kind and source edits, an
  added or cleared problems list and a
  deleted scope each returned no mismatch
  against honest items.
- Corrected: kind, source and problems are
  recomputed from the supplied items, the
  scope is bound into manifest_sha256 so an
  edit breaks the digest (manifests built
  before this binding now flag the digest),
  and a caller that knows the authorized
  scope can pass it to catch a scope edit
  whose digest was recomputed to match.
  Genuine problems are still reported once.
  Pinned by
  `test_verify_names_scope_kind_source_and_problems_tamper`.

Rule: every field verification vouches for
is either recomputed from the evidence or
bound into the digest — none is taken on
the manifest's word.

## 2026-12-17 — Tampered evidence summary verified clean

Manifest verification re-hashed the supplied
items but never checked the summary it was
vouching for: a forged manifest_sha256, an
item_count of 99, a total_bytes of 9999 or a
resized entry all verified with no problems,
so the custody record said whatever its last
editor wanted.

- Rejected: each tampered summary field, and
  a deleted manifest_sha256, returned an
  empty problem list against honest items.
- Corrected: the summary digest is recomputed
  from the manifest's own entries, item_count
  and total_bytes must agree with those
  entries, and each entry's bytes must match
  the supplied content it hashes; every
  disagreement is named while a valid manifest
  still verifies clean. Pinned by
  `test_verify_checks_summary_fields_against_tampering`.

Rule: verification checks the record it
vouches for, not only the evidence beside it.

## 2026-12-17 — String evidence problem exploded per character

evidence_findings iterated manifest problems
without checking the shape, so a bare string
problem became one custody finding per
character — eight findings for "oops bad",
each evidencing a single letter — and a bare
string secret_shapes was joined letter by
letter the same way.

- Rejected: {"problems": "oops bad"} yielded
  findings evidencing 'o', 'o', 'p', 's', ' ',
  'b', 'a', 'd'.
- Corrected: a bare string is one problem and
  one finding, a bare string secret_shapes is
  one shape, and other malformed shapes are
  rejected by name instead of iterated into
  nonsense or skipped. Pinned by
  `test_evidence_findings_string_problem_is_one_finding`.

Rule: a string is a single note, never a
collection of one-character notes.

## 2026-12-17 — Duplicate disclosure stage passed silently

A timeline recording the same stage twice —
reported on 2 Dec and reported again on 5 Dec,
usually a follow-up logged as a fresh report or
the same event entered twice — validated with
no sign of the repeat, even though skipped
stages now warn and backwards stages reject.

- Rejected: discovered → reported → reported
  returned a clean status with empty warnings.
- Corrected: a repeated stage is named in
  `warnings` with both event indexes while the
  latest date still stands, since re-reporting
  after silence is legitimate, and a clean
  timeline warns about nothing. Pinned by
  `test_disclosure_warns_on_duplicate_stage`.

Rule: a repeat in the record is stated, never
silently merged and never inflated into an
error the facts do not support.

## 2026-12-17 — Channel chains past the enumerated depths audited clean

Received-value chains were admitted shape by
shape, so the next depth — .P.Q.R.S.T.U
assigned, .P[0].Q.R.S.T straight at the sink,
and their mixed siblings — seeded nothing
even though every segment is typed by the
declared carrier exactly as the shorter
chains are. Channel-of-channel direct and
assigned receives already flagged; depth
alone was the miss.

- Rejected: row := (<-ch).P.Q.R.S.T.U and
  (<-ch).P[0].Q.R.S.T.Get(v) after a request
  read reported nothing, off a bare channel, a
  channel held in a field and a helper channel
  alike.
- Corrected: any field-first chain off a
  received value reads under the same
  declared-carrier limits — each segment typed
  from the declared field types, so an unknown
  carrier, a send-only channel, another
  package's element, a missing, scalar or
  conflicting field, a wrong-family method, a
  fixed target and a sink in a comment or a
  string stay clean — and the enumerated shape
  table is gone. Pinned by
  `test_source_go_chan_deep_field_chain_assigned_and_direct_flagged`
  and `test_source_go_chan_deep_mixed_chain_direct_sink_flagged`.

Rule: who chooses the target decides the
finding, not how many declared fields the
chain crosses to reach the sink.

## 2026-12-17 — Skipped disclosure stages passed silently

A disclosure timeline jumping from discovered straight
to closed, or starting at fixed with no report recorded,
validated with no sign of the gap, even though a
backwards stage is rejected for misstating the record;
the missing stages usually mean an unrecorded report,
acknowledgement or retest.

- Rejected: discovered → closed and a lone fixed event
  returned a clean status naming no skipped stage.
- Corrected: skipped stages are named in `warnings`
  (leading gaps and gaps between events alike) while
  the timeline still validates, since a vendor may
  genuinely fix without acknowledging, and a complete
  timeline warns about nothing. Pinned by
  `test_disclosure_warns_on_skipped_stages`.

Rule: a gap in the record is stated, never silently
passed over and never inflated into an error the facts
do not support.

## 2026-12-17 — Deeper channel chains direct at the sink audited clean

The chains .P.Q.R.S.T, .P[0].Q.R.S, .P[0][0].Q.R.S,
.P[0][0].Q.R[0], .P.Q.R[0][0] and .P[0][0].Q[0] off a
value received from a channel or a channel held in a
field seeded nothing straight at the sink, so
`(<-ch).P.Q.R.S.T.Get(v)` reached a request-named
target clean while assigning that chain first flagged;
the direct-sink shapes stopped one tier shallower than
the assigned shapes.

- Rejected: each chain straight at the sink after a
  request read reported nothing; the receive-only,
  pointer-element, named-channel, map, client,
  slice-ahead and spaced spellings seeded nothing the
  same way.
- Corrected: the chain straight at the sink reads as
  the assigned spelling it hands over, typed by the
  declared channel element struct and each field type
  the structs declare, only where that carrier stands
  declared carrying that struct, so each spelling
  flags while an unknown carrier, a send-only channel,
  another package's element, a missing, scalar or
  conflicting field, a wrong-family method, a fixed
  target and a sink spelled in a comment or a string
  stay clean. Pinned by the six
  `test_source_go_chan_*_direct_sink_flagged` tests for
  these shapes.

Rule: who chooses the target decides the finding, not
whether the chain reached the sink assigned first or
straight off the received value.

## 2026-12-17 — Stringified status buried a cross-owner result

An authorization observation whose status was recorded
as the string `"200"` scored as an inconclusive retest
note instead of the high-severity cross-owner finding
the same integer status produces, a status recorded
under `observed` was rejected outright, and a single
resource name handed to the test plan was walked
character by character into one plan section per letter.

- Rejected: `{"owner": "other", "action": "read",
  "expected": "deny", "status": "200"}` reported
  inconclusive; `"observed": 200` raised; the plan for
  `"invoice"` named resources `i`, `n`, `v` and so on.
- Corrected: a digit-string status reads exactly as
  the integer under either key, while `"200 OK"`,
  floats and booleans stay inconclusive and an
  unrecognised observed word still raises; one resource
  name is one resource. Pinned by
  `test_string_status_reads_same_as_integer_status`,
  `test_status_code_recorded_as_observed` and
  `test_plan_accepts_single_resource_name`.

Rule: the recorded shape of a result must not change
what the result means.

## 2026-12-17 — Duplicate evidence verified with a copy missing

Two evidence items sharing one name and content built
a share-ready manifest, and verification by name then
passed when only one of the two claimed copies was
presented; an empty capture was share-ready too, a
disclosure date with trailing garbage was silently
truncated to a valid day, and a malformed manifest
crashed verification instead of being rejected.

- Rejected: duplicate name and content reported no
  problem and verified against a single copy; empty
  content shared clean; `2026-12-01garbage` read as
  2026-12-01; a manifest entry without `sha256`
  raised `KeyError`.
- Corrected: any duplicate name and any empty item is
  a custody problem that blocks sharing, verification
  counts copies per name, dates must be a real ISO
  date or timestamp, the follow-up window must be a
  whole number of days, and a malformed manifest
  raises `ValueError`. Pinned by
  `test_duplicate_name_same_content_and_empty_item_flagged`,
  `test_verify_counts_copies_and_rejects_malformed_manifest`
  and `test_disclosure_rejects_garbage_date_and_bad_follow_up_window`.

Rule: a manifest proves custody only when every
claimed item, copy and date is accounted for exactly.

## 2026-12-15 — Helper-channel field-field-field element assigned audited clean

One element off a third field of a value received from
a channel a helper hands back seeded nothing once
assigned, so row := (<-mk()).P.Q.R[0]
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P.Q.R[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, method, closure, func-typed, named-channel, generic, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown or shadowed helper, a send-only or another package's channel, a missing, scalar or conflicting field, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_helper_channel_field_field_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Field-channel field-field-field element assigned audited clean

One element off a third field of a value received from
a channel held in a field seeded nothing once
assigned, so row := (<-s.Ch).P.Q.R[0]
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `Ch chan S` on the holder with
  `row := (<-s.Ch).P.Q.R[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, nested, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown holder, a send-only or another package's channel, a missing, scalar or conflicting field, a channel field reassigned before the copy, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_field_channel_field_field_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Channel field-field-field element assigned audited clean

One element off a third field of a value received from
a channel seeded nothing once
assigned, so row := (<-ch).P.Q.R[0]
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `var ch chan S` with
  `row := (<-ch).P.Q.R[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, make, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown channel, a send-only or another package's channel, a missing, scalar or conflicting field, a clean reassignment, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_field_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Helper-channel field-element-field element assigned audited clean

One element off a field off one element of a value received from
a channel a helper hands back seeded nothing once
assigned, so row := (<-mk()).P[0].Q[0]
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P[0].Q[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, method, closure, func-typed, named-channel, generic, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown or shadowed helper, a send-only or another package's channel, a missing, scalar or conflicting field, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_helper_channel_field_element_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Field-channel field-element-field element assigned audited clean

One element off a field off one element of a value received from
a channel held in a field seeded nothing once
assigned, so row := (<-s.Ch).P[0].Q[0]
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `Ch chan S` on the holder with
  `row := (<-s.Ch).P[0].Q[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, nested, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown holder, a send-only or another package's channel, a missing, scalar or conflicting field, a channel field reassigned before the copy, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_field_channel_field_element_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Channel field-element-field element assigned audited clean

One element off a field off one element of a value received from
a channel seeded nothing once
assigned, so row := (<-ch).P[0].Q[0]
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `var ch chan S` with
  `row := (<-ch).P[0].Q[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, make, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown channel, a send-only or another package's channel, a missing, scalar or conflicting field, a clean reassignment, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_element_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Helper-channel field-field-element-field-field assigned audited clean

A second field off the element's field of a value received from
a channel a helper hands back seeded nothing once
assigned, so row := (<-mk()).P.Q[0].R.S
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P.Q[0].R.S` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, method, closure, func-typed, named-channel, generic, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown or shadowed helper, a send-only or another package's channel, a missing, scalar or conflicting field, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_helper_channel_field_field_element_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Field-channel field-field-element-field-field assigned audited clean

A second field off the element's field of a value received from
a channel held in a field seeded nothing once
assigned, so row := (<-s.Ch).P.Q[0].R.S
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `Ch chan S` on the holder with
  `row := (<-s.Ch).P.Q[0].R.S` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, nested, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown holder, a send-only or another package's channel, a missing, scalar or conflicting field, a channel field reassigned before the copy, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_field_channel_field_field_element_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Channel field-field-element-field-field assigned audited clean

A second field off the element's field of a value received from
a channel seeded nothing once
assigned, so row := (<-ch).P.Q[0].R.S
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
assigned-receive shapes read up to
those shorter chains, but not this one.

- Rejected: `var ch chan S` with
  `row := (<-ch).P.Q[0].R.S` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, make, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the received value hands
  over the chain either way, so each
  spelling flags while an unknown channel, a send-only or another package's channel, a missing, scalar or conflicting field, a clean reassignment, a
  wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_field_element_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain is
read off a received value.

## 2026-12-15 — Helper-channel field-field element field assigned audited clean

A field off one element off a second field of a value received from
a channel a helper hands back seeded nothing once
assigned, so row := (<-mk()).P.Q[0].R
reached a request-named target clean,
while the element off that second
field assigned separately flagged; the
assigned-receive shapes read up to
that element, but not the field off it.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P.Q[0].R` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, method, closure, func-typed, named-channel, generic, anonymous-struct, map, client, slice-ahead, var, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  the field either way, so each spelling
  flags while an unknown or shadowed helper, a send-only
  or another package's channel, a
  missing, scalar or conflicting
  field, a wrong-family method,
  a fixed target and a sink spelled in
  a string stay clean. Pinned by
  `test_source_go_helper_channel_field_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the field is
read off the element of a received
value.

## 2026-12-15 — Field-channel field-field element field assigned audited clean

A field off one element off a second field of a value received from
a channel held in a field seeded nothing once
assigned, so row := (<-s.Ch).P.Q[0].R
reached a request-named target clean,
while the element off that second
field assigned separately flagged; the
assigned-receive shapes read up to
that element, but not the field off it.

- Rejected: `Ch chan S` on the holder with
  `row := (<-s.Ch).P.Q[0].R` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, nested, anonymous-struct, map, client, slice-ahead, var, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  the field either way, so each spelling
  flags while an unknown holder, a send-only
  or another package's channel, a
  missing, scalar or conflicting
  field, a channel field reassigned before the copy, a wrong-family method,
  a fixed target and a sink spelled in
  a string stay clean. Pinned by
  `test_source_go_field_channel_field_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the field is
read off the element of a received
value.

## 2026-12-15 — Channel field-field element field assigned audited clean

A field off one element off a second field of a value received from
a channel seeded nothing once
assigned, so row := (<-ch).P.Q[0].R
reached a request-named target clean,
while the element off that second
field assigned separately flagged; the
assigned-receive shapes read up to
that element, but not the field off it.

- Rejected: `var ch chan S` with
  `row := (<-ch).P.Q[0].R` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, make, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  the field either way, so each spelling
  flags while an unknown channel, a send-only
  or another package's channel, a
  missing, scalar or conflicting
  field, a clean reassignment, a wrong-family method,
  a fixed target and a sink spelled in
  a string stay clean. Pinned by
  `test_source_go_chan_field_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the field is
read off the element of a received
value.

## 2026-12-15 — Helper-channel field-field element element assigned audited clean

A second element off one element off a second field of a value received from
a channel a helper hands back seeded nothing once
assigned, so row := (<-mk()).P.Q[0][0]
reached a request-named target clean,
while the element off that second
field assigned separately flagged; the
assigned-receive shapes read up to
that element, but not the second element off it.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P.Q[0][0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, method, closure, func-typed, named-channel, generic, anonymous-struct, map, client, slice-ahead, var, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  the second element either way, so each spelling
  flags while an unknown or shadowed helper, a send-only
  or another package's channel, a
  missing, scalar or conflicting
  field, a wrong-family method,
  a fixed target and a sink spelled in
  a string stay clean. Pinned by
  `test_source_go_helper_channel_field_field_element_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the second element is
read off the element of a received
value.

## 2026-12-15 — Field-channel field-field element element assigned audited clean

A second element off one element off a second field of a value received from
a channel held in a field seeded nothing once
assigned, so row := (<-s.Ch).P.Q[0][0]
reached a request-named target clean,
while the element off that second
field assigned separately flagged; the
assigned-receive shapes read up to
that element, but not the second element off it.

- Rejected: `Ch chan S` on the holder with
  `row := (<-s.Ch).P.Q[0][0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, nested, anonymous-struct, map, client, slice-ahead, var, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  the second element either way, so each spelling
  flags while an unknown holder, a send-only
  or another package's channel, a
  missing, scalar or conflicting
  field, a channel field reassigned before the copy, a wrong-family method,
  a fixed target and a sink spelled in
  a string stay clean. Pinned by
  `test_source_go_field_channel_field_field_element_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the second element is
read off the element of a received
value.

## 2026-12-15 — Channel field-field element element assigned audited clean

A second element off one element off a second field of a value received from
a channel seeded nothing once
assigned, so row := (<-ch).P.Q[0][0]
reached a request-named target clean,
while the element off that second
field assigned separately flagged; the
assigned-receive shapes read up to
that element, but not the second element off it.

- Rejected: `var ch chan S` with
  `row := (<-ch).P.Q[0][0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only, pointer-element, named-channel, make, map, client, slice-ahead, var, multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  the second element either way, so each spelling
  flags while an unknown channel, a send-only
  or another package's channel, a
  missing, scalar or conflicting
  field, a clean reassignment, a wrong-family method,
  a fixed target and a sink spelled in
  a string stay clean. Pinned by
  `test_source_go_chan_field_field_element_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the second element is
read off the element of a received
value.

## 2026-12-15 — Helper-channel field-field element assigned audited clean

One element off a second field of a
value received from a channel a
helper hands back seeded nothing once
assigned, so row := (<-mk()).P.Q[0]
reached a request-named target clean,
while the same element off a bare or
field channel and the element and
second field off the helper channel
assigned separately flagged; the
assigned-receive shapes read the bare
field, one element or a second field
off it, or a field off one element,
but not one element off that second
field.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P.Q[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, method, closure,
  func-typed, named-channel, generic,
  anonymous-struct, map, client,
  slice-ahead, var, semicolon and
  spaced spellings seeded nothing the
  same way.
- Corrected: the second field hands
  over its element either way, so each
  spelling flags while an unknown or
  shadowed helper, a send-only or
  another package's channel, a
  missing, scalar or conflicting
  field, a wrong-family method, a
  fixed target and a sink spelled in a
  string stay clean. Pinned by
  `test_source_go_helper_channel_field_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the element
is read off the first or second field
of the received value.

## 2026-12-15 — Field-channel field-field element assigned audited clean

One element off a second field of a
value received from a channel held in
a field seeded nothing once assigned,
so row := (<-s.Ch).P.Q[0] reached a
request-named target clean, while the
same element off a bare channel and
the element and second field off the
field channel assigned separately
flagged; the assigned-receive shapes
read the bare field, one element or a
second field off it, or a field off
one element, but not one element off
that second field.

- Rejected: `Ch chan S` on the holder
  with `row := (<-s.Ch).P.Q[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, named-channel,
  nested, anonymous-struct, map,
  client, slice-ahead, var, semicolon
  and spaced spellings seeded nothing
  the same way.
- Corrected: the second field hands
  over its element either way, so each
  spelling flags while an unknown
  holder, a send-only or another
  package's channel, a missing,
  scalar or conflicting field, a
  channel field reassigned before the
  copy, a wrong-family method, a
  fixed target and a sink spelled in a
  string stay clean. Pinned by
  `test_source_go_field_channel_field_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the channel
is held in a field or the element is
read off the second field.

## 2026-12-15 — Channel field-field element assigned audited clean

One element off a second field of a
value received from a channel seeded
nothing once assigned, so row :=
(<-ch).P.Q[0] reached a request-named
target clean, while the element and
second field assigned separately and
the chain straight at the sink
flagged; the assigned-receive shapes
read the bare field, one element or a
second field off it, or a field off
one element, but not one element off
that second field.

- Rejected: `var ch chan S` with
  `row := (<-ch).P.Q[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, named-channel,
  make, map, client, slice-ahead, var,
  multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the second field hands
  over its element either way, so each
  spelling flags while an unknown,
  send-only or another package's
  channel, a missing, scalar or
  conflicting field, a clean
  reassignment, a wrong-family method,
  a fixed target and a sink spelled in
  a string stay clean. Pinned by
  `test_source_go_chan_field_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the element
is read off the first or second field
of the received value.

## 2026-12-15 — Assigned double element audited clean

A second element off one element of a
second field of a helper result seeded
nothing once assigned, so
row := mk().P.Q[0][0] reached a
request-named target clean, while the
chain straight at the sink and the
same element off a held base flagged;
the assigned-chain shapes read a
field, a field and an index, but not
a second index off that element.

- Rejected: `func mk() S` with
  `row := mk().P.Q[0][0]` then
  `row.Get(v)` after a request read
  reported nothing; the held-base,
  pointer, dereferenced, method,
  generic, argument, anonymous-struct,
  map, array, client, dialer,
  named-collection, pointer-field,
  pointer-element, slice-ahead,
  closure, var, named-result,
  parameter, multiline and semicolon
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  its own element either way, so each
  spelling flags while an unknown,
  shadowed or conflicting helper, a
  scalar, conflicting or missing
  field, another package's element, a
  clean reassignment, a wrong-family
  method, a fixed target,
  dereferencing a plain result and a
  sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_assigned_double_element_flagged`.

Rule: who chooses the target decides
the finding, not whether the element
is indexed once or twice in the
assigned chain.

## 2026-12-15 — Assigned element field field audited clean

A second field off the field of one
element of a second field of a helper
result seeded nothing once assigned,
so row := mk().P.Q[0].R.S reached a
request-named target clean, while the
chain straight at the sink flagged;
the assigned-chain shapes read a
field, a field, an index and a field,
but not a second field off that
field.

- Rejected: `func mk() S` with
  `row := mk().P.Q[0].R.S` then
  `row.Get(v)` after a request read
  reported nothing; the held-base,
  pointer, dereferenced, method,
  generic, argument, anonymous-struct,
  map, array, client, dialer,
  named-collection, pointer-field,
  pointer-element, pointer-mid-field,
  slice-ahead, closure, var,
  named-result, parameter, multiline
  and semicolon spellings seeded
  nothing the same way.
- Corrected: the element's field hands
  over its own field either way, so
  each spelling flags while an
  unknown, shadowed or conflicting
  helper, a scalar, conflicting or
  missing field, another package's
  field, a clean reassignment, a
  wrong-family method, a fixed
  target, dereferencing a plain
  result and a sink spelled in a
  comment or a string stay clean.
  Pinned by
  `test_source_go_assigned_element_field_field_flagged`.

Rule: who chooses the target decides
the finding, not how many fields the
assigned chain reads past its index.

## 2026-12-15 — Assigned element field audited clean

A field off one element of a second
field of a helper result seeded
nothing once assigned, so
row := mk().P.Q[0].R reached a
request-named target clean, while the
chain straight at the sink flagged;
the assigned-chain shapes read a
field, a field and an index, but not
a field off that element.

- Rejected: `func mk() S` with
  `row := mk().P.Q[0].R` then
  `row.Get(v)` after a request read
  reported nothing; the held-base,
  pointer, dereferenced, method,
  generic, argument, anonymous-struct,
  map, array, client, dialer,
  named-collection, pointer-field,
  pointer-element, slice-ahead,
  closure, var, named-result,
  parameter, multiline and semicolon
  spellings seeded nothing the same
  way.
- Corrected: the element hands over
  that field either way, so each
  spelling flags while an unknown,
  shadowed or conflicting helper, a
  scalar, conflicting or missing
  field, another package's field, a
  clean reassignment, a wrong-family
  method, a fixed target,
  dereferencing a plain result and a
  sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_assigned_element_field_flagged`.

Rule: who chooses the target decides
the finding, not whether the field
sits one element deeper in the
assigned chain.

## 2026-12-15 — Assigned third-field element audited clean

One element off a third field of a
helper result seeded nothing once
assigned, so row := mk().P.Q.R[0]
reached a request-named target
clean, while the chain straight at
the sink and the same element off a
held base flagged; the assigned-chain
shapes read a field, a field and an
index, but not a third field ahead
of the index.

- Rejected: `func mk() S` with
  `row := mk().P.Q.R[0]` then
  `row.Get(v)` after a request read
  reported nothing; the pointer,
  dereferenced, method, generic,
  argument, anonymous-struct, map,
  array, client, dialer,
  named-collection, pointer-field,
  slice-ahead, closure, var,
  named-result, parameter, multiline
  and semicolon spellings seeded
  nothing the same way.
- Corrected: the third field hands
  over that element either way, so
  each spelling flags while an
  unknown, shadowed or conflicting
  helper, a scalar, conflicting or
  missing field, another package's
  element, a clean reassignment, a
  wrong-family method, a fixed
  target, dereferencing a plain
  result and a sink spelled in a
  comment or a string stay clean.
  Pinned by
  `test_source_go_assigned_third_field_element_flagged`.

Rule: who chooses the target decides
the finding, not how many fields the
assigned chain reads before its
index.

## 2026-12-14 — Deep sink in a call argument audited clean

A deep collection element reached at the
sink inside a call argument seeded
nothing, so wrapping the sink in a call
reached a request-named target clean,
while the same sink at a statement head
and the double index in an argument
flagged; the peeled element could only
bind at a statement head, so a sink
riding in an argument was never read.

- Rejected: `var cube [][][]*http.Client`
  with `foo(cube[0][0][0].Get(v))` after a
  request read reported nothing; the quad,
  named, field, map, array, parameter,
  variadic, dialer, resolver, nested,
  second-argument, wrapped, multi-line,
  composite-literal, block and closure
  spellings seeded nothing the same way.
- Corrected: the element hands over the
  same value either way, so each spelling
  flags while another package's element,
  an unknown cube, a fixed target, a
  wrong-family method, a shadow, a clean
  reassignment and a sink spelled in a
  string or comment stay clean. Pinned by
  `test_source_go_call_arg_deep_index_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the deep sink rides
inside a call argument.

## 2026-12-14 — Helper-return triple audited clean

A deep collection handed back by a helper
seeded nothing at the sink, so indexing
the helper result three deep reached a
request-named target clean, while the
double index on the same result and a
typed variable holding the element
flagged; assigning a helper element
seeded nothing, so the triple index was
never read through to the element type
the declared result hands over.

- Rejected: `func mk() [][][]*http.Client`
  with `mk()[0][0][0].Get(v)` after a
  request read reported nothing; the quad,
  named, map, array, argument, method,
  named-result, multi-result, dialer,
  resolver, parenthesised and
  call-argument spellings seeded nothing
  the same way.
- Corrected: the helper hands back that
  collection either way, so each spelling
  flags while another package's element,
  an unknown or scalar helper, a
  conflicting declaration, a fixed target,
  a wrong-family method and a shadowed
  helper name stay clean. Pinned by
  `test_source_go_helper_return_triple_flagged`.

Rule: who chooses the target decides the
finding, not whether the deep collection
arrived as a helper result.

## 2026-12-14 — Variadic pointer CC audited clean

A variadic pointer nested-collection
parameter seeded nothing, so receiving
from its element channel reached a
request-named target clean, while the
same collection handed over unpointed
flagged; the pointed variadic spelling
was never read as the slice of pointers
it holds in the body.

- Rejected: `type CC [][]chan [][]*http.Client`
  with `ccs ...*CC` and
  `mid := (*ccs[0])[0][0]` and
  `grid := <-mid` then ranging the grid
  and `cl.Get(v)` after a request read
  reported nothing; the direct, unnamed,
  double pointer, named pointer, grouped,
  method, closure, ranged, copied and
  helper spellings seeded nothing the
  same way.
- Corrected: each element is that pointer
  either way, so each spelling flags while
  a send-only element channel, another
  package's value, an unknown or
  defined-scalar type, a fixed target, a
  wrong-family method, a shadow and a
  clean reassignment stay clean. Pinned by
  `test_source_go_variadic_pointer_cc_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
arrived as variadic pointers.

## 2026-12-14 — Variadic pointer Grid audited clean

A variadic pointer collection parameter
seeded nothing, so ranging its pointed-at
element reached a request-named target
clean, while the same collection handed
over unpointed flagged; the pointed
variadic spelling was never read as the
slice of pointers it holds in the body.

- Rejected: `type Grid [][]*http.Client`
  with `grids ...*Grid` and ranging `*g`
  then its row and `cl.Get(v)` after a
  request read reported nothing; the
  direct, unnamed, double pointer, named
  pointer, grouped, method, closure,
  copied, row, cube, map and helper
  spellings seeded nothing the same way.
- Corrected: each element is that pointer
  either way, so each spelling flags while
  another package's value, an unknown or
  defined-scalar type, a fixed target, a
  wrong-family method, a shadow and a
  clean reassignment stay clean. Pinned by
  `test_source_go_variadic_pointer_grid_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection
arrived as variadic pointers.

## 2026-12-14 — Channel pointer receive audited clean

A pointer received from a channel seeded
nothing, so ranging the pointed-at nested
collection reached a request-named target
clean, while receiving the same collection
unpointed and a typed pointer var held
directly flagged; the channel spelling was
never read through to the value it points
at.

- Rejected: `type Grid [][]*http.Client`
  with `var c chan *Grid` and
  `grid := <-c` and ranging `*grid` then
  its row and `cl.Get(v)` after a request
  read reported nothing; the double
  pointer, unnamed, named pointer,
  receive-only, made, parameter, field,
  element, helper, copied, ranged, selected
  and direct spellings seeded nothing the
  same way.
- Corrected: receiving a pointer hands over
  the same value either way, so each
  spelling flags while a send-only channel
  or element channel, another package's
  value, an unknown channel or type, a
  fixed target, a wrong-family method, a
  shadow and a clean reassignment stay
  clean. Pinned by
  `test_source_go_chan_pointer_receive_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection arrived
as a pointer received from a channel.

## 2026-12-14 — Package field var audited clean

A package-level var holding a struct field
element seeded nothing, so the element
reached a request-named target clean, while
the same element held in a local var and
the plain package base flagged; the field
base was never read through its field
declaration.

- Rejected: `type Grid [][]*http.Client`
  with `type S struct { P Grid }` and
  `var s S` and `var row = s.P[0]` and
  ranging `row` then `cl.Get(v)` after a
  request read reported nothing; the
  pointed, grouped, multi-name, embedded,
  anonymous, tagged, map, array, sliced,
  copied, nested and declared-after
  spellings seeded nothing the same way.
- Corrected: the field declaration carries
  the element type either way, so each
  spelling flags while a send-only element
  channel, another package's value, an
  unknown or conflicting field type, a
  fixed target, a wrong-family method, a
  shadow and a clean reassignment stay
  clean. Pinned by
  `test_source_go_package_field_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the element was read
off a struct field into a package-level
var.

## 2026-12-14 — Grouped multi-name package var audited clean

A grouped package var pairing two names
with two indexed elements seeded nothing,
so the element reached a request-named
target clean, while the grouped single
entry, the plain multi-name var and the
local grouped spelling flagged; the
grouped entry was never read as the
single entries it pairs up.

- Rejected: `var grid Grid` with
  `var (a, b = grid[0], grid[1])` and
  ranging `a` then `cl.Get(v)` after a
  request read reported nothing; the
  mixed, three-name, blank, map, sliced,
  pointed, one-line and declared-after
  spellings seeded nothing the same way.
- Corrected: each paired name holds its
  element type either way, so each
  spelling flags while a send-only element
  channel, another package's value, an
  unknown or conflicting base type, a
  fixed target, a shadow and a clean
  reassignment stay clean. Pinned by
  `test_source_go_grouped_multi_package_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the element was
paired with a second name inside a
grouped package var.

## 2026-12-14 — Direct deep index sink audited clean

A deep collection element reached
straight at the sink seeded nothing, so
it reached a request-named target clean,
while assigning the element first and
the direct double index flagged; only
the double index at the sink was read.

- Rejected: `var cube [][][]*http.Client`
  with `cube[0][0][0].Get(v)` after a
  request read reported nothing; the
  quad, field, map, array, parameter,
  variadic, dialer and resolver spellings
  seeded nothing the same way.
- Corrected: indexing deeper hands over
  the same element either way, so each
  spelling flags while another package's
  element, an unknown cube, a fixed
  target, a wrong-family method, a shadow
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_direct_deep_index_sink_flagged`.

Rule: who chooses the target decides the
finding, not how many indexes stand
between the collection and the sink.

## 2026-12-14 — Variadic nested parameter audited clean

A variadic nested-collection parameter —
`ccs ...CC` in a signature, `ccs[0][0][0]`
received from in the body — seeded
nothing, so the received nested
collection reached a request-named target
clean, while the same collection handed
over as a slice parameter, held in a
variable and spelled unnamed flagged; the
variadic spelling was never read as the
slice it holds in the body.

- Rejected: `type CC [][]chan
  [][]*http.Client` with `ccs ...CC` and
  `mid := ccs[0][0][0]` and ranging the
  received nested collection reported
  nothing; the grouped, method, closure,
  ranged and copied spellings seeded
  nothing the same way.
- Corrected: the parameter holds that
  slice either way, so each spelling flags
  while a send-only element channel,
  another package's value, an unknown
  type, a fixed target, a shadow and a
  clean reassignment stay clean. Pinned by
  `test_source_go_variadic_nested_param_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested
collection arrived as a variadic
parameter before its element channel was
read.

## 2026-12-14 — Package var indexed element audited clean

A package-level var holding an indexed
element — `var row = grid[0]` with `grid`
a `Grid`, `row` ranged in a body — seeded
nothing, so the element reached a
request-named target clean, while the
same element held in a local var and the
typed package spelling flagged; the
untyped package spelling was never read
for the element type it holds.

- Rejected: `type Grid [][]*http.Client`
  with `var grid Grid` and
  `var row = grid[0]` and ranging `row`
  then `cl.Get(v)` after a request read
  reported nothing; the grouped, pointed,
  map, array, copied and declared-after
  spellings seeded nothing the same way.
- Corrected: the var holds that element
  type either way, so each spelling flags
  while a send-only element channel,
  another package's value, an unknown or
  conflicting base type, a fixed target, a
  shadow and a clean reassignment stay
  clean. Pinned by
  `test_source_go_package_var_indexed_flagged`.

Rule: who chooses the target decides the
finding, not whether the element was held
in an untyped package-level var before it
was ranged.

## 2026-12-14 — Struct field nested collection audited clean

A struct field holding a nested collection
— `P CC` or `P *CC` in the declaration,
`s.P[0][0]` or `(*s.P)[0][0]` received
from in a body — seeded nothing, so the
received nested collection reached a
request-named target clean, while the same
collection spelled unnamed in the field,
held in a variable and handed over as a
parameter flagged; the named and pointed
field spellings were never read through to
the collection they hold.

- Rejected: `type CC [][]chan
  [][]*http.Client` with `type S struct {
  P CC }` and `mid := s.P[0][0]` and ranging
  the received nested collection reported
  nothing; the pointed, grouped, embedded,
  anonymous, tagged, double-pointer,
  named-pointer, copied and ranged spellings
  seeded nothing the same way.
- Corrected: the field holds that
  collection either way, so each spelling
  flags while a send-only element channel,
  another package's value, an unknown type,
  a conflicting field name, a fixed target,
  a shadow and a clean reassignment stay
  clean. Pinned by
  `test_source_go_struct_field_nested_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
was held in a named or pointed struct field
before its element channel was read.

## 2026-12-14 — Range over triple variable audited clean

Ranging a triple collection held in a
variable — `for _, plane := range triple`
with `triple` a `[][][]*http.Client`, the
element grid ranged in the body — seeded
nothing, so the element reached a
request-named target clean, while ranging
the same collection spelled as a literal
and the double collection held in a
variable flagged; the variable operand was
never read for its element type.

- Rejected: `var triple
  [][][]*http.Client` with ranging `triple`
  then its plane and row and `cl.Get(v)`
  after a request read reported nothing;
  the named, grouped, multi-name,
  quadruple, parameter, field, copied, made,
  received, indexed and element-read
  spellings seeded nothing the same way.
- Corrected: the range variable holds that
  element type either way, so each spelling
  flags while another package's value, an
  unknown type, a variadic spelling, a fixed
  target, a shadowed or cleanly reassigned
  operand and a shadow or clean
  reassignment of the element stay clean.
  Pinned by
  `test_source_go_range_triple_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the triple collection
was held in a variable before it was
ranged.

## 2026-12-14 — Chan-of-nested receive audited clean

A nested collection received from a channel
of nested collections — `grid := <-c`,
`grid[0][0]` received from in a body —
seeded nothing, so the received nested
collection reached a request-named target
clean, while the same element channel read
from a collection element and the
single-collection channel spelling flagged;
the chan-of-nested spelling was never read
through to its element channel.

- Rejected: `var c chan [][]chan
  [][]*http.Client` with `grid := <-c` and
  `mid := grid[0][0]` and ranging the
  received nested collection reported
  nothing; the named, receive-only, grouped,
  made, copied, ranged, selected and direct
  spellings seeded nothing the same way.
- Corrected: the received value holds that
  element channel either way, so each
  spelling flags while a send-only element
  channel, another package's value, an
  unknown channel, a fixed target, a shadow
  and a clean reassignment stay clean. Pinned
  by `test_source_go_chan_nested_receive_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
was received from a channel before its
element channel was read.

## 2026-12-14 — Nested-collection parameter audited clean

A nested-collection parameter — `cc CC` or
`p *CC` in a signature, `(*p)[0][0]`
received from in the body — seeded nothing,
so the received nested collection reached a
request-named target clean, while the same
collection held in a variable, spelled
unnamed in the signature and pointed at by
a typed var flagged; the named and pointed
parameter spellings were never read through
to the collection they hold.

- Rejected: `type CC [][]chan
  [][]*http.Client` with a handler taking
  `cc CC` and ranging the received nested
  collection reported nothing; the pointed,
  double-pointer, named-pointer, grouped,
  method, closure and helper spellings
  seeded nothing the same way.
- Corrected: the parameter holds that
  collection either way, so each spelling
  flags while a send-only element channel,
  another package's value, an unknown type,
  a variadic spelling, a fixed target, a
  shadow and a clean reassignment stay
  clean. Pinned by
  `test_source_go_nested_param_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
was handed over as a named or pointed
parameter before its element channel was
held.

## 2026-12-14 — Parenthesised primary audited clean

A parenthesised primary expression —
`(cc)[0][0]` received from in a body,
`(cl).Get(v)` at the sink — seeded and
flagged nothing, so the received nested
collection reached a request-named target
clean, while the unparenthesised spellings
flagged; the parentheses were never read
through.

- Rejected: `mid := (cc)[0][0]` and ranging
  the received nested collection reported
  nothing; the doubled parentheses, direct
  index and field-read spellings seeded
  nothing the same way.
- Corrected: the value inside the
  parentheses is the value either way, so
  each spelling flags while a send-only
  element channel, another package's value,
  an unknown name, a fixed target, a shadow
  and a string literal stay clean. Pinned by
  `test_source_go_parenthesised_flagged`.

Rule: who chooses the target decides the
finding, not whether the value was spelled
inside parentheses before it was read.

## 2026-12-14 — Multi-name declaration audited clean

A multi-name declaration — `a, p := 1, &cc`,
the `var` spelling, a paired nested literal
or receive — seeded nothing, so the received
nested collection reached a request-named
target clean, while the single declaration
flagged; the pairing was never read name by
name.

- Rejected: `a, p := 1, &cc` with
  `mid := (*p)[0][0]` and ranging the
  received nested collection reported
  nothing; the reversed, blank, triple,
  unnamed-pointer and package-level
  spellings seeded nothing the same way.
- Corrected: each name holds its paired
  value either way, so each spelling flags
  while a send-only element channel, another
  package's value, an unknown name, a paired
  call result, a fixed target, a shadow and
  a clean reassignment stay clean. Pinned by
  `test_source_go_multi_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether the declaration was
spelled with a paired name beside it.

## 2026-12-14 — Range nested literal audited clean

Ranging a nested or channelled literal — a
triple collection, a channel collection, a
named nested type — seeded nothing, so the
body reached a request-named target clean,
while ranging the same collection held in a
variable and the double literal flagged; the
literal operand was never read for its
element type.

- Rejected: `for _, g := range
  [][][]*http.Client{{{cl}}}` ranging `g`
  then its row and `cl.Get(v)` after a
  request read reported nothing; the
  `[]chan [][]*http.Client{ch}`,
  `[][]chan [][]*http.Client{{ch}}`, named,
  array and map spellings seeded nothing the
  same way.
- Corrected: the range variable holds the
  literal's element type either way, so each
  spelling flags while a send-only element
  channel, another package's value, an
  unknown type, a fixed target, a shadow and
  clean reassignments stay clean. Pinned by
  `test_source_go_range_nested_literal_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
was spelled as a literal before it was
ranged.

## 2026-12-14 — Pointer to named nested audited clean

A pointer to a named nested collection,
held at package level or locally and
received from in a body, seeded nothing, so
ranging the received nested collection
reached a request-named target clean, while
the unpointed named collection, the unnamed
pointer spelling and a local `p := &cc`
flagged; the typed pointer declaration was
never read through to its target.

- Rejected: `type CC [][]chan
  [][]*http.Client` with `var p *CC = &cc`
  and `var mid = (*p)[0][0]` and ranging
  the received nested collection reported
  nothing; the local declaration, double
  pointer, named pointer type, grouped and
  block spellings seeded nothing the same
  way.
- Corrected: the pointer holds the nested
  collection it points at either way, so
  each spelling flags while a send-only
  element channel, another package's value,
  an unknown target, a fixed target and a
  clean reassignment stay clean. Pinned by
  `test_source_go_pointer_named_nested_flagged`.

Rule: who chooses the target decides the
finding, not whether the named nested
collection was reached through a typed
pointer before its element channel was
held.

## 2026-12-14 — Helper parameter taint audited clean

Request data handed to a helper as an
argument seeded nothing in the helper, so
the sink inside it reached a
request-named target clean, while the
same sink in the caller and a helper
reading the request itself flagged; the
parameter was never tainted by its call
site.

- Rejected: `use(mid, v)` with `v` read
  from the request and `grid := <-mid`
  ranged inside `use` reported nothing;
  `use(cl, v)`, `use(v)`, `s.use(mid, v)`
  and a closure called the same way
  seeded nothing the same way.
- Corrected: a string-shaped parameter a
  call site fills with request data holds
  that data for the whole body, direct,
  concatenated, chained, generic,
  variadic, grouped, go and defer
  spellings included, so each spelling
  flags while a fixed or cleaned
  argument, a shadow, a reassigned
  parameter, a fixed target, another
  package's call, an unknown helper and
  another package's client stay clean.
  Pinned by
  `test_source_go_helper_param_taint_flagged`.

Rule: who chooses the target decides the
finding, not whether the request data
crossed a helper boundary before it
reached the sink.

## 2026-12-14 — Struct literal field audited clean

A field read straight off a struct
literal, held locally or received from
directly, seeded nothing, so ranging the
received nested collection reached a
request-named target clean, while
holding the literal in a variable, a
helper result, an asserted spelling and
the package-level literal element
flagged; the literal operand was never
read through to the value it sets.

- Rejected: `mid := S{CC: cc}.CC[0][0]`
  and ranging the received nested
  collection reported nothing; the
  pointer literal, direct receive,
  positional, anonymous and nested
  literal spellings seeded nothing the
  same way.
- Corrected: the field read is the value
  the literal sets either way, so each
  spelling flags while an unknown or
  unset field value, a send-only element
  channel, another package's element or
  literal, a fixed target, a shadow and
  clean reassignments stay clean, and
  assigning to the literal's field clears
  nothing the value itself holds. Pinned
  by
  `test_source_go_struct_literal_field_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was
read off a struct literal before its
element channel was held.

## 2026-12-14 — Package make element audited clean

A channel taken as an element of a made
channel collection, then held in a
package-level var and received from in a
body, seeded nothing, so ranging the
received nested collection reached a
request-named target clean, while the same
element held locally, a package var holding
the made collection itself and the literal
element spelling flagged; the element
reading took make for a helper call and
looked its name up among the helpers.

- Rejected: `var mid = make([]chan
  [][]*http.Client, 1)[0]` and ranging the
  received nested collection reported
  nothing; the map, named, appended, sliced
  and received spellings seeded nothing the
  same way.
- Corrected: a made collection hands over
  the elements its type spells, exactly as
  the same collection literal does, so each
  spelling flags while a send-only element
  channel, another package's or an unknown
  element, a fixed target, a shadow and a
  clean reassignment stay clean. Pinned by
  `test_source_go_package_make_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was
made before its element channel was held
in a package-level var.

## 2026-12-14 — Spaced and split cookie and wildcard audited clean

Whitespace around a selector dot and a
declaration or sink call split across
lines seeded and sank nothing in the
cookie and wildcard passes, while the
tight one-line spellings flagged and the
taint pass already normalised both
spellings, so the passes disagreed on what
a spaced or split spelling is.

- Rejected: `http . SetCookie` with
  `&http . Cookie`, `http . Server` with a
  wildcard Addr, `srv . Addr`, an address
  split after its `=` and a Listen call
  split inside its parentheses reported
  nothing; a selector split after its dot
  seeded and sank nothing the same way.
- Corrected: the cookie and wildcard
  passes and the call-site patterns read
  the same normalised text, split calls
  joined, so each spelling flags while a
  cookie carrying both flags, another
  package's cookie, a loopback or hostname
  address, a clean split reassignment, a
  unix-socket listen and a cookie or
  address written inside a comment stay
  clean, and a dot inside a string stays
  literal. Pinned by
  `test_source_go_spaced_split_cookie_wildcard_flagged`.

Rule: who chooses the target decides the
finding, not whether whitespace rides
around the selector dot or the declaration
is split across lines.

## 2026-12-14 — Spaced selector audited clean

Whitespace riding around a selector dot
seeded and sank nothing, so receiving from
a held element reached a request-named
target clean, while the tight spelling
flagged; every selector pattern spelled
the dot tight.

- Rejected: `cl . Get(v)` after a request
  read reported nothing; a tab before the
  dot, `cl. Get(v)`, `r . FormValue`, the
  chained `r . URL . Query() . Get`, the
  type `*http . Client` and the field
  `s . CC` seeded and sank nothing the
  same way.
- Corrected: whitespace around a selector
  dot is tightened outside literals, so
  each spelling flags while a send-only
  element channel, another package's
  spaced type, a fixed target, a shadow
  and an unknown receiver stay clean, and
  a dot inside a string stays literal.
  Pinned by
  `test_source_go_spaced_selector_flagged`.

Rule: who chooses the target decides the
finding, not whether whitespace rides
around the selector dot.

## 2026-12-14 — Split package declaration audited clean

A package declaration split across lines
seeded nothing, so ranging the received
nested collection reached a request-named
target clean, while the same declaration
on one line and the split local assignment
flagged; the package seeding read one line
at a time while the body walk joined its
continuations, so the two halves of the
audit disagreed on what a split
declaration is.

- Rejected: `var coll []chan
  [][]*http.Client` with `var mid =` and
  `coll[0]` on the next line, and ranging
  the received nested collection, reported
  nothing; a grouped entry split the same
  way, a type split after `chan`, `[]` or
  `map[string]`, an index, append or
  helper call split inside its brackets
  and a literal split inside its braces
  seeded nothing the same way.
- Corrected: a split declaration is joined
  before seeding, line count kept, so each
  spelling flags while a send-only element
  channel, another package's element, a
  fixed target, a shadow, a clean
  reassignment and an unknown operand stay
  clean. Pinned by
  `test_source_go_split_package_declaration_flagged`.

Rule: who chooses the target decides the
finding, not whether the declaration that
holds the element channel is split across
lines.

## 2026-12-13 — Nested collection element audited clean

A channel taken as an element of a nested
channel collection seeded nothing, even
though each collection layer hands over
exactly the next inner collection, so
receiving from the held element reached a
request-named target clean; only the plain
collection element seeded.

- Rejected: `var cc [][]chan [][]*http.Client`
  with `var mid = cc[0][0]` and ranging the
  received nested collection reported
  nothing; the map, literal, local,
  parameter, field, helper, asserted, make,
  named, array, map-of-map, triple, sliced,
  appended, copied and ranged spellings
  seeded nothing the same way.
- Corrected: one collection layer collapses
  in the type and one element read with it,
  so each spelling flags while a send-only
  element channel, another package's or a
  defined element, an unknown operand, a
  fixed target, a shadow, clean
  reassignments and the inner collection
  itself stay clean. Pinned by
  `test_source_go_nested_collection_element_flagged`.

Rule: who chooses the target decides the
finding, not how many collection layers
the channel was nested under.

## 2026-12-13 — Local pointer element audited clean

A channel taken as an element of a
dereferenced local pointer to a channel
collection, or of a map value pointer,
seeded nothing, even though dereferencing
hands over exactly the same elements, so
receiving from the held element reached a
request-named target clean; only the
package pointer element seeded.

- Rejected: `pcoll := &coll` with
  `mid := (*pcoll)[0]`, and
  `var mid = (*m["k"])[0]` from a map of
  pointers, reported nothing; the double
  pointer, field and array address, slice
  element pointer, named, parameter, make,
  ranged and dereferenced-copy spellings
  seeded nothing the same way.
- Corrected: the local address taken and
  the pointer layer collapse with the
  dereference, so each spelling flags
  while an unknown pointer, a send-only
  element channel, another package's
  element, a fixed target, a shadow and
  clean reassignments stay clean. Pinned
  by
  `test_source_go_local_pointer_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was
reached through a pointer first.

## 2026-12-10 — Named client-collection range audited clean

A defined collection type of a client, dialer
or resolver mapped in no position, even though
its element type is exact, so ranging its
literal reached a request-named target clean;
only the alias spelling of the collection
seeded.

- Rejected: `type Clients []*http.Client` with
  `for _, cl := range Clients{{}}` and `cl.Get(v)`
  after a request read reported nothing; the
  map, array, dialer, resolver, variable, make,
  conversion, sliced, indexed, grouped, chained,
  alias-element, field, helper and parameter
  spellings seeded nothing the same way.
- Corrected: a named collection holds exactly
  its elements under either spelling, so each
  flags while a defined scalar type, another
  package's or a defined element, a conflicting
  name, a pointer to the collection, the index
  name, a fixed target, a wrong-family method
  and a use after the loop stay clean, and a
  shadowed outer name comes back. Pinned by
  `test_source_go_named_collection_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection type was
declared with an alias `=` first.

## 2026-12-10 — Brace/case same-line range audited clean

A range header riding after a block brace or a
case colon on the same line kept every anchored
range pattern from matching, so its element
seeded nothing and reached a request-named
target clean while the same header on its own
line flagged.

- Rejected: `{ for _, cl := range cls {` and
  `case 1: for _, cl := range cls {` with
  `cl.Get(v)` after a request read reported
  nothing; the literal, switch-opener, select
  case, if/else brace, closure brace, labelled,
  one-line body, channel-collection,
  method-value and named-literal spellings
  seeded nothing the same way.
- Corrected: the header walks as its own
  statement after its prefix, so each spelling
  flags while a fixed target and a use after
  the loop, block or switch stay clean, a
  shadowed outer name comes back in the next
  clause, and request data ranged the same way
  taints inside only. Pinned by
  `test_source_go_brace_case_range_flagged`.

Rule: a brace or case colon before a header
opens its scope — it is no part of the binding
the range declares.

## 2026-12-10 — Triple-channel chain receive audited clean

A channel of a channel of a channel seeded
nothing on receive, even though each receive
hands back exactly the next inner channel, so
receiving three times reached a request-named
target clean; only two channel levels seeded.

- Rejected: `var outer chan chan chan
  func(string) (*http.Response, error)` with
  `mid := <-outer`, `inner := <-mid` and
  `get := <-inner` audited clean; the client,
  interface, make, grouped, package,
  parameter, closure, field, helper, alias,
  asserted, collection, range, select,
  if-init and direct nested spellings seeded
  nothing the same way.
- Corrected: the outer name carries the pair
  its inner channel-of-channel receives, so
  each spelling flags while a send-only
  channel at any level, an inexact inner
  signature, a fixed target, a conflicting
  type name and a clean reassignment stay
  clean. Pinned by
  `test_source_go_triple_channel_receive_flagged`.

Rule: a channel hands back exactly its
element type — when that element is a channel
of a channel, the received name is that
channel of a channel.

## 2026-12-10 — Channel-of-collection element receive audited clean

A channel of a collection of channels seeded
nothing on receive, even though the received
value is exactly that collection, so receiving
from an element reached a request-named
target clean; only a declared collection
seeded its element channels.

- Rejected: `var outer chan []chan
  func(string) (*http.Response, error)` with
  `chs := <-outer` and `get := <-chs[0]`
  audited clean; the map, range, client,
  interface, make, package, parameter, field,
  helper, alias, asserted, collection,
  select, if-init, range-over-channel and
  direct spellings seeded nothing the same
  way.
- Corrected: the outer name carries the pair
  its received collection's element channels
  receive, so each spelling flags while a
  send-only outer or element channel, an
  inexact element signature, a fixed target,
  a conflicting type name and a clean
  reassignment stay clean. Pinned by
  `test_source_go_chan_collection_element_receive_flagged`.

Rule: a channel hands back exactly its
element type — when that element is a
collection of channels, the received name
holds those channels by element.

## 2026-12-10 — Labelled range seeded nothing

A label before a range statement kept every
anchored range pattern from matching, so the
range element seeded no memory and reached a
request-named target clean while the same
unlabelled range flagged.

- Rejected: `outer: for _, cl := range cls`
  with `cl.Get(v)` after a request read
  reported nothing; the literal, channel
  collection, method-value, interface,
  single channel and one-line body spellings
  seeded nothing the same way.
- Corrected: each range pattern takes an
  optional label prefix, so each spelling
  flags its SSRF title. Another package's
  element, the index name, a fixed target
  and a use after the loop stay clean, and
  a shadowed outer name comes back. Pinned
  by `test_source_go_labelled_range_flagged`.

Rule: a label names the loop for break and
continue — it is no part of the binding the
range declares.

## 2026-12-10 — Literal method-value collection range audited clean

A literal collection of method values
classified only by its entries, so an empty
or nil-filled literal of the exact signature
seeded no element memory and ranging it
reached a request-named target clean.

- Rejected: `for _, get := range
  []func(string) (*http.Response, error){}`
  with `get(v)` after a request read
  reported nothing; the nil entry, map,
  array, alias element, named collection,
  make and assigned literal spellings
  audited clean the same way.
- Corrected: the declared element type is
  the sink by itself, so each spelling
  flags its SSRF title. An inexact or
  conflicting element type, a fixed target
  and the index name stay clean. Pinned by
  `test_source_go_literal_method_value_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the literal happened
to spell an entry.

## 2026-12-10 — One-line range-over-channels body audited clean

Ranging a collection of channels seeded the
range channel, but a body riding on the range
line never walked its first declaration, so
receiving from the range channel inside a
one-line body reached a request-named target
clean while the same body on the next line
flagged.

- Rejected: `for _, ch := range chs {
  get := <-ch; get(v) }` audited clean; the
  literal, map, client, interface, helper,
  make, asserted, field, pair, nested-range,
  select and if-init spellings seeded nothing
  the same way.
- Corrected: the range statement splits at
  its body brace, so the body walks as its
  own statement after the range seeding and
  each spelling flags while a send-only
  element channel, a clean shadowing
  declaration, a fixed target, the index
  name and a use after the loop stay clean,
  and a shadowed outer name comes back.
  Pinned by
  `test_source_go_one_line_range_channel_body_flagged`.

Rule: a body on the header line is still a
body — the header seeding must be read by
the statements after its brace.

## 2026-12-10 — Channel-of-channel receive audited clean

A channel of a channel seeded nothing on
receive, even though the received value is
exactly the inner channel, so receiving
again reached a request-named target clean;
only a channel of the value itself seeded.

- Rejected: `var outer chan chan
  func(string) (*http.Response, error)` with
  `inner := <-outer` and `get := <-inner`
  audited clean; the client, interface,
  make, grouped, package, parameter, closure,
  field, helper, collection, alias, asserted,
  range, select, if-init and direct nested
  spellings seeded nothing the same way.
- Corrected: the outer name carries the pair
  its inner channel receives, so each
  spelling flags while a send-only outer or
  inner channel, an inexact inner signature,
  a fixed target, a conflicting type name
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_channel_of_channel_receive_flagged`.

Rule: a channel hands back exactly its
element type — when that element is a
channel, the received name is that channel.

## 2026-12-10 — Package-level method-value var seeded nothing

A package-level var typed as the exact
signature of a client, dialer or resolver
method holds that fetch or dial in every
body, but the func reset cleared it before
any body read it, so calling it reached a
request-named target clean.

- Rejected: `var get func(string)
  (*http.Response, error)` at package level
  followed by `get(v)` in a handler audited
  clean; the grouped, multi-name, collection,
  alias-typed, dial, second-func and
  declared-after-the-func spellings seeded
  nothing the same way.
- Corrected: package-level typed vars reseed
  after the func reset, so each spelling
  flags while an inexact or conflicting
  declaration, a fixed target, a shadowing
  parameter or local name, a clean
  reassignment and a commented or
  struct-field spelling stay clean, and a
  block shadow gives the package name back
  after the block. Pinned by
  `test_source_go_package_method_value_flagged`.

Rule: a package-level name is bound in every
body — the func reset clears locals, not it.

## 2026-12-10 — Method-value type alias seeded nothing

An alias or defined type of the exact
signature of a client, dialer or resolver
method names that fetch or dial, but only
the spelled-out func type seeded, so a var
or parameter of the named type reached a
request-named target clean.

- Rejected: `type Getter = func(string)
  (*http.Response, error)` with `var get
  Getter` and `get(v)` audited clean; the
  defined-type, alias-of-alias, grouped,
  collection, map, collection-type, brace,
  dial, helper-parameter, named-result,
  variadic and closure spellings seeded
  nothing the same way.
- Corrected: the named type resolves to the
  same entry as its underlying signature, so
  each spelling flags while an inexact alias,
  another package's type, a pointer or
  collection of a collection, a fixed
  target, a request value as the network
  name, a conflicting shadow declaration
  and a use after the block stay clean.
  Pinned by
  `test_source_go_alias_method_value_flagged`.

Rule: a name typed as the sink's own
signature is the sink, however the type was
named.

## 2026-12-10 — Nested switch clause declarations leaked

A nested switch or select opened on the outer
case line rode the same statement, but only one
switch entry was pushed, at the outer depth, so
a declaration in the nested clause registered
there and leaked into the nested switch's next
clause; a shadowed outer name never came back.

- Rejected: `switch 1 { case 1: switch 2 {
  case 1: cl := &http.Client{}; _ = cl;
  case 2: cl.Get(v) } }` flagged, and the var,
  select, default, triple-nested and
  request-data spellings leaked the same way,
  while an outer client shadowed in the nested
  clause stayed clean in its next clause.
- Corrected: each switch or select in the
  statement pushes its own entry at its own
  depth and the clause snapshots register with
  the entry at the declaration's depth, so each
  leaked spelling stays clean while the inside
  use, an assignment to an outer name, the
  restored outer name and a type-switch bound
  name at either depth still flag. Pinned by
  `test_source_go_nested_switch_clause_scope_clean`.

Rule: every switch in the statement is a scope
of its own — nesting on one line does not merge
two clauses into one.

## 2026-12-10 — Method-value var and helper parameter seeded nothing

A var or helper parameter typed as the exact
signature of a client, dialer or resolver
method holds that fetch or dial, but only the
closure parameter spelling seeded, so calling
the var or parameter reached a request-named
target clean.

- Rejected: `var get func(string)
  (*http.Response, error)` followed by `get(v)`
  and the helper-parameter spelling audited
  clean; the grouped, dial, lookup, collection,
  brace, named-result and receiver spellings
  seeded nothing the same way.
- Corrected: the exact-signature func type
  seeds as a method value from the var type
  and from the helper signature, so each
  spelling flags while a signature that does
  not match exactly, a fixed target, a request
  value as the network name and a use after
  the block or clause stay clean. Pinned by
  `test_source_go_var_helper_method_value_flagged`.

Rule: a name typed as the sink's own signature
is the sink, however it was bound.

## 2026-12-10 — Grouped var first entry seeded nothing

An untyped initializer as the first grouped var
entry joins the `var (` opener and reached the
typed-declaration branch with no type to seed
from, so it seeded nothing while a later entry
seeded as a plain assignment; a shadowed outer
name also kept its value.

- Rejected: `var ( cl = &http.Client{} )` and the
  multi-line first-entry spelling followed by
  `cl.Get(v)` audited clean; the dialer, resolver,
  request-data, pair, collection, channel and
  alias spellings seeded nothing the same way.
- Corrected: the right-hand side seeds exactly as
  the plain assignment does, clearing a shadowed
  outer name, so each spelling flags while
  another package's value, a fixed target and
  block and clause scope stay clean. Pinned by
  `test_source_go_grouped_var_first_entry_flagged`.

Rule: the first grouped entry chooses the target
exactly as a later entry does — position in the
group is not part of who chooses it.

## 2026-12-10 — Method-value closure parameter seeded nothing

A closure parameter typed as the exact signature
of a client, dialer or resolver method holds
that fetch or dial in its body, but only the
network, channel and interface parameter
spellings seeded, so calling it reached a
request-named target clean.

- Rejected: `func(get func(string)
  (*http.Response, error)) { get(v) }` audited
  clean; the dial, lookup, post, grouped,
  named-result, collection, immediate and defer
  spellings seeded nothing the same way.
- Corrected: an exact-signature func type seeds
  as a method value for the body only, so each
  spelling flags while a signature that does not
  match exactly, a fixed target, a request value
  as the network name and a use after the body
  stay clean. Pinned by
  `test_source_go_closure_method_value_param_flagged`.

Rule: a parameter typed as the sink's own
signature is the sink inside the body that
bound it.

## 2026-12-10 — Case clause declarations leaked into the next clause

A name declared in one switch or select clause binds for
that clause only, but its snapshot rode the whole-switch
scope, so it kept the clause's value in every later clause
and a shadowed outer name never came back there; a
declaration riding the case colon seeded inside and was
then restored away in the same statement.

- Rejected: `case 1: cl := &http.Client{}` followed by
  `case 2: cl.Get(v)` flagged, the var, typed-var, dialer,
  select, default and request-data spellings leaked the
  same way, an outer client shadowed in one clause stayed
  clean in the next, and the case-riding declaration
  audited clean inside its own clause.
- Corrected: the clause snapshots its own declarations
  and restores them at the next clause and at the close,
  so each leaked spelling stays clean while the inside
  use, an assignment to an outer name, a value handed out
  and the restored outer name still flag. Pinned by
  `test_source_go_case_clause_scope_clean`.

Rule: a clause is a scope of its own — the next clause
reads the outer name, not the previous clause's value.

## 2026-12-10 — Closure parameters leaked past the body

A closure parameter or named result binds for the body
only, but its seeded memory was never restored, so the
name kept the parameter's value after the closure; a
parameter of another package's type or a plain string
never shadowed the outer name inside either, and a
parameter beside a single unnamed result type seeded
nothing at all.

- Rejected: `f := func(cl *http.Client) { ... }` followed
  by `cl.Get(v)` flagged; the dialer, interface,
  collection, channel, grouped, immediate, defer and
  named-result spellings leaked the same way, an outer
  client shadowed by another package's parameter flagged
  inside, and request data shadowed by a string
  parameter flagged inside.
- Corrected: the bound names snapshot and clear whatever
  the outer names held and restore it when the body
  closes, so each leaked spelling stays clean while the
  inside use, an assignment to an outer name, a value
  handed out and the restored outer name still flag.
  Pinned by `test_source_go_closure_param_scope_clean`.

Rule: a parameter is the sink only inside the body that
bound it — the closure boundary is part of who chooses
the target.

## 2026-12-09 — Block and range scope leaked past the block

A name declared inside a plain block (or an if, for or else
body, a case clause or a closure body), and a range
variable, bind for that block or loop only, but the seeded
memory was never restored, so the name kept the block's
value after it and a shadowed outer name never came back;
a declaration riding after the block's brace seeded
nothing at all.

- Rejected: `{ cl := &http.Client{}; ... }` and
  `for _, cl := range cls { ... }` followed by `cl.Get(v)`
  flagged; the channel, map, dialer, interface, typed-var,
  var-block and method-value spellings leaked the same way,
  an outer client shadowed inside stayed clean after, and
  the one-line block, case and closure spellings seeded
  nothing inside.
- Corrected: the shadowed memory is snapshotted at the
  declaration and restored when the block or loop closes,
  and a brace- or case-riding declaration seeds as its
  own-line spelling does, so each leaked spelling stays
  clean while the inside use, an `=` assignment to an
  outer name, a value handed out and the restored outer
  name still flag. Pinned by
  `test_source_go_block_range_scope_clean`.

Rule: a name is the sink only inside the scope that bound
it — the block boundary is part of who chooses the target.

## 2026-12-09 — Init bindings seeded nothing inside the statement

An if/for/switch init receive seeded its name, but a
non-receive init binding — a literal, a helper result and
their twins — seeded nothing, so the body reached a
request-named target clean even though the same plain
assignment flags.

- Rejected: `if cl := &http.Client{}; cl != nil { cl.Get(v) }`
  and `if cl := mk(); ...` audited clean; the pair,
  element, alias, asserted, comma-ok, embedded, channel,
  collection, interface, method-value, dialer, resolver,
  for, switch and else-if spellings seeded nothing the
  same way.
- Corrected: the init binding seeds exactly as the plain
  assignment of its right-hand side does and binds for
  the statement only, so each spelling flags inside while
  another package's value, a defined type, a fixed
  target, a wrong-family method, a network-name argument,
  a clean reassignment and a use after the statement stay
  clean. Pinned by `test_source_go_init_binding_flagged`.

Rule: who chooses the target decides the finding, and an
init binding chooses it exactly as a plain assignment
does.

## 2026-12-09 — Anonymous mixed struct seeded nothing in place

An anonymous struct embedding both a network value and an
interface carrying the same method seeded nothing as a helper
result, a one-line var, a literal assignment or a type-switch
case: statements split at the struct's field semicolon and
helper signatures truncated at its brace, so even the
remaining methods audited clean.

- Rejected: `func mk() struct { *http.Client; Getter }`,
  `var s struct { *http.Client; Getter }`,
  `s := struct { *http.Client; Getter }{}` and the
  type-switch case spelling all left `s.Post(v, ...)` clean;
  the collection, pair, named-result, pointer and dialer
  spellings seeded nothing the same way.
- Corrected: field semicolons inside a struct or interface
  type no longer split the statement, helper signatures skip
  the result type's brace and reconcile against both maps,
  so the remaining methods flag while the ambiguous
  `s.Get(v)` stays clean. Pinned by
  `test_source_go_anonymous_mixed_seeding_flagged`.

Rule: who chooses the target decides the finding, and a type
spelled in place chooses it exactly as a named type does.

## 2026-12-09 — Init-receive scope leaked past the statement

An if/for/switch init statement binds its receive name for
that statement only, but the seeded memory was never
restored, so the name kept the received value after the
statement and a shadowed outer name never came back; an
else-if receive seeded nothing at all.

- Rejected: `if cl := <-ch; cl != nil { ... }` followed by
  `cl.Get(v)` flagged; the for, switch, comma-ok, dialer,
  interface, collection and one-line spellings leaked the
  same way, and an outer client shadowed by another
  package's value stayed clean after the statement.
- Corrected: the shadowed memory is snapshotted at the init
  receive and restored when the statement closes, so each
  leaked spelling stays clean while the body and else uses,
  an `=` assignment to an outer name, a value handed out of
  the statement and the restored outer name still flag.
  Pinned by `test_source_go_init_receive_scope_clean`.

Rule: a name is the sink only inside the scope that bound it —
the statement boundary is part of who chooses the target.

## 2026-12-09 — Anonymous mixed embedding flagged in place

The ambiguous-method reconciliation ran for named structs and
for anonymous literals and assertions, but an anonymous struct
spelled in a parameter, field or channel position seeded both
memories unreconciled, so the ambiguous selector flagged; a
named channel type inverted it, flagging the ambiguous method
while the remaining methods stayed clean.

- Rejected: `s struct { *http.Client; Getter }` as a parameter,
  a struct field of that type, and `chan struct { *http.Client;
  Getter }` receives all flagged `s.Get(v)`; the closure,
  collection, range, select, nested-embedded and dialer
  spellings flagged the same way.
- Corrected: those spellings reconcile against both maps
  exactly as a named struct does, so the ambiguous selector
  stays clean while `s.Post(v, ...)`, the explicit
  `s.Client.Get(v)` / `s.Getter.Get(v)` and a shallower source
  still flag. Pinned by
  `test_source_go_anonymous_mixed_embedding_clean`.

Rule: who chooses the target decides the finding, and an
ambiguous selector chooses nothing wherever its type is spelled.

## 2026-12-09 — Select-case scope leaked past the clause

A select case binds its receive name for that clause only, but
the seeded memory was never restored, so the name kept the
received value in later clauses and after the select; an outer
name shadowed by another package's value also kept its
interface memory inside the clause.

- Rejected: `case cl := <-ch:` followed by `cl.Get(v)` in the
  default clause, a later case, or after the select flagged;
  the one-line, comma-ok and interface spellings leaked the
  same way.
- Corrected: the shadowed memory is snapshotted at the case
  and restored at the next clause and when the select closes,
  and an empty receive clears the interface memory, so each
  leaked spelling stays clean while the case use itself, an
  `=` assignment to an outer name, a value handed out of the
  clause and the restored outer name still flag. Pinned by
  `test_source_go_select_case_scope_clean`.

Rule: a name is the sink only inside the scope that bound it —
the clause boundary is part of who chooses the target.

## 2026-12-09 — Ambiguous embedded method flagged

A struct embedding both a network value and an interface carrying
the same method promotes it from two sources at the same depth, so
the selector is ambiguous and names no sink — but the two memories
were reconciled nowhere, so the call flagged anyway.

- Rejected: `type S struct { *http.Client; Getter }` with
  `s.Get(v)` after a request read flagged; the dialer, resolver,
  both-deeper, alias, defined, outer-struct, helper, channel,
  field, parameter, literal, asserted, collection, method-value
  and anonymous-literal spellings flagged the same way.
- Corrected: an ambiguous method leaves both memories and the
  value's remaining methods are remembered by method, so the
  ambiguous selector stays clean while `s.Post(v)`, the explicit
  `s.Client.Get(v)` / `s.Getter.Get(v)` and a shallower source
  still flag. Pinned by
  `test_source_go_ambiguous_embedded_method_clean`.

Rule: who chooses the target decides the finding, and an ambiguous
selector chooses nothing — it is not a sink at all.

## 2026-12-09 — One-line select receive audited clean

A select opening and receiving on one line seeded nothing: the
case had to start the line, so the received value reached a
request-named target clean.

- Rejected: `select { case cl := <-ch: cl.Get(v); default: }`
  after a request read reported nothing; the interface, comma-ok,
  dialer, resolver, channel-collection, embedded, collection
  element, label, for/if/closure and method-value spellings
  audited clean the same way.
- Corrected: the case may follow the select opener and the
  trailing statement is read after the receive seeds, so each
  spelling flags its SSRF title, with a fixed target, another
  package's value, a send-only channel, the comma-ok variable, a
  network-name argument and a wrong-family method staying clean.
  Pinned by `test_source_go_one_line_select_receive_flagged`.

Rule: who chooses the target decides the finding, not whether the
select and its case share a line.

## 2026-12-09 — Channel-received interface value audited clean

An interface carrying the exact client signature was remembered in
variable, parameter, field, collection and helper positions, but not
when it arrived over a channel: `g := <-ch` where `ch` is a
`chan Getter` handed the fetch to a name no check remembered.

- Rejected: parameter, make, var, direct, range, select, comma-ok,
  anonymous-interface, embedded-struct, collection, field, helper,
  alias, asserted, closure and dialer/resolver spellings of a
  channel-received interface value produced no finding.
- Corrected: a channel hands back exactly its element type, so each
  spelling flags its SSRF title, with another package's interface, a
  mismatched signature, a defined client type, a send-only channel, a
  fixed target, a network-name argument, a wrong-family method, a
  collection received without an element and clean reassignments
  staying clean. Pinned by
  `test_source_go_channel_received_interface_flagged`.

Rule: who chooses the target decides the finding, not whether the
interface value arrived over a channel first.

## 2026-12-09 — Helper-returned method-value collection audited clean

A method value held in a collection was remembered where the
collection was built, but not when a helper built and returned it:
`fns := getFns(cl)` followed by `fns[0](v)` reached a request-named
target clean.

- Rejected: slice, map, local, append, element-assignment, pair,
  named-result, range, named-type, field, interface-parameter,
  embedded-parameter and dialer/resolver spellings of a
  helper-returned method-value collection produced no finding.
- Corrected: the helper's own parameters and locals decide the
  element it returns, so each spelling flags its SSRF title, with
  another package's value, a defined type, a fixed target, a
  network-name argument, a wrong-family method and clean
  reassignments staying clean. Pinned by
  `test_source_go_helper_method_value_collection_flagged`.

Rule: a sink returned by element is still the sink — remembering
only the collection built in place leaves the helper spelling open.

## 2026-12-09 — Embedded interface methods audited clean

The client check knew a struct embedding `*http.Client`, but not an
interface carrying the exact client signature: a `Getter` interface
declaring `Get(string) (*http.Response, error)`, embedded in a struct
or another interface, promoted the same fetch under a name no check
remembered.

- Rejected: `var g Getter; g.Get(v)`, `type S struct { Getter }` with
  `s.Get(v)`, and the dialer and resolver twins produced no finding.
- Corrected: an interface whose method set carries the exact sink
  signature now flags in variable, parameter, field, collection,
  helper, asserted, literal and embedded spellings, with another
  package's embedded interface, a mismatched signature, a fixed
  target, a network-name argument, a wrong-family method, a
  shadowing own method, an ambiguous double embedding and a clean
  reassignment staying clean. Pinned by
  `test_source_go_embedded_interface_method_flagged`.

Rule: when a type promotes a sink method, the promoted selector is
the sink — an interface with the exact signature promotes it exactly
as an embedded value does.

## 2026-12-09 — Method values in collections audited clean

A method value taken from a client was remembered under a plain name
or a field path, but not held in a collection or in a returned
literal's field: `fns := []func(string) (*http.Response, error){cl.Get}`
followed by `fns[0](v)`, and `return &T{fetchFn: cl.Get}` followed by
`x.fetchFn(v)`, reached a request-named target clean.

- Rejected: slice, map, append, element-assignment and range
  spellings of a held method value, and the returned-literal field
  by name, produced no finding.
- Corrected: those spellings now flag for clients, dialers and
  resolvers, with another package's value, a defined type, a fixed
  target, a network-name argument, a wrong-family method and a
  clean reassignment staying clean. Pinned by
  `test_source_go_method_value_collection_flagged`.

Rule: a sink held by element or by field name is still the sink —
remembering only the plain name leaves the collection spelling open.

## 2026-12-08 — Process-launch sinks beyond exec.Command audited clean

The command check knew `exec.Command`, but not the other process
launches: `syscall.Exec` / `syscall.ForkExec` and `os.StartProcess`
run whatever program they are handed.

- Rejected: `v := c.Query("cmd"); syscall.Exec(v, []string{v}, nil)`,
  `syscall.Exec(r.FormValue("cmd"), nil, nil)`,
  `syscall.ForkExec(c.Query("cmd"), nil, nil)` and
  `os.StartProcess(v, []string{v}, nil)` produced no finding.
- Corrected: those spellings now flag a request-named program inline
  or via a variable, with a fixed program and a clean reassignment
  staying clean. Pinned by
  `test_source_go_process_launch_sinks_flagged`.

Rule: when a sink check covers one launch spelling, cover the other
spellings of the same operation too — replacing the process image is
still running the caller's command.

## 2026-12-08 — SQL wrapper query spellings audited clean

The SQL check knew `Query` / `Exec` and their Context twins, but not
the wrapper spellings: the sqlx family (`Queryx`, `MustExec`,
`NamedExec`, and `Get` / `Select` whose query rides second, after the
destination) and `db.Raw(q)` ran a request-named query clean.

- Rejected: `q := c.Query("q"); db.Raw(q)`, `db.Queryx(q)`,
  `db.MustExec(q)`, `db.Get(&x, q)` and
  `db.GetContext(ctx, &x, q)` produced no finding.
- Corrected: those spellings now flag a request-named query argument,
  with a fixed parameterized query with the value bound after it and
  the same method on a non-database receiver staying clean. Pinned by
  `test_source_go_sql_wrapper_sinks_flagged`.

Rule: when a sink executes a string, every wrapper spelling that
hands it the string is the same sink — only the query argument's
position changes.

## 2026-12-08 — Collection accessor reads audited clean

The request-read list knew the getters (`r.FormValue`,
`r.Header.Get`, `r.URL.Query().Get`), but not the accessors on the
collections behind them: `r.Header.Values`, `r.Form.Get` /
`r.Form.Values`, `r.PostForm.Get` / `r.PostForm.Values` and
`r.URL.Query().Values` hand back the same caller-chosen values.

- Rejected: `v := r.Header.Values("X-Cmd"); exec.Command(v[0])`,
  `v := r.Form.Get("cmd"); exec.Command(v)`,
  `os.Open(r.PostForm.Get("f"))` and
  `v := r.URL.Query().Values("cmd"); exec.Command(v[0])` produced
  no finding.
- Corrected: those spellings now taint exactly like the getters
  they twin, inline or via a variable, including through
  `c.Request` / `c.Request()`, with the same names on another
  receiver and a clean reassignment staying clean. Pinned by
  `test_source_go_values_accessor_reads_taint`.

Rule: when a getter is a source, the collection behind it is too —
the same request data under a `Get`/`Values` accessor is still the
same source.

## 2026-12-08 — Request-named SQL query audited clean

The SQL check knew string-built queries, but not a request-derived
string handed to a database handle as the query itself:
`db.Query(q)` with `q` read from the request ran whatever query
text the caller sent and audited clean.

- Rejected: `q := c.Query("q"); db.Query(q)`,
  `db.Exec(c.Query("q"))`, `tx.QueryRow(r.FormValue("q"))` and
  `db.QueryRowContext(ctx, q)` produced no finding.
- Corrected: `Query` / `QueryRow` / `Exec` / `Prepare` and their
  Context twins on a database-handle receiver now flag a
  request-named query argument inline or via a variable. Only the
  query argument is inspected, so a fixed parameterized query with
  the value bound after it, a prepared statement's `Exec`, the same
  method on another receiver and a clean reassignment stay clean.
  Pinned by `test_source_go_sql_sink_request_query_flagged`.

Rule: when a sink executes a string, a request-named string is the
injection — bound values after a fixed query are data, the query
text itself is code.

## 2026-12-08 — Go path-parameter collection getters audited clean

The source list knew the single-value path getters (`c.Param`,
`c.Params`), but not their collection twins: `c.ParamValues()` hands
back every path value as a slice and `c.AllParams()` as a map, the
same caller-chosen data one call at a time.

- Rejected: `vals := c.ParamValues(); exec.Command(vals[0])`,
  `exec.Command(c.ParamValues()[0])`, `p := c.AllParams();
  exec.Command(p["id"])` and `os.Open(c.AllParams()["f"])` produced
  no finding.
- Corrected: both spellings now taint exactly like the single-value
  getters they twin, inline or via a variable. The route parameter
  names (`c.ParamNames`, fixed by the route table), the same method
  name on a non-context receiver and a clean reassignment stay clean.
  Pinned by `test_source_go_param_collection_getters_taint`.

Rule: a collection getter is the same source as its single-value
twin — the same request data in a slice or map is still the same
source, while names fixed by the route table are not request data.

## 2026-12-08 — Go header c.Get audited clean, store c.Get must not flag

One context getter is ambiguous by name alone: `c.Get` reads a
request header in one handler style but the handler's own context
store in others, where the program put the value there itself. The
header spelling audited clean; flagging every `c.Get` would have
flagged store reads instead.

- Rejected: with the header-style import present,
  `v := c.Get("X-Cmd"); exec.Command(v)`, the inline spelling and
  `w.Write([]byte(c.Get("X-Name")))` produced no finding.
- Corrected: the import block is the only safe tell, so `c.Get`
  taints — inline, via a variable and at output sinks — only when
  the file imports the header style and neither store style. A store
  read under either store import, a file carrying both imports, a
  file with no import to read and a clean reassignment all stay
  clean. Pinned by `test_source_go_fiber_header_get_import_gated`.

Rule: when one spelling is a source in one framework and program
data in another, gate on the import that tells them apart — never
guess from the method name alone.

## 2026-12-08 — Buffered reader over the Go request body audited clean

The body-read check knew the whole-body spelling
(`io.ReadAll(r.Body)`) and the streaming fills (`io.Copy(&buf, r.Body)`,
`buf.ReadFrom(r.Body)`), but not the buffered reader that hands the
same bytes back a piece at a time: `bufio.NewScanner(r.Body)` with
`sc.Text()`, or `bufio.NewReader(r.Body)` with `br.ReadString(...)`.

- Rejected: `sc := bufio.NewScanner(r.Body); sc.Scan();
  exec.Command("sh", "-c", sc.Text())` and
  `br := bufio.NewReader(r.Body); line, _ := br.ReadString('\n');
  exec.Command("sh", "-c", line)` produced no finding.
- Corrected: a reader built over the body or tainted bytes is
  remembered like a decoder variable, and what its
  Text/Bytes/ReadString/ReadBytes/ReadLine calls return — or a copy
  drained from it — taints exactly like a ReadAll target. A reader
  over a fixed file or string, a clean reassignment and the scanner
  error stay clean. Pinned by
  `test_source_go_bufio_reader_over_body_taints`.

Rule: request bytes stay request bytes however they are portioned —
whole, streamed, or handed back a line at a time.

## 2026-12-08 — Go multipart upload filename and form values audited clean

The request-read list knew the form getters, but not the upload
spellings: the header `FormFile` returns carries a caller-chosen
`Filename`, and the parsed multipart form hands its values back by
index (`r.MultipartForm.Value["cmd"]`).

- Rejected: `_, hdr, _ := r.FormFile("f"); os.Open(hdr.Filename)`,
  `fh, _ := c.FormFile("f"); os.Open(fh.Filename)` and
  `vals := r.MultipartForm.Value["cmd"]; exec.Command(vals[0])`
  produced no finding.
- Corrected: the file and header names FormFile returns taint like a
  query read (the trailing error stays clean), and the multipart
  Value/File reads taint inline and via a variable, as does the form
  the context MultipartForm call returns. A fixed header stays clean.
  Pinned by `test_source_go_multipart_upload_taints`.

Rule: an uploaded filename is caller-chosen data exactly like a query
value — every return value that carries it is a source, the error
beside it is not.

## 2026-12-08 — Router and wider context getters audited clean

The source list knew the net/http reads and the gin getters, but not
their twins in the other handler styles: `chi.URLParam(r, "id")` and
`mux.Vars(r)` hand the path value back from the router package,
`r.PathValue("id")` from the request itself, and the echo/fiber
context getters (`c.QueryParam`, `c.Params`, `c.Body`) and parser
fills (`c.BodyParser(&req)`) twin the gin getters and bind family.

- Rejected: `id := chi.URLParam(r, "id"); os.Open(id)`,
  `vars := mux.Vars(r); os.Open(vars["id"])`,
  `q := c.QueryParam("f"); os.Open(q)` and
  `c.BodyParser(&req); exec.Command(req.Cmd)` produced no finding.
- Corrected: those spellings now taint exactly like the gin getters
  and bind calls they twin, inline or via a variable, with the same
  method name on a non-context receiver and a fixed value staying
  clean. Pinned by `test_source_go_router_and_context_getters_taint`.

Rule: when a framework getter or bind form is a source, its twins in
the other handler styles are too — the same request data under another
framework's spelling is still the same source.

## 2026-12-08 — Go request field and header-method reads audited clean

The source list knew the FormValue-style calls and the gin getters, but
not the plain fields and header-backed methods the request also hands
over: `r.URL.Path`, `r.URL.RawQuery`, `r.RequestURI` and `r.Host` are
caller-chosen strings, and `r.UserAgent()`, `r.Referer()` and
`r.Cookie(name)` read header values the caller sent.

- Rejected: `p := r.URL.Path; exec.Command(p)`,
  `ua := r.UserAgent(); w.Write([]byte(ua))`,
  `http.Redirect(w, r, r.Referer(), 302)` and
  `ck, _ := r.Cookie("cmd"); exec.Command(ck.Value)` produced no
  finding.
- Corrected: those spellings now taint exactly like a query read,
  inline or via a variable, on `r` and on `c.Request` alike, with a
  reassigned value, the cookie error and the same field on a
  non-request receiver staying clean. Pinned by
  `test_source_go_request_field_reads_taint`.

Rule: request data arrives as fields and header methods as well as
getter calls — every spelling that hands caller-chosen data to the
handler is a source.

## 2026-12-08 — Go Unmarshal and decoder-variable struct fills audited clean

The struct-fill check knew the gin Bind family and the chained
`json.NewDecoder(r.Body).Decode(&req)` spelling, but not its twins:
`json.Unmarshal(body, &req)` (and the xml/yaml/toml forms) takes the
bytes first and the struct second, and a decoder held in a variable —
`dec := json.NewDecoder(r.Body); dec.Decode(&req)` — fills the struct
the same way as the chain.

- Rejected: `body, _ := io.ReadAll(r.Body); json.Unmarshal(body, &req);
  exec.Command(req.Cmd)` and `dec := json.NewDecoder(r.Body);
  dec.Decode(&req); exec.Command(req.Cmd)` produced no finding.
- Corrected: a tainted first Unmarshal argument, or a decoder built
  over the body or tainted bytes, now taints the filled struct like a
  bind call, with fixed bytes, an untainted buffer, a decoder over a
  fixed reader and the returned error staying clean. Pinned by
  `test_source_go_unmarshal_and_decoder_var_fill_struct`.

Rule: when a call fills a struct with request bytes, every spelling of
that fill — bind, chained decode, decoder variable, Unmarshal — taints
the struct.

## 2026-12-08 — Gin-bound struct fields and streaming body reads audited clean

The taint pass only knew the getter spellings (`c.Query` / `c.Param` /
`r.FormValue`) and the whole-body `io.ReadAll(r.Body)` spelling, so a
gin handler that binds the request body into a struct —
`c.ShouldBindJSON(&req)` / `c.BindJSON(&req)` / `c.ShouldBindQuery(&req)`
— audited clean when a field of that struct reached a sink, and a body
handed to a streaming reader — `io.Copy(&buf, r.Body)`,
`io.CopyN(&buf, r.Body, n)`, `buf.ReadFrom(r.Body)` — audited clean
when the destination reached a sink. The same held for a body decoded
straight into a struct, `json.NewDecoder(r.Body).Decode(&req)`, and for
a body copied straight to the response writer, `io.Copy(w, r.Body)`.

- Rejected: `c.ShouldBindJSON(&req)` then
  `exec.Command("sh", "-c", req.Cmd)`, `c.BindJSON(&req)` then
  `os.Open(req.Path)`, `c.ShouldBindQuery(&req)` then
  `c.String(200, req.Name)`, `c.ShouldBind(&req)` then
  `http.Get(req.URL)`, `json.NewDecoder(r.Body).Decode(&req)` then
  `exec.Command("sh", "-c", req.Cmd)`, `io.Copy(&buf, r.Body)` then
  `exec.Command("sh", "-c", buf.String())`,
  `buf.ReadFrom(r.Body)` then `w.Write(buf.Bytes())`, and
  `io.Copy(w, r.Body)` produced no finding.
- Corrected: the bound struct now taints from the bind call on (gin
  Bind family and body-decode fills), so its fields flag at exec,
  file, SSRF, redirect and output sinks exactly like a getter read;
  a streaming body read taints its destination exactly like a
  ReadAll target; a copy straight to a response writer flags as
  reflected output. The error a bind returns stays clean — a bind
  call on a right-hand side taints nothing — as does a struct
  reassigned to a fixed value, a copy from a fixed reader or another
  response's body, and a fixed value at the sink. Pinned by
  `test_source_go_gin_bind_struct_fields_tainted` and
  `test_source_go_streaming_body_read_taints_destination`.

Rule: when a request read has more than one spelling — getter, bind,
decode, whole-body read, streaming read — the taint pass must know
them all, or the value quietly travels to the sink through the
spelling nobody taught it.

## 2026-12-08 — Inline gin reads at exec/file/SSRF sinks audited clean

The call-site patterns only know the `r.*` and `c.Request.*` call
spellings, and the taint pass only accepted a bare tainted variable or
an index read at the exec, file, delete, SSRF and redirect sinks — so
an inline gin context read handed straight to a sink,
`exec.Command("sh", "-c", c.Query("cmd"))`, `os.Open(c.Query("f"))`,
`http.Get(c.Query("u"))`, `os.Remove(c.Query("f"))` or
`http.Redirect(w, r, c.Query("next"), 302)`, audited clean while the
same value via a variable, or read through `r.*` / `c.Request.*`,
flagged. The variable path already tainted through `_go_rhs_taint`
and the output sinks already saw the read, so only these sinks missed it.

- Rejected: `exec.Command("sh", "-c", c.Query("cmd"))`,
  `exec.Command("sh", "-c", c.Param("cmd"))`,
  `os.Open(c.Query("f"))`, `http.Get(c.Query("u"))`,
  `http.NewRequest("GET", c.Query("u"), nil)`,
  `os.Remove(c.Query("f"))` and
  `http.Redirect(w, r, c.Query("next"), 302)` produced no finding.
- Corrected: the sink-argument check now matches the gin call
  spellings (`Query` / `DefaultQuery` / `Param` / `PostForm` /
  `DefaultPostForm` / `Cookie` / `GetHeader` and the `Get*` family)
  directly, where no call-site pattern can double-report them — an
  inline `r.*` / `c.Request.*` read still stands down to its
  call-site pattern, and a URL built from a fixed `https://` literal
  still reports once at the SSRF call sites. A `Query` on any other
  receiver and a fixed value stay clean. Pinned by
  `test_source_go_gin_inline_reads_at_exec_file_ssrf_sinks`.

Rule: when a sink check is extended to a new source spelling, cover
the inline-at-sink shape too — a value that never lands in a variable
is still the same tainted value at the sink.

## 2026-12-08 — Tainted values through conversions and body reads audited clean

A tainted value handed to a sink through a string conversion or a
concatenation — `string(cmd)`, `"run " + cmd`, `"/var/" + f`,
`fmt.Sprintf("ls %s", cmd)` — audited clean even though the same bare
variable flagged, because the sink-argument check only saw a bare
tainted variable or an index read. And a request body read whole,
`body, _ := io.ReadAll(r.Body)`, never tainted anything, so
`string(body)` at a sink audited clean while the same bytes read
through `FormValue` flagged.

- Rejected: `exec.Command("sh", "-c", string(cmd))`,
  `exec.Command("sh", "-c", "run " + cmd)`,
  `os.Open("/var/" + f)` and
  `body, _ := io.ReadAll(r.Body)` followed by
  `exec.Command("sh", "-c", string(body))` or `os.Open(string(body))`
  produced no finding.
- Corrected: the sink-argument check now sees a tainted variable
  inside a conversion or concatenation, with string literals stripped
  first so a word riding only inside a literal cannot match, and a
  whole-body read (`io.ReadAll` / `ioutil.ReadAll` over `r.Body` or
  `c.Request.Body`) taints the variable it lands in exactly like a
  `FormValue` read. A decoder built over the body hands back a
  decoder or an error, never the body bytes, so it stays clean, as
  does a fixed body read, a fixed value at the sink, and a tainted
  variable reassigned to a fixed value. Pinned by
  `test_source_go_tainted_value_through_conversion_and_body_read`.

Rule: taint must follow the value through the shapes the language
uses to carry it — a conversion or a concatenation is still the same
value, and the whole request body is still request data.

## 2026-12-08 — gin GetQuery multi-assign never tainted anything

The gin `Get*` getters return two values — the value and a bool saying
whether it was present — so a handler reads them with a multi-assign,
`name, ok := c.GetQuery("name")`, and the taint pass only knew the
single-name assignment, so the value never tainted anything: written out
with `c.String`, handed to `os.Open`, or fetched with `http.Get`, it
audited clean while the same value read through `c.Query` flagged. The
`Get*` spellings were not request reads at all, so even an inline
`c.String(200, c.GetQuery("name"))` audited clean.

- Rejected: `name, ok := c.GetQuery("name")` followed by
  `c.String(200, name)`, `f, ok := c.GetQuery("f")` followed by
  `os.Open(f)`, `v, ok := c.GetPostForm("v")` followed by `os.Open(v)`,
  and an inline `c.String(200, c.GetQuery("name"))` produced no finding.
- Corrected: the `GetQuery` / `GetPostForm` / `GetQueryArray` /
  `GetQueryMap` / `GetPostFormArray` / `GetPostFormMap` / `GetCookie`
  family are request reads exactly like the single-value getters, and
  the taint pass matches a multi-assign — one call returning several
  values taints only the first name, since the rest are the second
  result (a bool or an error), and one value per name taints each name
  from its own call. Writing the bool, reassigning the value to a fixed
  string, and a `GetQuery` on any other receiver stay clean. Pinned by
  `test_source_go_gin_get_query_multi_assign`.

Rule: a getter that returns (value, ok) is still a request read — when
the assignment shape changes, the taint has to follow the value, not
the number of names on the left.

## 2026-12-08 — wildcard bind address on one line and on the func line audited clean

The wildcard-address pass walked lines, so an assignment and its sink
sharing one line — `addr := ":8080"; http.ListenAndServe(addr, nil)` —
read as one right-hand side, and the trailing sink text made the value
unrecognisable as a wildcard literal, so the binding audited clean at
every sink. The same skip hit a whole function body riding on the func
line, where the func-decl reset skipped the line entirely — the same
shape the taint pass had, fixed there one run earlier.

- Rejected: `addr := ":8080"; http.ListenAndServe(addr, nil)`,
  `addr := ":8080"; net.Listen("tcp", addr)`,
  `addr := ":8080"; srv := &http.Server{Addr: addr}`, an `.Addr`
  assignment on the same line, and
  `func main() { addr := ":8080"; http.ListenAndServe(addr, nil) }`
  produced no finding.
- Corrected: the wildcard pass walks `;`-separated statements in order,
  so the assignment tracks before the sink on the same line is checked,
  and the func-decl reset walks the body after the opening brace as its
  own statement. A loopback address, a sink that runs before the
  assignment on the same line, and a reassignment to a loopback address
  stay clean, and each binding still reports once. Pinned by
  `test_source_go_wildcard_address_one_line_and_func_line`.

Rule: a pass that reads one line at a time drops whatever shares the
line after the first statement — when a declaration and its use share a
line, the use has to see what the declaration just recorded.

## 2026-12-08 — whole function body on the func line skipped by the taint pass

The taint pass reset its taint on the func declaration and skipped the
line, so a whole function body riding on the func line audited clean:
`func h(w, r) { x := r.FormValue("x"); w.Write([]byte(x)) }` never
flagged — the assignment after the brace never tainted anything — and
neither did the same shape at a gin sink, a file sink, or an inline
read on the func line, even though the same body on separate lines
flagged.

- Rejected: `func h(w, r) { x := r.FormValue("x"); w.Write([]byte(x)) }`,
  `func h(c *gin.Context) { name := c.Query("name"); c.String(200, name) }`,
  `func h(w, r) { f := r.FormValue("f"); os.Open(f) }` and
  `func h(w, r) { w.Write([]byte(r.FormValue("x"))) }` produced no finding.
- Corrected: the func-decl reset now walks the body after the opening
  brace as its own statement, so the assignment taints before the sink
  on the same line is checked; a signature with no brace on the line
  still resets and moves on, and an empty body flags nothing. A fixed
  value, a sink that runs before the assignment on the same line, and
  taint reused across functions stay clean. Pinned by
  `test_source_go_taint_single_line_function_body`.

Rule: a reset that skips the line it resets on drops whatever else
the line carries — when a declaration and its body share a line, the
body after the brace is still code to walk.

## 2026-12-08 — gin c.Request.* stdlib reads audited clean

A gin handler can read the request straight off the net/http request
its context wraps, and none of those reads tainted anything:
`name := c.Request.URL.Query().Get("name")` followed by `c.String(200,
name)`, `f := c.Request.FormValue("f")` followed by `os.Open(f)`, an
inline `exec.Command("sh", "-c", c.Request.Header.Get("cmd"))`, an
index read `os.Open(c.Request.URL.Query()["f"][0])`, and an inline
`http.Get(c.Request.URL.Query().Get("url"))` all audited clean — the
taint pass and the call-site patterns only knew the bare `r.*` and
`c.*` spellings, so the same request value read through `c.Request`
had no source anywhere.

- Rejected: `name := c.Request.URL.Query().Get("name"); c.String(200,
  name)`, `c.String(200, c.Request.URL.Query().Get("name"))`,
  `f := c.Request.FormValue("f"); os.Open(f)`,
  `os.Open(c.Request.URL.Query()["f"][0])`,
  `exec.Command("sh", "-c", c.Request.Header.Get("cmd"))`,
  `http.Get(c.Request.URL.Query().Get("url"))` and
  `u := c.Request.PostFormValue("u"); http.Get(u)` produced no finding.
- Corrected: a shared `c.Request.*` fragment (call and index spellings,
  on the usual gin context receivers) now feeds both the taint pass and
  every Go call-site pattern (SSRF, exec, redirect, traversal, delete),
  so the value flags at every sink it reaches, inline or via a variable,
  exactly once per line. A fixed value, a fixed redirect target, a
  reassignment to a fixed value, a c.JSON write and a Request field on
  any other receiver stay clean. Pinned by
  `test_source_go_gin_context_request_reads`.

Rule: a framework's request reads include the stdlib request it wraps —
when a new receiver spelling appears, teach the shared read definition
once and let every pattern and the taint pass read from it, or the same
value flags through one spelling and stays silent through the other.

## 2026-12-08 — Go assignment and sink on one line audited clean

The Go taint pass walked whole lines and checked every sink on a line
before the assignment at the end of the same line had tainted the
variable, so `x := r.FormValue("x"); w.Write([]byte(x))` audited clean
— and the same shape at a Fprintf, an exec.Command or an os.Open
audited clean too, even though the multi-line spelling flagged.

- Rejected: `x := r.FormValue("x"); w.Write([]byte(x))`,
  `x := r.FormValue("x"); fmt.Fprintf(w, "%s", x)`,
  `cmd := r.FormValue("cmd"); exec.Command("sh", "-c", cmd)` and
  `f := r.FormValue("f"); os.Open(f)` produced no finding.
- Corrected: the pass now walks semicolon-separated statements in
  order (semicolons inside string, raw-string and rune literals and
  inside parentheses and brackets do not split), so the assignment
  taints before the sink on the same line is checked. A sink that
  runs before the assignment on the same line still stays clean,
  a fixed value stays clean, and a for header split the same way
  flags nothing. Pinned by
  `test_source_go_taint_single_line_assign_then_sink`.

Rule: a pass that checks sinks before assignments on the same unit
of code reads stale taint — sinks and assignments must be seen in
the order the code runs them.

## 2026-12-08 — gin context request reads audited clean

A gin handler reads request data off its context, not the net/http
request, and none of those reads tainted anything: `name :=
c.Query("name")` followed by `c.String(200, name)`, `c.Data`,
`w.Write`, `os.Open`, `log.Printf` or `c.Redirect(302, name)`
audited clean, and there was no gin output sink at all, so even an
inline `c.String(200, c.Query("name"))` never flagged.

- Rejected: `name := c.Query("name"); c.String(200, name)`,
  `c.String(200, c.Query("name"))`,
  `id := c.Param("id"); c.Data(200, "text/html", []byte(id))`,
  `f := c.Query("f"); os.Open(f)`,
  `next := c.Query("next"); c.Redirect(302, next)` and
  `t := c.Cookie("session"); log.Printf("token %s", t)` produced
  no finding.
- Corrected: the context reads (Query, DefaultQuery, Param,
  PostForm, DefaultPostForm, Cookie, GetHeader on the usual
  handler receivers c, ctx, gc, gctx, ginCtx, context) now taint
  like the r.* spellings, so the value flags at every sink it
  reaches, and c.String, c.Data and c.Redirect are sinks of
  their own. c.JSON and c.HTML stay clean — the encoder and the
  template engine escape what they write — a fixed string and a
  fixed redirect target stay clean, and db.Query stays clean:
  Query on any other receiver is a database call, not a request
  read. Pinned by `test_source_go_gin_context_request_data`.

Rule: a framework's request reads are request reads — when a new
framework spelling appears, its sources and its sinks must both
be taught, or the tainted value has nowhere to flag.

## 2026-12-08 — wildcard bind address held in a variable audited clean

The `Binding to all network interfaces` check only matched a wildcard
address literal at the call site, so a service bound through a variable
— `addr := ":8080"` followed by `http.ListenAndServe(addr, nil)`,
`net.Listen("tcp", addr)`, `&http.Server{Addr: addr}` or
`srv.Addr = addr` — audited clean even though it listens on every
interface exactly like the literal spelling.

- Rejected: `addr := ":8080"; http.ListenAndServe(addr, nil)`,
  `addr := ":8080"; net.Listen("tcp", addr)`,
  `addr := ":8080"; srv := &http.Server{Addr: addr}` and
  `addr := ":8080"; srv.Addr = addr` produced no finding.
- Corrected: a wildcard-address pass tracks variables assigned a
  wildcard address literal (`:=`, `var` / `const`, package-level
  declarations carried into each function, cleared on a loopback
  reassignment) and flags the binding sinks when they take a tracked
  variable. A variable never assigned a wildcard literal, a
  unix-socket listener, a client dial and a comparison against Addr
  stay clean. Pinned by
  `test_source_go_wildcard_address_in_variable`.

Rule: a check that only reads literals misses every value that travels
through a variable — when a sink exists, the value that feeds it must
be tracked to the call site.

## 2026-12-08 — request data logged through slog or a logger value audited clean

The `Request data written to logs` sink only matched the package-level
`log.Print*` / `Fatal*` / `Panic*` calls, so the same request value
reached the log file unflagged through a logger value
(`logger.Printf(...)` on a `*log.Logger`, `log.Default().Printf(...)`)
and through the structured slog family (`slog.Info("req", "name",
r.URL.Query().Get("name"))`, `logger.Error(...)` on a `*slog.Logger`).

- Rejected: `logger.Printf("user %s", r.URL.Query().Get("user"))`,
  `log.Default().Printf("user %s", r.FormValue("u"))`,
  `slog.Info("request", "name", r.URL.Query().Get("name"))` and
  `logger.Error("fail", "name", r.URL.Query().Get("name"))` produced
  no finding.
- Corrected: the log sink also matches the Print/Fatal/Panic family on
  a `logger` receiver and on `log.Default()`, and the slog Debug/Info/
  Warn/Error family package-level, on `slog.Default()` and on a
  `logger` receiver. A fixed message, a fixed value and `fmt.Printf`
  (stdout, not the log package) stay clean. Pinned by
  `test_source_go_log_request_data_structured_and_logger`.

Rule: when a sink check is extended to a new output spelling, cover
the value-receiver and structured spellings too — the same secret in
a key-value pair leaks exactly like the same secret in a Printf
argument.

## 2026-12-08 — gin-style c.Writer.Write reflected output audited clean

The `Reflected XSS in Go output` check knew the plain-writer spelling
(`w.Write`, `rw.Write`, ...) and the `fmt.Fprintf` / `io.WriteString`
spellings, but framework handlers write through a nested writer —
`c.Writer.Write([]byte(name))` in gin-style code — so the same
unescaped write audited clean: the response-writer receiver list
never matched a `.Writer` field.

- Rejected: `c.Writer.Write([]byte(r.FormValue("x")))` and
  `x := r.FormValue("x"); c.Writer.Write([]byte(x))` (and the
  `ctx.Writer` spelling) produced no finding.
- Corrected: the response-write sink also matches
  `<ident>.Writer.Write(`, so any receiver's `.Writer` field flags
  exactly like the plain-writer spelling. A fixed byte slice, an
  untainted variable and a file or buffer Write stay clean. Pinned by
  `test_source_go_response_write_request_data_flagged`.

Rule: when a sink check lists receiver names, cover the nested
spelling too — the same unescaped write under a framework's writer
field is still the same XSS.

## 2026-12-08 — PHP printf / vprintf of request data audited clean

The `Reflected XSS in PHP output` pattern knew `echo`, `print` and
`<?=`, but not `printf` / `vprintf`, so `printf("%s", $_GET['name'])`
audited clean even though the request value reaches the page
unescaped exactly like an echo — and the PHP taint pass only knew
the same three output spellings, so `printf("%s", $msg)` of a
tainted variable audited clean too.

- Rejected: `printf("%s", $_GET['name'])`, `printf($_GET['q'])`,
  `vprintf("%s", array($_POST['x']))` and `printf("%s", $msg)` /
  `vprintf("%s", array($msg))` with `$msg` tainted by a superglobal
  produced no finding.
- Corrected: the direct pattern flags `printf` / `vprintf` of a
  superglobal (with the same htmlspecialchars lookahead as echo /
  print), and the taint pass treats both as output sinks. An
  `htmlspecialchars()` wrap stays clean in both spellings. Pinned by
  `test_source_reflected_xss_in_php_and_java_flagged` and
  `test_source_php_interpolated_superglobal_echoed_via_variable_flagged`.

Rule: when an output check lists output spellings, cover the
formatting family too — printf is echo with a format string, not a
different sink.

## 2026-12-08 — PHP assign-and-echo on one line skipped by the taint pass

The PHP taint pass read one statement per line, so an assignment and
its echo on the same line — `$msg = $_GET['q']; echo $msg;` —
audited clean: the assignment regex consumed the whole line and the
`continue` skipped the output check for that line, even though the
same two statements on separate lines flagged.

- Rejected: `$msg = $_GET['q']; echo $msg;`,
  `$msg = "Hello " . $_GET['q']; echo $msg;` and
  `$msg = $_GET['q']; printf("%s", $msg);` produced no finding.
- Corrected: each line is split into `;`-separated statements
  (semicolons inside quotes and parentheses kept intact, so a `for`
  header and a `;` inside a string literal never split) and the
  statements are processed in order, so the echo on the same line
  sees the taint the assignment just set. A clean reassignment
  before the echo, a fixed echo and a `;` inside a string literal
  stay clean. Pinned by
  `test_source_php_single_line_assign_and_echo_flagged`.

Rule: a line-based pass that stops at the first statement misses
every statement after the first semicolon — split the line into
statements and walk them in order.

## 2026-12-08 — Go cookies set with http.SetCookie missed the Secure check

The `Cookie without Secure` check only knew the Python
`set_cookie(..., secure=True)` spelling, so a Go session cookie set
with `http.SetCookie(w, &http.Cookie{Name: "session", Value: token,
HttpOnly: true})` audited clean on Secure even though the cookie
still travels over plain HTTP exactly like the Python case — the Go
cookie pass only ever tracked the HttpOnly field.

- Rejected: `http.SetCookie(w, &http.Cookie{Name: "session", Value:
  token})`, the same literal with `Secure: false` or with only
  `HttpOnly: true`, a variable `c := &http.Cookie{...}` with
  `HttpOnly: true` but no Secure passed to `http.SetCookie(w, c)`
  (including a multi-line literal, and `c := http.Cookie{...}`
  passed as `&c`) produced no finding.
- Corrected: the Go cookie pass now tracks both the HttpOnly and the
  Secure state of each cookie literal (a later assignment overwrites
  the remembered state) and flags `http.SetCookie` with "Cookie
  without Secure" (medium) when its cookie argument is an inline
  literal or a tracked variable without `Secure: true`, alongside
  the existing HttpOnly finding. A literal with `Secure: true`, a
  variable reassigned to a safe literal before the call, and a
  cookie from an untracked source stay clean. Pinned by
  `test_source_go_setcookie_without_secure`.

Rule: when a flag check is extended to a new language, cover every
flag the original check knows — a cookie that is HttpOnly but not
Secure is still sent in the clear.

## 2026-12-08 — http.ServeContent and ioutil.ReadFile request paths audited clean

The `Path traversal from request input` check knew Go's file openers
(`os.Open` / `os.OpenFile` / `os.ReadFile`), its write sinks and
`http.ServeFile`, but not `http.ServeContent` — whose third argument
names the file it serves, so a request-named file leaks exactly like
ServeFile — and not the `ioutil.ReadFile` inline spelling, even
though the taint pass already knew `ioutil.ReadFile` for a tainted
variable. Both spellings audited clean while the same value handed
to `os.Open` or `http.ServeFile` flagged.

- Rejected: `http.ServeContent(w, r, r.URL.Query().Get("file"),
  time.Now(), nil)`, `http.ServeContent(w, r,
  r.Header.Get("X-File"), time.Now(), nil)`, a tainted variable
  handed to `http.ServeContent` as its name argument, and
  `ioutil.ReadFile(r.FormValue("file"))` produced no finding.
- Corrected: the call-site pattern now also covers
  `http.ServeContent` and `ioutil.ReadFile` with the full
  request-read family, and a new `_GO_SERVE_CONTENT_SINK` in the
  taint pass flags a tainted variable handed as ServeContent's
  name argument (third argument, mirroring ServeFile). Fixed names
  stay clean, and the inline spelling reports exactly once — the
  taint pass and the call-site pattern each own one spelling.
  Pinned by `test_source_path_traversal_from_request_input` and
  `test_source_go_taint_tracks_request_values_to_file_sinks`.

Rule: when a sink family is covered, cover every member of the
family — a missing member is a hole the other members' tests
never see.

## 2026-12-08 — Go file deletion and rename from request input audited clean

The `File deletion or rename from request input` check knew Python
(`os.remove` / `os.rename` / `shutil.rmtree` / `Path.unlink`) and Node
(`fs.unlink` / `fs.rm` / `fs.rename`) only, so a delete or rename aimed
by a Go request read audited clean — while the same value handed to a
Python `os.remove` flagged. The taint pass had no delete sink either,
so even a tainted variable handed to `os.Remove` stayed silent.

- Rejected: `os.Remove(r.FormValue("file"))`,
  `os.RemoveAll(r.URL.Query().Get("dir"))`,
  `os.Rename(r.FormValue("old"), "new")` and
  `p := r.FormValue("file"); os.Remove(p)` produced no finding.
- Corrected: the call-site pattern now covers Go `os.Remove` /
  `os.RemoveAll` / `os.Rename` with the full request-read family
  (`URL.Query().Get` / `FormValue` / `PostFormValue` / `Header.Get`),
  and a new `_GO_DELETE_SINK` in the taint pass flags a tainted
  variable handed to any of them (either argument of `Rename`). Fixed
  paths and bare variables stay clean. Pinned by
  `test_source_file_deletion_from_request_flagged`.

Rule: when a check covers a destructive sink in one language, cover the
same sink in every language the tool audits — a delete aimed by request
input is the same risk in Go as in Python.

## 2026-12-08 — Go file write sinks audited clean at call sites

The `Path traversal from request input` call-site pattern knew the
inline request read for Go's read openers (`os.Open` / `os.OpenFile` /
`os.ReadFile`) but not for its write sinks (`os.Create` /
`os.WriteFile` / `ioutil.WriteFile`), so a request-named write
audited clean while the same read handed to `os.Open` flagged — and
the taint pass already knew both spellings, so the same value assigned
to a variable first did flag.

- Rejected: `os.Create(r.FormValue("file"))`,
  `os.WriteFile(r.URL.Query().Get("file"), []byte("x"), 0644)` and
  `ioutil.WriteFile(r.FormValue("file"), []byte("x"), 0644)` produced
  no finding.
- Corrected: the call-site pattern now covers the write sinks with the
  full request-read family, matching the taint pass (`_GO_FILE_SINK`
  already listed `Create` / `WriteFile`). Fixed paths and bare
  variables stay clean. Pinned by
  `test_source_path_traversal_from_request_input`.

Rule: a traversal check must cover write sinks as well as read sinks —
a request-named path that overwrites files outside the directory is
the same traversal, not a different bug.

## 2026-12-08 — template.HTML siblings audited clean

The Go trusted-type sink knew `template.HTML` only, so request data wrapped
in `template.HTMLAttr`, `template.JS`, `template.CSS` or `template.URL`
audited clean while the same value in `template.HTML` flagged — yet each
sibling bypasses escaping in its own context (attribute, script, style,
link target).

- Rejected: `template.HTMLAttr(r.FormValue("x"))`,
  `template.JS(r.URL.Query().Get("x"))`, `template.CSS(r.PostFormValue("x"))`
  and `template.URL(r.Header.Get("x"))` produced no finding.
- Corrected: `_GO_TEMPLATE_HTML_SINK` now covers `HTML`, `HTMLAttr`, `JS`,
  `CSS` and `URL`, with fixed-markup literals and unknown plain variables
  staying clean. Pinned by `test_source_go_template_html_request_data`.

Rule: when a sink is a trusted-type family, cover the whole family — the
same tainted value bypasses escaping in every context, not just the first
spelling found.

## 2026-12-08 — PostFormValue / Header.Get reads audited clean at Go call sites

The Go call-site patterns knew only `r.URL.Query().Get` and `r.FormValue`
as inline request reads, so a path, URL, redirect or command built from
`r.PostFormValue` or `r.Header.Get` audited clean — while the intra-procedural
taint pass already knew both spellings, so the same value assigned to a
variable first did flag.

- Rejected: `os.Open(r.PostFormValue("file"))`,
  `http.ServeFile(w, r, r.Header.Get("X-File"))`,
  `http.Redirect(w, r, r.PostFormValue("next"), 302)` and
  `http.Get(r.Header.Get("X-Endpoint"))` produced no finding.
- Corrected: all seven Go call-site patterns (traversal openers / ServeFile /
  Join, SSRF client calls / NewRequest, open redirect, exec) now accept the
  full request-read family `URL.Query().Get | FormValue | PostFormValue |
  Header.Get`, matching the taint pass. Fixed paths and bare variables stay
  clean. Pinned by `test_source_path_traversal_from_request_input`,
  `test_source_open_redirect_from_request_input` and
  `test_source_ssrf_dynamic_url_flagged`.

Rule: the call-site read family and the taint-pass read family must match —
a read the taint pass knows is tainted must also flag inline, or the same
value flags only when assigned first.

## 2026-12-08 — http.ServeFile with an inline request read audited clean

The `Path traversal from request input` call-site pattern knew the inline
request read (`r.URL.Query().Get` / `r.FormValue`) for `os.Open`,
`os.OpenFile`, `os.ReadFile` and `filepath.Join`, but not for
`http.ServeFile` — and the taint pass deliberately excludes inline call
spellings there because the call-site patterns are supposed to flag them.
So `http.ServeFile(w, r, r.URL.Query().Get("file"))` audited clean while
the same read handed to `os.Open` flagged.

- Rejected: `http.ServeFile(w, r, r.URL.Query().Get("file"))` and
  `http.ServeFile(w, r, r.FormValue("file"))` produced no finding.
- Corrected: the call-site pattern now also covers `http.ServeFile`
  with an inline request read, alongside the openers and the join.
  `http.ServeFile(w, r, "index.html")` stays clean, and the tainted
  variable spelling still reports exactly once — the taint pass and
  the call-site pattern each own one spelling, so nothing
  double-reports. Pinned by `test_source_path_traversal_from_request_input`
  and `test_source_go_taint_tracks_request_values_to_file_sinks`.

Rule: when a sink family is covered, cover every member of the family —
a missing member is a hole the other members' tests never see.

## 2026-12-08 — template.HTML wrapping request data audited clean

The Go taint pass knew template sources built from request data
(`template.ParseFiles` / `Parse` — server-side template injection), but
nothing knew `template.HTML(...)`: wrapping a request value in it marks
the value trusted, so the engine writes it out without escaping and the
request value reaches the page as raw markup (XSS). Both the inline
spelling and a tainted variable audited clean.

- Rejected: `template.HTML(r.FormValue("x"))`,
  `template.HTML(r.URL.Query().Get("x"))` and a tainted variable
  `template.HTML(x)` produced no finding.
- Corrected: a new taint-pass sink flags `template.HTML` with any
  request-derived argument (inline call, index read, or tainted
  variable) as `Request data marked as safe HTML`, high severity.
  `template.HTML("<b>hi</b>")` and `template.HTML(body)` for an
  untracked variable stay clean. Pinned by
  `test_source_go_template_html_request_data`.

Rule: a trusted-type constructor is a sink like any other — flagging the
source (Parse) without the escape bypass (template.HTML) leaves the
same request value one call away from the page.

## 2026-12-07 — Go listener constructors binding every interface audited clean

The `Binding to all network interfaces` check knew `ListenAndServe`
and the `http.Server{Addr: ...}` literal, but a server whose
binding is decided in a listener constructor audited clean:
`net.Listen("tcp", ":8080")`, `tls.Listen("tcp", ":443", config)`,
a `ListenConfig` receiver's `Listen(ctx, "tcp", ":8080")`,
`net.ListenTCP("tcp", &net.TCPAddr{Port: 8080})` (a missing IP is
nil, and a nil IP binds every interface exactly like ":8080"),
and an `Addr` assigned after construction (`srv.Addr = ":8080"`).

- Rejected: `net.Listen("tcp", ":8080")`,
  `net.Listen("tcp4", ":8080")`, `net.Listen("tcp6", "[::]:8080")`,
  `net.Listen("tcp", "0.0.0.0:8080")`, `net.Listen("tcp", "")`,
  `tls.Listen("tcp", ":443", config)`,
  `lc.Listen(ctx, "tcp", ":8080")`,
  `net.ListenConfig{}.Listen(ctx, "tcp", ":8080")`,
  `net.ListenTCP("tcp", &net.TCPAddr{Port: 8080})`,
  `net.ListenTCP("tcp", &net.TCPAddr{IP: nil, Port: 8080})`,
  `net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4zero, Port: 8080})`,
  `net.ListenUDP("udp", &net.UDPAddr{Port: 53})` and
  `srv.Addr = ":8080"` produced no finding.
- Corrected: the check now also covers `net.Listen` / `tls.Listen`
  (network, address), `ListenConfig.Listen` (context, network,
  address), `net.ListenTCP` / `net.ListenUDP` with an address
  literal whose IP is missing, nil, `ParseIP("0.0.0.0")` /
  `ParseIP("::")`, `IPv4zero` / `IPv6zero` / `IPv6unspecified`,
  and an `Addr` assignment — all under "Binding to all network
  interfaces" (medium), exactly once per call. A unix-socket
  network, a loopback or hostname address, a client `net.Dial`,
  a variable address, a loopback `ParseIP`, and an `Addr`
  comparison stay clean. Pinned by
  `test_source_go_net_listen_all_interfaces`.

Rule: a binding is decided wherever the listener is created, not
just where the server starts — cover every constructor that takes
the address, including the struct-literal form where a missing
field is itself the wildcard.

## 2026-12-07 — World-writable permissions check missed the Go spellings

The `World-writable permissions` check knew Python's `os.chmod`
and the shell spelling, but the same 0777 mode in Go audited
clean: `os.Chmod` differs only by a capital C, and the mode rides
as the last argument of `os.OpenFile`, `os.WriteFile`, `os.Mkdir`
and `os.MkdirAll` — a file created 0777 can be rewritten by any
local account, exactly like a chmod 777.

- Rejected: `os.Chmod(path, 0777)`, `f.Chmod(0777)`,
  `os.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0777)`,
  `os.WriteFile(name, data, 0o777)`, `os.Mkdir(dir, 0777)`,
  `os.MkdirAll(dir, 0777)`, `ioutil.WriteFile(name, data, 0777)`
  and `os.WriteFile(filepath.Join(dir, name), data, 0777)`
  produced no finding.
- Corrected: the check now matches `Chmod` in either case and
  the mode argument of `os.OpenFile`, `os.WriteFile`, `os.Mkdir`,
  `os.MkdirAll` and `ioutil.WriteFile`, under "World-writable
  permissions" (medium). Owner-only modes (0644, 0600, 0755)
  stay clean. Pinned by
  `test_source_world_writable_permissions_flagged`.

Rule: when a check is extended to a new language, cover that
language's call shapes too — a mode is a mode whatever the
spelling of the call that sets it.

## 2026-12-07 — Go request data written to logs audited clean

No check followed request data into the log stream, so
`log.Printf("user=%s", r.URL.Query().Get("user"))`, a tainted
variable printed with `log.Printf`, `log.Println` or `log.Panic`,
and a `fmt.Sprintf`-built tainted value handed to `log.Printf`
all audited clean even though the request can carry passwords,
tokens or PII straight into log files that are rarely treated as
sensitive — and a crafted value can forge log lines.

- Rejected: `log.Printf("user=%s", r.URL.Query().Get("user"))`,
  `pw := r.FormValue("password")` then `log.Printf("login attempt:
  %s", pw)`, `tok := r.Header.Get("Authorization")` then
  `log.Println("auth:", tok)`, `log.Fatalf("bad token %s",
  r.URL.Query()["t"][0])`, and a Sprintf-built tainted value
  logged with `log.Printf` produced no finding.
- Corrected: the Go taint pass now treats the `log` package's
  Print, Fatal and Panic variants as one sink and flags any
  argument that is a tainted variable or an inline request read,
  under "Request data written to logs" (medium), exactly once
  per call. A fixed message, a fixed value, a tainted variable
  reassigned to a fixed value before the call, and `fmt.Printf`
  (stdout, not the log package) stay clean. Pinned by
  `test_source_go_log_request_data`.

Rule: a sink is defined by where the data ends up, not by the
call's shape — log output is a destination like any other, so
taint must be followed into it.

## 2026-12-07 — http.Server struct-literal binding audited clean

The `Binding to all network interfaces` check only knew the
`ListenAndServe` call spelling, so a server whose binding is
decided in its struct literal — `srv := &http.Server{Addr:
":8080", Handler: mux}` followed later by `srv.ListenAndServe()`
— audited clean even though it listens on every interface
exactly like `http.ListenAndServe(":8080", nil)`.

- Rejected: `srv := &http.Server{Addr: ":8080", Handler: mux}`,
  `srv := http.Server{Addr: "0.0.0.0:8080"}`, the same literal
  with `Addr` after other fields, `Addr: ""`, and a multi-line
  literal with `Addr: "[::]:8080"` produced no finding.
- Corrected: the binding pattern now also matches an
  `http.Server{...}` composite literal whose `Addr` field
  carries `:port`, `0.0.0.0`, `[::]` or an empty address, with
  the field allowed after other fields and one level of nested
  literal before it, under "Binding to all network interfaces"
  (medium), exactly once per literal. A loopback address and an
  address read from configuration stay clean. Pinned by
  `test_source_go_listen_and_serve_all_interfaces`.

Rule: when a check covers a call-site spelling, cover the
configuration spelling too — the same risk decided in a struct
field is the same risk.

## 2026-12-07 — Go cookies set with http.SetCookie missed the HttpOnly check

The `Cookie without HttpOnly` check only knew the Python
`set_cookie(...)` spelling, so a Go session cookie set with
`http.SetCookie(w, &http.Cookie{Name: "session", Value: token})`
audited clean even though the cookie is script-readable exactly
like the Python case — a Go cookie carries its flags as struct
fields, inline in the call or in a variable assigned earlier, and
no check ever looked at the struct.

- Rejected: `http.SetCookie(w, &http.Cookie{Name: "session", Value:
  token})`, the same literal with `HttpOnly: false` or with only
  `Secure: true`, a variable `c := &http.Cookie{...}` without the
  flag passed to `http.SetCookie(w, c)` (including a multi-line
  literal, a multi-line call, and `c := http.Cookie{...}` passed as
  `&c`), produced no finding.
- Corrected: a Go cookie pass now tracks `http.Cookie{...}`
  literals assigned to variables (a later assignment overwrites
  the remembered flag state) and flags `http.SetCookie` when its
  cookie argument is an inline literal or a tracked variable
  without `HttpOnly: true`, under "Cookie without HttpOnly"
  (medium), exactly once per call. A literal with `HttpOnly:
  true`, a variable reassigned to a safe literal before the call,
  and a cookie from an untracked source stay clean. Pinned by
  `test_source_go_setcookie_without_httponly`.

Rule: a flag check must follow the flag's spelling in each
language — a struct field is not a call argument.

## 2026-12-07 — Go ListenAndServe on :8080 / 0.0.0.0:8080 audited clean

No check knew the Go server-binding spellings, so
`http.ListenAndServe(":8080", nil)` and
`http.ListenAndServe("0.0.0.0:8080", nil)` audited clean even
though both listen on every interface and expose the service to
the whole network, not just the local machine.

- Rejected: `http.ListenAndServe(":8080", nil)`,
  `http.ListenAndServe("0.0.0.0:8080", nil)`,
  `http.ListenAndServe("0.0.0.0", nil)`,
  `http.ListenAndServe("[::]:8080", nil)`,
  `http.ListenAndServe("", nil)` (empty address also binds every
  interface), `http.ListenAndServeTLS(":8443", ...)` and a bare
  `ListenAndServe(":8080", nil)` produced no finding.
- Corrected: a pattern now flags `ListenAndServe` /
  `ListenAndServeTLS` with a literal all-interfaces address under
  "Binding to all network interfaces" (medium), exactly once per
  call. A loopback or hostname address (`127.0.0.1:8080`,
  `localhost:8080`) and an address read from configuration or a
  variable stay clean. Pinned by
  `test_source_go_listen_and_serve_all_interfaces`.

Rule: a binding check must cover the address spellings that mean
"every interface" — `:port`, `0.0.0.0`, `[::]` and empty — not
just a hostname.

## 2026-12-07 — Go response headers and templates missed tainted values

The taint pass had no header or template sink, so a response header
value copied from request data and a Go template parsed from request
data both audited clean: `v := r.URL.Query().Get("x")` then
`w.Header().Set("X-Foo", v)` produced no finding, and `src :=
r.FormValue("tpl")` then `template.New("t").Parse(src)` or
`template.ParseFiles(src)` produced none either — even though the
caller steers the header and the template source exactly like the
flagged file, SSRF and exec sinks.

- Rejected: `w.Header().Set("X-Foo", v)` / `w.Header().Add("X-Foo",
  v)` with `v` from `r.FormValue` / `r.URL.Query().Get`, an inline
  `w.Header().Set("X-Foo", r.URL.Query().Get("x"))`, and a tainted
  header name, plus `template.New("t").Parse(src)`,
  `template.ParseFiles(src)` and `template.ParseGlob(src)` with `src`
  from request data, produced no finding.
- Corrected: the taint pass now flags `Header().Set` / `Add` on a
  tainted bare variable or an inline request read in either the name
  or the value argument under "Response header injection from request
  input" (medium), and `template.ParseFiles` / `ParseGlob` / chained
  `template.New(…).Parse` on a tainted bare variable or an inline
  request read under "Server-side template injection" (high), each
  exactly once per line. A fixed header value, a fixed template file
  and an unknown plain variable stay clean. Pinned by
  `test_source_go_taint_header_injection_and_template_ssti`.

## 2026-12-07 — Inline index reads handed straight to Go sinks audited clean

The taint pass only saw request values that landed in a variable, so
a request value read by index and handed straight to a sink audited
clean: `os.Open(r.URL.Query()["f"][0])` and `http.Redirect(w, r,
r.URL.Query()["u"][0], 302)` produced no finding, and an inline index
URL in `http.Get` only earned the unrelated timeout finding — even
though the previous run had taught the pass the index spelling for
assignments. The call-site patterns already flag the inline call
spellings (`r.FormValue("f")`), so matching those again would
double-report.

- Rejected: `os.Open(r.URL.Query()["f"][0])`,
  `http.Get(r.URL.Query()["u"][0])`,
  `http.NewRequest("GET", r.URL.Query()["u"][0], nil)`,
  `http.NewRequestWithContext(ctx, "GET", r.Form["u"][0], nil)`,
  `http.Redirect(w, r, r.URL.Query()["u"][0], 302)`,
  `exec.Command("sh", "-c", r.URL.Query()["c"][0])`,
  `filepath.Join("/data", r.URL.Query()["f"][0])` and
  `http.ServeFile(w, r, r.URL.Query()["f"][0])` produced no finding
  (or only the timeout finding).
- Corrected: sink arguments now also match an inline index read
  (`r.URL.Query()[…]` / `r.Form[…]` / `r.PostForm[…]` / `r.Header[…]`), so
  the file, SSRF, redirect, exec, join and ServeFile sinks flag it
  exactly once per line, while the inline call spellings still report
  exactly once through the call-site patterns. A fixed literal path
  and a fixed redirect target stay clean. Pinned by
  `test_source_go_taint_inline_index_reads_reach_sinks`.

## 2026-12-07 — Go file openers missed when the path rides a bare variable

The taint pass followed request values to request and exec sinks only,
so a file path built from request data on an earlier line and handed
to a file opener as a bare variable audited clean: `name :=
r.FormValue("file")` then `os.ReadFile(name)` produced no finding,
even though the caller steers the path exactly like the flagged
inline `os.Open(r.URL.Query().Get("file"))` spelling. The same gap
hid in `filepath.Join` (the join builds the path from the request
value) and `http.ServeFile`, and a request value read by index
(`r.URL.Query()["u"][0]`, `r.Form["cmd"][0]`) was not a request read
at all, so even the SSRF and exec sinks missed it.

- Rejected: `os.ReadFile(name)`, `os.Open(name)`,
  `os.OpenFile(name, …)`, `os.WriteFile(name, …)`, `os.Create(name)`,
  `ioutil.ReadFile(name)`, `filepath.Join("/data", name)` and
  `http.ServeFile(w, r, name)` with `name` from `r.FormValue` /
  `r.URL.Query().Get`, and `http.Get(u)` / `exec.Command("sh", "-c",
  cmd)` with `u` / `cmd` read by index, produced no finding.
- Corrected: the taint pass now also flags the file openers
  (`os.Open` / `OpenFile` / `ReadFile` / `WriteFile` / `Create`,
  `ioutil.ReadFile` / `WriteFile`) on a tainted bare variable as
  their first argument, `filepath.Join` on any tainted bare
  variable argument, and `http.ServeFile` on a tainted bare
  variable as its third argument, all under "Path traversal from
  request input" and exactly once per line — so a joined path that
  is then read reports on both lines — and the request-read
  definition now also matches the index spellings
  (`r.URL.Query()[…]`, `r.Form[…]` / `r.PostForm[…]` /
  `r.Header[…]`), which feeds the SSRF, exec, file and redirect
  sinks alike. A fixed literal, a literal join, an unknown plain
  variable, a reassignment to a fixed value and a cross-function
  reuse stay clean. Pinned by
  `test_source_go_taint_tracks_request_values_to_file_sinks`.

Rule: when a taint pass learns a new sink family, teach it the
request-read spellings that family uses too — an index read is the
same value as the method call that reads it.

## 2026-12-07 — Go http.Redirect missed when the target rides a bare variable

The `Open redirect from request input` pattern knew Go's
`http.Redirect` from an inline request read, but the same
request-steered target built on an earlier line and handed to the
redirect as a bare variable audited clean: `dest :=
r.URL.Query().Get("next")` then `http.Redirect(w, r, dest, 302)`
produced no finding.

- Rejected: `http.Redirect(w, r, dest, 302)` with `dest` from
  `r.URL.Query().Get("next")` / `r.FormValue("next")`, from an
  `fmt.Sprintf` of a request read, from a propagated tainted
  variable, and from an index read `r.URL.Query()["next"][0]`
  produced no finding.
- Corrected: the taint pass now also flags `http.Redirect` when its
  third argument is a bare URL-tainted variable, under "Open
  redirect from request input" and exactly once per line. A fixed
  target, an unknown plain variable and a reassignment to a fixed
  value stay clean, and the PHP `header("Location: " . $url)`
  bare-variable redirect stays deliberately clean under the same
  bare-variable convention. Pinned by
  `test_source_go_taint_tracks_request_values_to_redirect`.

Rule: a redirect check must follow the target variable, not just the
call site — the target is usually assigned a few lines up.

## 2026-12-07 — Go SSRF and exec.Command missed when the value rides a bare variable

The call-site regexes only saw values built inline, so a Go URL or
command built from request data on an earlier line and handed to the
sink as a bare variable audited clean: the origin was visible, just
not on the sink's line.

- Rejected: `id := r.URL.Query().Get("id")` then
  `url := fmt.Sprintf("https://api.example.com/%s", id)` then
  `http.Get(url)`, and `cmd := r.URL.Query().Get("cmd")` then
  `exec.Command("sh", "-c", cmd)` produced no finding.
- Corrected: a light intra-procedural taint pass follows assignments
  within each function — request reads, fmt.Sprintf of tainted
  values and string joins taint a variable, and an https://
  Sprintf/concatenation with any variable argument is URL-tainted,
  mirroring the inline rule — so `http.Get(url)`,
  `client.Get(url)`, `http.NewRequest("GET", url, nil)` and
  `exec.Command("sh", "-c", cmd)` now flag with exactly the same
  titles ("SSRF-prone dynamic URL", "Command execution from request
  input") and exactly once per line. A fixed literal, a local-path
  Sprintf, a literal-only Sprintf argument, an unknown plain
  parameter and a reassignment to a fixed value stay clean, and
  taint resets at each func declaration. The PHP
  `header("Location: " . $url)` bare-variable redirect is
  DELIBERATELY left clean under the same bare-variable convention.
  Pinned by `test_source_go_taint_tracks_request_values_to_sinks`.

Rule: when a sink's argument is a bare variable, follow the
assignment — the origin is usually a few lines up, not absent.

## 2026-12-07 — Command-execution check covered Python, Node, Ruby and Go only

The `Command execution from request input` pattern knew the Python,
Node, Ruby and Go spellings, but the same request-steered command
in PHP audited clean: `system`, `shell_exec`, `passthru`, `popen`
and `proc_open` all run their first argument through a shell, and
a backtick string does too.

- Rejected: `shell_exec($_GET['cmd'])`, `system($_GET['cmd'])`,
  `passthru($_POST['cmd'])`, `popen($_GET['cmd'], 'r')`,
  `proc_open($_GET['cmd'], $d, $p)` and `` `$_GET['cmd']` ``
  produced no finding.
- Corrected: the pattern now also covers those five PHP shell
  functions fed a request superglobal (direct, concatenated or
  interpolated) and backtick strings carrying a superglobal read,
  with fixed commands and bare variables staying clean. Plain
  `exec()` is not listed here because the generic eval/exec check
  already flags it — listing it again would report the same line
  twice. Pinned by the extended
  `test_command_execution_from_request_input_flagged`.

Rule: when a check is extended to a new language, cover that
language's shell entry points too — a shell is a shell in every
language, and never add a second pattern for a line one already
flags.

## 2026-12-07 — Open-redirect check covered Python and Node only

The `Open redirect from request input` pattern knew the Python
`redirect` / `HttpResponseRedirect` / `RedirectResponse` and Node
`res.redirect` spellings, but the same request-steered redirect in
Go (`http.Redirect(w, r, r.URL.Query().Get("next"), …)`),
Ruby (`redirect_to params[:next]`) and PHP
(`header("Location: " . $_GET["next"])`) audited clean.

- Rejected: `http.Redirect(w, r, r.URL.Query().Get("next"),
  http.StatusFound)`, `redirect_to params[:next]` and
  `header("Location: " . $_GET["next"]);` produced no finding.
- Corrected: the pattern now also covers Go `http.Redirect` from
  `r.URL.Query().Get` / `r.FormValue`, Ruby `redirect_to` from
  `params[…]` / `request.params[…]`, and PHP `header("Location: …")`
  built from a request superglobal by concatenation or by
  interpolation, with fixed paths, `url_for` targets, bare variables
  and `redirect_to root_path` staying clean. Pinned by the extended
  `test_source_open_redirect_from_request_input`.

Rule: when a check is extended to a new language, cover that
language's redirect entry points too — a redirect target taken from
the request is an open redirect in every language.

## 2026-12-07 — Path-traversal check covered Python and Node only

The `Path traversal from request input` pattern knew Python
`open` / `send_file` / `FileResponse` / `os.path.join` and the Node
`sendFile` / `fs.readFile` spellings, but the same request-steered
file path in Go (`os.Open(r.URL.Query().Get("file"))`,
`filepath.Join(base, r.URL.Query().Get("name"))`), Ruby
(`File.read(params[:file])`) and PHP
(`readfile($_GET['file'])`) audited clean.

- Rejected: `os.Open(r.URL.Query().Get("file"))`,
  `filepath.Join(base, r.URL.Query().Get("name"))`,
  `File.read(params[:file])` and `readfile($_GET['file']);`
  produced no finding.
- Corrected: the pattern now also covers Go `os.Open` /
  `os.OpenFile` / `os.ReadFile` and `filepath.Join` from
  `r.URL.Query().Get` / `r.FormValue`, Ruby `File.read` / `File.open`
  from `params[…]` / `request.params[…]`, and PHP `readfile` /
  `file_get_contents` / `fopen` from a request superglobal — except
  a superglobal read whose key names a URL, which the SSRF rule
  already flags as a request, so it reports once instead of twice —
  with fixed paths, bare variables and `send_from_directory` staying
  clean. Pinned by the extended
  `test_source_path_traversal_from_request_input`.

Rule: a file-path check must follow the path argument, not the
library name — same risk, different spelling; and one input must
not report under two titles when the other rule already owns it.

## 2026-12-07 — SSRF check missed Go/C# sprintf-built and request-param URLs

The `SSRF-prone dynamic URL` pattern knew the PHP `sprintf`/`vsprintf`
shape (added 2026-12-07) and the Go concatenation shape, but the same
string-built URL in Go (`fmt.Sprintf("https://…/%s", id)` into `http.Get`,
a named client, or `http.NewRequest`) and C# (`string.Format("https://…/{0}",
id)` into a `*Async` client) audited clean — and a URL read straight
from the request (`http.Get(r.URL.Query().Get("url"))`) audited clean too,
even though the attacker steers the request exactly like the flagged
concatenation spelling.

- Rejected: `http.Get(fmt.Sprintf("https://api.example.com/%s", id))`,
  `client.Get(fmt.Sprintf("https://api.example.com/users/%d", uid))`,
  `http.Get(r.URL.Query().Get("url"))`,
  `http.NewRequest("GET", fmt.Sprintf("https://api.example.com/%s", id), nil)`
  and `client.GetAsync(string.Format("https://api.example.com/{0}", id))`
  produced no finding.
- Corrected: the pattern now also covers Go `fmt.Sprintf` URLs (double-quoted
  and raw backtick format strings) into `http.Get`/`Post`/`Head` and named
  clients, request-param URLs (`r.URL.Query().Get` / `r.FormValue`) as the
  whole URL argument, `http.NewRequest`/`NewRequestWithContext` built from
  either shape, and C# `string.Format` URLs into the `*Async` clients,
  with literal URLs, `%%`-only / literal-only `fmt.Sprintf` calls, local
  path format strings and placeholder-free `string.Format` calls staying
  clean. Pinned by the extended `test_source_ssrf_dynamic_url_flagged`.

Rule: when a check learns a string-building shape in one language, carry
that shape to every other language's client entry points — a built URL is
a built URL, whatever builds it.

## 2026-12-07 — Command-execution check covered Python and Node only

The `Command execution from request input` pattern knew the Python
`subprocess` list form and the Node `spawn`/`execFile` spellings, but the
same request data reaching a command in Ruby (`system(params[:cmd])`) or
Go (`exec.Command("sh", "-c", r.URL.Query().Get("cmd"))`) audited clean
even though the caller hands the command the same way.

- Rejected: `system(params[:cmd])`, `system("ls " + params[:dir])` and
  `exec.Command("sh", "-c", r.URL.Query().Get("cmd"))` produced no finding.
- Corrected: the pattern now also covers Ruby `system()` with a `params[…]`
  reference anywhere in its argument list and Go `exec.Command` /
  `exec.CommandContext` with a request reference (`r.URL.Query().Get` /
  `r.FormValue`) anywhere in its argument list, with fixed commands,
  fixed `sh -c` strings and bare variables staying clean. Pinned by the
  extended `test_command_execution_from_request_input_flagged`.

Rule: a request-to-command check must follow the request value, not the
library name — same risk, different spelling.

## 2026-12-07 — RSA key-size check covered Python only

The `Weak RSA key size` pattern knew `generate_private_key(key_size=…)`
and `RSA.generate(…)` only, so a 1024-bit key generated in Go, Java, C#,
PHP or Node audited clean even though it factors with the same
purchasable effort as the flagged Python spelling.

- Rejected: `rsa.GenerateKey(rand.Reader, 1024)`,
  `KeyPairGenerator.getInstance("RSA"); kpg.initialize(1024);`,
  `new RSACryptoServiceProvider(1024)`,
  `openssl_pkey_new(['private_key_bits' => 1024])` and
  `crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })`
  produced no finding.
- Corrected: the pattern now also covers Go `GenerateKey` (second
  argument) and `GenerateMultiPrimeKey` (third argument), Java
  `initialize` bridged from a `getInstance("RSA")` call, C#
  `RSACryptoServiceProvider`, PHP `openssl_pkey_new` `private_key_bits`,
  and Node `generateKeyPair`/`generateKeyPairSync` `modulusLength`,
  with 2048-bit and larger spellings staying clean. Pinned by
  `test_source_weak_rsa_key_size_flagged`.

Rule: when a check is extended to a new language, cover that language's
key-generation entry points too — a key-size floor is language-independent.

## 2026-12-07 — SQL string-building check missed Go, C# and Java spellings

The `SQL string formatting` pattern knew the Python `%`/concatenation/
`.format()`/f-string shapes and the PHP `sprintf` shape, but the same
string-built query in Go (`fmt.Sprintf`), C# (`$"…{…}"` interpolation,
`string.Format`) and Java (`String.format`, `"…" + var` at the
assignment site) audited clean even though the values are merged into
the string before the query runs exactly like the flagged PHP sprintf
spelling.

- Rejected: `q := fmt.Sprintf("SELECT * FROM users WHERE id = %s",
  userID)`, `` fmt.Sprintf(`SELECT … %d`, userID) ``,
  `var q = $"SELECT * FROM users WHERE id = {userId}";`,
  `string.Format("SELECT … {0}", userId)`,
  `String.format("SELECT … %s", userId)` and
  `String q = "SELECT …" + userId;` produced no finding.
- Corrected: the pattern now also covers those shapes, requiring a SQL
  keyword inside the literal so non-SQL formatting stays clean, with
  `%%` treated as an escaped literal percent and literal-only
  `Sprintf` arguments staying clean. The parameterized spellings
  (`$1`, `@id`, `?`) carry no built string and stay clean. Pinned by
  `test_source_sql_formatting_vs_parameterized`.

Rule: a query-building check must follow the string construction, not
the execute call — other stacks build the query at the assignment
site, before any execute verb appears.

## 2026-12-07 — SSRF check missed Ruby, C# and Java request clients

The `SSRF-prone dynamic URL` pattern knew the Python, Node, Go, Java
`URL` and PHP fetch clients, but the same dynamic URL in Ruby
(`URI.open`, `Net::HTTP.get` over a `URI`, bare `open`), C#
(`HttpClient` `*Async` methods, `WebClient` `Download*`) and Java
(`RestTemplate` `getForObject` and friends, `URI.create` feeding
`HttpClient`) audited clean: the call site saw a different client
name, so `restTemplate.getForObject("https://api.example.com/" + id,
String.class)` and `URI.open(params[:url])` produced no finding even
though the fetched host is chosen by the same dynamic value as the
flagged `requests.get` spelling.

- Rejected: `URI.open("https://api.example.com/" + user_id)`,
  `URI.open(params[:url])`, `Net::HTTP.get(URI("https://api.example.com/"
  + id))`, `client.GetAsync("https://api.example.com/" + id)`,
  `restTemplate.getForObject("https://api.example.com/" + id,
  String.class)` and `URI.create("https://api.example.com/" + id)`
  produced no finding.
- Corrected: the pattern now also covers those clients with the same
  dynamic-URL shapes (concatenation, `#{}`/`$""` interpolation,
  `String.format`, `new Uri`/`new URI`, request-parameter reads).
  Ruby's `URI.open`/`open` double as file openers, so their
  concatenation and interpolation shapes require the http(s) scheme
  in the literal, and bare `open` must not be preceded by a dot so
  `window.open` and `File.open` stay out; `URI.create` likewise
  requires the scheme. A literal URL and a bare variable stay clean.
  Pinned by `test_source_ssrf_dynamic_url_flagged`.

Rule: a client-side check must follow the client, not the language —
the same dynamic URL rides every language's request entry points.

## 2026-12-07 — Weak-cipher check named DES/RC4 only in ECB and Java

The `Weak cipher mode` pattern flagged ECB everywhere and DES/RC4
only in Java `getInstance` and PyCryptodome `.new()`, but DES, RC4
and Blowfish are broken in every mode, so the same weak algorithm
chosen in another spelling audited clean:
`crypto.createCipheriv('des', key, iv)`,
`Cipher.getInstance("DESede")`, `openssl_encrypt($data, "DES-ECB",
$key)`, `des.NewCipher(key)` and `OpenSSL::Cipher.new('DES')`
produced no finding even though the cipher is the same broken one
as the flagged `Cipher.getInstance("DES")` spelling.

- Rejected: `crypto.createCipheriv('des', key, iv)`,
  `crypto.createCipheriv('des-ede3-cbc', key, iv)`,
  `Cipher.getInstance("DESede")`, `Cipher.getInstance("Blowfish")`,
  `openssl_encrypt($data, "DES-ECB", $key)`,
  `openssl_decrypt($data, "RC4", $key)`,
  `des.NewCipher(key)`, `des.NewTripleDESCipher(key)`,
  `rc4.NewCipher(key)`, `OpenSSL::Cipher.new('BF-CBC')` and
  `Blowfish.new(key, Blowfish.MODE_CBC)` produced no finding.
- Corrected: the pattern now also covers the weak algorithm name
  wherever it is chosen — Node `createCipher`/`createCipheriv`,
  Java `getInstance` with `DESede`/`TripleDES`/`3DES`/`Blowfish`,
  PHP `openssl_encrypt`/`openssl_decrypt`, Go `des`/`rc4`
  `NewCipher`, Ruby `OpenSSL::Cipher.new`, and PyCryptodome
  `Blowfish.new` — with AES-GCM and the other authenticated modes
  staying clean. Pinned by `test_source_weak_cipher_mode_flagged`.

Rule: a broken cipher is broken in every mode — flag the algorithm
name, not just the mode string.

## 2026-12-07 — sprintf-built PHP URLs missed by the SSRF check

The `SSRF-prone dynamic URL` pattern knew the PHP fetch sinks
(`file_get_contents`, `curl_init`, `fopen`, `readfile`,
`curl_setopt` with `CURLOPT_URL`) and the string-built URL shapes
(concatenation, `%` formatting, interpolation), but a URL assembled
by `sprintf`/`vsprintf` audited clean: the call site saw a function
call, not a string, so
`file_get_contents(sprintf("https://api.example.com/%s", $id))`
produced no finding even though the fetched host is chosen by the
same dynamic value as the flagged concatenation spelling.

- Rejected: `file_get_contents(sprintf("https://api.example.com/%s", $id))`,
  `curl_init(sprintf("https://api.example.com/users/%d", $uid))`,
  `curl_setopt($ch, CURLOPT_URL, sprintf("https://api.example.com/%s", $path))`,
  `fopen(sprintf('https://example.com/%s', $file), 'r')` and
  `readfile(vsprintf('https://example.com/%s', $args))` produced no finding.
- Corrected: the pattern now also covers a `sprintf`/`vsprintf`
  argument whose format string carries an http(s) URL and a real `%`
  placeholder with a variable argument, or a double-quoted format
  string interpolating a variable, in all five PHP sinks. A sprintf
  with no placeholder, a literal-only argument, a local-path format
  string or an escaped `%%` stays clean. Pinned by
  `test_source_ssrf_dynamic_url_flagged`.

Rule: a check that follows string building must follow every way the
language builds strings — a formatter call hides the same dynamic
value a concatenation shows.

## 2026-12-07 — sprintf-built SQL queries missed by the SQL formatting check

The `SQL string formatting` pattern knew the f-string, `%` operator,
concatenation and `.format()` shapes, but a query assembled by
`sprintf` audited clean: `mysqli_query($conn, sprintf("SELECT * FROM
users WHERE id = %s", $id))` produced no finding even though sprintf
merges the value into the query before it runs — unlike the
parameterized form, no separate-values argument exists. Probing the
same family also showed the pattern never saw PHP at all:
`mysqli_query` carries the connection as its first argument, so the
query string is the second argument, and PHP concatenates with `.`,
not `+`, so `mysqli_query($conn, "SELECT ..." . $id)` audited clean
too.

- Rejected: `mysqli_query($conn, sprintf("SELECT * FROM users WHERE id = %s", $id))`,
  `cursor.execute(sprintf('SELECT * FROM t WHERE name = \'%s\'', $name))`,
  `db.query(sprintf("SELECT * FROM users WHERE id = %d", $id))`,
  `cursor.execute(vsprintf("SELECT * FROM t WHERE id = %s", $args))`,
  `cursor.execute(sprintf("SELECT * FROM t WHERE id = $id"))` and
  `mysqli_query($conn, "SELECT * FROM t WHERE id=" . $id)` produced no finding.
- Corrected: the pattern now also covers a `sprintf`/`vsprintf`
  query argument with a real `%` placeholder and a variable argument
  (escaped quotes inside the format string included) or a
  double-quoted format string interpolating a variable, allows one
  leading argument before the query string, and flags a query string
  joined to a variable with PHP's `.`. The parameterized form
  `cursor.execute("SELECT ... %s", (uid,))`, a placeholder-free
  sprintf, a literal-only sprintf argument and an escaped `%%` stay
  clean. Pinned by `test_source_sql_formatting_vs_parameterized`.

Rule: when a check is extended to a new language, cover that
language's argument order and its own concatenation operator — a
query built the PHP way is still a built query.

## 2026-12-07 — PHP file_get_contents SSRF audited clean

The `SSRF-prone dynamic URL` pattern knew the request-client spellings
(`requests`, `httpx`, `axios`, `fetch`, `got`, Go `http.Get`) and the Java
`new URL(...).openConnection()` shape, but no PHP spelling, so
`file_get_contents($url)` — the canonical PHP way to fetch a remote URL —
audited clean even though the fetched host is chosen by the same dynamic
value as in the flagged clients.

- Rejected: `file_get_contents($url)`,
  `file_get_contents($_GET['url'])` and
  `file_get_contents("https://api.example.com/" . $id)` produced no finding.
- Corrected: the pattern now also covers `file_get_contents` with a
  URL-named variable, a request superglobal read with a URL-ish key, or a
  string-built http(s) URL (concatenation or interpolation), with a
  literal URL, a local file path and a local-path variable such as
  `file_get_contents($path)` staying clean. Pinned by
  `test_source_ssrf_dynamic_url_flagged`.

Rule: an SSRF check must follow the request, not the client library — a
language whose fetch primitive is a file function still fetches URLs.

## 2026-12-07 — PHP curl_init / fopen / readfile SSRF audited clean

Mining the `file_get_contents` gap showed its siblings audited clean too:
`curl_init($url)`, `curl_setopt($ch, CURLOPT_URL, $url)`,
`fopen($url, 'r')` and `readfile($url)` all fetch a remote URL from a
dynamic value and produced no finding, even though they are the same
request through a different PHP spelling.

- Rejected: `curl_init($url)`, `curl_setopt($ch, CURLOPT_URL, $url)`,
  `fopen($url, 'r')` and `readfile($url)` produced no finding.
- Corrected: the pattern now also covers `curl_init`, `fopen` and
  `readfile` with the same dynamic-URL argument shapes, and `curl_setopt`
  with a dynamic URL as its third argument, with literal URLs and
  local-path arguments staying clean. Pinned by
  `test_source_ssrf_dynamic_url_flagged`.

Rule: when a check is extended to a new language, cover that language's
fetch sinks too — one sink fixed while its siblings stay silent is a
false sense of coverage.

## 2026-12-07 — C# CipherMode.ECB audited clean

The `Weak cipher mode` pattern knew Python `MODE_ECB`, the Java
`AES/ECB/...` transformation string, Node `createCipher` with an `-ecb`
algorithm and the DES/RC4 spellings, but no C# spelling, so
`aes.Mode = CipherMode.ECB` audited clean even though it selects exactly
the same block-leaking mode as the Python spelling.

- Rejected: `aes.Mode = CipherMode.ECB;` and
  `new AesManaged { Mode = CipherMode.ECB }` produced no finding.
- Corrected: the pattern now also covers the `CipherMode.ECB` property
  spelling, with `CipherMode.CBC` and `CipherMode.GCM` staying clean.
  Pinned by `test_source_weak_cipher_mode_flagged`.

Rule: when a check is extended to a new language, cover that language's
cipher-mode entry points too — a mode is a mode, whatever the API calls it.

## 2026-12-07 — Java URL.openConnection SSRF audited clean

The `SSRF-prone dynamic URL` pattern knew the request-client spellings
(`requests`, `httpx`, `axios`, `fetch`, `got`, Go `http.Get`) only, so a
Java request built the other way round — a `URL` object made from
untrusted input and then opened — audited clean even though the fetched
host is chosen by the same interpolated value.

- Rejected: `new URL(userInput).openConnection()` and
  `new URL(request.getParameter("url")).openConnection()` produced no
  finding.
- Corrected: the pattern now also covers `new URL(<dynamic>).openConnection()`
  and `.openStream()`, where a lone string-literal URL stays clean. Pinned
  by `test_source_ssrf_dynamic_url_flagged`.

Rule: an SSRF check must follow the request, not the client library — the
same dynamic URL opened through a constructor is still the same risk.

## 2026-12-07 — .NET binary formatters audited clean

The deserialization checks knew Python `pickle`, PHP `unserialize`, Java
`ObjectInputStream` and `torch.load`, but no .NET spelling, so a
`BinaryFormatter` (or `SoapFormatter`, `LosFormatter`,
`ObjectStateFormatter`, `NetDataContractSerializer`) on untrusted bytes
audited clean even though the stream chooses the rebuilt types exactly like
the Java spelling.

- Rejected: `var formatter = new BinaryFormatter(); formatter.Deserialize(stream);`
  and the `SoapFormatter` / `LosFormatter` spellings produced no finding.
- Corrected: a new `.NET unsafe deserialization` pattern flags the
  `new <Formatter>(` constructor for all five formatters, with
  `JsonSerializer.Deserialize<T>` and `DataContractSerializer` staying clean.
  Pinned by `test_source_dotnet_unsafe_deserialization_flagged`.

Rule: when a check is extended to a new language, cover that language's
deserialization entry points too — the same risk under a different class
name is still the same risk.

## 2026-12-07 — Plaintext check covered Python clients only

The `Plaintext HTTP request` pattern knew `requests`, `urlopen`, `fetch`,
`axios` and `curl` only, so a plaintext Go `http.Get` or Node `http.get`
call audited clean even though the payload crosses the network readable
exactly like the Python spellings. (The timeout check did fire on those
calls, which masked the gap — a second finding on the same line is not
proof the first check covers it.)

- Rejected: `http.Get("http://api.example.com/v1/users")` and
  `http.get("http://api.example.com/v1/users", handler)` produced no
  `Plaintext HTTP request` finding.
- Corrected: the pattern now also covers Go `http`/`client`
  `Get`/`Post`/`Head` and Node `http`/`https` `get`/`request` with a literal
  `http://` URL, with `https://` and loopback addresses staying clean.
  Pinned by `test_source_plaintext_http_request_flagged`.

Rule: a plaintext check must follow the URL scheme, not the client library
— and a finding from a neighbouring check never proves coverage.

## 2026-12-07 — No-timeout check covered Python clients only

The `HTTP request without timeout` pattern knew `requests`, `httpx` and
`urlopen` only, so a timeout-less `axios.get`, `fetch`, `got`, Node
`https.get` or Go `http.Get` call audited clean even though each waits
forever on a stalled peer exactly like the Python spellings.

- Rejected: `await axios.get(url)`, `await fetch(url)`, `await got(url)` and
  `resp, err := http.Get(url)` produced no finding.
- Corrected: the pattern now also covers the axios, fetch, got and Node
  https spellings, with their `timeout:` / `AbortSignal.timeout` forms
  staying clean, and Go's bare `http.Get` (DefaultClient carries no
  timeout), while a method call on a named Go client stays clean because
  the client may carry its own Timeout. Pinned by
  `test_source_http_request_without_timeout_flagged`.

Rule: when a check is extended to a new language, cover that language's
client entry points too — a missing timeout is language-independent.

## 2026-12-07 — Duplicate timing-comparison pattern double-reported findings

A second `Timing-unsafe secret comparison` pattern was added alongside the
first instead of extending it. Its `[A-Za-z_][\w.]*?` prefix forced at least
one character before the secret word, so it only ever fired on compound names
(`stored_password`, `user_token`) — where the first pattern already fired —
and it never suppressed the first pattern's `_status` false positive.

- Rejected (two patterns, same title):
  `stored_password == guess` produced the finding **twice**; `token_status
  == active` still flagged even though the second pattern excluded `_status`.
- Corrected (one merged pattern):
  the duplicate was deleted; `pwd` and `hmac` were added to the surviving
  pattern's secret words and `_status` to its exclusions. `stored_password
  == guess` now reports exactly once, `stored_pwd == guess` and
  `expected_hmac == other` still flag, and `token_status == active` stays
  clean. Pinned by
  `test_source_timing_unsafe_secret_comparison_merged_spellings`.

Rule: never add a second pattern with an existing title — extend the one
that is there, and check the finding count, not just its presence.

## 2026-12-07 — KDF work-factor check covered Python and Node only

The `Weak password KDF work factor` pattern knew `pbkdf2_hmac`,
`PBKDF2HMAC`, Node `pbkdf2`/`pbkdf2Sync`, `gensalt`, scrypt and Argon2, but
missed the same weak counts in the Java, C#, Go and PHP spellings, so weak
iterations in those languages audited clean.

- Rejected: `new PBEKeySpec(password, salt, 1000, 256)` and
  `password_hash($pw, PASSWORD_BCRYPT, ['cost' => 4])` produced no finding.
- Corrected: the pattern now also covers `PBEKeySpec`,
  `Rfc2898DeriveBytes` / `Rfc2898DeriveBytes.Pbkdf2`,
  `bcrypt.GenerateFromPassword`, `pbkdf2.Key`, `hash_pbkdf2` and
  `password_hash` cost, with 600,000-iteration / 12-round spellings staying
  clean. Pinned by `test_source_weak_password_kdf_work_factor_flagged`.

Rule: when a check is extended to a new language, cover that language's
KDF entry points too — a work-factor floor is language-independent.

## 2026-12-07 — Fast-hash check covered Python and Node only

The `Fast hash for passwords` pattern knew `hashlib` and Node `createHash`
only, so a fast hash on a password in Go, PHP, C# or Java audited clean.

- Rejected: `sha256.Sum256([]byte(password))`,
  `hash('sha256', $password)` and
  `SHA256.Create().ComputeHash(Encoding.UTF8.GetBytes(password))` produced
  no finding.
- Corrected: the pattern now also covers Go `Sum` helpers, PHP `hash()`,
  C# `SHA.Create().ComputeHash()`, and Java `MessageDigest.getInstance`
  bridged to a nearby `.digest(password…)` call, with non-password data
  staying clean. Pinned by `test_source_fast_hash_for_passwords_flagged`.

Rule: a password-hashing check must follow the password argument, not the
library name — same risk, different spelling.

## 2026-12-08 — Reflected-XSS sink covered JS/TS only

The `Unsafe HTML sink` pattern knew `innerHTML`, `outerHTML`,
`document.write`, `dangerouslySetInnerHTML`, `.html()`, `v-html` and
`bypassSecurityTrust*` only, so the same reflected XSS in PHP, Java and
Go audited clean even though the request value reaches the page as raw
markup exactly like the JS spellings.

- Rejected: `echo $_GET['q'];`, `<?= $_GET['x'] ?>`,
  `response.getWriter().write(request.getParameter("q"));`,
  `out.print(request.getParameter("q"));` and
  `fmt.Fprintf(w, r.FormValue("x"))` produced no finding.
- Corrected: new `Reflected XSS in PHP output` and `Reflected XSS in
  Java output` patterns flag `echo` / `print` / `<?=` of the `$_GET`,
  `$_POST`, `$_REQUEST` and `$_COOKIE` superglobals and
  `getWriter().write/print/println` / `out.print/println` of
  `getParameter`, `getParameterValues`, `getHeader` and `getQueryString`;
  the Go taint pass now flags `fmt.Fprintf` / `Fprint` / `Fprintln`
  with a request-derived argument after the writer, inline or via a
  tainted variable. Fixed strings, bare variables and the escaped
  spellings (`htmlspecialchars`, `Encode.forHtml` / `escapeHtml`) stay
  clean. Pinned by `test_source_reflected_xss_in_php_and_java_flagged`
  and `test_source_go_fprintf_request_data_flagged`.

Rule: when a sink check is extended to a new language, cover that
language's output entry points too — the same unescaped write under a
different function name is still the same XSS.

## 2026-12-08 — Trusted-markup bypasses had no check

No pattern flagged a value marked trusted for the template engine, so
Jinja2/Django `|safe`, Django `mark_safe()` and Rails `html_safe`
audited clean even though each disables escaping exactly like Go's
`template.HTML` — which the taint pass already flags as
`Request data marked as safe HTML`.

- Rejected: `{{ user_input|safe }}`, `return mark_safe(user_input)` and
  `<%= user_input.html_safe %>` produced no finding.
- Corrected: a new `Trusted markup bypass` pattern flags the `|safe`
  filter (with or without spaces), `mark_safe()` with a non-literal
  argument, and `.html_safe` on a non-literal receiver, with a fixed
  literal marked safe and a plain interpolation staying clean. Pinned by
  `test_source_trusted_markup_bypass_flagged`.

Rule: a bypass of the escaper is a sink in every engine — if one
engine's trusted-type conversion is flagged, the others must be too.

## 2026-12-08 — Go w.Write reflected output had no check

The Go taint pass knew `fmt.Fprintf` / `Fprint` / `Fprintln` as the
reflected-XSS output spellings, so the plain writer spelling
`w.Write([]byte(r.FormValue("x")))` audited clean even though the
request value reaches the browser unescaped exactly like the Fprintf
spelling — and `io.WriteString(w, ...)` the same way.

- Rejected: `w.Write([]byte(r.FormValue("x")))`,
  `w.Write([]byte(r.URL.Query().Get("x")))` and
  `io.WriteString(w, r.FormValue("x"))` produced no finding.
- Corrected: the taint pass now flags `w.Write` / `rw.Write` / `res` /
  `resp` / `writer` `.Write(...)` and `io.WriteString(w, ...)` with a
  request-derived argument — inline, via a tainted variable (including
  inside `[]byte(...)` and a concatenation), or via an index read. A
  fixed byte slice, an untainted variable and a file or buffer Write
  stay clean. Pinned by
  `test_source_go_response_write_request_data_flagged`.

Rule: when a sink check is extended to a new output spelling, cover
the plain-writer spelling too — the same unescaped write under a
method call is still the same XSS.

## 2026-12-08 — PHP superglobal interpolated into a variable audited clean

The `Reflected XSS in PHP output` pattern only saw a superglobal on
the same line as the `echo` / `print` / `<?=` call, so a value first
interpolated into a double-quoted string and assigned to a variable —
`$msg = "Hello $_GET['name']"; echo $msg;` — audited clean even
though the same request value reaches the page.

- Rejected: `$msg = "Hello $_GET['name']"; echo $msg;`,
  `$msg = "Hello " . $_GET['name']; echo $msg;` and
  `$name = $_GET['q']; echo $name;` produced no finding.
- Corrected: a PHP taint pass mirroring the Go one tracks variables
  assigned a right-hand side carrying a superglobal read (direct,
  interpolated, or concatenated), flows taint through plain
  reassignment and `.=` appends, clears it on a clean reassignment or
  an `htmlspecialchars()` wrap, resets at a function boundary, and
  flags `echo` / `print` / `<?=` of a tainted variable. A value never
  echoed, a value reassigned to a fixed string and an escaped value
  stay clean. Pinned by
  `test_source_php_interpolated_superglobal_echoed_via_variable_flagged`.

Rule: an output check that only reads one line misses every value
that travels through a variable — when a sink exists, the taint that
feeds it must be tracked to the output line.

## 2026-12-08 — Gin collection, raw-body and wider bind spellings audited clean

The gin source list knew the single-value getters, the `Get*` family
and the JSON/query bind forms, but not their twins: the collection
getters (`QueryArray`, `QueryMap`, `PostFormArray`, `PostFormMap`),
`GetRawData` (the whole request body), or the wider Bind family (the
XML/YAML/TOML twins, `BindQuery` and friends, and the
`ShouldBindBodyWith*` forms).

- Rejected: `vals := c.QueryArray("cmd"); exec.Command(vals[0])`,
  `raw, _ := c.GetRawData(); exec.Command(string(raw))` and
  `c.ShouldBindYAML(&req); exec.Command(req.Cmd)` produced no finding.
- Corrected: those spellings now taint exactly like the single-value
  getters and JSON bind they twin, inline or via a variable, with the
  returned error, a reassigned collection and the same method name on
  a non-context receiver staying clean. Pinned by
  `test_source_go_gin_collection_raw_and_bind_spellings_taint`.

Rule: when a framework getter or bind form is a source, its whole
family is — the same request data under a collection, raw-body or
per-format spelling is still the same source.

## 2026-12-08 — Gin c.File request path had no check

The taint pass knew `http.ServeFile` as the file-serving sink, so a
gin handler serving a request-named file through its context —
`c.File(c.Query("f"))`, and `c.FileAttachment` the same way — audited
clean even though the caller names the file exactly as with
ServeFile.

- Rejected: `f := c.Query("f"); c.File(f)`, `c.File(c.Query("f"))`
  and `c.FileAttachment(f, "x.pdf")` produced no finding.
- Corrected: the first argument of `c.File` / `c.FileAttachment` on a
  context receiver now flags as `Path traversal from request input`
  when request-derived — inline, via a tainted variable or
  concatenation, or via an index or `c.Request.*` read. A fixed path,
  an untainted variable and a `File` method on another receiver stay
  clean. Pinned by `test_source_go_gin_file_sink_request_path_flagged`.

Rule: when a sink check covers one framework's spelling, cover the
other framework's spelling of the same operation too — serving a
request-named file is the same traversal under either name.

## 2026-12-08 — Header-collection, host and Request() reads audited clean

The context source list knew the single-value getters, but not the
whole-header collection (`c.GetReqHeaders()`), the host and
original-URL getters (`c.Hostname()`, `c.OriginalURL()`), the raw
query-string getter (`c.QueryString()`), or any read through the
method spelling of the wrapped request (`c.Request().Header.Get(...)`,
`c.Request().URL.Query().Get(...)`, `c.Request().Host`).

- Rejected: `h := c.GetReqHeaders(); exec.Command(h["X-Cmd"][0])`,
  `exec.Command(c.Hostname())`, `q := c.QueryString();
  exec.Command(q)` and `v := c.Request().Header.Get("X-Cmd");
  exec.Command(v)` produced no finding.
- Corrected: those spellings now taint exactly like the getters they
  twin, inline or via a variable, with the same names on a
  non-context receiver and a clean reassignment staying clean.
  Pinned by `test_source_go_header_host_and_querystring_getters_taint`.

Rule: when a framework getter is a source, its whole family is —
the same request data under a collection, host, raw-string or
wrapped-request spelling is still the same source.

## 2026-12-08 — Target-first redirect, file-send and raw-string sinks missed

The context sinks knew the status-first redirect, `c.File` /
`c.FileAttachment` and `c.String`, but not their twins: the
target-first `c.Redirect(url)`, the `c.SendFile` / `c.Download` /
`c.Attachment` file sends, or the raw `c.SendString` write.

- Rejected: `c.Redirect(c.Query("next"))`, `c.SendFile(c.Query("f"))`,
  `c.Attachment(c.QueryParam("f"), "x.pdf")` and
  `c.SendString(c.Query("q"))` produced no finding.
- Corrected: each now flags a request-named target, path or value
  inline or via a variable, with fixed targets, paths and strings
  staying clean. Pinned by
  `test_source_go_context_redirect_file_and_string_sinks`.

Rule: when a sink check covers one framework's spelling, cover the
other framework's spelling of the same operation too — argument
order and method name do not change what the sink does.

## 2026-12-08 — Raw dial and DNS lookup to request-named address audited clean

The SSRF checks knew the HTTP client spellings, but a raw network
dial or DNS lookup aimed by request data reached internal services
with no finding.

- Rejected: `a := r.FormValue("a"); net.Dial("tcp", a)`,
  `net.DialTimeout("tcp", c.Query("a"), time.Second)`,
  `tls.Dial("tcp", a, nil)` and `net.LookupHost(a)` produced no
  finding.
- Corrected: the address/host argument of `net`/`tls` Dial and
  DialTimeout, `tls.DialWithDialer`, a dialer value's Dial /
  DialContext, the `net.Lookup*` family and a resolver value's
  Lookup* now flags as `SSRF-prone dynamic network address` when
  request-derived — inline, via a tainted variable or concatenation.
  A fixed address, a request value riding as the network name and a
  clean reassignment stay clean. Pinned by
  `test_source_go_network_dial_lookup_sinks_flagged`.

Rule: SSRF is naming the destination, not the protocol — when an
HTTP-client sink exists, the raw dial and lookup spellings of the
same reach are sinks too.

## 2026-12-08 — Filesystem create/metadata/link/list sinks audited clean

The file sinks knew open/read/write and delete/rename, but the
create, metadata, listing and link twins acted on a request-named
path with no finding.

- Rejected: `d := c.Query("d"); os.MkdirAll(d, 0755)`,
  `os.Chmod(f, 0644)`, `os.Symlink(f, "/tmp/x")`,
  `os.ReadDir(c.Query("d"))` and `filepath.Glob(p)` produced no
  finding.
- Corrected: the path argument of `os.Mkdir`/`MkdirAll`, `Chmod`,
  `Chown`/`Lchown`, `Chtimes`, `Truncate`, `ReadDir` and
  `filepath.Glob`/`Walk`/`WalkDir`, and either path argument of
  `os.Link`/`Symlink`, now flags as
  `Path traversal from request input` when request-derived. A fixed
  path, a request value riding as the mode, a clean reassignment
  and the same method on another receiver stay clean. Pinned by
  `test_source_go_filesystem_mutate_link_sinks_flagged`.

Rule: when a path sink covers read and delete, cover the whole
filesystem family — creating, re-owning, linking or listing a
request-named path is the same traversal.

## 2026-12-08 — SQL clause-builder sinks audited clean

The SQL checks knew the query-execution spellings, but the
clause-builder spellings that splice their first argument into the
statement reached the database with no finding.

- Rejected: `q := c.Query("q"); db.Where(q)`,
  `db.Order(c.Query("q"))`, `db.Table(c.Query("q"))` and the
  single-argument `db.Select(c.Query("q"))` produced no finding.
- Corrected: the first argument of `Where`/`Or`/`Not`, `Order`,
  `Group`, `Having`, `Joins`, `Table` and single-argument `Select`
  on a database-handle receiver now flags as
  `SQL injection from request input` when request-derived. A fixed
  clause with the request value bound after it, the same method on
  another receiver and a clean reassignment stay clean. Pinned by
  `test_source_go_sql_clause_builder_sinks_flagged`.

Rule: a clause spliced into a statement is query text — when the
execution sink exists, the builder spellings that feed it are sinks
too.

## 2026-12-08 — Template variable Parse audited clean

The template check knew the chained `template.New(...).Parse`
spelling, but a template held in a variable parsed request data
with no finding.

- Rejected: `t := template.New("x"); t.Parse(c.Query("t"))` and
  `p := c.Query("p"); t.ParseFiles(p)` produced no finding.
- Corrected: a variable assigned `template.New` (or cloned/chained
  from one already tracked) is remembered, and its `Parse`,
  `ParseFiles` and `ParseGlob` first argument — and the `ParseFS`
  patterns after the filesystem argument — now flag as
  `Server-side template injection` when request-derived. A fixed
  source, a `Parse` on another receiver and a clean reassignment
  stay clean. Pinned by
  `test_source_go_template_variable_parse_flagged`.

Rule: when a sink is chained off a constructor, the same sink on a
variable holding that constructor's value is the same sink — track
the variable like a decoder.

## 2026-12-08 — Filesystem probe/temp/serve/archive sinks audited clean

The filesystem family knew open/read/write, delete/rename, mutate,
link and list, but the probe, temp-creation, directory-serve and
archive-open twins acted on a request-named path with no finding.

- Rejected: `d := c.Query("d"); os.Chdir(d)`, `os.Stat(c.Query("f"))`,
  `os.CreateTemp(d, "x*")`, `os.MkdirTemp("/tmp", p)`,
  `http.FileServer(http.Dir(c.Query("d")))` and `zip.OpenReader(p)`
  produced no finding.
- Corrected: the path argument of `os.Chdir`/`Stat`/`Lstat`/
  `Readlink`/`OpenRoot`, `zip.OpenReader` and `http.Dir`, and either
  the directory or pattern argument of `os.CreateTemp`/`MkdirTemp`
  and `ioutil.TempFile`/`TempDir`, now flag as
  `Path traversal from request input` when request-derived. A fixed
  path, the same method on another receiver and a clean
  reassignment stay clean. Pinned by
  `test_source_go_filesystem_probe_temp_serve_sinks_flagged`.

Rule: when a path sink covers read and mutate, cover the probe,
temp, serve and archive spellings too — naming where the process
looks, creates, serves or unpacks is the same traversal.

## 2026-12-08 — Request-named plugin load audited clean

No sink knew `plugin.Open`, so request data naming a plugin file
loaded and ran that file's code in-process with no finding.

- Rejected: `p := c.Query("p"); plugin.Open(p)`,
  `plugin.Open(c.Query("p"))` and `plugin.Open(r.FormValue("p"))`
  produced no finding.
- Corrected: the path argument of `plugin.Open` now flags as
  `Request-named code load` when request-derived, inline or via a
  variable. A fixed path, an `Open` on another receiver and a clean
  reassignment stay clean. Pinned by
  `test_source_go_plugin_open_code_load_flagged`.

Rule: loading code by name is stronger than opening a file by name —
when file sinks exist, the code-load spelling is a sink of its own.

## 2026-12-08 — CSV and multipart body readers audited clean

Buffered readers over the request body tainted, but the csv and
multipart streaming twins handed back caller-chosen records and part
filenames with no taint, so a sink reached through them audited
clean.

- Rejected: `rd := csv.NewReader(r.Body); rec, _ := rd.Read();
  os.Open(rec[0])`, the chained
  `csv.NewReader(r.Body).ReadAll()` spelling, and
  `mr, _ := r.MultipartReader(); part, _ := mr.NextPart();
  os.Open(part.FileName())` produced no finding.
- Corrected: a csv or multipart reader built over the body or
  tainted bytes is remembered like a buffered reader, and what its
  `Read`, `ReadAll`, `NextPart` and `NextRawPart` calls return —
  chained or via the variable — now taints. A reader over fixed
  input, a clean reassignment and the returned error stay clean.
  Pinned by `test_source_go_csv_multipart_reader_sources_flagged`.

Rule: when one streaming reader over the body taints, cover the
record and part readers too — the bytes are the same, only the
framing differs.

## 2026-12-08 — Regexp, mail, environment and upload-save sinks audited clean

No sink knew a request-compiled pattern, request-addressed mail, a
request-set environment variable or a request-named upload
destination, so each acted on caller-chosen values with no finding.

- Rejected: `p := c.Query("p"); regexp.Compile(p)`,
  `smtp.SendMail(addr, nil, from, []string{to}, msg)` with
  request-named addresses, `os.Setenv("APP_MODE", v)` and
  `c.SaveUploadedFile(f, dst)` produced no finding.
- Corrected: the pattern argument of `regexp.Compile` and its
  Must/POSIX twins now flags as `Regex injection from request
  input`, the sender or recipient list of `smtp.SendMail` as
  `Request-controlled mail address`, either argument of
  `os.Setenv` as `Environment variable set from request input`,
  and the destination of `SaveUploadedFile` as
  `Path traversal from request input`. Fixed values, the same
  method on another receiver, a request-filled message body and a
  clean reassignment stay clean. Pinned by
  `test_source_go_regexp_smtp_setenv_save_upload_sinks_flagged`.

Rule: a sink is defined by what the caller gets to choose — the
pattern, the address, the setting or the destination — not only by
the file and command spellings already covered.

## 2026-12-08 — Archive and compression body readers audited clean

Csv and multipart readers over the request body tainted, but the
archive and compression twins handed back caller-packed entry names
and decompressed caller bytes with no taint, so a sink reached
through them audited clean.

- Rejected: `tr := tar.NewReader(r.Body); hdr, _ := tr.Next();
  os.Open(hdr.Name)`, `gr, _ := gzip.NewReader(r.Body);
  b, _ := io.ReadAll(gr); os.Open(string(b))` and the chained
  `tar.NewReader(r.Body).Next()` spelling produced no finding.
- Corrected: a tar, gzip, zlib, flate or bzip2 reader built over
  the body or tainted bytes is remembered like a buffered reader,
  and what its `Next` header and drained bytes return — chained or
  via the variable — now taints. A reader over fixed input, a
  clean reassignment and the returned error stay clean. Pinned by
  `test_source_go_archive_compression_reader_sources_flagged`.

Rule: when one streaming reader over the body taints, cover the
archive and compression readers too — decompression and entry
framing do not launder caller-chosen bytes or names.

## 2026-12-08 — Connection and filesystem-root sinks audited clean

Dial, lookup and file-open sinks were known, but no sink knew a
request-named database connection, SRV or port resolution, address
resolution, or filesystem root, so each acted on caller-chosen
values with no finding.

- Rejected: `dsn := r.FormValue("dsn"); sql.Open("postgres", dsn)`,
  `net.LookupSRV("sip", "tcp", hst)`, `net.ResolveTCPAddr("tcp", a)`,
  `http.ServeFileFS(w, r, fsys, p)`, `os.DirFS(p)`,
  `fs.ReadFile(fsys, p)` and `tls.LoadX509KeyPair(p, "key.pem")`
  produced no finding.
- Corrected: either argument of `sql.Open` and its sqlx twins now
  flags as `Database connection string from request input`, the
  host or service argument of `LookupSRV` / `LookupPort` and the
  `Resolve*Addr` family as `SSRF-prone dynamic network address`,
  and the path argument of `ServeFileFS`, `os.DirFS`, the io/fs
  helpers and `tls.LoadX509KeyPair` as `Path traversal from
  request input`. Fixed values, the same method on another
  receiver and a clean reassignment stay clean. Pinned by
  `test_source_go_connection_and_fs_root_sinks_flagged`.

Rule: a sink is defined by what the caller gets to choose — the
server, the resolution target or the filesystem root — not only by
the dial and open spellings already covered.

## 2026-12-08 — Request field sources audited clean

Header and query reads tainted, but the peer address, the URL
authority and userinfo, and the trailer values handed back
caller-supplied strings with no taint, so a sink reached through
them audited clean.

- Rejected: `a := r.RemoteAddr; os.Open(a)`,
  `a := r.URL.Host; os.Open(a)`,
  `a := r.URL.User.Username(); os.Open(a)` and
  `a := r.Trailer.Get("X-Test"); os.Open(a)` produced no finding.
- Corrected: `r.RemoteAddr`, `r.URL.Host` / `Opaque`,
  `r.URL.User.Username()` / `Password()` / `String()` and the
  `Trailer.Get` / `Values` / index reads now taint exactly like a
  header read, inline or via a variable, on the `r.*` and
  `c.Request.*` spellings. The same field on another receiver and
  a clean reassignment stay clean. Pinned by
  `test_source_go_request_field_sources_flagged`.

Rule: caller-supplied data taints however the request hands it
over — field, authority, userinfo or trailer — not only through
the getter spellings already covered.

## 2026-12-08 — System target sinks audited clean

Exec, dial and file-open sinks were known, but no sink knew a
request-named process to signal, executable to resolve, account
to look up, address to bind, or path to resolve through its
links, so each acted on a caller-chosen target with no finding.

- Rejected: `syscall.Kill(n, syscall.SIGKILL)` with `n` parsed
  from the request, `exec.LookPath(p)`, `user.Lookup(p)`,
  `net.Listen("tcp", p)` and `filepath.EvalSymlinks(p)` produced
  no finding.
- Corrected: the pid argument of `syscall.Kill` now flags as
  `Request-controlled process signal`, `exec.LookPath` as
  `Request-named executable lookup`, the `user.Lookup` family as
  `Request-controlled account lookup`, the address argument of
  `net`/`tls.Listen` and `ListenPacket` as
  `Request-controlled listen address`, and
  `filepath.EvalSymlinks` as `Path traversal from request input`.
  Fixed values, the same method on another receiver, a
  request-chosen non-target argument and a clean reassignment
  stay clean. Pinned by
  `test_source_go_system_target_sinks_flagged`.

Rule: a sink is defined by what the caller gets to choose — the
process, program, account or bind address — not only by the
exec and dial spellings already covered.

## 2026-12-08 — Context response sinks audited clean

The writer `Header().Set` spelling flagged, but the context
`Header` and `SetCookie` shortcuts wrote the same response
header with no finding.

- Rejected: `v := c.Query("v"); c.Header("X-Test", v)`,
  `c.Header("X-Test", c.Query("v"))` and
  `c.SetCookie("sid", v, 3600, "/", "", true, true)`
  produced no finding.
- Corrected: the name and value arguments of the context
  `Header` shortcut and the name, value, path and domain
  arguments of `SetCookie` now flag as `Response header
  injection from request input`. Fixed values, the same
  method on another receiver, a request-chosen max-age and
  a clean reassignment stay clean. Pinned by
  `test_source_go_context_response_sinks_flagged`.

Rule: a response-header sink is defined by the header text
written, not only by the writer spelling already covered.

## 2026-12-08 — Process lookup sink audited clean

Signalling a request-named pid flagged, but looking the
process up by that pid handed back a controllable handle
with no finding.

- Rejected: `n, _ := strconv.Atoi(r.FormValue("p"))` then
  `os.FindProcess(n)` produced no finding.
- Corrected: the pid argument of `os.FindProcess` now flags
  as `Request-controlled process lookup`. A fixed pid, the
  same method on another receiver and a clean reassignment
  stay clean. Pinned by
  `test_source_go_find_process_sink_flagged`.

Rule: obtaining a handle to a caller-named process is a
sink, not only signalling it directly.

## 2026-12-09 — Request-line and credential sources audited clean

Query and header reads tainted, but the request line itself,
the credentials decoded from the Authorization header and the
context client-IP getters reached sinks with no finding.

- Rejected: `user, _, _ := r.BasicAuth()` then `os.Open(user)`,
  `os.Open(r.Method)`, `os.Open(r.Proto)`,
  `os.Open(r.TransferEncoding[0])`, `os.Open(r.URL.Scheme)`,
  `os.Open(r.URL.EscapedPath())` and `os.Open(c.ClientIP())`
  produced no finding.
- Corrected: the method, protocol, transfer encoding, URL
  scheme and escaped path fields, both BasicAuth credential
  names (the presence bool stays clean) and the context
  `ClientIP` / `RemoteIP` / `RealIP` / `IP` getters now taint
  like a query read. The same field on another receiver and a
  clean reassignment stay clean. Pinned by
  `test_source_go_request_line_and_credential_sources_flagged`.

Rule: a source is defined by who chose the value — the caller
sent the request line and credentials too — not only by the
query and header spellings already covered.

## 2026-12-09 — Syscall and unsetenv sinks audited clean

The os spellings flagged, but the syscall twins acted on the
same request-named paths clean, and removing an environment
variable by a request-chosen name was never flagged.

- Rejected: `v := c.Query("v")` then `syscall.Chmod(v, 0644)`,
  `syscall.Unlink(v)`, `syscall.Setenv("K", v)` and
  `os.Unsetenv(v)` produced no finding.
- Corrected: the syscall filesystem spellings now flag as
  `Path traversal from request input`, `syscall.Unlink` /
  `Rmdir` / `Rename` as `File deletion or rename from request
  input`, `syscall.Setenv` as `Environment variable set from
  request input`, and the `Unsetenv` spellings as
  `Environment variable removed from request input`. Fixed
  values, the same method on another receiver and a clean
  reassignment stay clean. Pinned by
  `test_source_go_syscall_and_unsetenv_sinks_flagged`.

Rule: a sink is defined by what the caller gets to choose —
the path or variable acted on — not only by the os spelling
already covered.

## 2026-12-09 — Service dial and listen sinks audited clean

A raw dial to a request-named address flagged, but a service
client dialled at a request-named target and a one-call server
bound to a request-named address reached the network clean.

- Rejected: `v := c.Query("v")` then `grpc.Dial(v)`,
  `amqp.Dial(v)`, `smtp.Dial(v)`,
  `websocket.DefaultDialer.Dial(v, nil)` and
  `http.ListenAndServe(v, nil)` produced no finding.
- Corrected: the remote-procedure dial spellings (`Dial`,
  `DialContext`, `NewClient`), the message-queue dial
  spellings (`Dial`, `DialConfig`, `DialTLS`), `smtp.Dial`
  and the websocket dial spellings now flag as `SSRF-prone
  dynamic network address`, and `http.ListenAndServe` /
  `ListenAndServeTLS` flag as `Request-controlled listen
  address`. Fixed targets, the same method on another
  receiver and a clean reassignment stay clean. Pinned by
  `test_source_go_service_dial_and_listen_sinks_flagged`.

Rule: a sink is defined by who chooses the endpoint — the
caller naming the service or bind address — not only by the
raw dial spelling already covered.

## 2026-12-09 — Template name sinks audited clean

Parsing a template from request data flagged, but letting
request data choose which template renders audited clean.

- Rejected: `v := c.Query("v")` then `c.HTML(200, v, nil)`
  and `tmpl.ExecuteTemplate(w, v, nil)` produced no finding.
- Corrected: the context `HTML` name argument and the
  `ExecuteTemplate` name argument on a tracked or plainly
  named template receiver now flag as `Template name from
  request input`. A fixed name with request data as render
  data, the same method on another receiver and a clean
  reassignment stay clean. Pinned by
  `test_source_go_template_name_sinks_flagged`.

Rule: choosing which template renders is a sink of its own,
separate from parsing template source or passing render data.

## 2026-12-09 — Zip entry range source audited clean

A tar header name tainted, but ranging a zip reader's
File slice bound each caller-packed entry with no
taint, so the entry name reached a file sink clean.

- Rejected: `data := c.GetRawData()` then
  `zr, _ := zip.NewReader(bytes.NewReader(data), 10)`
  and `for _, f := range zr.File { os.Open(f.Name) }`
  produced no finding.
- Corrected: a zip reader built over request bytes or
  a request-named archive is remembered, and ranging
  its File slice taints the entry, so the entry name
  flags as `Path traversal from request input`. A
  reader over fixed input, another value's File
  slice, the range index and a clean reassignment
  stay clean. Pinned by
  `test_source_go_zip_entry_range_source_flagged`.

Rule: an archive entry name is caller-chosen however
it is bound — by a header read or by ranging the
entry slice — not only by the tar spelling already
covered.

## 2026-12-09 — Connection target sinks audited clean

Opening a database by a request-named connection
string flagged, but the wrapper spellings connected
wherever the caller named with no finding.

- Rejected: `v := c.Query("v")` then a dialector
  constructor handed `v`, a document-store options
  chain applying `v` as its URI, and a cache client
  built with `Addr: v` produced no finding.
- Corrected: the dialector constructor argument, the
  options-chain URI and host-list arguments, the
  cache URL parse argument and the cache options
  address fields now flag as `Database connection
  string from request input`. A fixed target with
  request data as a password, the same method on
  another receiver and a clean reassignment stay
  clean. Pinned by
  `test_source_go_connection_target_sinks_flagged`.

Rule: a connection sink is defined by who chooses
the server — the caller naming it through any
wrapper spelling — not only by the direct open
already covered.

## 2026-12-09 — Alternate HTTP client URL sinks audited clean

A request-named URL fetched through the standard
client flagged, but the alternate clients fetched
wherever the caller named with no finding.

- Rejected: `v := c.Query("v")` then the fast
  client's package `Get`, a client value's `Get`,
  a request value's URI setter, the fluent
  client's chained / client-value / request-value
  verb calls and its base-URL setter all produced
  no finding.
- Corrected: each spelling now flags as
  `SSRF-prone dynamic URL`, with client and
  request values remembered from their
  constructors. A fixed URL with request data as
  the body, the same method on another receiver
  and a clean reassignment stay clean. Pinned by
  `test_source_go_alternate_http_client_url_sinks_flagged`.

Rule: an SSRF sink is defined by who chooses the
URL — the caller naming it through any client
spelling — not only by the standard client
already covered.

## 2026-12-09 — Cache options variable audited clean

A cache client built with an inline options
literal flagged, but the same literal held in a
variable before client construction connected
wherever the caller named with no finding.

- Rejected: `v := c.Query("v")` then
  `opts := &redis.Options{Addr: v}` and
  `redis.NewClient(opts)` produced no finding;
  a target field assigned after construction
  audited clean the same way.
- Corrected: an options variable whose target
  field carries request data is remembered (its
  alias too) and flags as `Database connection
  string from request input` at client
  construction. A fixed target with request data
  as a password, another options type and a
  clean reassignment stay clean. Pinned by
  `test_source_go_cache_options_variable_flagged`.

Rule: a connection target held in a variable is
the same sink as the inline literal — who
chooses the server decides, not where the
options literal sits.

## 2026-12-09 — Multi-line cache options literal audited clean

A cache options literal on one line flagged, but the same
literal spanning lines connected wherever the caller named
with no finding.

- Rejected: `opts := &redis.Options{` then `Addr: v,` on the
  next line and `redis.NewClient(opts)` produced no finding;
  the inline multi-line literal audited clean the same way.
- Corrected: an unclosed options literal is remembered until
  its closing brace and a tainted top-level target field
  flags (variable at client construction, inline on the
  field line). A fixed target with request data as a
  password, another options type and a clean reassignment
  stay clean. Pinned by
  `test_source_go_multiline_cache_options_flagged`.

Rule: a connection target on the next line is the same sink
as the one-line literal — who chooses the server decides,
not where the line breaks fall.

## 2026-12-09 — Chained setters with nested calls audited clean

A chained setter before the target call broke the chain
spelling when its argument was a nested call, and setters
chained on a remembered request value or before a
document-store target were not tracked at all.

- Rejected: `resty.New().SetHeader("X", fmt.Sprintf("%s",
  "a")).R().Get(v)`, the request-value and base-URL twins,
  and `options.Client().SetAuthSource("admin").ApplyURI(v)`
  produced no finding.
- Corrected: chain spellings span balanced nested calls, so
  each now flags its target. A fixed target with request
  data riding in the setter and another receiver stay
  clean. Pinned by
  `test_source_go_chained_setters_nested_calls_flagged`.

Rule: a setter chained before the sink does not change who
chooses the target — the chain is plumbing, not a boundary.

## 2026-12-09 — Chain split across lines audited clean

A chained call on one line flagged, but the same
chain split across lines audited clean fragment
by fragment.

- Rejected: `resty.New().` then `R().` then
  `Get(v)` on following lines, the leading-dot
  spelling, and `options.Client().` split before
  `ApplyURI(v)` produced no finding.
- Corrected: lines ending in a chain dot or
  starting with one are joined into one statement
  before the walk, so each spelling flags its
  target. A fixed target, another receiver and a
  clean reassignment stay clean. Pinned by
  `test_source_go_chain_split_across_lines_flagged`.

Rule: a line break inside a chain does not change
who chooses the target — the chain is one call,
however it is wrapped.

## 2026-12-09 — Slice target field split across lines audited clean

A slice-valued cache target field on one line
flagged, but the slice opening on one line and
its value on the next audited clean.

- Rejected: `Addrs: []string{` then `v,` on the
  next line inside a cluster options literal
  (variable, inline and sentinel spellings)
  produced no finding.
- Corrected: an unclosed slice-valued target
  field is remembered and a tainted element on a
  later line flags. A fixed slice with request
  data as a password, a nested literal field,
  another options type and a clean reassignment
  stay clean. Pinned by
  `test_source_go_slice_target_field_split_flagged`.

Rule: a connection target in a slice element on
the next line is the same sink as the one-line
field — who chooses the server decides, not
where the line breaks fall.

## 2026-12-09 — Chain comment after the dot audited clean

A chain split at a bare dot flagged, but a trailing
comment after the dot broke the join and the chain
audited clean fragment by fragment.

- Rejected: `resty.New(). // client` then `R().Get(v)`,
  the block-comment and comment-before-leading-dot
  spellings, a comment-only line between fragments and
  `options.Client(). // store` before `ApplyURI(v)`
  produced no finding.
- Corrected: comments are stripped (string-aware) for
  the join decision and from the joined text, so each
  spelling flags its target and the comment cannot
  swallow the continuation. A fixed target, another
  receiver and a clean reassignment stay clean. Pinned
  by `test_source_go_chain_comment_after_dot_flagged`.

Rule: a comment beside a chain dot does not end the
chain — the chain is one call, however it is annotated.

## 2026-12-09 — Call arguments split across lines audited clean

A call on one line flagged, but its arguments split
across lines audited clean fragment by fragment.

- Rejected: `http.Get(` then `v)`, the fluent-client,
  setter-comma, document-store, cache-client and
  command spellings produced no finding.
- Corrected: a line ending in an open parenthesis or
  an argument comma joins the next line, so each
  spelling flags its target. A fixed target, another
  receiver, a clean reassignment and a fixed cache
  target with a request password stay clean. Pinned
  by `test_source_go_call_arguments_split_flagged`.

Rule: a line break inside an argument list does not
change who chooses the target — the call is one call,
however it is wrapped.

## 2026-12-09 — Multi-line block comment between chain fragments audited clean

A same-line comment after a chain dot was stripped,
but a block comment spanning lines between fragments
broke the join and the chain audited clean — while a
sink written inside such a comment flagged.

- Rejected: `resty.New(). /* client` then `still */`
  then `R().Get(v)`, the comment-before-leading-dot
  and comment-only spellings and
  `options.Client(). /* store` before `ApplyURI(v)`
  produced no finding; a commented-out sink did.
- Corrected: block-comment state is carried across
  lines (raw-string markers stay literal), so each
  spelling flags its target and a sink inside the
  comment flags nothing. A fixed target, another
  receiver and a clean reassignment stay clean.
  Pinned by
  `test_source_go_multiline_block_comment_chain_flagged`.

Rule: a comment spanning lines beside a chain dot
does not end the chain — and code inside a comment
is not code, however many lines it spans.

## 2026-12-09 — Assignment split after its operator audited clean

An assignment or concatenation on one line flagged,
but splitting after the operator audited clean
fragment by fragment.

- Rejected: `u :=` then `c.Query("u")`,
  `u := "https://" +` then `v`, the `+=`, cache
  target-field, cache field-assignment and command
  spellings produced no finding.
- Corrected: a line ending in an assignment
  operator or a lone `+` joins the next line, so
  each spelling flags its target. A fixed target,
  another receiver, a clean reassignment and a
  fixed cache target with a request password stay
  clean. Pinned by
  `test_source_go_operator_split_assignment_flagged`.

Rule: a line break after an operator does not
change who chooses the target — the assignment is
one statement, however it is wrapped.

## 2026-12-09 — Concatenated base-URL setter audited clean

A plain request value in a base-URL setter
flagged, but a concatenated or formatted one
audited clean: the https-build stand-down meant
for call sites a pattern already owns was also
applied to the alternate clients, which no
call-site pattern covers.

- Rejected: `SetBaseURL("https://" + v)`, the
  client-variable, host-URL, inline-read,
  formatted, verb-call and fast-client spellings
  produced no finding.
- Corrected: the stand-down no longer applies
  to alternate-client arguments, so each
  spelling flags its target. A fixed target,
  another receiver and a clean reassignment stay
  clean. Pinned by
  `test_source_go_alternate_client_concatenated_url_flagged`.

Rule: a stand-down for a shape another pattern
owns must not silence a sink no pattern owns —
the built URL still names the caller's host.

## 2026-12-09 — Cache field split after its colon audited clean

A cache target field on one line flagged, but
splitting after its colon audited clean
fragment by fragment.

- Rejected: `Addr:` then `v`, the inline,
  multi-line-literal, slice-field, master-name
  and concatenated-value spellings produced no
  finding.
- Corrected: a line ending in a cache target
  field's colon joins the next line, so each
  spelling flags its target. A fixed target
  with a request password, a password split
  after its own colon, another options type
  and a clean reassignment stay clean. Pinned
  by `test_source_go_cache_field_colon_split_flagged`.

Rule: a line break after a target field's colon
does not change who chooses the server — the
field is one field, however it is wrapped.

## 2026-12-09 — Fast-client URL drew a spurious SQL title

The SQL pattern's optional leading argument could
cross a closing parenthesis, borrowing the comma
and concatenated string of the next call, so a
fast-client URL built from a request value drew a
spurious SQL title beside the correct SSRF finding.

- Rejected: `fasthttp.Get(nil, "https://" + v)`
  after a request read reported both
  `SQL string formatting` and
  `SSRF-prone dynamic URL`; the post, request-
  constructor, header-setter and command spellings
  borrowed the title the same way.
- Corrected: the leading argument must stay inside
  its own call (one nested connection getter still
  counts), so each spelling reports only its own
  finding. Real string-built SQL with a leading
  connection argument still flags, and a fixed
  target stays clean. Pinned by
  `test_source_sql_title_not_borrowed_by_next_call`.

Rule: an optional argument segment must not cross
its call's closing parenthesis — the next call's
comma is not this call's argument list.

## 2026-12-09 — Built request key drew the SQL title

A handler context's `Query` reads a request key,
not SQL, but a built key matched the SQL pattern
by method-name collision.

- Rejected: `c.Query("pre" + k)` and the
  `GetQuery`, `DefaultQuery` and other context
  receiver spellings reported
  `SQL string formatting`.
- Corrected: the query alternative stands down
  for the usual context receiver names, so each
  spelling stays clean. A database receiver's
  query and a cursor's execute keep flagging.
  Pinned by
  `test_source_gin_query_key_not_sql_formatting`.

Rule: a method name shared with a request reader
is not a database sink — the receiver decides
which one it is.

## 2026-12-09 — Client in an arbitrary variable audited clean

Only `http`, `client` and `*Client` receivers were
known SSRF sinks, so a standard client held under
any other name fetched a request-named URL clean.

- Rejected: `cl := &http.Client{}; cl.Get(v)` after
  a request read reported nothing; the value, alias,
  concatenated, formatted, inline-read, post-form,
  `new`, default-client alias, inline literal, typed
  declaration and multi-line literal spellings
  audited clean the same way.
- Corrected: the client value is remembered from
  its constructor, so each spelling flags
  `SSRF-prone dynamic URL`. Another receiver, a
  fixed target and clean reassignments stay clean.
  Pinned by
  `test_source_go_http_client_arbitrary_variable_flagged`.

Rule: who chooses the URL decides the finding, not
the receiver's name — a remembered constructor
names the sink whatever the variable is called.

## 2026-12-09 — Dialer or resolver in an arbitrary variable audited clean

Only `dialer` and `resolver` receivers were known
network sinks, so a dialer or resolver held under
any other name reached a request-named address
clean.

- Rejected: `d := &net.Dialer{}; d.Dial("tcp", a)`
  and `rs := &net.Resolver{}; rs.LookupHost(ctx, a)`
  after a request read reported nothing; the value,
  context, alias, `new`, inline literal, typed
  declaration, service/port lookup and
  default-resolver alias spellings audited clean
  the same way.
- Corrected: each value is remembered from its
  constructor, so each spelling flags
  `SSRF-prone dynamic network address`. Another
  receiver, a fixed target, a request value riding
  as the network name and a clean reassignment stay
  clean. Pinned by
  `test_source_go_dialer_resolver_arbitrary_variable_flagged`.

Rule: a remembered constructor names the sink
whatever the variable is called — only the address
or host argument is inspected.

## 2026-12-09 — Client in a struct field audited clean

Only known receiver names were network sinks, so a
client, dialer or resolver held in a struct field
under any other field name reached a request-named
target clean.

- Rejected: `s.fetch = &http.Client{}; s.fetch.Get(v)`,
  the composite-literal, multi-line, nested,
  constructor-return and typed-declaration spellings,
  and the dialer and resolver twins reported nothing
  after a request read.
- Corrected: the field path is remembered from its
  assignment or literal (the field name from a
  constructor return or typed declaration), so each
  spelling flags its SSRF title. Another receiver,
  another package, a fixed target, a request value
  as the network name and a clean field reassignment
  stay clean. Pinned by
  `test_source_go_network_value_in_struct_field_flagged`.

Rule: who chooses the target decides the finding,
not the field's name — a remembered assignment
names the sink whatever the field is called.

## 2026-12-09 — Client returned from a helper audited clean

A variable assigned from a helper carried no
constructor to remember, so a client, dialer or
resolver handed back by a helper reached a
request-named target clean.

- Rejected: `cl := newClient(); cl.Get(v)` where the
  helper returns `&http.Client{}` reported nothing;
  the default-client, direct-call, error-pair,
  named-result, method and dialer/resolver spellings
  audited clean the same way.
- Corrected: the helper's declared result type names
  the value, so each spelling flags its SSRF title.
  Another result type, a fixed target, a request
  value as the network name and a clean reassignment
  stay clean. Pinned by
  `test_source_go_network_value_from_helper_flagged`.

Rule: a declared result type names the sink the
helper hands back — the caller's variable needs no
constructor of its own.

## 2026-12-09 — Client in a slice or map audited clean

Only the network value itself was remembered, never
the collection holding it, so a client, dialer or
resolver reached through a slice, array or map
element reached a request-named target clean.

- Rejected: `clients := []*http.Client{{}};
  clients[0].Get(v)` and
  `m := map[string]*http.Client{"a": {}};
  m["a"].Get(v)` after a request read reported
  nothing; the inline literal, make, typed
  declaration, append, element assignment, field,
  struct declaration, helper-returned collection,
  element alias, range and dialer/resolver
  spellings audited clean the same way.
- Corrected: the collection is remembered from its
  literal, make, declaration, assignment, field or
  helper result, so each element spelling flags its
  SSRF title. Another collection, another element
  type, a fixed target, a request value as the
  network name, the range index and a clean
  reassignment stay clean. Pinned by
  `test_source_go_network_value_in_collection_flagged`.

Rule: who chooses the target decides the finding,
not the container — a remembered collection names
every element it holds.

## 2026-12-09 — Helper with a nested call argument audited clean

A helper handing back a client, dialer or resolver
was recognised only when its argument list held no
call of its own, so a nested call argument reached
a request-named target clean.

- Rejected: `newClient(makeCfg()).Get(v)` and
  `wrap(newClient()).Get(v)` after a request read
  reported nothing; the method, two-argument,
  double-wrapped and dialer/resolver spellings
  audited clean the same way.
- Corrected: nested call arguments ride through the
  direct-call pattern, so each spelling flags its
  SSRF title. An unknown or other-typed helper, a
  fixed target and a request value as the network
  name stay clean. Pinned by
  `test_source_go_helper_nested_call_argument_flagged`.

Rule: a declared result type names the sink however
the helper's own arguments are built — a nested call
does not hide the value handed back.

## 2026-12-09 — Client handed in as a parameter audited clean

Only values built or assigned inside the body were
remembered, so a client, dialer or resolver handed
in as a typed parameter — or a collection of them —
reached a request-named target clean.

- Rejected: `func h(r *http.Request, cl *http.Client)`
  with `cl.Get(v)` after a request read reported
  nothing; the value, grouped-name, method, generic,
  multi-line, slice/array/map collection,
  element-alias, range and dialer/resolver spellings
  audited clean the same way.
- Corrected: the parameter type seeds the body at
  the func reset, so each spelling flags its SSRF
  title. Another parameter type, a fixed target, a
  request value as the network name, a func-typed
  parameter and the same name in the next function
  stay clean. Pinned by
  `test_source_go_network_value_parameter_flagged`.

Rule: a declared parameter type names the sink the
caller hands in — the body needs no constructor of
its own.

## 2026-12-09 — Variadic and aliased client parameters audited clean

A variadic parameter holds a slice of its element
type inside the body, and an alias of the client,
dialer or resolver type is that value under another
name, but neither spelling was recognised in a
parameter list.

- Rejected: `clients ...*http.Client` with
  `clients[0].Get(v)`, and `cl *MyClient` where
  `type MyClient = http.Client`, reported nothing
  after a request read; the range, pointer-alias,
  collection-alias, grouped-alias, alias-chain and
  dialer/resolver spellings audited clean the same
  way.
- Corrected: a variadic parameter seeds a collection
  and an alias-typed parameter seeds the aliased
  value or collection, so each spelling flags its
  SSRF title. A defined type without the alias `=`,
  a conflicting alias, a double pointer through a
  pointer alias, a fixed target and a request value
  as the network name stay clean. Pinned by
  `test_source_go_variadic_and_aliased_parameter_flagged`.

Rule: who chooses the target decides the finding,
not the parameter's spelling — a variadic or alias
type names the same sink.

## 2026-12-09 — Closure and named-result clients audited clean

Only a declaration's parameters seeded the body, so a
client, dialer or resolver bound by a closure literal
or by a named result reached a request-named target
clean; an immediate closure even reset the captured
locals like a declaration.

- Rejected: `f := func(cl *http.Client) { cl.Get(v) }`,
  `func(cl *http.Client) { cl.Get(v) }(nil)` and
  `func h(r *http.Request) (cl *http.Client)` with
  `cl.Get(v)` after a request read reported nothing;
  the go, defer, argument, collection, variadic,
  closure named-result, grouped and collection
  named-result and dialer/resolver spellings audited
  clean the same way.
- Corrected: a closure literal binds its parameters
  and named results while capturing the enclosing
  locals, and a declaration's named result seeds its
  body, so each spelling flags its SSRF title. A func
  type with no body, an unnamed result, another type,
  a fixed target and a request value as the network
  name stay clean. Pinned by
  `test_source_go_closure_and_named_result_flagged`.

Rule: who chooses the target decides the finding, not
where the sink is bound — a closure parameter or a
named result names the same value as a parameter.

## 2026-12-09 — Alias-typed client outside parameters audited clean

An alias of the client, dialer or resolver type was
recognised only in a parameter list, so the same
value under its alias name in a variable, struct
field or helper result reached a request-named
target clean.

- Rejected: `var cl *MyClient` with `cl.Get(v)` where
  `type MyClient = http.Client`, a field declared
  `fetch *MyClient`, and a helper declared
  `func newClient() *MyClient` reported nothing after
  a request read; the constructor, new, inline
  literal, collection variable, literal, make, range
  and dialer/resolver spellings audited clean the
  same way.
- Corrected: the alias names the value in every
  position the plain type does, so each spelling
  flags its SSRF title. A defined type without the
  alias `=`, a conflicting alias, a pointer through
  a pointer or collection alias, a fixed target and
  a request value as the network name stay clean.
  Pinned by `test_source_go_alias_typed_value_flagged`.

Rule: an alias is the value under another name in
every position, not only where it is handed in.

## 2026-12-09 — Explicit embedded field audited clean

An embedded client, dialer or resolver was not
recognised in a struct declaration, so the explicit
embedded field spelling reached a request-named
target clean.

- Rejected: `type S struct { *http.Client }` with
  `s.Client.Get(v)` after a request read reported
  nothing; the value, multi-line, alias-embedded,
  nested-struct and dialer/resolver spellings
  audited clean the same way.
- Corrected: the embedded declaration names the
  field, so `s.Client.Get(v)` and its twins flag
  their SSRF titles. Another package's value, a
  defined type without the alias `=`, a conflicting
  field declaration, a fixed target and a request
  value as the network name stay clean. Pinned by
  `test_source_go_embedded_field_explicit_flagged`.

Rule: who chooses the target decides the finding,
not whether the sink is reached through its
embedded field name.

## 2026-12-09 — Promoted embedded method audited clean

The promoted spelling of the same embedded value
was recognised in no position, so a struct value
embedding the client, dialer or resolver reached a
request-named target clean.

- Rejected: `type S struct { *http.Client }` with
  `var s S` and `s.Get(v)` after a request read
  reported nothing; the parameter, receiver,
  closure, named-result, field, helper-result,
  collection, literal and dialer/resolver spellings
  audited clean the same way.
- Corrected: a value whose struct type embeds the
  network value holds the promoted sink, so each
  spelling flags its SSRF title. Another type, a
  defined type, an own method shadowing the
  promoted one, an ambiguous double embedding, a
  fixed target, a request value as the network
  name and a clean reassignment stay clean. Pinned
  by `test_source_go_embedded_promoted_method_flagged`.

Rule: an embedded value's methods are the outer
value's methods — promotion names the same sink.

## 2026-12-09 — Multi-line anonymous struct audited clean

An anonymous struct embedding the client, dialer
or resolver seeded nothing when its type split
across lines, and the assigned and direct literal
spellings seeded nothing at all, so each reached
a request-named target clean.

- Rejected: `var s struct {` / `*http.Client` /
  `}` with `s.Get(v)` after a request read
  reported nothing; the pointer, grouped-name,
  var-block, assigned-literal, direct-literal,
  collection, parameter, closure, field and
  dialer/resolver spellings audited clean the
  same way.
- Corrected: the anonymous type is read whole in
  every position, so each spelling flags its SSRF
  title. Another package's value, a fixed target,
  a request value as the network name and a clean
  reassignment stay clean. Pinned by
  `test_source_go_anonymous_struct_multiline_flagged`.

Rule: a type split across lines is the same type
— line breaks name no new value.

## 2026-12-09 — Type-asserted value audited clean

A type-asserted client, dialer or resolver was
remembered in no position, so the asserted value
reached a request-named target clean.

- Rejected: `cl := x.(*http.Client)` with
  `cl.Get(v)` after a request read reported
  nothing; the comma-ok, direct, alias, embedded,
  anonymous-struct, collection, field, map-element
  and dialer/resolver spellings audited clean the
  same way.
- Corrected: an assertion hands back exactly the
  asserted type, so each spelling flags its SSRF
  title. Another package's value, a defined type
  without the alias `=`, a fixed target, a request
  value as the network name, a collection asserted
  without an element and a clean reassignment stay
  clean. Pinned by
  `test_source_go_type_asserted_value_flagged`.

Rule: who chooses the target decides the finding,
not whether the sink was asserted out of an
interface first.

## 2026-12-09 — Channel-received value audited clean

A client, dialer or resolver received from a
channel was remembered in no position, so the
received value reached a request-named target
clean.

- Rejected: `ch := make(chan *http.Client)` with
  `cl := <-ch` and `cl.Get(v)` after a request
  read reported nothing; the parameter, var,
  direct, range, select, comma-ok, collection,
  embedded, alias, field, helper, asserted,
  closure and dialer/resolver spellings audited
  clean the same way.
- Corrected: a channel hands back exactly its
  element type, so each spelling flags its SSRF
  title. Another package's value, a defined
  element type, a send-only channel, a fixed
  target, a request value as the network name,
  a collection received without an element and
  clean reassignments stay clean. Pinned by
  `test_source_go_channel_received_value_flagged`.

Rule: who chooses the target decides the finding,
not whether the sink arrived over a channel.

## 2026-12-09 — Method value audited clean

A method value taken from a client, dialer or
resolver was remembered in no position, so the
plain call reached a request-named target
clean; a method expression on the type audited
clean the same way.

- Rejected: `get := cl.Get` with `get(v)` after
  a request read reported nothing; the field,
  element, helper, asserted, literal, embedded,
  alias, method-expression and dialer/resolver
  spellings audited clean the same way.
- Corrected: a method value is the sink under a
  plain name, and a method expression's receiver
  rides as its first argument, so each spelling
  flags its SSRF title. Another package's value,
  a defined type, a fixed target, a request
  value as the network name or as the receiver,
  a method of another family and a clean
  reassignment stay clean. Pinned by
  `test_source_go_method_value_flagged`.

Rule: who chooses the target decides the finding,
not whether the sink was detached from its
receiver first.

## 2026-12-09 — Type-switch value audited clean

A client, dialer or resolver bound by a type
switch was remembered in no position, so the
case value reached a request-named target
clean.

- Rejected: `switch cl := x.(type)` with
  `case *http.Client:` and `cl.Get(v)` after a
  request read reported nothing; the init
  statement, one-line, collection, alias,
  embedded, anonymous struct, channel,
  channel-collection, method-value and
  dialer/resolver spellings audited clean the
  same way.
- Corrected: a single-type case binds the
  variable to exactly that type, so each
  spelling flags its SSRF title. A multi-type
  case, the default and nil clauses, another
  package's value, a defined type, a fixed
  target and a method of another family stay
  clean, and a shadowed name's memory is
  restored when the switch closes. Pinned by
  `test_source_go_type_switch_value_flagged`.

Rule: who chooses the target decides the finding,
not whether the sink was asserted out of an
interface by a switch first.

## 2026-12-09 — Channel-collection receive audited clean

A client, dialer or resolver received from an
element of a collection of channels was
remembered in no position, so the received
value reached a request-named target clean.

- Rejected: `chs := []chan *http.Client{...}`
  with `cl := <-chs[0]` and `cl.Get(v)` after
  a request read reported nothing; the map,
  parameter, variadic, var, make, alias type,
  named channel element, field, helper,
  asserted, append, element-assignment, range,
  select, comma-ok, closure, embedded,
  collection-element and dialer/resolver
  spellings audited clean the same way.
- Corrected: an element of a collection of
  channels is the channel itself, so each
  spelling flags its SSRF title. Another
  package's value, a defined element type, a
  send-only element channel, a fixed target, a
  receive from the collection itself, the
  range index and a clean reassignment stay
  clean. Pinned by
  `test_source_go_chan_collection_element_receive_flagged`.

Rule: who chooses the target decides the finding,
not whether the channel arrived inside a
collection first.

## 2026-12-09 — Literal collection range audited clean

Ranging a collection expression that was no
bare remembered name seeded no element memory,
so the element reached a request-named target
clean.

- Rejected: `for _, cl := range
  []*http.Client{{}}` with `cl.Get(v)` after a
  request read reported nothing; the map,
  array, dialer, resolver, interface,
  embedded, alias, make, append, channel
  collection, map-key, nested, method-value,
  helper, asserted and sliced spellings
  audited clean the same way.
- Corrected: the element takes the ranged
  collection's own classification inside the
  loop only, so each spelling flags its SSRF
  title. Another package's or a defined
  element, a fixed target, the index name, a
  wrong-family method and a use after the
  loop stay clean, and a shadowed outer name
  is restored. Pinned by
  `test_source_go_literal_collection_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was held
in a variable before it was ranged.

## 2026-12-09 — Request-data scope leaked

Request-data memory did not scope with the
name it rode on, so taint declared inside a
block or range kept flagging after it and a
clean shadow never gave the outer taint back.

- Rejected: a block declaring `x := v` and
  using it inside flagged the use after the
  block too, a clean block shadow of a
  tainted outer name flagged neither use, and
  brace, init and range declarations of
  request data seeded no taint inside their
  own scope.
- Corrected: taint snapshots and restores
  with the name and seeds at brace, case,
  init and range declarations, so exactly
  the inside use (or the restored outer use)
  flags. A value handed out of the block and
  an assignment to an outer name still flag
  after it. Pinned by
  `test_source_go_taint_scope_clean`.

Rule: who chooses the target decides the
finding, and a name chooses it only inside
the scope that bound it.

## 2026-12-10 — Struct-field method value audited clean

A struct field declared with the exact signature
of a client, dialer or resolver method was
remembered in no position, so calling it through
the struct reached a request-named target clean.

- Rejected: `type S struct { get func(string)
  (*http.Response, error) }` with `s.get(v)`
  after a request read reported nothing; the
  grouped, collection, alias, anonymous struct,
  nested, embedded, dialer and resolver
  spellings audited clean the same way.
- Corrected: a field declared with that exact
  signature holds the fetch or dial on any
  receiver, so each spelling flags its SSRF
  title. An inexact or conflicting field,
  another package's type, a fixed target, the
  bare field name and a clean reassignment of
  that path stay clean. Pinned by
  `test_source_go_struct_field_method_value_flagged`.

Rule: who chooses the target decides the finding,
not whether the sink was declared as a field
first.

## 2026-12-10 — Channel-of-method-value receive audited clean

A method value received from a channel of that
exact signature was remembered in no position,
so the received value reached a request-named
target clean.

- Rejected: `var ch chan func(string)
  (*http.Response, error)` with `get := <-ch`
  and `get(v)` after a request read reported
  nothing; the make, alias, collection element,
  range, select, comma-ok, init, parameter,
  closure, field, helper, asserted, direct-call
  and dialer spellings audited clean the same
  way.
- Corrected: a channel hands back exactly its
  element type, so each spelling flags its SSRF
  title. A send-only or inexact channel, a
  fixed target, a request value as the network
  name, a conflicting type and a clean
  reassignment stay clean. Pinned by
  `test_source_go_channel_method_value_flagged`.

Rule: who chooses the target decides the finding,
not whether the sink arrived over a channel
first.

## 2026-12-10 — Quad-channel receive audited clean

A channel of a channel of a channel of a
channel seeded nothing on receive, so the
triple channel it hands back held no memory
and three more receives reached a
request-named target clean.

- Rejected: `var outer chan chan chan chan
  func(string) (*http.Response, error)` with
  four receives and a call on the last value
  after a request read reported nothing; the
  client, interface, make, grouped, package,
  parameter, closure, field, helper, alias,
  asserted, collection, select, init, range
  and direct spellings audited clean the same
  way.
- Corrected: each receive hands back exactly
  the next inner channel, so each spelling
  flags its SSRF title. A send-only channel
  at any level, an inexact inner signature, a
  fixed target, a conflicting type name, an
  unfinished chain and a clean reassignment
  stay clean. Pinned by
  `test_source_go_quad_channel_receive_flagged`.

Rule: who chooses the target decides the
finding, not how many channels the sink
arrived through first.

## 2026-12-10 — Named nested collection range audited clean

A named nested collection type mapped in no
position, so ranging its literal seeded no
inner collection and the element reached a
request-named target clean, while the
unnamed nested literal flagged.

- Rejected: `type Nested [][]*http.Client`
  with `for _, inner := range Nested{{}}`
  and an inner range calling the element on
  request data reported nothing; the map,
  dialer, resolver, interface, named-inner,
  chain, variable, make, conversion,
  asserted, helper, field, package and
  parameter spellings audited clean the same
  way.
- Corrected: the named type holds exactly
  those inner collections, so each spelling
  flags its SSRF title. Another package's or
  a defined element, a conflicting name, a
  pointer to the collection, a fixed target,
  a wrong-family method, a clean
  reassignment and a use after the loop stay
  clean, and a shadowed outer name comes
  back. Pinned by
  `test_source_go_named_nested_collection_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
was named first.

## 2026-12-10 — Named embedded-element collection range audited clean

A defined collection of an embedding struct
mapped in no position, so ranging its literal
seeded no element and the promoted method
reached a request-named target clean, while
the alias and unnamed spellings flagged.

- Rejected: `type S struct { *http.Client }`
  with `type Clients []S` and
  `for _, s := range Clients{{}}` calling
  `s.Get(v)` after a request read reported
  nothing; the pointer, map, dialer, resolver,
  anonymous-element, chain, variable, make,
  conversion, asserted, helper, field,
  grouped and parameter spellings audited
  clean the same way.
- Corrected: the named type holds exactly
  those elements, so each spelling flags its
  SSRF title. A defined scalar, another
  package's element, a conflicting name, an
  own method shadowing the promoted one, the
  index name, a fixed target, a wrong-family
  method, a clean reassignment and a use
  after the loop stay clean, and a shadowed
  outer name comes back. Pinned by
  `test_source_go_named_embedded_collection_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection of
embedded values was named first.

## 2026-12-10 — Named map-key collection single-name range audited clean

A named map type holding the sink in its key
mapped in no position, so ranging it under a
single name bound no key and reached a
request-named target clean, while the unnamed
map literal flagged.

- Rejected: `type Keys map[*http.Client]string`
  with `for cl := range Keys{}` and `cl.Get(v)`
  after a request read reported nothing; the
  alias, chain, dialer, resolver, interface,
  variable, make, conversion, asserted,
  helper, field, package, grouped and
  parameter spellings audited clean the same
  way.
- Corrected: a single name over a map binds
  its key, so each spelling flags its SSRF
  title. A sink held only in the value,
  another package's or a defined key, a
  conflicting name, a fixed target, a
  wrong-family method, a clean reassignment
  and a use after the loop stay clean, and a
  shadowed outer name comes back. Pinned by
  `test_source_go_named_map_key_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the map holding it as a
key was named first.

## 2026-12-10 — Two-name map-key range audited clean

Ranging a map under two names bound the
value but seeded no key, so the first name
reached a request-named target clean, while
the single-name spelling flagged.

- Rejected: `for cl, _ := range Keys{}`
  with `type Keys map[*http.Client]string`
  and `cl.Get(v)` after a request read
  reported nothing; the unnamed, alias,
  chain, dialer, resolver, interface,
  variable, make, conversion, asserted,
  helper, field, package and parameter
  spellings audited clean the same way.
- Corrected: the first of two names is the
  key, so each spelling flags its SSRF
  title. A sink held only in the value,
  another package's or a defined key, a
  conflicting name, a fixed target, a
  wrong-family method, a clean
  reassignment and a use after the loop
  stay clean, and a shadowed outer name
  comes back. Pinned by
  `test_source_go_two_name_map_key_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the map key was bound
beside its value.

## 2026-12-10 — Embedded-struct map key audited clean

A struct embedding the sink spelled as a
map key seeded nothing in either range
spelling, so its promoted method reached a
request-named target clean, while the same
struct as a collection element flagged.

- Rejected: `type S struct { *http.Client }`
  with `for s := range map[S]string{}` and
  `s.Get(v)` after a request read reported
  nothing; the pointer, named, anonymous,
  chain, dialer, resolver, variable, make,
  conversion, asserted, helper, field,
  package, parameter and two-name spellings
  audited clean the same way.
- Corrected: the key promotes exactly that
  sink, so each spelling flags its SSRF
  title. A defined scalar, another
  package's element, a conflicting name, an
  own method shadowing the promoted one, a
  fixed target, a wrong-family method, a
  clean reassignment and a use after the
  loop stay clean, and a shadowed outer
  name comes back. Pinned by
  `test_source_go_embedded_map_key_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the embedded value
arrived as a map key.

## 2026-12-10 — Package embedded collection audited clean

A package-level var holding a collection of
an embedding struct seeded nothing in any
body, so ranging or indexing it reached a
request-named target clean, while the same
collection declared locally flagged.

- Rejected: `type Clients []S` with
  `var cs Clients` at package level and
  `for _, s := range cs` with `s.Get(v)`
  after a request read reported nothing;
  the initializer, unnamed, map, alias,
  chain, dialer, resolver, grouped and
  multi-name spellings audited clean the
  same way.
- Corrected: the element promotes exactly
  that sink, so each spelling flags its
  SSRF title. Another package's element, a
  conflicting type or var, an own method
  shadowing the promoted one, the index
  name, a fixed target, a wrong-family
  method, a clean reassignment and a
  shadowing parameter or local stay clean.
  Pinned by
  `test_source_go_package_embedded_collection_flagged`.

Rule: who chooses the target decides the
finding, not whether the embedded
collection was declared at package level.

## 2026-12-10 — Unnamed map variable audited clean

A variable holding an unnamed map type
seeded no key, so ranging it under one
name or two reached a request-named target
clean, while ranging the unnamed literal
and a named map variable flagged.

- Rejected: `ks := map[*http.Client]string{}`
  with `for cl := range ks` and `cl.Get(v)`
  after a request read reported nothing;
  the typed, make, conversion, copy,
  grouped, dialer, resolver, interface,
  embedded-key and package spellings
  audited clean the same way.
- Corrected: the key type is exact either
  way, so each spelling flags its SSRF
  title. A sink held only in the value,
  another package's or a defined key, a
  conflicting package var, a fixed target,
  a wrong-family method, a clean
  reassignment and a use after the loop
  stay clean, and a shadowed outer name
  comes back. Pinned by
  `test_source_go_unnamed_map_variable_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the map holding it as
a key was named first.

## 2026-12-10 — Package plain collection audited clean

A package-level var holding a plain
collection of the sink seeded nothing in any
body, so ranging or indexing it reached a
request-named target clean, while the same
collection declared locally flagged.

- Rejected: `var cs []*http.Client` at
  package level with `for _, cl := range cs`
  and `cl.Get(v)` after a request read
  reported nothing; the named, chain, alias,
  array, map, initializer, make, conversion,
  asserted, copy, append, slice, grouped,
  multi-name, interface, dialer and resolver
  spellings audited clean the same way.
- Corrected: the element is the sink either
  way, so each spelling flags its SSRF
  title. Another package's or a defined
  element, a conflicting var, a pointer to
  the collection, the index name, a fixed
  target, a wrong-family method, a clean
  reassignment and a shadowing parameter or
  local stay clean. Pinned by
  `test_source_go_package_plain_collection_flagged`.

Rule: who chooses the target decides the
finding, not whether the plain collection
was declared at package level.

## 2026-12-10 — Package scalar audited clean

A package-level var holding the sink itself
seeded nothing in any body, so using it
reached a request-named target clean, while
the same value declared locally flagged.

- Rejected: `var cl *http.Client` at
  package level with `cl.Get(v)` after a
  request read reported nothing; the
  constructor, new, default, alias,
  asserted, copy, element, grouped,
  multi-name, embedded, anonymous,
  interface, dialer and resolver spellings
  audited clean the same way.
- Corrected: the value is the sink either
  way, so each spelling flags its SSRF
  title. Another package's or a defined
  value, a conflicting var, a pointer to an
  interface, an own method shadowing the
  promoted one, a fixed target, a
  wrong-family method, a clean reassignment
  and a shadowing parameter stay clean, and
  a shadowed outer name comes back. Pinned
  by `test_source_go_package_scalar_flagged`.

Rule: who chooses the target decides the
finding, not whether the sink itself was
declared at package level.

## 2026-12-10 — Unnamed map position audited clean

An unnamed map type spelled in an asserted,
helper-return, field or parameter position
seeded no key, so ranging it reached a
request-named target clean, while the named
map type in each position flagged.

- Rejected: `ks := x.(map[*http.Client]string)`
  with `for cl := range ks` and `cl.Get(v)`
  after a request read reported nothing; the
  direct and two-value asserted, helper,
  pair, named-result, method, field, grouped,
  parameter, named-result parameter and
  closure spellings audited clean the same
  way.
- Corrected: the key type is exact either
  way, so each spelling flags its SSRF
  title. A sink held only in the value,
  another package's or a defined key, a
  fixed target, a wrong-family method and a
  clean reassignment stay clean. Pinned by
  `test_source_go_unnamed_map_position_range_flagged`.

Rule: who chooses the target decides the
finding, not whether the map holding it as
a key was named in that position first.

## 2026-12-10 — Package helper var audited clean

A package-level var initialized from a
helper call seeded nothing in any body, so
using it reached a request-named target
clean, while the same helper result held
locally flagged.

- Rejected: `var cl = newClient()` at
  package level with `cl.Get(v)` after a
  request read reported nothing; the
  collection, named, pair, grouped,
  multi-name, selector, alias, embedded,
  interface, nested, map-key, dialer and
  resolver spellings audited clean the same
  way.
- Corrected: the helper result is the sink
  either way, at its own index in a pair,
  so each spelling flags its SSRF title.
  Another package's or a defined value, an
  unknown helper, a conflicting var, the
  wrong pair name, a fixed target, a
  wrong-family method, a clean reassignment
  and a shadowing parameter stay clean.
  Pinned by
  `test_source_go_package_helper_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper result was
stored at package level first.

## 2026-12-10 — Package channel var audited clean

A package-level var typed as a channel of
the sink seeded nothing in any body, so
receiving from it reached a request-named
target clean, while the same channel held
locally flagged.

- Rejected: `var ch chan *http.Client` at
  package level with `cl := <-ch` and
  `cl.Get(v)` after a request read reported
  nothing; the make, named, grouped,
  multi-name, copy, receive-only, embedded,
  interface, method-value, collection,
  nested-channel, dialer, resolver and
  asserted spellings audited clean the same
  way.
- Corrected: the element type is exact
  either way, so each spelling flags its
  SSRF title. A send-only channel, another
  package's or a defined element, a
  conflicting var, a fixed target, a
  wrong-family method, a clean reassignment
  and a shadowing parameter stay clean.
  Pinned by
  `test_source_go_package_channel_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel holding it
was declared at package level first.

## 2026-12-10 — Package helper channel var audited clean

A package-level var initialized from a
helper returning a channel of the sink
seeded nothing in any body, so receiving
from it reached a request-named target
clean, while the same helper result held
locally flagged.

- Rejected: `var ch = mk()` at package
  level, with `mk` returning
  `chan *http.Client`, and `cl := <-ch`
  with `cl.Get(v)` after a request read
  reported nothing; the pair, grouped,
  selector, interface, method-value,
  collection, nested-channel and resolver
  spellings audited clean the same way.
- Corrected: the helper result is the
  channel either way, at its own index in
  a pair, so each spelling flags its SSRF
  title. An unknown helper, a send-only
  channel, another package's element, the
  wrong pair name, a fixed target and a
  clean reassignment stay clean. Pinned by
  `test_source_go_package_helper_channel_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper's channel
was stored at package level first.

## 2026-12-10 — Package channel collection element var audited clean

A package-level var initialized from an
element of a package channel collection
seeded nothing in any body, so receiving
from it reached a request-named target
clean, while the same element held locally
flagged.

- Rejected: `var chs []chan *http.Client`
  with `var ch = chs[0]`, `cl := <-ch` and
  `cl.Get(v)` after a request read reported
  nothing; the map, reverse-order, grouped,
  named, helper-collection, copy, interface,
  method-value, nested, channel-collection,
  dialer, comma-ok, multi-name and chained
  spellings audited clean the same way.
- Corrected: the element is the channel
  either way, so each spelling flags its
  SSRF title. Another package's or a
  send-only element, a conflicting var, an
  unknown collection, a slice read, the
  comma-ok name, a fixed target, a
  wrong-family method and a clean
  reassignment stay clean. Pinned by
  `test_source_go_package_channel_collection_element_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel was read
out of a package collection first.

## 2026-12-10 — Package outer channel receive var audited clean

A package-level var initialized by
receiving from a package outer channel
seeded nothing in any body, so receiving
from it reached a request-named target
clean, while the same receive held locally
flagged.

- Rejected: `var outer chan chan *http.Client`
  with `var ch = <-outer`, `cl := <-ch` and
  `cl.Get(v)` after a request read reported
  nothing; the parenthesised, spaced,
  reverse-order, grouped, named, helper,
  copy, interface, method-value, collection,
  chained, cross-store and dialer spellings
  audited clean the same way.
- Corrected: the receive hands over the
  inner channel either way, so each spelling
  flags its SSRF title. Another package's
  element, a send-only outer or inner
  channel, a conflicting var, an unknown
  outer, the comma-ok name, a fixed target
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_package_outer_channel_receive_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel arrived
through a package outer channel first.

## 2026-12-10 — No-space var declaration audited clean

A var declaration written without the
usual spaces parsed in no package store,
so the value seeded nothing in any body
and reached a request-named target clean,
while the spaced spelling flagged.

- Rejected: `var cl=&http.Client{}` with
  `cl.Get(v)` after a request read reported
  nothing; the copy, helper, channel-make,
  collection, embedded, `var(cl ...)`
  grouped, tab-after-var, grouped-entry,
  semicolon, multi-name, comma-ok,
  interface, method-value, method-value
  channel, nested-helper and local grouped
  spellings audited clean the same way.
- Corrected: spacing is not part of the
  declaration, so each spelling flags its
  SSRF title. Another package's value, an
  unknown initializer, a conflicting var,
  a fixed target, a wrong-family method
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_no_space_var_declaration_flagged`.

Rule: who chooses the target decides the
finding, not whether the declaration was
spaced the usual way.

## 2026-12-10 — Package channel receive var audited clean

A package-level var initialized by
receiving the sink itself from a package
channel seeded nothing in any body, so it
reached a request-named target clean,
while the same receive held locally
flagged; only a channel var received
across stores was seeded.

- Rejected: `var ch chan *http.Client`
  with `var cl = <-ch` and `cl.Get(v)`
  after a request read reported nothing;
  the parenthesised, spaced, reverse-order,
  grouped, helper-channel, copy, named,
  alias-element, channel-collection
  element, cross-store channel, chained
  copy, comma-ok, dialer, resolver,
  interface, embedded, plain-collection
  and method-value spellings audited clean
  the same way.
- Corrected: the receive hands over the
  value either way, so each spelling flags
  its SSRF title. A send-only channel,
  another package's element, an unknown
  channel, a conflicting var, the comma-ok
  name, a fixed target, a wrong-family
  method and a clean reassignment stay
  clean. Pinned by
  `test_source_go_package_channel_receive_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the value arrived
through a package channel first.

## 2026-12-10 — Package repeated receive var audited clean

A package-level var initialized by
receiving repeatedly through a package
outer channel seeded nothing in any body,
so it reached a request-named target
clean, while the same repeated receive
held locally, or through an intermediate
package channel var, flagged; only a
single receive was seeded.

- Rejected: `var outer chan chan
  *http.Client` with `var cl = <-<-outer`
  and `cl.Get(v)` after a request read
  reported nothing; the parenthesised,
  spaced, reverse-order, grouped, helper,
  named, alias-element, outer-collection
  element, received-collection element,
  triple, quad, chained copy, comma-ok,
  multi-name, dialer, interface, embedded,
  plain-collection and method-value
  spellings audited clean the same way.
- Corrected: each receive hands over the
  next channel either way, so each
  spelling flags its SSRF title. A
  send-only channel at either depth,
  another package's element, an unknown
  channel, a conflicting var, the comma-ok
  name, a fixed target, a wrong-family
  method and a clean reassignment stay
  clean. Pinned by
  `test_source_go_package_repeated_receive_var_flagged`.

Rule: who chooses the target decides the
finding, not how many package channels
the value arrived through first.

## 2026-12-10 — Package method value copy and element audited clean

A package-level method-value var
initialized from another such package
var, or from an element of a package
collection of them, seeded nothing in
any body, so it reached a request-named
target clean, while the same copy or
element read held locally flagged.

- Rejected: `var gets []func(string)
  (*http.Response, error)` with
  `var get = gets[0]` and `get(v)` after
  a request read reported nothing; the
  map element, reverse-order, grouped,
  copy, copy chain, collection copy,
  received collection, received copy,
  named collection, named element,
  copied collection, comma-ok, multi-name
  and dial spellings audited clean the
  same way.
- Corrected: the copy or element hands
  over the fetch either way, so each
  spelling flags its SSRF title. An
  unknown source, another signature, a
  conflicting var or collection, an
  element of a scalar, the comma-ok name,
  a fixed target and a clean reassignment
  stay clean. Pinned by
  `test_source_go_package_method_value_copy_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the fetch arrived
through another package var first.

## 2026-12-10 — No-space package var assignment audited clean

A package-level var assigned with no space
before the equals sign seeded nothing in
any body, so it reached a request-named
target clean, while the same assignment
spaced flagged.

- Rejected: `var ch=chs[0]` over a package
  channel collection, `cl := <-ch` and
  `cl.Get(v)` after a request read reported
  nothing; the scalar, plain collection,
  embedded collection, map, make-channel,
  outer-receive, grouped, multi-name,
  comma-ok, helper, nested collection,
  method-value channel and dialer spellings
  audited clean the same way.
- Corrected: the initializer is the same
  either way, so each spelling flags its
  SSRF title. Another package's value, a
  conflicting var, an unknown collection, a
  send-only element, the comma-ok name, a
  fixed target and a clean reassignment
  stay clean. Pinned by
  `test_source_go_package_no_space_var_flagged`.

Rule: who chooses the target decides the
finding, not whether a space rode before
the equals sign.

## 2026-12-10 — Parenthesised operand package var audited clean

A package-level var initialized from a
parenthesised operand seeded nothing in
any body, so receiving from it reached a
request-named target clean, while the bare
operand and the same spelling held locally
flagged.

- Rejected: `var chs []chan *http.Client`
  with `var ch = (chs)[0]`, `cl := <-ch`
  and `cl.Get(v)` after a request read
  reported nothing; the map, outer-receive,
  spaced, doubled, slice, grouped,
  reverse-order, named, interface,
  method-value, dialer, comma-ok,
  multi-name and chained spellings audited
  clean the same way.
- Corrected: the parentheses hand over the
  same channel or collection either way, so
  each spelling flags its SSRF title.
  Another package's or a send-only element,
  a send-only outer channel, a conflicting
  var, an unknown operand, a slice read as
  a channel, the comma-ok name, a fixed
  target and a clean reassignment stay
  clean. Pinned by
  `test_source_go_package_parenthesised_operand_var_flagged`.

Rule: who chooses the target decides the
finding, not whether the operand rode in
parentheses first.

## 2026-12-10 — Package double receive var audited clean

A package-level var initialized by
receiving twice through a package triple
outer channel seeded nothing in any body,
so receiving from it reached a
request-named target clean, while the
same double receive held locally, and a
single receive from a package outer
channel, flagged; only one cross-store
receive was seeded.

- Rejected: `var outer chan chan chan
  *http.Client` with `var ch = <-<-outer`,
  `cl := <-ch` and `cl.Get(v)` after a
  request read reported nothing; the
  parenthesised, spaced, grouped,
  reverse-order, named, helper, interface,
  method-value, dialer,
  element-of-collection,
  quad-to-channel-of-channel, multi-name
  and copy-chain spellings audited clean
  the same way.
- Corrected: each receive hands over the
  next channel either way, so each
  spelling flags its SSRF title. A
  send-only channel at any depth, another
  package's element, an unknown outer, a
  conflicting var, the comma-ok name, a
  fixed target, a wrong-family method and
  a clean reassignment stay clean. Pinned
  by
  `test_source_go_package_double_receive_var_flagged`.

Rule: who chooses the target decides the
finding, not how many package channels
the channel arrived through first.

## 2026-12-10 — Package method helper/literal var audited clean

A package-level method-value var
initialized from a helper returning the
exact sink signature, or from a literal
spelling of the fetch or dial, seeded
nothing in any body, so it reached a
request-named target clean, while the
same var typed as the signature, or
copied from another such package var,
flagged.

- Rejected: `func mk() func(string)
  (*http.Response, error)` with
  `var get = mk()` and `get(v)` after a
  request read reported nothing, and
  `var get = http.Get` the same; the
  named and collection helper results,
  pair and named-result spellings, helper
  element, net.Dial, remembered package,
  interface, embedded, element, field,
  helper, asserted, literal and new
  receivers, typed collection literal,
  make, append, map and named collection,
  literal element, conversion, assertion,
  grouped and multi-name spellings
  audited clean the same way.
- Corrected: the helper or literal hands
  over the fetch either way, so each
  spelling flags its SSRF title. Another
  package's func, a wrong-family method,
  an unknown receiver, a helper returning
  another signature or declared
  conflictingly, net.LookupHost, the
  pair's other name, a conflicting var, a
  fixed target and a clean reassignment
  stay clean. Pinned by
  `test_source_go_package_method_helper_literal_flagged`.

Rule: who chooses the target decides the
finding, not whether the fetch was spelled
as a type, a helper result or a literal
first.

## 2026-12-10 — Unnamed nested collection audited clean

An unnamed nested collection held in a
package or local var, parameter, field or
helper result seeded in no position, so
ranging or indexing it reached a
request-named target clean, while the
named type and the unnamed literal ranged
directly flagged; only the named spelling
seeded the inner collection.

- Rejected: `var grid [][]*http.Client`
  with ranging `grid` then its row and
  `cl.Get(v)` after a request read
  reported nothing; the literal, make,
  map, row and double index, parameter,
  helper and pair, field, asserted,
  conversion, slice, append, dialer and
  interface spellings seeded nothing the
  same way.
- Corrected: the inner element type is
  exact either way, so each spelling flags
  while another package's or a defined
  element, a fixed target, a wrong-family
  method and a clean reassignment stay
  clean. Pinned by
  `test_source_go_unnamed_nested_collection_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
type was given a name first.

## 2026-12-10 — Local method helper/literal var audited clean

A local method-value var initialized from
a helper returning the exact sink
signature, or from a literal spelling of
the fetch or dial, seeded nothing, so it
reached a request-named target clean,
while the same var at package level, or
taken from a remembered receiver, flagged.

- Rejected: `func mk() func(string)
  (*http.Response, error)` with
  `get := mk()` and `get(v)` after a
  request read reported nothing, and
  `get := http.Get` the same; the pair
  helper result, net.Dial, copy,
  multi-name, asserted
  and conversion spellings seeded nothing
  the same way.
- Corrected: the helper or literal hands
  over the fetch either way, so each
  spelling flags while another package's
  func, a helper returning another
  signature, net.LookupHost, a fixed
  target and a clean reassignment stay
  clean. Pinned by
  `test_source_go_local_method_helper_literal_flagged`.

Rule: who chooses the target decides the
finding, not whether the fetch was held
locally or at package level first.

## 2026-12-11 — Received nested collection audited clean

A nested collection received from a channel
holding one seeded in no position, so ranging
or indexing it reached a request-named target
clean, while the same collection held in a
var, and a plain collection received the same
way, flagged; only the held spelling seeded
the inner collection.

- Rejected: `var ch chan [][]*http.Client`
  with `grid := <-ch` and ranging `grid` then
  its row and `cl.Get(v)` after a request read
  reported nothing; the package, double
  receive, named, map, dialer, interface,
  parameter, helper, field, element, asserted,
  make, direct range, select, comma-ok and
  copy spellings seeded nothing the same way.
- Corrected: the receive hands over the nested
  collection either way, so each spelling flags
  while a send-only channel, another package's
  element, an unknown channel, the comma-ok
  name, a conflicting var, a fixed target, a
  wrong-family method, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_received_nested_collection_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested collection
arrived through a channel first.

## 2026-12-11 — Double-received channel collection audited clean

A channel collection double-received through
an outer channel seeded in no position, so
receiving from its element reached a
request-named target clean, while a single
receive into the same collection flagged; only
the single receive seeded the collection.

- Rejected: `var outer chan chan []chan
  *http.Client` with `coll := <-<-outer` and
  `cl := <-coll[0]` and `cl.Get(v)` after a
  request read reported nothing; the package,
  interface, method-value, named, helper,
  field, element, range and select spellings
  seeded nothing the same way.
- Corrected: each receive hands over the next
  value either way, so each spelling flags
  while a send-only channel at either depth,
  another package's element, an unknown outer,
  a conflicting var, a fixed target, a
  wrong-family method and clean reassignments
  stay clean. Pinned by
  `test_source_go_double_receive_channel_collection_flagged`.

Rule: who chooses the target decides the
finding, not how many outer channels the
channel collection arrived through first.

## 2026-12-11 — Triple-received nested collection audited clean

A nested collection triple-received through
two outer channels seeded in no position, so
ranging or indexing it reached a
request-named target clean, while a double
receive into the same collection flagged;
only the double receive seeded the inner
collection.

- Rejected: `var outer chan chan chan
  [][]*http.Client` with
  `grid := <-<-<-outer` and ranging `grid`
  then its row and `cl.Get(v)` after a
  request read reported nothing; the
  package, element, named, map, dialer,
  interface, parameter, helper, field,
  asserted, make, direct range, select,
  comma-ok and received-channel spellings
  seeded nothing the same way.
- Corrected: each receive hands over the
  next value either way, so each spelling
  flags while a send-only channel at any
  depth, another package's element, an
  unknown outer, the comma-ok name, a
  conflicting var, a fixed target, a
  wrong-family method, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_triple_receive_nested_collection_flagged`.

Rule: who chooses the target decides the
finding, not how many outer channels the
nested collection arrived through first.

## 2026-12-11 — Received-element nested collection audited clean

A nested collection received from an element
of a received channel collection seeded in
no position, so ranging or indexing it
reached a request-named target clean, while
the same spelling for a scalar or a plain
collection, and an element of a held channel
collection, flagged; only those spellings
seeded the inner collection.

- Rejected: `var outer chan []chan
  [][]*http.Client` with
  `var grid = <-(<-outer)[0]` and ranging
  `grid` then its row and `cl.Get(v)` after
  a request read reported nothing; the
  local, named, map, interface, parameter,
  helper, field, asserted, make, direct
  range, select, comma-ok, copy and
  received-collection spellings seeded
  nothing the same way.
- Corrected: receiving the collection first
  hands over the same element either way,
  so each spelling flags while a send-only
  element channel, another package's
  element, an unknown outer, a conflicting
  var, a fixed target, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_received_element_nested_collection_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel collection
was received before its element was read.

## 2026-12-11 — Direct double-index sink audited clean

A nested collection element reached straight
at the sink seeded no finding, so indexing
twice reached a request-named target clean,
while assigning the element first, and the
single index, flagged; only those spellings
reached the sink.

- Rejected: `var grid [][]*http.Client` with
  `grid[0][0].Get(v)` after a request read
  reported nothing; the map, field, helper,
  received, literal, interface, dialer and
  resolver spellings seeded nothing the same
  way.
- Corrected: indexing twice hands over the
  same element either way, so each spelling
  flags while another package's element, an
  unknown grid, a fixed target, a
  wrong-family method, a shadow and a clean
  reassignment stay clean. Pinned by
  `test_source_go_direct_double_index_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested element was
assigned before it fetched.

## 2026-12-11 — One-line double-receive select audited clean

A select case double-receiving and acting on
the same line seeded nothing, so the trailing
statement reached a request-named target
clean, while the same body on the next line,
and a single receive on one line, flagged;
only those spellings split at the case colon.

- Rejected: `var outer chan chan
  []chan *http.Client` with `select { case
  coll := <-<-outer: cl := <-coll[0];
  cl.Get(v) }` after a request read reported
  nothing; the nested, triple-receive and
  received-element spellings seeded nothing
  the same way.
- Corrected: the case colon ends the receive
  either way, so each spelling flags while
  an unknown outer, a send-only inner
  channel and a fixed target stay clean.
  Pinned by
  `test_source_go_one_line_double_receive_select_flagged`.

Rule: who chooses the target decides the
finding, not whether the select body shared
the case line.

## 2026-12-11 — Quadruple-received nested collection audited clean

A nested collection quadruple-received
through three outer channels seeded in no
position, so ranging or indexing it reached a
request-named target clean, while a triple
receive into the same collection flagged;
only the triple receive seeded the inner
collection.

- Rejected: `var outer chan chan chan chan
  [][]*http.Client` with
  `grid := <-<-<-<-outer` and ranging `grid`
  then its row and `cl.Get(v)` after a request
  read reported nothing; the package,
  element, named, map, dialer, interface,
  parameter, helper, field, asserted, make,
  direct range, select, comma-ok,
  received-channel and receive-only spellings
  seeded nothing the same way.
- Corrected: each receive hands over the
  next value either way, so each spelling
  flags while a send-only channel at any
  depth, another package's element, an
  unknown outer, the comma-ok name, a
  conflicting var, a fixed target, a
  wrong-family method, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_quadruple_receive_nested_collection_flagged`.

Rule: who chooses the target decides the
finding, not how many outer channels the
nested collection arrived through first.

## 2026-12-11 — Double-received element nested collection audited clean

A nested collection received from an element
of a double-received channel collection
seeded in no position, so ranging or
indexing it reached a request-named target
clean, while an element of a
single-received collection flagged; only
the single receive seeded the inner
collection.

- Rejected: `var outer chan chan []chan
  [][]*http.Client` with
  `var grid = <-(<-<-outer)[0]` and ranging
  `grid` then its row and `cl.Get(v)` after a
  request read reported nothing; the local,
  named, map, interface, parameter, helper,
  field, asserted, make, direct range,
  select, comma-ok, copy,
  received-collection and receive-only
  spellings seeded nothing the same way.
- Corrected: receiving the collection first
  hands over the same element either way,
  so each spelling flags while a send-only
  channel at any depth, another package's
  element, an unknown outer, a conflicting
  var, a fixed target, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_double_received_element_nested_collection_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel collection
was received twice before its element was
read.

## 2026-12-11 — Received-element held channel audited clean

A channel taken as an element of a
received channel collection, held in a
variable and then received from, seeded
nothing in any position, so ranging the
received nested collection reached a
request-named target clean, while the
same element received in one line
flagged; only the one-line spelling
seeded the held channel.

- Rejected: `var outer chan []chan
  [][]*http.Client` with
  `mid := (<-outer)[0]` and
  `grid := <-mid` and ranging `grid`
  then its row and `cl.Get(v)` after a
  request read reported nothing; the
  named, map, dialer, interface,
  parameter, helper, field, asserted,
  make, comma-ok, mid-chain and
  receive-only spellings seeded nothing
  the same way.
- Corrected: receiving from the held
  element hands over the same nested
  collection either way, so each
  spelling flags while a send-only
  element channel, another package's
  element, an unknown outer, a fixed
  target, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_received_element_held_channel_flagged`.

Rule: who chooses the target decides the
finding, not whether the received
element was held in a variable first.

## 2026-12-11 — Package field received-element audited clean

A nested collection received from an
element of a received package field
channel collection, held in a
package-level var, seeded nothing, so
ranging it reached a request-named
target clean, while the same spelling
for a plain channel var, and the same
field spelling received locally,
flagged; only the plain-var and local
spellings seeded the package var.

- Rejected: `type S struct { Outer
  chan []chan [][]*http.Client }` with
  `var s S` and
  `var grid = <-(<-s.Outer)[0]` and
  ranging `grid` then its row and
  `cl.Get(v)` after a request read
  reported nothing; the named, map,
  dialer, interface, copy and embedded
  spellings seeded nothing the same way.
- Corrected: receiving the collection
  first hands over the same element
  either way, so each spelling flags
  while a send-only element channel,
  another package's element, an unknown
  outer, a conflicting var, a fixed
  target and clean reassignments stay
  clean. Pinned by
  `test_source_go_package_field_received_element_nested_collection_flagged`.

Rule: who chooses the target decides the
finding, not whether the received
channel collection lives in a package
field.

## 2026-12-11 — Package named-var held received-element audited clean

A channel taken as an element of a
received channel collection, held in a
package-level var and then received from
in a body, seeded nothing, so ranging
the received nested collection reached
a request-named target clean, while the
same element received in one line, and
the same spelling received locally,
flagged; only the plain-var and local
spellings seeded the package var.

- Rejected: `var outer chan []chan
  [][]*http.Client` with
  `var mid = (<-outer)[0]` and
  `grid := <-mid` and ranging `grid`
  then its row and `cl.Get(v)` after a
  request read reported nothing; the
  field, named, map, dialer, interface,
  comma-ok, copy and embedded spellings
  seeded nothing the same way.
- Corrected: receiving from the held
  element hands over the same nested
  collection either way, so each spelling
  flags while a send-only element
  channel, another package's element,
  an unknown outer, a fixed target, a
  shadow and clean reassignments stay
  clean. Pinned by
  `test_source_go_package_named_var_received_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the received
element was held in a package-level var
first.

## 2026-12-11 — Helper and asserted struct field received-element audited clean

A channel taken as an element of a
received channel collection held in a
helper result's field, or in an asserted
value's field, seeded nothing, so ranging
the received nested collection reached
a request-named target clean, while the
same element taken from a plain field
flagged; only the plain-field spelling
seeded the helper and asserted spellings.

- Rejected: `type S struct { Outer
  chan []chan [][]*http.Client }` with
  `func mk() S` and
  `mid := (<-mk().Outer)[0]` and
  `grid := <-mid` and ranging `grid`
  then its row and `cl.Get(v)` after a
  request read reported nothing; the
  asserted `(<-x.(S).Outer)[0]`, one-line,
  named, map, dialer, interface, comma-ok
  and embedded spellings seeded nothing
  the same way.
- Corrected: receiving from the held
  element hands over the same nested
  collection either way, so each spelling
  flags while a send-only element
  channel, another package's element,
  an unknown field, a fixed target and
  clean reassignments stay clean. Pinned by
  `test_source_go_helper_asserted_field_received_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the received
element's struct came from a helper
call or an assertion.

## 2026-12-13 — Package helper/asserted received-element audited clean

A channel taken as an element of a
received channel collection held in a
helper result, an asserted value, or a
field of either, then held in a
package-level var and received from in a
body, seeded nothing, so ranging the
received nested collection reached a
request-named target clean, while the
same element held locally, and the plain
package var spelling, flagged; only the
plain, field and local spellings seeded
the package var.

- Rejected: `type S struct { Outer
  chan []chan [][]*http.Client }` with
  `func mk() S` and
  `var mid = (<-mk().Outer)[0]` and
  `grid := <-mid` and ranging `grid`
  then its row and `cl.Get(v)` after a
  request read reported nothing; the
  asserted `(<-x.(S).Outer)[0]`,
  helper `(<-mk())[0]`, asserted
  `(<-x.(chan []chan [][]*http.Client))[0]`,
  named, map, dialer, interface,
  comma-ok, copy, embedded and
  receive-only spellings seeded nothing
  the same way.
- Corrected: receiving from the held
  element hands over the same nested
  collection either way, so each spelling
  flags while a send-only element
  channel, another package's element, an
  unknown field or helper, a fixed
  target, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_package_helper_asserted_received_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the received
element's channel collection came from a
helper call or an assertion before it was
held in a package-level var.

## 2026-12-13 — Ranging a nested channel audited clean

Ranging a channel holding a nested
collection seeded nothing, so ranging
the bound grid reached a request-named
target clean, while receiving from the
same channel, ranging a channel of
clients or of collections, and a select
case receiving the grid all flagged; the
range seeding read the plain channel
shapes only and never the nested ones.

- Rejected: `var ch chan [][]*http.Client`
  with `for grid := range ch` and ranging
  `grid` then its row and `cl.Get(v)`
  after a request read reported nothing;
  the field, helper, asserted, held
  element, named, map, dialer, interface,
  copy, direct index, receive-only and
  deeper outer channel spellings seeded
  nothing the same way.
- Corrected: ranging a channel binds each
  received value either way, so each
  spelling flags while a send-only
  channel, another package's element, an
  unknown channel, a fixed target, a
  shadow and clean reassignments stay
  clean. Pinned by
  `test_source_go_range_nested_channel_flagged`.

Rule: who chooses the target decides the
finding, not whether the nested
collection was received or ranged out of
its channel.

## 2026-12-13 — Package collection element audited clean

A channel taken as an element of a
channel collection, then held in a
package-level var and received from in a
body, seeded nothing, so ranging the
received nested collection reached a
request-named target clean, while the
same element held locally, and an element
of a received collection held in a
package var, flagged; only the plain
channel families read a bare package
collection element, and no family read
the field, helper or asserted spellings.

- Rejected: `var coll []chan
  [][]*http.Client` with
  `var mid = coll[0]` and `grid := <-mid`
  and ranging `grid` then its row and
  `cl.Get(v)` after a request read
  reported nothing; the field, helper,
  asserted, named, map, array, dialer,
  interface, comma-ok, copy, embedded and
  receive-only spellings seeded nothing
  the same way.
- Corrected: taking the element hands
  over the channel itself either way, so
  each spelling flags while a send-only
  element channel, another package's
  element, an unknown collection, field
  or helper, a fixed target, a shadow and
  clean reassignments stay clean. Pinned
  by
  `test_source_go_package_collection_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the element channel
was held in a package-level var before it
was received from.

## 2026-12-13 — Pointer to a channel audited clean

A pointer to a channel seeded nothing,
so receiving from the dereferenced
pointer, ranging it, or holding the
dereferenced channel reached a
request-named target clean, while the
plain channel spelling flagged; no
channel type or expression reading
stripped the pointer.

- Rejected: `var pch *chan
  [][]*http.Client` with `grid := <-*pch`
  and ranging `grid` then its row and
  `cl.Get(v)` after a request read
  reported nothing; the field, helper,
  asserted, named, map, dialer, interface,
  copy, receive-only, double-pointer and
  pointer-to-collection spellings seeded
  nothing the same way.
- Corrected: dereferencing hands over the
  channel itself either way, so each
  spelling flags while a send-only
  channel, another package's element, an
  unknown pointer, a fixed target, a
  shadow and clean reassignments stay
  clean. Pinned by
  `test_source_go_pointer_channel_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel was
reached through a pointer.

## 2026-12-13 — Package slice element audited clean

A channel taken as an element of a sliced
channel collection, then held in a
package-level var and received from in a
body, seeded nothing, so ranging the
received nested collection reached a
request-named target clean, while the same
element held locally, the unsliced package
element, and a package var holding the
slice itself flagged; the package element
reading never read past a slice expression
on its operand.

- Rejected: `var coll []chan
  [][]*http.Client` with
  `var mid = coll[:][0]` and `grid := <-mid`
  and ranging `grid` then its row and
  `cl.Get(v)` after a request read reported
  nothing; the bounded, three-index,
  repeated and parenthesised slices, field,
  helper, asserted, named, array, dialer,
  interface, comma-ok, copy, receive-only
  and received-collection spellings seeded
  nothing the same way.
- Corrected: slicing hands over the same
  elements either way, so each spelling
  flags while a send-only element channel,
  another package's element, an unknown
  collection, field or helper, a fixed
  target, a shadow and clean reassignments
  stay clean. Pinned by
  `test_source_go_package_slice_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was
sliced before its element channel was held
in a package-level var.

## 2026-12-13 — Generic helper instantiation audited clean

An explicit instantiation of a generic
helper seeded nothing, so a channel,
collection, nested collection or client it
handed back reached a request-named target
clean, while the inferred spelling and the
plain helper flagged; no helper-call
reading read past the type arguments,
though the helper declarations themselves
were already read with their type
parameters.

- Rejected: `func mkc[T any]() []chan
  [][]*http.Client` with
  `var mid = mkc[int]()[0]` and
  `grid := <-mid` and ranging `grid` then
  its row and `cl.Get(v)` after a request
  read reported nothing; the local element,
  nested and multiple type arguments,
  channel, collection, grid, client,
  dialer and interface results, a field of
  the result, a sliced result and direct
  sink spellings seeded nothing the same
  way.
- Corrected: instantiating invokes the
  same helper either way, so each spelling
  flags while an unknown helper, a
  send-only element channel, another
  package's element, a fixed target and
  clean reassignments stay clean. Pinned
  by `test_source_go_generic_helper_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper's type
arguments were spelled out at the call.

## 2026-12-13 — Package append element audited clean

A channel taken as an element of an
appended channel collection, then held in
a package-level var and received from in a
body, seeded nothing, so ranging the
received nested collection reached a
request-named target clean, while the same
element held locally, the unappended
package element, and a package var holding
the appended collection itself flagged;
the package element reading took append
for an unknown helper and never read past
it to the collection it builds on.

- Rejected: `var coll []chan
  [][]*http.Client` with
  `var mid = append(coll, ch)[0]` and
  `grid := <-mid` and ranging `grid` then
  its row and `cl.Get(v)` after a request
  read reported nothing; the spread,
  nested, sliced, field, helper, asserted,
  parenthesised and sliced-result
  spellings seeded nothing the same way.
- Corrected: appending hands over the same
  elements either way, so each spelling
  flags while a send-only element channel,
  another package's element, an unknown
  collection, a fixed target, a shadow and
  clean reassignments stay clean. Pinned by
  `test_source_go_package_append_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was
appended to before its element channel was
held in a package-level var.

## 2026-12-13 — Package literal element audited clean

A channel taken as an element of a channel
collection literal, then held in a
package-level var and received from in a
body, seeded nothing, so ranging the
received nested collection reached a
request-named target clean, while the same
element held locally and a package var
holding the literal itself flagged; the
package element reading refused every
operand holding a brace.

- Rejected: `var mid =
  []chan [][]*http.Client{ch}[0]` and
  `grid := <-mid` and ranging `grid` then
  its row and `cl.Get(v)` after a request
  read reported nothing; the array, map,
  struct field, pointer struct field,
  positional, empty, sliced-field,
  receive-only and named literal spellings
  seeded nothing the same way.
- Corrected: a literal hands over the
  elements its type spells either way, so
  each spelling flags while a send-only
  element channel, another package's
  element, an unknown field, a fixed
  target, a shadow and clean reassignments
  stay clean. Pinned by
  `test_source_go_package_literal_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was
spelled as a literal before its element
channel was held in a package-level var.

## 2026-12-13 — Package pointer element audited clean

A channel taken as an element of a
dereferenced pointer to a channel
collection, then held in a package-level
var and received from in a body, seeded
nothing, so ranging the received nested
collection reached a request-named target
clean, while the same element held locally
from a package pointer and the unpointed
package element flagged; the package
element reading never read past the
leading * or & on the operand.

- Rejected: `var coll []chan
  [][]*http.Client` with
  `var pcoll = &coll` and
  `var mid = (*pcoll)[0]` and
  `grid := <-mid` and ranging `grid` then
  its row and `cl.Get(v)` after a request
  read reported nothing; the double
  pointer, array address, slice, field and
  literal address, helper result, sliced
  and appended spellings seeded nothing
  the same way.
- Corrected: dereferencing a pointer to
  the collection, or taking an array's
  address, hands over the same elements
  either way, so each spelling flags while
  an unknown pointer, a send-only element
  channel, another package's element, a
  fixed target, a shadow and clean
  reassignments stay clean. Pinned by
  `test_source_go_package_pointer_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection was
reached through a pointer before its
element channel was held in a
package-level var.

## 2026-12-13 — Commented package element audited clean

A comment riding inside the package
declaration that holds a channel
collection element seeded nothing, so
ranging the received nested collection
reached a request-named target clean,
while the same element held locally and
the uncommented package element flagged;
the package seeding read the raw text
while the body walk stripped comments, so
the two halves of the audit disagreed on
what a comment is.

- Rejected: `var coll []chan
  [][]*http.Client` with
  `/* held */ var mid = coll[0]` and
  `grid := <-mid` and ranging `grid` then
  its row and `cl.Get(v)` after a request
  read reported nothing; a comment between
  the var name and =, between the
  collection and its index, and inside the
  collection type seeded nothing the same
  way.
- Corrected: comments are stripped once
  for the whole pass, line count kept, so
  each spelling flags while a declaration
  or sink written inside a comment, a
  send-only element channel, another
  package's element, a fixed target and a
  shadow stay clean, and comment markers
  inside a string stay literal. Pinned by
  `test_source_go_commented_package_element_flagged`.

Rule: who chooses the target decides the
finding, not whether a comment rides
inside the declaration that holds the
element channel.

## 2026-12-14 — Generic helper deep sink audited clean

A deep collection handed back by a generic
helper seeded nothing at the sink, so
ranging nothing and indexing straight to
the element reached a request-named target
clean, while the same helper spelled
without type arguments and its single
index flagged; the type arguments read as
the first index, so the call was never
read through to the element type its
declared result hands over.

- Rejected: `func mk[T any]()
  [][][]*http.Client` with
  `mk[int]()[0][0][0].Get(v)` after a
  request read reported nothing; the
  double, quad, two type arguments, named,
  map, array, dialer, resolver,
  parenthesised, call-argument and return
  spellings seeded nothing the same way.
- Corrected: type arguments ahead of the
  call hand over the same declared result
  either way, so each spelling flags while
  another package's element, an unknown or
  scalar helper, a conflicting declaration,
  a fixed target, a wrong-family method, a
  shadow and a sink spelled in a string or
  comment stay clean. Pinned by
  `test_source_go_generic_helper_deep_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper that hands
the collection back is spelled with type
arguments.

## 2026-12-14 — Nested-argument helper deep sink audited clean

A deep collection handed back by a helper
whose argument is itself a call seeded
nothing at the sink, so indexing straight
to the element reached a request-named
target clean, while the same helper with a
plain argument flagged; the nested call
closed the argument list early, so the
helper call was never read through to the
element type its declared result hands
over.

- Rejected: `func mk(n int)
  [][][]*http.Client` with
  `mk(foo(1))[0][0][0].Get(v)` after a
  request read reported nothing; the
  double, quad, two nested levels, string
  argument, two arguments, named, map,
  dialer, parenthesised and call-argument
  spellings seeded nothing the same way.
- Corrected: a call inside the arguments
  hands over the same declared result
  either way, so each spelling flags while
  another package's element, an unknown or
  scalar helper, a fixed target, a
  wrong-family method, a shadow and a sink
  spelled in a string or comment stay
  clean. Pinned by
  `test_source_go_nested_arg_helper_deep_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper that hands
the collection back takes a call as its
argument.

## 2026-12-14 — Func-literal shadow of a declared helper crashed the audit

A func literal shadowing a declared
helper raised TypeError out of the whole
audit, so the file went unaudited: the
conflicting name is dropped from the
seeded map rather than guessed, and
reading it back with a tuple default
tried to union a set with that tuple.

- Rejected: `func use(u string)` beside
  `use := func(u string) { cl.Get(u) }`
  and `use(v)` after a request read
  raised instead of reporting; the
  different-name, different-arity,
  assignment, method, generic and
  other-function spellings raised the
  same way.
- Corrected: a dropped name reads back
  as no taint, so each shadow spelling
  audits clean with neither body guessed
  at, while a closure or a declared
  helper standing alone still flags and a
  closure capturing the request value
  still flags through the capture. Pinned
  by
  `test_source_go_func_literal_shadow_helper_no_crash`.

Rule: a name dropped rather than guessed
seeds nothing; it never takes the whole
audit down with it.

## 2026-12-14 — Interface-element triple deep sink audited clean

An interface element reached straight at
the sink seeded nothing, so indexing a
[][][]Getter straight to the element
reached a request-named target clean,
while the double index and the same
triple index on a client cube flagged;
an element read off an interface
collection is never remembered through
the peeled assignment alone.

- Rejected: `var gs [][][]Getter` with
  `gs[0][0][0].Get(v)` after a request
  read reported nothing; the parameter,
  field, named, map, array, quad, alias,
  embedded, dialer, resolver, helper,
  parenthesised and call-argument
  spellings seeded nothing the same way.
- Corrected: the peeled name carries the
  element type the base declares, so
  each spelling flags while another
  package's element, an unknown base, a
  fixed target, a wrong-family method, a
  shadow, a clean reassignment, a
  conflicting declaration and a sink
  spelled in a string or comment stay
  clean. Pinned by
  `test_source_go_interface_triple_deep_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the element carries
its sink method through an interface.

## 2026-12-14 — Interface triple ranged audited clean

Ranging an interface triple seeded
nothing, so ranging a [][][]Getter plane
by plane reached a request-named target
clean, while ranging the same triple of
clients and the double interface
collection flagged; an element read off
an interface collection is never
remembered through the range alone, and
reading the element type through its
declaration left the bare interface
keyword, which seeds nothing.

- Rejected: `var gs [][][]Getter` with
  `for _, plane := range gs` and
  `plane[0][0].Get(v)` after a request
  read reported nothing; the nested,
  indexed, local, grouped, multi-name,
  parameter, variadic, field, named, row,
  map, array, quad, alias, embedded,
  dialer, resolver, poster, copied, made,
  received and slice spellings seeded
  nothing the same way.
- Corrected: the range variable carries
  the element type the base declares, so
  each spelling flags while another
  package's element, an unknown base or
  element, a fixed target, a wrong-family
  method, a shadow, a clean reassignment,
  a conflicting declaration, a send-only
  element, a pointer to the interface and
  a sink spelled in a comment stay clean.
  Pinned by
  `test_source_go_interface_triple_ranged_flagged`.

Rule: who chooses the target decides the
finding, not whether the element is
reached by ranging its collection.

## 2026-12-14 — Interface triple element assignment audited clean

An interface element read into a name
seeded nothing, so `g := gs[0][0][0]` on
a [][][]Getter reached a request-named
target clean, while the same read off a
client cube, the double index and the
typed spelling flagged; an element read
off an interface collection is never
remembered through the assignment alone.

- Rejected: `var gs [][][]Getter` with
  `g := gs[0][0][0]` and `g.Get(v)` after
  a request read reported nothing; the
  plane, row, local, grouped, multi-name,
  parameter, variadic, field, named, row,
  map, array, quad, alias, embedded,
  dialer, resolver, poster and copied
  spellings seeded nothing the same way.
- Corrected: the name carries the element
  type the base declares, so each
  spelling flags while another package's
  element, an unknown base or element, a
  fixed target, a wrong-family method, a
  shadow, a clean reassignment, a
  conflicting declaration, a send-only
  element, a pointer to the interface and
  a sink spelled in a comment stay clean.
  Pinned by
  `test_source_go_interface_triple_assign_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the element is
named before it fetches.

## 2026-12-14 — Helper result ranged and assigned audited clean

A helper result seeded nothing through
the range or the assignment, so ranging
mk() plane by plane, reading
mk()[0][0][0] into a name or holding
the returned cube first reached a
request-named target clean, while the
direct mk()[0][0][0] sink and the same
reads off a declared cube flagged; the
result type a helper declares was never
read, so the element had no type to
seed from.

- Rejected: `func mk() [][][]Getter`
  with `for _, plane := range mk()` and
  `plane[0][0].Get(v)` after a request
  read reported nothing; the nested,
  indexed, plane, row, cube-copy, pair,
  named-result, method, closure,
  func-typed, generic, map, array, quad,
  alias, embedded, dialer, resolver,
  poster, client, field-result and
  aliased spellings seeded nothing the
  same way.
- Corrected: the range variable and the
  name carry the element type the helper
  declares, so each spelling flags while
  another package's element, an unknown
  or conflicting helper, a fixed target,
  a wrong-family method, a shadow, a
  clean reassignment, a send-only
  element, a pointer to the interface
  and a sink spelled in a comment stay
  clean. Pinned by
  `test_source_go_helper_result_range_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection is
handed over by a helper.

## 2026-12-14 — Parenthesised and grouped element read audited clean

A parenthesised element read and a
grouped var entry read seeded nothing,
so `g := (gs[0][0][0])` and a grouped
`g = gs[0][0][0]` on a [][][]Getter
reached a request-named target clean,
while the plain read, the parenthesised
base and the typed grouped entry
flagged; the read pattern never matched
the parenthesised operand, and a grouped
entry could not carry the seeded
declaration inside the group.

- Rejected: `var gs [][][]Getter` with
  `g := (gs[0][0][0])` and `g.Get(v)`
  after a request read reported nothing;
  the double-parenthesised, plane, row,
  var, reassigned, multi-name, helper,
  package and grouped spellings seeded
  nothing the same way.
- Corrected: the name carries the element
  type the base declares either way, so
  each spelling flags while another
  package's element, an unknown base, a
  fixed target, a wrong-family method
  and a shadow stay clean. Pinned by
  `test_source_go_parenthesised_grouped_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether the element read is
parenthesised or grouped.

## 2026-12-14 — Field-chain deep sink audited clean

A deep element reached through a field
chain straight at the sink seeded nothing,
so `mk().P[0][0][0].Get(v)` off a helper
result and `s.P[0].Q[0][0].Get(v)` through
a nested field reached a request-named
target clean, while the plain field, helper
and assignment spellings flagged; the deep
index pattern never matched a field read
between the base and the indexes.

- Rejected: `func mk() S` with
  `mk().P[0][0][0].Get(v)` after a request
  read reported nothing; the pointer,
  double, argument, method-helper and
  nested-field spellings seeded nothing the
  same way.
- Corrected: the chain peels segment by
  segment, typed by the helper result or
  base declaration and each field type the
  struct declares, so each spelling flags
  while another package's element, an
  unknown or shadowed helper or base, a
  conflicting or reassigned field, a fixed
  target, a wrong-family method and a sink
  spelled in a comment stay clean. Pinned by
  `test_source_go_field_chain_deep_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether a field read stands
between the base and the deep index.

## 2026-12-14 — Grouped multi-name entry audited clean

A grouped var entry pairing names seeded
nothing, so `var ( g, h = gs[0][0][0],
gs[0][0][0] )` on a [][][]Getter reached a
request-named target clean, while the single
grouped entry, the typed grouped entry and
the plain multi-name declaration flagged;
the multi-name split skipped every
parenthesised position, grouped entries
included.

- Rejected: `var gs [][][]Getter` with a
  grouped `g, h = gs[0][0][0], gs[0][0][0]`
  and `g.Get(v)` after a request read
  reported nothing; the second-name, blank,
  three-name, helper and package spellings
  seeded nothing the same way.
- Corrected: the paired grouped entry splits
  into the single grouped entries it pairs
  up, a line each inside the group, so each
  spelling flags while another package's
  element, an unknown base, a fixed target
  and a shadow stay clean. Pinned by
  `test_source_go_grouped_multi_name_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether the paired names sit
inside a var group.

## 2026-12-14 — Assigned field chain audited clean

A name assigned a field chain seeded
nothing, so `row := s.P[0].Q` with P []T
and Q [][]Getter reached a request-named
target clean, while the same chain
straight at the sink and the simple field
copy flagged; no pass typed the assigned
name by the chain it was handed.

- Rejected: `var s S` with
  `row := s.P[0].Q` and `row[0][0].Get(v)`
  after a request read reported nothing;
  the package, grouped, multi-name, map,
  pointer-base and network spellings
  seeded nothing the same way.
- Corrected: the chain peels segment by
  segment, typed by each field type the
  struct declares and each index it reads,
  so each spelling flags while another
  package's element, an unknown or
  shadowed base, a conflicting or unknown
  field, a source reassigned before the
  copy, a fixed target, a wrong-family
  method and a clean reassignment stay
  clean. Pinned by
  `test_source_go_assigned_field_chain_flagged`.

Rule: who chooses the target decides the
finding, not whether the chain is held in
a name before it is indexed.

## 2026-12-14 — Pointer Row deref audited clean

A pointer to a named interface collection
seeded nothing, so `var rp *Row` with
Row [][]Getter and `(*rp)[0][0].Get(v)`
reached a request-named target clean,
while the unpointed Row flagged in every
position; the pointer passes counted only
network layers, and expanding the named
collection dropped the interface name to
the bare keyword.

- Rejected: `type Row [][]Getter` with
  `var rp *Row` and `(*rp)[0][0].Get(v)`
  after a request read reported nothing;
  the parameter, field, unnamed, grouped
  and variadic spellings seeded nothing
  the same way.
- Corrected: the pointed spelling reads
  as the collection it points at, counted
  through the interface layers with the
  interface name kept, so each spelling
  flags while another package's element,
  an unknown type, a fixed target, a
  wrong-family method, a shadow and a
  clean reassignment stay clean. Pinned by
  `test_source_go_pointer_row_deref_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection is
pointed at before it is indexed.

## 2026-12-14 — Helper-result assigned chain audited clean

A name assigned a helper-result field
chain seeded nothing, so `row :=
mk().P[0].Q` with P []T and Q
[][]Getter reached a request-named
target clean, while the same chain
straight at the sink, the element read
off it and the held-base chain flagged;
no pass read the result type a helper
declares for the assigned chain.

- Rejected: `func mk() S` with
  `row := mk().P[0].Q` and
  `row[0][0].Get(v)` after a request
  read reported nothing; the package,
  grouped, multi-name, map,
  pointer-result, method, closure,
  func-typed, field-call, generic,
  argument, named-result and network
  spellings seeded nothing the same
  way.
- Corrected: the helper result peels
  segment by segment like the held
  base, typed by each field type the
  struct declares and each index it
  reads, so each spelling flags while
  another package's element or result,
  an unknown, shadowed or conflicting
  helper, a result carrying no such
  field, a conflicting or unknown
  field, a fixed target, a
  wrong-family method, a sink spelled
  in a comment and a clean
  reassignment stay clean. Pinned by
  `test_source_go_helper_result_assigned_chain_flagged`.

Rule: who chooses the target decides the
finding, not whether the chain starts at
a helper result held in a name before it
is indexed.

## 2026-12-14 — Pointer One deref audited clean

A pointer to a single-layer named
collection seeded nothing, so `var op
*One` with One []Getter and
`(*op)[0].Get(v)` reached a
request-named target clean, while the
unpointed One flagged in every position
and the pointed double layer flagged;
the pointer passes counted only nested
layers, so the single layer pointed at
was the odd one out.

- Rejected: `type One []Getter` with
  `var op *One` and `(*op)[0].Get(v)`
  after a request read reported
  nothing; the parameter, field,
  unnamed, grouped, map, array,
  double-pointer and network spellings
  seeded nothing the same way.
- Corrected: the pointed single layer
  reads as the collection it points at,
  counted through the interface layers
  with the interface name kept, so each
  spelling flags while another
  package's element, an unknown type, a
  wrong signature, a conflicting field,
  a pointer to the interface or to a
  slice of pointers to it, a send-only
  element, a fixed target, a
  wrong-family method, a shadow, a sink
  spelled in a comment and a clean
  reassignment stay clean. Pinned by
  `test_source_go_pointer_one_deref_flagged`.

Rule: who chooses the target decides the
finding, not whether a single-layer
collection is pointed at before it is
indexed.

## 2026-12-14 — Helper-result bare field audited clean

A name assigned the bare field off a
helper result seeded nothing, so `row :=
mk().P` with P [][]Getter reached a
request-named target clean, while the
bare field off a held base and the
helper chain through an index flagged;
the assigned-chain pass only read a
helper result through a field, an index
and another field, so the bare field
was the odd one out.

- Rejected: `func mk() S` with
  `row := mk().P` and `row[0][0].Get(v)`
  after a request read reported nothing;
  the package, grouped, multi-name, map,
  pointer-result, method, closure,
  func-typed, field-call, generic,
  argument, named-result,
  named-collection and network spellings
  seeded nothing the same way.
- Corrected: the bare field reads as the
  typed name it holds, typed by the
  field type the struct declares, so
  each spelling flags while another
  package's element or result, an
  unknown, shadowed or conflicting
  helper, a result carrying no such
  field, a conflicting field, a fixed
  target, a wrong-family method, a sink
  spelled in a comment and a clean
  reassignment stay clean. Pinned by
  `test_source_go_helper_result_bare_field_flagged`.

Rule: who chooses the target decides the
finding, not whether the field is read
off a helper result held in a name
before it is indexed.

## 2026-12-14 — Deref-result assigned chain audited clean

A name assigned a chain off a
dereferenced helper result seeded
nothing, so `row := (*mk()).P[0].Q`
with P []T and Q [][]Getter reached a
request-named target clean, while the
same chain straight at the sink and the
undereferenced assigned chain flagged;
no pass read the result type a helper
declares once the result was
dereferenced before the chain.

- Rejected: `func mk() *S` with
  `row := (*mk()).P[0].Q` and
  `row[0][0].Get(v)` after a request
  read reported nothing; the bare-field,
  package, grouped, multi-name, map,
  method, closure, func-typed,
  field-call, generic, argument,
  named-result and network spellings
  seeded nothing the same way.
- Corrected: the dereferenced result
  peels segment by segment like the
  plain result, typed by each field type
  the struct declares and each index it
  reads, so each spelling flags while
  another package's element or result,
  an unknown, shadowed or conflicting
  helper, a plain result dereferenced,
  a conflicting or unknown field, a
  fixed target, a wrong-family method,
  a sink spelled in a comment and a
  clean reassignment stay clean. Pinned
  by
  `test_source_go_deref_result_assigned_chain_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper result
is dereferenced before its chain is held
in a name and indexed.

## 2026-12-14 — Helper-result element assignment audited clean

A name assigned one element off a helper
result's field seeded nothing, so
`row := mk().P[0]` with P [][]Getter
reached a request-named target clean,
while the element off a held base and
the bare field off the helper flagged;
the assigned-chain pass only read a
helper result through the bare field or
a field, an index and another field, so
the single element was the odd one out.

- Rejected: `func mk() S` with
  `row := mk().P[0]` and `row[0].Get(v)`
  after a request read reported nothing;
  the package, grouped, multi-name, map,
  array, pointer and dereferenced
  result, method, closure, func-typed,
  field-call, generic, argument,
  named-result, named-collection and
  network spellings seeded nothing the
  same way.
- Corrected: the element reads as the
  typed name it holds, typed by the
  field type the struct declares and the
  index it reads, so each spelling flags
  while another package's element or
  result, an unknown, shadowed or
  conflicting helper, a result carrying
  no such field, a conflicting or scalar
  field, a plain result dereferenced, a
  fixed target, a sink spelled in a
  comment and a clean reassignment stay
  clean. Pinned by
  `test_source_go_helper_result_element_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether one element is read
off a helper result's field before it is
held in a name and indexed.

## 2026-12-14 — Helper-result field-field assignment audited clean

A name assigned a second field off a
helper result seeded nothing, so
`row := mk().P.Q` with Q [][]Getter on
the nested struct reached a
request-named target clean, while the
field-field chain off a held base and
the helper chain through an index
flagged; the assigned-chain pass only
read a helper result through the bare
field or a field, an index and another
field, so the second field was the odd
one out.

- Rejected: `func mk() S` with
  `row := mk().P.Q` and
  `row[0][0].Get(v)` after a request
  read reported nothing; the package,
  grouped, multi-name, map, pointer
  field, pointer and dereferenced
  result, method, closure, generic and
  network spellings seeded nothing the
  same way.
- Corrected: the second field reads as
  the typed name it holds, typed by each
  field type the structs declare, so
  each spelling flags while another
  package's element, an unknown or
  shadowed helper, a missing or
  conflicting field, a plain result
  dereferenced, a fixed target, a sink
  spelled in a comment and a clean
  reassignment stay clean. Pinned by
  `test_source_go_helper_result_field_field_flagged`.

Rule: who chooses the target decides the
finding, not whether a second field is
read off a helper result before it is
held in a name and indexed.

## 2026-12-15 — Slice-ahead assigned chain audited clean

A slice read ahead of the index in an
assigned chain seeded nothing, so
`row := mk().P[0:1][0].Q` and the held
`row := s.P[0:1][0].Q` reached a
request-named target clean, while the
unsliced chain flagged; the assigned-chain
pass only read the field, index and field
shape exactly as spelled, so the slice
segment was the odd one out even though a
slice hands back the collection it slices.

- Rejected: `func mk() S` with
  `row := mk().P[0:1][0].Q` and
  `row[0][0].Get(v)` after a request read
  reported nothing; the held base, open,
  full and three-index slice, array field,
  package, grouped, method, dereferenced
  helper and held base, network, client,
  multi-name, var-assign, parameter and
  pointer base, generic, closure,
  argument, named-result, func-typed,
  field-call, named-collection and copy
  spellings seeded nothing the same way.
- Corrected: the chain reads with slice
  segments set aside, typed by each field
  type the structs declare and each index
  it reads, so each spelling flags while
  another package's element or result, an
  unknown or shadowed helper or base, a
  missing, conflicting or scalar field, a
  map field sliced, a plain result
  dereferenced, a source field reassigned
  before the copy, a fixed target, a sink
  spelled in a comment and a clean
  reassignment stay clean. Pinned by
  `test_source_go_slice_chain_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection is
sliced before it is indexed, held in a
name and read again.

## 2026-12-15 — Dereferenced held bare field audited clean

A name assigned the bare field, one
element or a second field off a
dereferenced held base seeded nothing, so
`row := (*sp).P` with sp declared a
pointer reached a request-named target
clean, while the plain base and the
dereferenced chain flagged; the
assigned-chain pass only read a held base
through a field, an index and another
field, so the shorter dereferenced
spellings were the odd ones out.

- Rejected: `var sp *S` with
  `row := (*sp).P` and `row[0][0].Get(v)`
  after a request read reported nothing;
  the element, second field, parameter,
  package, grouped, double-pointer,
  pointer-alias, network, client, map,
  array, named-collection, multi-name,
  var-assign and copy spellings seeded
  nothing the same way.
- Corrected: the shorter spellings read
  as the typed name they hold, typed by
  each field type the structs declare,
  only where the base stands declared a
  pointer, so each spelling flags while
  another package's element, an unknown,
  shadowed or plain base, a name declared
  both ways, a missing, conflicting or
  scalar field, a source field reassigned
  before the copy, a fixed target, a sink
  spelled in a comment and a clean
  reassignment stay clean. Pinned by
  `test_source_go_deref_held_bare_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether a pointer base is
dereferenced before its field is held in
a name and indexed.

## 2026-12-15 — Anonymous-struct helper assigned chain audited clean

A helper declared returning an anonymous
struct seeded nothing when its chain was
assigned, so `row := mk().P[0].Q` off
`func mk() struct{ P []T }` reached a
request-named target clean, while the same
chain straight at the sink and the
named-struct helper flagged; the
assigned-chain pass only read a helper
declared returning a named struct, so the
anonymous result was the odd one out.

- Rejected: `func mk() struct{ P []T }`
  with `row := mk().P[0].Q` and
  `row[0][0].Get(v)` after a request read
  reported nothing; the pointer,
  dereferenced pointer, method, closure,
  func-typed, field-call, argument,
  generic, named-result, parenthesised,
  multiline, package, grouped, bare,
  element, second-field, slice, multi-name,
  var-assign, copy, network, client and
  semicolon spellings seeded nothing the
  same way.
- Corrected: the anonymous result reads
  through the fields its body declares,
  typed by each field type the structs
  declare, so each spelling flags while a
  missing or conflicting field or helper,
  an unknown or shadowed helper, a scalar
  field, another package's element, a plain
  result dereferenced, a fixed target, a
  sink spelled in a comment and a clean
  reassignment stay clean. Pinned by
  `test_source_go_anon_struct_helper_assign_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper's struct
result carries a name before its field is
held in a name and indexed.

## 2026-12-15 — Channel pointer-element receive audited clean

A pointer received from a channel seeded
nothing when the element was an interface,
so `cl := <-ch` with ch a `chan *Getter`
reached a request-named target clean,
while receiving the interface unpointed
and a pointer to a network collection
flagged; the channel collapse only read a
pointer to a seedable network value, so
the pointed interface element was the odd
one out.

- Rejected: `var ch chan *Getter` with
  `cl := <-ch` and `cl.Get(v)` after a
  request read reported nothing; the
  collection of pointers, pointer to the
  collection, double pointer, named,
  anonymous, parameter, made, grouped,
  field, helper, direct, dereferenced,
  outer channel, select, range, multi-name
  and copy spellings seeded nothing the
  same way.
- Corrected: the pointed element reads as
  the interface it points at, so each
  spelling flags while a send-only channel,
  another package's or a conflicting or
  unknown interface, a shadowed channel, a
  fixed target, a sink spelled in a comment
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_chan_pointer_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the interface arrives
pointed through a channel before it is
held in a name and called.

## 2026-12-15 — Field-chain element sink audited clean

A field chain ending in a single element
index seeded nothing straight at the sink,
so `mk().P.Q[0].Get(v)` reached a
request-named target clean, while assigning
the chain first and indexing that name, and
the double index ending, flagged; the
deep-index peel only read a chain ending in
two indexes, so the single-index ending was
the odd one out.

- Rejected: `mk().P.Q[0].Get(v)` after a
  request read reported nothing; the
  single-field, indexed-field, pointer,
  method, generic, argument,
  anonymous-struct, map, array, network,
  client, dialer, argument-position,
  parenthesised, named-collection,
  pointer-field, parameter, multiline and
  semicolon spellings seeded nothing the
  same way.
- Corrected: the chain peels one segment
  shorter, typed segment by segment from
  the helper result or base declaration, so
  each spelling flags while an unknown,
  shadowed or conflicting helper, a scalar,
  conflicting or missing field, another
  package's element, a reassigned field, a
  wrong-family method, a fixed target and a
  sink spelled in a comment or a string
  stay clean. Pinned by
  `test_source_go_field_chain_element_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the field chain ends
in one index or two before it reaches the
sink.

## 2026-12-15 — Slice chain sink audited clean

A slice of a collection indexed straight at
the sink seeded nothing, so
`row[0:1][0].Get(v)` reached a
request-named target clean, while assigning
the slice first and indexing that name
flagged; no pass read the slice segment
ahead of the index, so the slice spelling
was the odd one out.

- Rejected: `var row []Getter` with
  `row[0:1][0].Get(v)` after a request read
  reported nothing; the open, full, double,
  parenthesised, field, helper, nested,
  mid-chain, parameter, local, network,
  client, dialer, argument-position,
  named-collection, array, bounds,
  map-value and semicolon spellings seeded
  nothing the same way.
- Corrected: a slice segment followed by an
  index reads as the collection it slices,
  whose element type the index fetches, so
  each spelling flags while an unknown,
  shadowed or conflicting base, a scalar
  element, another package's element, a
  clean reassignment, a wrong-family
  method, a too-shallow nested element, a
  fixed target and a sink spelled in a
  comment or a string stay clean. Pinned by
  `test_source_go_slice_chain_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the collection is
sliced before its element is indexed at
the sink.

## 2026-12-15 — Helper bare field sink audited clean

A bare field off a helper result seeded
nothing straight at the sink, so
`mk().Q.Get(v)` reached a request-named
target clean, while the same field off a
held base and assigning it first flagged;
the deep-index peel only read a chain
ending in an index, so the bare field was
the odd one out.

- Rejected: `mk().Q.Get(v)` after a
  request read reported nothing; the
  nested, pointer, method, generic,
  argument, anonymous-struct, client,
  dialer, argument-position,
  parenthesised, named-result, parameter,
  multiline and semicolon spellings seeded
  nothing the same way.
- Corrected: the chain peels with no index
  tail, typed segment by segment from the
  helper result, so each spelling flags
  while an unknown, shadowed or
  conflicting helper, a scalar,
  conflicting or missing field, another
  package's field, a reassigned field, a
  wrong-family method, a fixed target and
  a sink spelled in a comment or a string
  stay clean. Pinned by
  `test_source_go_helper_bare_field_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the helper's field is
held in a name before it reaches the sink.

## 2026-12-15 — Assigned field-chain element audited clean

One element off a second field of a helper
result seeded nothing once assigned, so
`row := mk().P.Q[0]` then `row.Get(v)`
reached a request-named target clean,
while the chain straight at the sink and
the same element off a held base flagged;
the assigned-chain shapes read a field, an
index and a field, but not a field, a field
and an index.

- Rejected: `row := mk().P.Q[0]` with
  `row.Get(v)` after a request read
  reported nothing; the pointer,
  dereferenced, method, generic, argument,
  anonymous-struct, map, array, client,
  dialer, named-collection, pointer-field,
  slice-ahead, closure, var, parameter and
  semicolon spellings seeded nothing the
  same way.
- Corrected: the field, field and index
  shape peels segment by segment, typed by
  each field type the struct declares, so
  each spelling flags while an unknown,
  shadowed or conflicting helper, a
  scalar, conflicting or missing field,
  another package's element, a clean
  reassignment of the name, a wrong-family
  method, a fixed target and a sink
  spelled in a comment stay clean. Pinned
  by
  `test_source_go_assigned_field_chain_element_flagged`.

Rule: who chooses the target decides the
finding, not whether the element is held in
a name before it reaches the sink.

## 2026-12-15 — Channel-receive assigned chain audited clean

A field off one element of a field of a
value received from a channel seeded
nothing once assigned, so
`row := (<-ch).P[0].Q` with ch declared
chan S then `row.Get(v)` reached a
request-named target clean, while the
same chain off a held base flagged; the
assigned-chain shapes read a held base
or a helper result, but not a received
value.

- Rejected: `var ch chan S` with
  `row := (<-ch).P[0].Q` and `row.Get(v)`
  after a request read reported nothing;
  the receive-only, pointer-element,
  named-channel, parameter, grouped,
  multi-name, make, anonymous-struct,
  map, array, client, dialer, named-
  collection, pointer-element-field,
  slice-ahead, var, multiline, semicolon
  and spaced-receive spellings seeded
  nothing the same way.
- Corrected: the received value reads as
  the typed name it holds, typed by the
  channel's declared element struct and
  each field type the structs declare,
  only where the channel stands declared
  carrying that struct, so each spelling
  flags while an unknown, shadowed or
  conflicting channel, a send-only
  channel, another package's element, an
  element struct without the field, a
  missing, conflicting or scalar field,
  another package's field, a fixed
  target, a sink spelled in a comment
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_chan_receive_assigned_chain_flagged`.

Rule: who chooses the target decides the
finding, not whether the value holding
the chain arrived over a channel.

## 2026-12-15 — Assigned third-field element field audited clean

A field off one element of a third field
of a helper result seeded nothing once
assigned, so `row := mk().P.Q.R[0].S`
then `row.Get(v)` reached a request-
named target clean, while the chain
straight at the sink flagged; the
assigned-chain shapes read a field, a
field, a field and an index, but not a
field off that element.

- Rejected: `row := mk().P.Q.R[0].S` with
  `row.Get(v)` after a request read
  reported nothing; the held-base,
  pointer, dereferenced, method, generic,
  argument, anonymous-struct, map, array,
  client, dialer, named-collection,
  pointer-field, pointer-element,
  pointer-mid-field, slice-ahead,
  closure, var, named-result, parameter,
  multiline and semicolon spellings
  seeded nothing the same way.
- Corrected: the chain peels segment by
  segment, typed by each field type the
  structs declare, so each spelling flags
  while an unknown, shadowed or
  conflicting helper, an unknown held
  base, a missing, conflicting or scalar
  field, another package's field, a
  fixed target, dereferencing a plain
  result, a sink spelled in a comment
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_assigned_third_field_element_field_flagged`.

Rule: who chooses the target decides the
finding, not how many fields stand
between the helper result and the
element's field.

## 2026-12-15 — Field-channel assigned chain audited clean

A field off one element of a field of a
value received from a channel held in a
field seeded nothing once assigned, so
`row := (<-s.Ch).P[0].Q` with Ch declared
chan S on the holder then `row.Get(v)`
reached a request-named target clean,
while the same chain off a bare channel
flagged; the assigned-receive shapes
read a bare channel name, but not a
channel held in a field.

- Rejected: `type Holder struct{ Ch chan S }`
  with `var s Holder`, `row := (<-s.Ch).P[0].Q`
  and `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, parameter, pointer-
  holder, grouped, multi-name, named-
  channel, anonymous-struct, map, array,
  client, dialer, named-collection,
  pointer-element-field, slice-ahead,
  var, multiline, semicolon, spaced,
  nested, embedded, multi-field, tagged
  and alias spellings seeded nothing the
  same way.
- Corrected: the received value reads as
  the typed name it holds, typed by the
  field's declared channel element struct
  and each field type the structs declare,
  only where the holder stands declared
  and the channel field carries that
  struct, so each spelling flags while
  an unknown or shadowed holder, a
  send-only, scalar or non-channel field,
  another package's element, an unknown
  or missing field, a conflicting channel
  or field, an element struct without
  the field, a scalar or another
  package's field, a channel field
  reassigned before the copy, a fixed
  target, a sink spelled in a comment
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_field_channel_assigned_chain_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel holding
the chain sits in a field.

## 2026-12-15 — Helper-channel assigned chain audited clean

A field off one element of a field of a
value received from a channel a helper
hands back seeded nothing once assigned,
so `row := (<-mk()).P[0].Q` with mk
declared returning chan S then
`row.Get(v)` reached a request-named
target clean, while the same chain off a
bare channel flagged; the assigned-
receive shapes read a bare channel name,
but not a channel handed back by a call.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P[0].Q` and `row.Get(v)`
  after a request read reported nothing;
  the receive-only, pointer-element,
  method, closure, func-typed, func-
  typed-field, parameter, named-channel,
  generic, argument, named-result,
  parenthesised-result, anonymous-struct,
  map, array, client, dialer, named-
  collection, pointer-element-field,
  slice-ahead, var, multiline, semicolon
  and spaced spellings seeded nothing
  the same way.
- Corrected: the received value reads as
  the typed name it holds, typed by the
  helper's declared channel element
  struct and each field type the structs
  declare, only where the helper stands
  declared handing back a channel
  carrying that struct, so each spelling
  flags while an unknown, shadowed or
  conflicting helper, an unknown or
  shadowed receiver, a send-only
  channel, another package's element, a
  scalar or struct result, a multi-value
  result, an element struct without the
  field, a missing, conflicting, scalar
  or another package's field, a fixed
  target, a sink spelled in a comment
  and a clean reassignment stay clean.
  Pinned by
  `test_source_go_helper_channel_assigned_chain_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel holding
the chain was handed back by a call.

## 2026-12-15 — Closure bare field sink audited clean

A bare field off a closure or func-typed
result seeded nothing straight at the sink,
so `mk().Q.Get(v)` with mk assigned a func
literal or declared `func() S` reached a
request-named target clean, while the same
field off a declared helper and assigning
it first flagged; the deep-index peel only
read helpers a func declaration spells, not
a callable a literal or a func type
declares.

- Rejected: `mk := func() S { return S{} }`
  with `mk().Q.Get(v)` after a request read
  reported nothing; the var, grouped,
  multi-name, pointer, nested, argument,
  named-result, parenthesised-result,
  anonymous-struct, client, dialer,
  struct-field, tagged, parameter,
  argument-position, parenthesised,
  multiline, semicolon and spaced
  spellings seeded nothing the same way.
- Corrected: the bare field peels typed by
  the result the closure or func-typed
  declaration spells, only where that
  declaration stands, so each spelling
  flags while an unknown, shadowed,
  reassigned or conflicting callable, a
  scalar, conflicting or missing field,
  another package's field, a reassigned
  field, a multi-value or func result, a
  wrong-family method, a fixed target and
  a sink spelled in a comment or a string
  stay clean. Pinned by
  `test_source_go_closure_bare_field_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the callable handing
back the field was spelled as a literal, a
func type or a declaration.

## 2026-12-15 — Assigned element-field index audited clean

One element off a field of an element of a
second field seeded nothing once assigned,
so `row := mk().P.Q[0].R[0]` then
`row.Get(v)` reached a request-named
target clean, while the chain straight at
the sink flagged; the assigned-chain shapes
read a field, a field, an index and a
field, but not a further index off that
field.

- Rejected: `func mk() S` with
  `row := mk().P.Q[0].R[0]` and `row.Get(v)`
  after a request read reported nothing;
  the held-base, pointer, dereferenced,
  method, closure, func-typed,
  func-typed-field, parameter, generic,
  argument, named-result,
  anonymous-struct, map, array, client,
  dialer, named-collection,
  pointer-element, slice-ahead, var,
  grouped, multiline, semicolon and
  spaced spellings seeded nothing the
  same way.
- Corrected: the chain peels segment by
  segment, typed by each field type the
  structs declare and each index it reads,
  so each spelling flags while an unknown,
  shadowed or conflicting helper or held
  base, a source field reassigned before
  the copy, a scalar, conflicting, missing
  or another package's field,
  dereferencing a plain result, a clean
  reassignment of the name, a
  wrong-family method, a fixed target and
  a sink spelled in a comment stay clean.
  Pinned by
  `test_source_go_assigned_element_field_index_flagged`.

Rule: who chooses the target decides the
finding, not whether one more index stands
between the element's field and the sink.

## 2026-12-15 — Channel direct sink audited clean

A field off one element of a field of a
value received from a channel seeded
nothing straight at the sink, so
`(<-ch).P[0].Q.Get(v)` with ch declared
chan S reached a request-named target
clean, while assigning that chain first
flagged; the direct-sink shapes read a
helper result, but not a received value.

- Rejected: `var ch chan S` with
  `(<-ch).P[0].Q.Get(v)` after a request
  read reported nothing; the receive-only,
  pointer-element, named-channel,
  parameter, grouped, multi-name, make,
  anonymous-struct, map, array, client,
  dialer, named-collection,
  pointer-element-field, slice-ahead,
  argument, multiline, semicolon and
  spaced spellings seeded nothing the
  same way.
- Corrected: the chain reads as the
  assigned spelling it hands over, typed
  by the channel's declared element
  struct and each field type the structs
  declare, only where the channel stands
  declared carrying that struct, so each
  spelling flags while an unknown,
  shadowed or conflicting channel, a
  send-only channel, another package's
  element, an element struct without the
  field, a scalar, conflicting or missing
  field, another package's field, a
  wrong-family method, a fixed target
  and a sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_chan_direct_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the received chain
was assigned a name before the sink.

## 2026-12-15 — Field-channel direct sink audited clean

A field off one element of a field of a
value received from a channel held in a
field seeded nothing straight at the
sink, so `(<-s.Ch).P[0].Q.Get(v)` with Ch
declared chan S reached a request-named
target clean, while assigning that chain
first and the same chain off a bare
channel flagged; the direct-sink shapes
read a bare channel, but not a channel
held in a field.

- Rejected: `type Holder struct{ Ch chan S }`
  with `(<-s.Ch).P[0].Q.Get(v)` after a
  request read reported nothing; the
  receive-only, pointer-element,
  parameter, pointer-holder, grouped,
  multi-name, named-channel,
  anonymous-struct, map, array, client,
  dialer, named-collection,
  pointer-element-field, slice-ahead,
  argument, multiline, semicolon, spaced,
  nested, embedded, multi-field, tagged
  and alias spellings seeded nothing the
  same way.
- Corrected: the chain reads as the
  assigned spelling it hands over, typed
  by the field's declared channel type,
  the element struct it carries and each
  field type the structs declare, only
  where that field stands declared
  carrying that struct, so each spelling
  flags while an unknown or shadowed
  holder, a send-only, scalar or
  non-channel field, another package's
  element, an unknown or missing field,
  a conflicting channel or field, an
  element struct without the field, a
  scalar or another package's field, a
  channel field reassigned before the
  sink, a wrong-family method, a fixed
  target and a sink spelled in a comment
  or a string stay clean. Pinned by
  `test_source_go_field_channel_direct_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the channel holding
the chain sat in a field or was assigned
a name before the sink.

## 2026-12-15 — Channel bare field assigned audited clean

The bare field off a value received
from a channel seeded nothing once
assigned, so `row := (<-ch).P` then
`row.Get(v)` with ch declared chan S
and P Getter reached a request-named
target clean, while the same bare
field off a held base and off a
helper result flagged and the longer
received chain assigned flagged; the
assigned-receive shapes read a field,
an index and another field, but not
the bare field.

- Rejected: `var ch chan S` with
  `row := (<-ch).P` and `row.Get(v)`
  after a request read reported
  nothing; the receive-only, pointer-
  element, parameter, grouped, multi-
  name, named-channel, make,
  anonymous-struct, collection, map,
  array, client, dialer, named-
  collection, pointer-field, slice-
  ahead, var, multiline, semicolon
  and spaced spellings seeded nothing
  the same way.
- Corrected: the bare field reads as
  the typed name it holds, typed by
  the channel's declared element
  struct and the field type that
  struct declares, only where the
  channel stands declared carrying
  that struct, so each spelling flags
  while an unknown, shadowed or
  conflicting channel, a send-only
  channel, another package's element,
  an element struct without the
  field, a scalar, conflicting or
  missing field, another package's
  field, a clean reassignment of the
  name, a wrong-family method, a
  fixed target and a sink spelled in
  a comment or a string stay clean.
  Pinned by
  `test_source_go_chan_bare_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether an index
and another field stand between the
received value's field and the sink.

## 2026-12-15 — Field-channel bare field assigned audited clean

The bare field off a value received
from a channel held in a field
seeded nothing once assigned, so
`row := (<-s.Ch).P` then `row.Get(v)`
with Ch declared chan S on the
holder and P Getter reached a
request-named target clean, while
the same bare field off a bare
channel flagged and the longer
field-channel chain assigned
flagged; the assigned-receive shapes
read a field, an index and another
field, but not the bare field.

- Rejected: `type Holder struct{ Ch chan S }`
  with `row := (<-s.Ch).P` and
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, parameter,
  pointer-holder, grouped, multi-
  name, named-channel, anonymous-
  struct, collection, map, array,
  client, dialer, named-collection,
  slice-ahead, var, multiline,
  semicolon, spaced, nested,
  embedded, multi-field, tagged and
  alias spellings seeded nothing the
  same way.
- Corrected: the bare field reads as
  the typed name it holds, typed by
  the field's declared channel type,
  the element struct it carries and
  the field type that struct
  declares, only where that field
  stands declared carrying that
  struct, so each spelling flags
  while an unknown or shadowed
  holder, a send-only, scalar or
  non-channel field, another
  package's element, an unknown or
  missing field, a conflicting
  channel or field, an element
  struct without the field, a scalar
  or another package's field, a
  channel field reassigned before
  the copy, a clean reassignment of
  the name, a wrong-family method, a
  fixed target and a sink spelled in
  a comment or a string stay clean.
  Pinned by
  `test_source_go_field_channel_bare_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the channel
holding the bare field sat in a
field or an index and another field
stood between it and the sink.

## 2026-12-15 — Channel bare field direct sink audited clean

The bare field off a value received
from a channel seeded nothing
straight at the sink, so
`(<-ch).P.Get(v)` with ch declared
chan S and P Getter reached a
request-named target clean, while
assigning that bare field first
flagged and the longer received
chain straight at the sink flagged;
the direct-sink shapes read a field,
an index and another field, but not
the bare field.

- Rejected: `var ch chan S` with
  `(<-ch).P.Get(v)` after a request
  read reported nothing; the receive-
  only, pointer-element, parameter,
  grouped, multi-name, named-
  channel, make, anonymous-struct,
  client, dialer, pointer-field,
  poster, header, tagged, multi-
  field, embedded, argument,
  multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the bare field reads as
  the typed name assigning it hands
  over, typed by the channel's
  declared element struct and the
  field type that struct declares,
  only where that channel stands
  declared carrying that struct, so
  each spelling flags while an
  unknown, shadowed, conflicting or
  reassigned channel, a send-only
  channel, another package's
  element, an element struct without
  the field, a scalar, conflicting
  or missing field, another
  package's field, a wrong-family
  method, a fixed target and a sink
  spelled in a comment or a string
  stay clean. Pinned by
  `test_source_go_chan_bare_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the bare
field off a received value was
assigned first or read straight at
the sink.

## 2026-12-15 — Field-channel bare field direct sink audited clean

The bare field off a value received
from a channel held in a field
seeded nothing straight at the
sink, so `(<-s.Ch).P.Get(v)` with
Ch declared chan S on the holder
and P Getter reached a request-
named target clean, while assigning
that bare field first flagged and
the same bare field off a bare
channel flagged; the direct-sink
shapes read a field, an index and
another field, but not the bare
field.

- Rejected: `type Holder struct{ Ch chan S }`
  with `(<-s.Ch).P.Get(v)` after a
  request read reported nothing; the
  receive-only, pointer-element,
  parameter, pointer-holder, grouped,
  multi-name, named-channel,
  anonymous-struct, client, dialer,
  pointer-field, poster, tagged,
  multi-field, argument, multiline,
  semicolon, spaced, nested,
  embedded, multi-field-channel and
  alias spellings seeded nothing the
  same way.
- Corrected: the bare field reads as
  the typed name assigning it hands
  over, typed by the field's
  declared channel type, the element
  struct it carries and the field
  type that struct declares, only
  where that field stands declared
  carrying that struct, so each
  spelling flags while an unknown or
  shadowed holder, a send-only,
  scalar or non-channel field,
  another package's element, an
  unknown or missing field, a
  conflicting channel or field, an
  element struct without the field,
  a scalar or another package's
  field, a channel field reassigned
  before the sink, a wrong-family
  method, a fixed target and a sink
  spelled in a comment or a string
  stay clean. Pinned by
  `test_source_go_field_channel_bare_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the channel
holding the bare field sat in a
field or the bare field was assigned
first.

## 2026-12-15 — Helper-channel bare field assigned audited clean

The bare field off a value received
from a channel a helper hands back
seeded nothing once assigned, so
`row := (<-mk()).P` with mk declared
returning chan S and P Getter then
`row.Get(v)` reached a request-named
target clean, while the longer chain
off that channel flagged and the same
bare field off a bare or field channel
flagged; the helper-channel shapes
read a field, an index and another
field, but not the bare field.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P` then `row.Get(v)`
  after a request read reported
  nothing; the receive-only, pointer-
  element, method, closure, func-typed,
  func-typed-field, parameter, named-
  channel, generic, argument, named-
  result, parenthesised-result,
  anonymous-struct, client, dialer,
  pointer-field, poster, header,
  tagged, multi-field, embedded,
  collection-field, var, multiline,
  semicolon and spaced spellings seeded
  nothing the same way.
- Corrected: the bare field reads as
  the typed name assigning it hands
  over, typed by the helper's declared
  channel result, the element struct it
  carries and the field type that
  struct declares, only where that
  helper stands declared carrying that
  struct, so each spelling flags while
  an unknown, shadowed or conflicting
  helper, an unknown or shadowed
  receiver, a send-only channel,
  another package's element, a scalar
  or struct result, a multi-value
  result, an element struct without
  the field, a missing, conflicting,
  scalar or another package's field, a
  clean reassignment of the name, a
  wrong-family method, a fixed target
  and a sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_helper_channel_bare_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the channel
holding the bare field was handed back
by a call or the chain ran longer.

## 2026-12-15 — Held-base direct sink audited clean

The field off one element of a field
of a held base seeded nothing straight
at the sink, so `s.P[0].Q.Get(v)` with
P []T and Q Getter reached a request-
named target clean, while assigning
that chain first flagged and the bare
field, element and second field off
the held base straight at the sink
flagged; the direct-sink shapes read a
received value, but not a held base.

- Rejected: `var s S` with
  `s.P[0].Q.Get(v)` after a request
  read reported nothing; the pointer-
  holder, local, parameter, grouped,
  multi-name, client, dialer, poster,
  header, pointer-field, pointer-
  element, array, map, named-
  collection, anonymous-holder,
  anonymous-element, embedded, tagged,
  multi-field, argument, multiline,
  semicolon, spaced and slice-ahead
  spellings seeded nothing the same
  way.
- Corrected: the chain reads as the
  typed name assigning it hands over,
  typed by the base's declared struct
  and each field type the structs
  declare, only where that base stands
  declared carrying those fields, so
  each spelling flags while an unknown
  or shadowed base, a base reassigned
  before the sink, a scalar, missing or
  conflicting field, another package's
  element or field, a wrong-family
  method, a fixed target and a sink
  spelled in a comment or a string stay
  clean. Pinned by
  `test_source_go_held_base_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain was
assigned first or read straight at the
sink off a held base.

## 2026-12-15 — Channel element assigned audited clean

One element off a field of a value
received from a channel seeded nothing
once assigned, so `row := (<-ch).P[0]`
with ch declared chan S and P []Getter
then `row.Get(v)` reached a request-
named target clean, while the same
element off a held base flagged and the
bare field and longer chain off the
received value assigned flagged; the
assigned-receive shapes read the bare
field or a field, an index and another
field, but not one element alone.

- Rejected: `var ch chan S` with
  `row := (<-ch).P[0]` then `row.Get(v)`
  after a request read reported
  nothing; the receive-only, pointer-
  element, parameter, grouped, multi-
  name, named-channel, make, anonymous-
  struct, map, array, client, dialer,
  named-collection, pointer-field,
  slice-ahead, nested-collection,
  tagged, multi-field, var, semicolon
  and spaced spellings seeded nothing
  the same way.
- Corrected: the element reads as the
  typed name assigning it hands over,
  typed by the channel's declared
  element struct and the field type
  that struct declares, only where that
  channel stands declared carrying that
  struct, so each spelling flags while
  an unknown, shadowed or conflicting
  channel, a send-only channel, another
  package's element, an element struct
  without the field, a missing,
  conflicting, scalar or another
  package's field, a clean
  reassignment of the name, a wrong-
  family method, a fixed target and a
  sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_chan_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the element
came off a received value or a held
base.

## 2026-12-15 — Channel field-field assigned audited clean

A second field off a field of a value
received from a channel seeded nothing
once assigned, so `row := (<-ch).P.Q`
with ch declared chan S and Q Getter
on the nested struct then `row.Get(v)`
reached a request-named target clean,
while the same second field off a held
base flagged and the bare field and
longer chain off the received value
assigned flagged; the assigned-receive
shapes read the bare field or a field,
an index and another field, but not a
second field alone.

- Rejected: `var ch chan S` with
  `row := (<-ch).P.Q` then `row.Get(v)`
  after a request read reported
  nothing; the receive-only, pointer-
  element, parameter, grouped, multi-
  name, named-channel, make, anonymous-
  struct, client, dialer, collection-
  field, pointer-nested, pointer-
  field, tagged, multi-field, var,
  multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the second field reads as
  the typed name assigning it hands
  over, typed by the channel's
  declared element struct and each
  field type the structs declare, only
  where that channel stands declared
  carrying that struct, so each
  spelling flags while an unknown,
  shadowed or conflicting channel, a
  send-only channel, another package's
  element, an element struct without
  the field, a missing, conflicting,
  scalar or another package's field, a
  clean reassignment of the name, a
  wrong-family method, a fixed target
  and a sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_chan_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the second
field came off a received value or a
held base.

## 2026-12-15 — Channel field-field direct sink audited clean

A second field off a field of a value
received from a channel seeded nothing
straight at the sink, so
`(<-ch).P.Q.Get(v)` with ch declared
chan S and Q Getter on the nested
struct reached a request-named target
clean, while assigning that second
field first flagged and the bare field
and longer chain off the received
value straight at the sink flagged; the
direct-sink shapes read the bare field
or a field, an index and another
field, but not a second field alone.

- Rejected: `var ch chan S` with
  `(<-ch).P.Q.Get(v)` after a request
  read reported nothing; the receive-
  only, pointer-element, parameter,
  grouped, multi-name, named-channel,
  make, anonymous-struct, client,
  dialer, poster, header, pointer-
  nested, pointer-field, tagged,
  multi-field, argument, multiline,
  semicolon and spaced spellings
  seeded nothing the same way.
- Corrected: the second field reads
  straight at the sink as the assigned
  spelling it hands over, typed by the
  channel's declared element struct
  and each field type the structs
  declare, only where that channel
  stands declared carrying that
  struct, so each spelling flags while
  an unknown, shadowed, conflicting or
  reassigned channel, a send-only
  channel, another package's element,
  an element struct without the field,
  a missing, conflicting, scalar or
  another package's field, a wrong-
  family method, a fixed target and a
  sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_chan_field_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the second
field was assigned first or read
straight at the sink.

## 2026-12-15 — Field-channel element assigned audited clean

One element off a field of a value
received from a channel held in a
field seeded nothing once assigned, so
`row := (<-s.Ch).P[0]` with Ch declared
chan S on the holder and P []Getter
then `row.Get(v)` reached a request-
named target clean, while the same
element off a bare channel flagged and
the bare field and longer chain off
the field-channel received value
assigned flagged; the assigned-receive
shapes read the bare field or a field,
an index and another field, but not
one element alone.

- Rejected: `type Holder struct{ Ch chan S }`
  with `row := (<-s.Ch).P[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, parameter, pointer-
  holder, grouped, multi-name, named-
  channel, anonymous-struct, map,
  array, client, dialer, named-
  collection, pointer-field, slice-
  ahead, nested-collection, tagged,
  multi-field, var, semicolon, spaced,
  nested, embedded and alias spellings
  seeded nothing the same way.
- Corrected: the element reads as the
  typed name assigning it hands over,
  typed by the field's declared
  channel element struct and the field
  type that struct declares, only
  where that holder and field stand
  declared carrying that struct, so
  each spelling flags while an unknown
  or shadowed holder, a send-only,
  scalar or non-channel field, another
  package's element, an unknown or
  missing field, a conflicting channel
  or field, an element struct without
  the field, a scalar or another
  package's field, a channel field
  reassigned before the copy, a clean
  reassignment of the name, a wrong-
  family method, a fixed target and a
  sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_field_channel_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the element
came off a value received from a bare
channel or a channel held in a field.

## 2026-12-15 — Field-channel field-field assigned audited clean

A second field off a field of a value
received from a channel held in a
field seeded nothing once assigned, so
`row := (<-s.Ch).P.Q` with Ch declared
chan S on the holder and Q Getter on
the nested struct then `row.Get(v)`
reached a request-named target clean,
while the same second field off a bare
channel flagged and the bare field and
longer chain off the field-channel
received value assigned flagged; the
assigned-receive shapes read the bare
field or a field, an index and another
field, but not a second field alone.

- Rejected: `type Holder struct{ Ch chan S }`
  with `row := (<-s.Ch).P.Q` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, parameter, pointer-
  holder, grouped, multi-name, named-
  channel, anonymous-struct, client,
  dialer, collection-field, pointer-
  nested, pointer-field, tagged,
  multi-field, var, multiline,
  semicolon, spaced, nested, embedded
  and alias spellings seeded nothing
  the same way.
- Corrected: the second field reads as
  the typed name assigning it hands
  over, typed by the field's declared
  channel element struct and each
  field type the structs declare, only
  where that holder and field stand
  declared carrying that struct, so
  each spelling flags while an unknown
  or shadowed holder, a send-only,
  scalar or non-channel field, another
  package's element, an unknown or
  missing field, a conflicting channel
  or field, an element struct without
  the field, a scalar or another
  package's field, a channel field
  reassigned before the copy, a clean
  reassignment of the name, a wrong-
  family method, a fixed target and a
  sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_field_channel_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the second
field came off a value received from a
bare channel or a channel held in a
field.

## 2026-12-15 — Field-channel field-field direct sink audited clean

A second field off a field of a value
received from a channel held in a
field seeded nothing straight at the
sink, so `(<-s.Ch).P.Q.Get(v)` with Ch
declared chan S on the holder and Q
Getter on the nested struct reached a
request-named target clean, while
assigning that second field first, the
same direct sink off a bare channel
and the bare field and element off the
field channel straight at the sink all
flagged; the direct-receive shapes read
the second field only off a bare
channel.

- Rejected: `type Holder struct{ Ch chan S }`
  with `(<-s.Ch).P.Q.Get(v)` after a
  request read reported nothing; the
  receive-only, pointer-element, named-
  channel, anonymous-struct, client,
  dialer, pointer-nested, tagged,
  nested-holder and parameter spellings
  seeded nothing the same way.
- Corrected: the second field reads as
  the typed name assigning it hands
  over, typed by the field's declared
  channel element struct and each field
  type the structs declare, only where
  that holder and field stand declared
  carrying that struct, so each spelling
  flags while an unknown holder, a
  send-only, scalar or non-channel
  field, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_field_channel_field_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the second
field reached the sink straight off a
value received from a bare channel or
a channel held in a field.

## 2026-12-15 — Helper-channel element assigned audited clean

One element off a field of a value
received from a channel a helper hands
back seeded nothing once assigned, so
`row := (<-mk()).P[0]` with mk declared
returning chan S and P []Getter then
`row.Get(v)` reached a request-named
target clean, while the same element
off a bare or field channel and the
bare field and longer chain off the
helper channel flagged; the helper-
channel shapes read the bare field or
a field, an index and another field,
but not one element alone.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, method, closure,
  func-typed, func-typed-field, named-
  channel, generic, argument, named-
  result, anonymous-struct, client,
  map, array, named-collection, var,
  multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the element reads as the
  typed name assigning it hands over,
  typed by the helper's declared
  channel element struct and the field
  type the struct declares, only where
  that helper stands declared carrying
  that struct, so each spelling flags
  while an unknown helper, a send-only
  channel, another package's element, a
  scalar or multi-value result, a
  missing, scalar-element, another
  package's or conflicting field, a
  wrong-family method, a fixed target
  and a sink spelled in a comment stay
  clean. Pinned by
  `test_source_go_helper_channel_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the element
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Helper-channel field-field assigned audited clean

A second field off a field of a value
received from a channel a helper hands
back seeded nothing once assigned, so
`row := (<-mk()).P.Q` with mk declared
returning chan S and Q Getter on the
nested struct then `row.Get(v)` reached
a request-named target clean, while the
same second field off a bare or field
channel and the bare field and longer
chain off the helper channel flagged;
the helper-channel shapes read the bare
field or a field, an index and another
field, but not a second field alone.

- Rejected: `func mk() chan S` with
  `row := (<-mk()).P.Q` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, method, closure,
  func-typed, named-channel, generic,
  anonymous-struct, client, dialer,
  collection-field, pointer-nested,
  pointer-field, tagged, var,
  multiline, semicolon and spaced
  spellings seeded nothing the same
  way.
- Corrected: the second field reads as
  the typed name assigning it hands
  over, typed by the helper's declared
  channel element struct and each field
  type the structs declare, only where
  that helper stands declared carrying
  that struct, so each spelling flags
  while an unknown helper, a send-only
  channel, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_helper_channel_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the second
field came off a value received from a
bare channel, a channel held in a
field or a channel a helper hands
back.

## 2026-12-15 — Channel field-field-element-field-element assigned audited clean

One element off the element's field of a
value received from a channel, a channel
held in a field or a channel a helper
hands back seeded nothing once assigned,
so `row := (<-ch).P.Q[0].R[0]` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row := (<-ch).P.Q[0].R[0]`,
  `row := (<-s.Ch).P.Q[0].R[0]` and
  `row := (<-mk()).P.Q[0].R[0]` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, named-channel, map,
  client, slice-ahead, var, multiline,
  semicolon and spaced spellings seeded
  nothing the same way.
- Corrected: the chain reads as the
  typed name assigning it hands over,
  typed by the declared channel element
  struct and each field type the
  structs declare, only where that
  carrier stands declared carrying that
  struct, so each spelling flags while
  an unknown carrier, a send-only
  channel, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_field_element_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-field-element-element-field assigned audited clean

A field off a second element off the
second field of a value received from a
channel, a channel held in a field or a
channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P.Q[0][0].R` then `row.Get(v)`
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
channel shapes read the shorter chains
but not this one.

- Rejected: `row := (<-ch).P.Q[0][0].R`,
  `row := (<-s.Ch).P.Q[0][0].R` and
  `row := (<-mk()).P.Q[0][0].R` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, named-channel, map,
  client, slice-ahead, var, multiline,
  semicolon and spaced spellings seeded
  nothing the same way.
- Corrected: the chain reads as the
  typed name assigning it hands over,
  typed by the declared channel element
  struct and each field type the
  structs declare, only where that
  carrier stands declared carrying that
  struct, so each spelling flags while
  an unknown carrier, a send-only
  channel, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_field_element_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-field-field-element-field assigned audited clean

A field off one element of a third field
of a value received from a channel, a
channel held in a field or a channel a
helper hands back seeded nothing once
assigned, so `row := (<-ch).P.Q.R[0].S`
then `row.Get(v)` reached a request-
named target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row := (<-ch).P.Q.R[0].S`,
  `row := (<-s.Ch).P.Q.R[0].S` and
  `row := (<-mk()).P.Q.R[0].S` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, named-channel, map,
  client, slice-ahead, var, multiline,
  semicolon and spaced spellings seeded
  nothing the same way.
- Corrected: the chain reads as the
  typed name assigning it hands over,
  typed by the declared channel element
  struct and each field type the
  structs declare, only where that
  carrier stands declared carrying that
  struct, so each spelling flags while
  an unknown carrier, a send-only
  channel, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_field_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-element-field-element-field assigned audited clean

A field off one element of a field off
one element of a value received from a
channel, a channel held in a field or a
channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P[0].Q[0].R` then `row.Get(v)`
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
channel shapes read the shorter chains
but not this one.

- Rejected: `row := (<-ch).P[0].Q[0].R`,
  `row := (<-s.Ch).P[0].Q[0].R` and
  `row := (<-mk()).P[0].Q[0].R` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, named-channel, map,
  client, slice-ahead, var, multiline,
  semicolon and spaced spellings seeded
  nothing the same way.
- Corrected: the chain reads as the
  typed name assigning it hands over,
  typed by the declared channel element
  struct and each field type the
  structs declare, only where that
  carrier stands declared carrying that
  struct, so each spelling flags while
  an unknown carrier, a send-only
  channel, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_element_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-field-element-field-field-field assigned audited clean

A third field off the element's field of
a value received from a channel, a
channel held in a field or a channel a
helper hands back seeded nothing once
assigned, so `row :=
(<-ch).P.Q[0].R.S.T` then `row.Get(v)`
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
channel shapes read the shorter chains
but not this one.

- Rejected: `row := (<-ch).P.Q[0].R.S.T`,
  `row := (<-s.Ch).P.Q[0].R.S.T` and
  `row := (<-mk()).P.Q[0].R.S.T` then
  `row.Get(v)` after a request read
  reported nothing; the receive-only,
  pointer-element, named-channel, map,
  client, slice-ahead, var, multiline,
  semicolon and spaced spellings seeded
  nothing the same way.
- Corrected: the chain reads as the
  typed name assigning it hands over,
  typed by the declared channel element
  struct and each field type the
  structs declare, only where that
  carrier stands declared carrying that
  struct, so each spelling flags while
  an unknown carrier, a send-only
  channel, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a string stay
  clean. Pinned by
  `test_source_go_chan_field_field_element_field_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-field-element-field-field direct sink audited clean

A second field off the element's field
of a value received from a channel or a
channel held in a field seeded nothing
straight at the sink, so
`(<-ch).P.Q[0].R.S.Get(v)` and
`(<-s.Ch).P.Q[0].R.S.Get(v)` reached a
request-named target clean, while
assigning that chain first flagged; the
direct-receive shapes read the bare
field, the second field and the longer
chain, but not this one.

- Rejected: `(<-ch).P.Q[0].R.S.Get(v)`
  and `(<-s.Ch).P.Q[0].R.S.Get(v)`
  after a request read reported
  nothing; the receive-only,
  pointer-element, named-channel, map,
  client, slice-ahead and spaced
  spellings seeded nothing the same
  way.
- Corrected: the chain straight at the
  sink reads as the assigned spelling
  it hands over, typed by the declared
  channel element struct and each field
  type the structs declare, only where
  that carrier stands declared carrying
  that struct, so each spelling flags
  while an unknown carrier, a send-only
  channel, another package's element, a
  missing, scalar or conflicting field,
  a wrong-family method, a fixed target
  and a sink spelled in a comment or a
  string stay clean. Pinned by
  `test_source_go_chan_field_field_element_field_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-15 — Channel field-field-element-field-element-field assigned audited clean

A field off one element of the
element's field of a value received
from a channel, a channel held in a
field or a channel a helper hands back
seeded nothing once assigned, so `row
:= (<-ch).P.Q[0].R[0].S` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q[0].R[0].S`, `row :=
(<-s.Ch).P.Q[0].R[0].S` and `row :=
(<-mk()).P.Q[0].R[0].S` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.
- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a wrong-
family method, a fixed target and a
sink spelled in a string stay clean.
Pinned by `test_source_go_chan_field_f
ield_element_field_element_field_assig
ned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-element-field-field-element assigned audited clean

One element off a second field off one
element of a value received from a
channel, a channel held in a field or
a channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P[0].Q.R[0]` then `row.Get(v)`
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
channel shapes read the shorter chains
but not this one.

- Rejected: `row :=
(<-ch).P[0].Q.R[0]`, `row :=
(<-s.Ch).P[0].Q.R[0]` and `row :=
(<-mk()).P[0].Q.R[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.
- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a wrong-
family method, a fixed target and a
sink spelled in a string stay clean.
Pinned by `test_source_go_chan_field_e
lement_field_field_element_assigned_fl
agged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-field-field-field-element assigned audited clean

One element off a fourth field of a
value received from a channel, a
channel held in a field or a channel a
helper hands back seeded nothing once
assigned, so `row :=
(<-ch).P.Q.R.S[0]` then `row.Get(v)`
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
channel shapes read the shorter chains
but not this one.

- Rejected: `row :=
(<-ch).P.Q.R.S[0]`, `row :=
(<-s.Ch).P.Q.R.S[0]` and `row :=
(<-mk()).P.Q.R.S[0]` then `row.Get(v)`
after a request read reported nothing;
the receive-only, pointer-element,
named-channel, map, client, slice-
ahead, var, multiline, semicolon and
spaced spellings seeded nothing the
same way.
- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a wrong-
family method, a fixed target and a
sink spelled in a string stay clean.
Pinned by `test_source_go_chan_field_f
ield_field_field_element_assigned_flag
ged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-15 — Channel field-field-element-element-field direct sink audited clean

A field off a second element off the
second field of a value received from
a channel or a channel held in a field
seeded nothing straight at the sink,
so `(<-ch).P.Q[0][0].R.Get(v)` and
`(<-s.Ch).P.Q[0][0].R.Get(v)` reached
a request-named target clean, while
assigning that chain first flagged;
the direct-receive shapes read the
bare field, the second field and the
longer chain, but not this one.

- Rejected:
`(<-ch).P.Q[0][0].R.Get(v)` and
`(<-s.Ch).P.Q[0][0].R.Get(v)` after a
request read reported nothing; the
receive-only, pointer-element, named-
channel, map, client, slice-ahead and
spaced spellings seeded nothing the
same way.
- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_sou
rce_go_chan_field_field_element_elemen
t_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-15 — Channel field-field-field-element-field direct sink audited clean

A field off one element of a third
field of a value received from a
channel or a channel held in a field
seeded nothing straight at the sink,
so `(<-ch).P.Q.R[0].S.Get(v)` and
`(<-s.Ch).P.Q.R[0].S.Get(v)` reached a
request-named target clean, while
assigning that chain first flagged;
the direct-receive shapes read the
bare field, the second field and the
longer chain, but not this one.

- Rejected: `(<-ch).P.Q.R[0].S.Get(v)`
and `(<-s.Ch).P.Q.R[0].S.Get(v)` after
a request read reported nothing; the
receive-only, pointer-element, named-
channel, map, client, slice-ahead and
spaced spellings seeded nothing the
same way.
- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_sou
rce_go_chan_field_field_field_element_
field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-15 — Channel field-element-field-element-field direct sink audited clean

A field off one element of a field off
one element of a value received from a
channel or a channel held in a field
seeded nothing straight at the sink,
so `(<-ch).P[0].Q[0].R.Get(v)` and
`(<-s.Ch).P[0].Q[0].R.Get(v)` reached
a request-named target clean, while
assigning that chain first flagged;
the direct-receive shapes read the
bare field, the second field and the
longer chain, but not this one.

- Rejected:
`(<-ch).P[0].Q[0].R.Get(v)` and
`(<-s.Ch).P[0].Q[0].R.Get(v)` after a
request read reported nothing; the
receive-only, pointer-element, named-
channel, map, client, slice-ahead and
spaced spellings seeded nothing the
same way.
- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_sou
rce_go_chan_field_element_field_elemen
t_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-15 — Channel field-field-element-field-field-field direct sink audited clean

A third field off the element's field
of a value received from a channel or
a channel held in a field seeded
nothing straight at the sink, so
`(<-ch).P.Q[0].R.S.T.Get(v)` and
`(<-s.Ch).P.Q[0].R.S.T.Get(v)` reached
a request-named target clean, while
assigning that chain first flagged;
the direct-receive shapes read the
bare field, the second field and the
longer chain, but not this one.

- Rejected:
`(<-ch).P.Q[0].R.S.T.Get(v)` and
`(<-s.Ch).P.Q[0].R.S.T.Get(v)` after a
request read reported nothing; the
receive-only, pointer-element, named-
channel, map, client, slice-ahead and
spaced spellings seeded nothing the
same way.
- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_sou
rce_go_chan_field_field_element_field_
field_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-16 — Channel field-field-element-field-element-field-element assigned audited clean

One element off a field off one
element of the element's field of a
value received from a channel, a
channel held in a field or a channel a
helper hands back seeded nothing once
assigned, so `row :=
(<-ch).P.Q[0].R[0].S[0]` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q[0].R[0].S[0]`, `row :=
(<-s.Ch).P.Q[0].R[0].S[0]` and `row :=
(<-mk()).P.Q[0].R[0].S[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_element_field_element_fiel
d_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-element-field-field-element assigned audited clean

One element off a second field off the
element's field of a value received
from a channel, a channel held in a
field or a channel a helper hands back
seeded nothing once assigned, so `row
:= (<-ch).P.Q[0].R.S[0]` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q[0].R.S[0]`, `row :=
(<-s.Ch).P.Q[0].R.S[0]` and `row :=
(<-mk()).P.Q[0].R.S[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_element_field_field_elemen
t_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-field-field-field-element assigned audited clean

One element off a third field off one
element of a value received from a
channel, a channel held in a field or
a channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P[0].Q.R.S[0]` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row :=
(<-ch).P[0].Q.R.S[0]`, `row :=
(<-s.Ch).P[0].Q.R.S[0]` and `row :=
(<-mk()).P[0].Q.R.S[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_field_field_field_elemen
t_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-field-field-field-element assigned audited clean

One element off a fifth field of a
value received from a channel, a
channel held in a field or a channel a
helper hands back seeded nothing once
assigned, so `row :=
(<-ch).P.Q.R.S.T[0]` then `row.Get(v)`
reached a request-named target clean,
while each shorter assigned chain off
the same received value flagged; the
channel shapes read the shorter chains
but not this one.

- Rejected: `row :=
(<-ch).P.Q.R.S.T[0]`, `row :=
(<-s.Ch).P.Q.R.S.T[0]` and `row :=
(<-mk()).P.Q.R.S.T[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_field_field_field_element_
assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-element-element-field-element assigned audited clean

One element off a field off a second
element off the second field of a
value received from a channel, a
channel held in a field or a channel a
helper hands back seeded nothing once
assigned, so `row :=
(<-ch).P.Q[0][0].R[0]` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q[0][0].R[0]`, `row :=
(<-s.Ch).P.Q[0][0].R[0]` and `row :=
(<-mk()).P.Q[0][0].R[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_element_element_field_elem
ent_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-field-element-field-element assigned audited clean

One element off a field off one
element of a field off one element of
a value received from a channel, a
channel held in a field or a channel a
helper hands back seeded nothing once
assigned, so `row :=
(<-ch).P[0].Q[0].R[0]` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row :=
(<-ch).P[0].Q[0].R[0]`, `row :=
(<-s.Ch).P[0].Q[0].R[0]` and `row :=
(<-mk()).P[0].Q[0].R[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_field_element_field_elem
ent_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-element-field-field assigned audited clean

A second field off a field off a
second element of a value received
from a channel, a channel held in a
field or a channel a helper hands back
seeded nothing once assigned, so `row
:= (<-ch).P[0][0].Q.R` then
`row.Get(v)` reached a request-named
target clean, while each shorter
assigned chain off the same received
value flagged; the channel shapes read
the shorter chains but not this one.

- Rejected: `row :=
(<-ch).P[0][0].Q.R`, `row :=
(<-s.Ch).P[0][0].Q.R` and `row :=
(<-mk()).P[0][0].Q.R` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_element_field_field_assi
gned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-element-field-element-field direct sink audited clean

A field off one element of the
element's field of a value received
from a channel or a channel held in a
field seeded nothing straight at the
sink, so `(<-ch).P.Q[0].R[0].S.Get(v)`
and `(<-s.Ch).P.Q[0].R[0].S.Get(v)`
reached a request-named target clean,
while assigning that chain first
flagged; the direct-receive shapes
read the bare field, the second field
and the longer chain, but not this
one.

- Rejected:
`(<-ch).P.Q[0].R[0].S.Get(v)` and
`(<-s.Ch).P.Q[0].R[0].S.Get(v)` after
a request read reported nothing; the
receive-only, pointer-element,
named-channel, map, client,
slice-ahead and spaced spellings
seeded nothing the same way.

- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_sou
rce_go_chan_field_field_element_field_
element_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-16 — Channel field-field-element-field-element-field-element-field assigned audited clean

The chain .P.Q[0].R[0].S[0].T off a value
received from a channel, a channel held in a
field or a channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P.Q[0].R[0].S[0].T` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q[0].R[0].S[0].T`, `row :=
(<-s.Ch).P.Q[0].R[0].S[0].T` and `row :=
(<-mk()).P.Q[0].R[0].S[0].T` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_element_field_element_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-element-field-field-element-field assigned audited clean

The chain .P.Q[0].R.S[0].T off a value
received from a channel, a channel held in a
field or a channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P.Q[0].R.S[0].T` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q[0].R.S[0].T`, `row :=
(<-s.Ch).P.Q[0].R.S[0].T` and `row :=
(<-mk()).P.Q[0].R.S[0].T` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_element_field_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-field-field-field-element-field assigned audited clean

The chain .P[0].Q.R.S[0].T off a value
received from a channel, a channel held in a
field or a channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P[0].Q.R.S[0].T` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P[0].Q.R.S[0].T`, `row :=
(<-s.Ch).P[0].Q.R.S[0].T` and `row :=
(<-mk()).P[0].Q.R.S[0].T` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_field_field_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-field-field-field-element-field assigned audited clean

The chain .P.Q.R.S.T[0].U off a value received
from a channel, a channel held in a field or a
channel a helper hands back seeded nothing
once assigned, so `row :=
(<-ch).P.Q.R.S.T[0].U` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q.R.S.T[0].U`, `row :=
(<-s.Ch).P.Q.R.S.T[0].U` and `row :=
(<-mk()).P.Q.R.S.T[0].U` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_field_field_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-element-element-field-element-field assigned audited clean

The chain .P.Q[0][0].R[0].S off a value
received from a channel, a channel held in a
field or a channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P.Q[0][0].R[0].S` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P.Q[0][0].R[0].S`, `row :=
(<-s.Ch).P.Q[0][0].R[0].S` and `row :=
(<-mk()).P.Q[0][0].R[0].S` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_element_element_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-field-element-field-element-field assigned audited clean

The chain .P[0].Q[0].R[0].S off a value
received from a channel, a channel held in a
field or a channel a helper hands back seeded
nothing once assigned, so `row :=
(<-ch).P[0].Q[0].R[0].S` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P[0].Q[0].R[0].S`, `row :=
(<-s.Ch).P[0].Q[0].R[0].S` and `row :=
(<-mk()).P[0].Q[0].R[0].S` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_field_element_field_element_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-element-field-field-element assigned audited clean

The chain .P[0][0].Q.R[0] off a value received
from a channel, a channel held in a field or a
channel a helper hands back seeded nothing
once assigned, so `row :=
(<-ch).P[0][0].Q.R[0]` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P[0][0].Q.R[0]`, `row :=
(<-s.Ch).P[0][0].Q.R[0]` and `row :=
(<-mk()).P[0][0].Q.R[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_element_field_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-element-field-field-field assigned audited clean

The chain .P[0][0].Q.R.S off a value received
from a channel, a channel held in a field or a
channel a helper hands back seeded nothing
once assigned, so `row :=
(<-ch).P[0][0].Q.R.S` then `row.Get(v)`
reached a request-named target clean, while
shorter assigned chains off the same received
value flagged; the channel shapes read the
shorter chains but not this one.

- Rejected: `row :=
(<-ch).P[0][0].Q.R.S`, `row :=
(<-s.Ch).P[0][0].Q.R.S` and `row :=
(<-mk()).P[0][0].Q.R.S` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_element_field_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-field-field-field assigned audited clean

The chain .P.Q.R.S.T off a value received from
a channel, a channel held in a field or a
channel a helper hands back seeded nothing
once assigned, so `row := (<-ch).P.Q.R.S.T`
then `row.Get(v)` reached a request-named
target clean, while shorter assigned chains
off the same received value flagged; the
channel shapes read the shorter chains but not
this one.

- Rejected: `row :=
(<-ch).P.Q.R.S.T`, `row :=
(<-s.Ch).P.Q.R.S.T` and `row :=
(<-mk()).P.Q.R.S.T` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_field_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-field-field-element-element assigned audited clean

The chain .P.Q.R[0][0] off a value received
from a channel, a channel held in a field or a
channel a helper hands back seeded nothing
once assigned, so `row := (<-ch).P.Q.R[0][0]`
then `row.Get(v)` reached a request-named
target clean, while shorter assigned chains
off the same received value flagged; the
channel shapes read the shorter chains but not
this one.

- Rejected: `row :=
(<-ch).P.Q.R[0][0]`, `row :=
(<-s.Ch).P.Q.R[0][0]` and `row :=
(<-mk()).P.Q.R[0][0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_field_field_element_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-field-field-field assigned audited clean

The chain .P[0].Q.R.S off a value received
from a channel, a channel held in a field or a
channel a helper hands back seeded nothing
once assigned, so `row := (<-ch).P[0].Q.R.S`
then `row.Get(v)` reached a request-named
target clean, while shorter assigned chains
off the same received value flagged; the
channel shapes read the shorter chains but not
this one.

- Rejected: `row :=
(<-ch).P[0].Q.R.S`, `row :=
(<-s.Ch).P[0].Q.R.S` and `row :=
(<-mk()).P[0].Q.R.S` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_field_field_field_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-element-field-element assigned audited clean

The chain .P[0][0].Q[0] off a value received
from a channel, a channel held in a field or a
channel a helper hands back seeded nothing
once assigned, so `row := (<-ch).P[0][0].Q[0]`
then `row.Get(v)` reached a request-named
target clean, while shorter assigned chains
off the same received value flagged; the
channel shapes read the shorter chains but not
this one.

- Rejected: `row :=
(<-ch).P[0][0].Q[0]`, `row :=
(<-s.Ch).P[0][0].Q[0]` and `row :=
(<-mk()).P[0][0].Q[0]` then
`row.Get(v)` after a request read
reported nothing; the receive-only,
pointer-element, named-channel, map,
client, slice-ahead, var, multiline,
semicolon and spaced spellings seeded
nothing the same way.

- Corrected: the chain reads as the
typed name assigning it hands over,
typed by the declared channel element
struct and each field type the structs
declare, only where that carrier
stands declared carrying that struct,
so each spelling flags while an
unknown carrier, a send-only channel,
another package's element, a missing,
scalar or conflicting field, a
wrong-family method, a fixed target
and a sink spelled in a string stay
clean. Pinned by `test_source_go_chan_
field_element_element_field_element_assigned_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
came off a value received from a bare
channel, a channel held in a field or
a channel a helper hands back.

## 2026-12-16 — Channel field-element-element-field-field direct sink audited clean

The chain .P[0][0].Q.R off a value received
from a channel or a channel held in a field
seeded nothing straight at the sink, so
`(<-ch).P[0][0].Q.R.Get(v)` and
`(<-s.Ch).P[0][0].Q.R.Get(v)` reached a
request-named target clean; the direct-receive
shapes read the shorter chains but not this
one.

- Rejected:
`(<-ch).P[0][0].Q.R.Get(v)` and
`(<-s.Ch).P[0][0].Q.R.Get(v)` after
a request read reported nothing; the
receive-only, pointer-element,
named-channel, map, client,
slice-ahead and spaced spellings
seeded nothing the same way.

- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_source_go_chan_
field_element_element_field_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-16 — Channel field-element-field-field direct sink audited clean

The chain .P[0].Q.R off a value received from
a channel or a channel held in a field seeded
nothing straight at the sink, so
`(<-ch).P[0].Q.R.Get(v)` and
`(<-s.Ch).P[0].Q.R.Get(v)` reached a request-
named target clean; the direct-receive shapes
read the shorter chains but not this one.
Assigning that chain first audited clean too,
so the assigned spelling reads as well, pinned
by `test_source_go_chan_field_element_field_fi
eld_assigned_flagged`.

- Rejected:
`(<-ch).P[0].Q.R.Get(v)` and
`(<-s.Ch).P[0].Q.R.Get(v)` after
a request read reported nothing; the
receive-only, pointer-element,
named-channel, map, client,
slice-ahead and spaced spellings
seeded nothing the same way.

- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_source_go_chan_
field_element_field_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-16 — Channel field-field-field-field direct sink audited clean

The chain .P.Q.R.S off a value received from a
channel or a channel held in a field seeded
nothing straight at the sink, so
`(<-ch).P.Q.R.S.Get(v)` and
`(<-s.Ch).P.Q.R.S.Get(v)` reached a request-
named target clean; the direct-receive shapes
read the shorter chains but not this one.
Assigning that chain first audited clean too,
so the assigned spelling reads as well, pinned
by `test_source_go_chan_field_field_field_fiel
d_assigned_flagged`.

- Rejected:
`(<-ch).P.Q.R.S.Get(v)` and
`(<-s.Ch).P.Q.R.S.Get(v)` after
a request read reported nothing; the
receive-only, pointer-element,
named-channel, map, client,
slice-ahead and spaced spellings
seeded nothing the same way.

- Corrected: the chain straight at the
sink reads as the assigned spelling it
hands over, typed by the declared
channel element struct and each field
type the structs declare, only where
that carrier stands declared carrying
that struct, so each spelling flags
while an unknown carrier, a send-only
channel, another package's element, a
missing, scalar or conflicting field,
a wrong-family method, a fixed target
and a sink spelled in a comment or a
string stay clean. Pinned by `test_source_go_chan_
field_field_field_field_direct_sink_flagged`.

Rule: who chooses the target decides
the finding, not whether the chain
reached the sink assigned first or
straight off the received value.

## 2026-12-17 — Helper-result assigned deep chain audited clean

The helper-result assigned chain shapes were
still enumerated, so `row := mk().P.Q.R`,
`row := mk().P.Q.R.S.T.U`,
`row := mk().P.Q[0].R.S.T` and the
dereferenced spelling seeded nothing and
reached a request-named target clean, while
the same chains off a held base, off a channel
a helper hands back and straight at the sink
flagged.

- Rejected: each assigned helper-result chain
above after a request read reported nothing;
the spaced, map, slice-ahead, client and
method-helper spellings seeded nothing the
same way.

- Corrected: any field-first chain reads as
the assigned spelling it hands over, typed by
the declared helper result and each field
type the structs declare, only where that
carrier stands declared carrying that struct,
so each spelling flags while an unknown or
shadowed helper, a scalar, missing or
conflicting field, another package's element,
a wrong-family method, a fixed target, a
clean reassignment and a sink spelled in a
comment stay clean. Pinned by
`test_source_go_helper_result_deep_assigned_chain_flagged`.

Rule: who chooses the target decides the
finding, not how many fields the chain walked
to reach it.

## 2026-12-17 — Held-base deep chain at the sink audited clean

Only the field, index, field chain off a held
base peeled straight at the sink, so
`s.P[0].Q.R.Get(v)` and
`s.P.Q[0].R.S.T.Get(v)` reached a
request-named target clean while assigning
each chain first flagged. Widening the peel
without a shadow guard also let a shadowed
base flag through the assigned spelling.

- Rejected: each direct held chain above
after a request read reported nothing; the
spaced, slice-ahead, map and client spellings
seeded nothing the same way, and a first
widening flagged a shadowed base the other
direct spellings keep clean, and peeling
every field-first chain rewrote request
sources such as `r.Header.Get` and
`c.Request.Form.Get` away.

- Corrected: any field-first held chain peels
into the assigned spelling it hands over,
typed by the declared holder and each field
type the structs declare, only where that
carrier stands declared carrying that struct
and the base stands unshadowed and
unreassigned ahead of the sink, so each
spelling flags while an unknown or shadowed
base, a reassigned field, a scalar, missing
or conflicting field, another package's
element, a wrong-family method, a fixed
target and a sink spelled in a comment or a
string stay clean. Pinned by
`test_source_go_held_deep_chain_direct_sink_flagged`.

Rule: who chooses the target decides the
finding, not whether the chain reached the
sink assigned first or straight off the held
base.

## 2026-12-17 — Held assigned element chain flagged a shadowed base

The held assigned element chain typed purely
by field name, so `s := "x"` ahead of
`row := s.P[0].Q[0][0]` seeded `row` as the
declared holder's element and flagged at the
sink, while the direct spelling stayed clean.
The same shadow flagged through the ranged
spelling, a comma assignment, a `var` shadow
and a scalar parameter of the holder's name,
assigned and straight at the sink.

- Rejected: each shadowed, reassigned or
scalar-parameter spelling above reported a
request-named target finding the declared
holder never reached; an unknown helper
handing the root its value flagged the same
way.

- Corrected: the root must stand as the
declared holder — a value typed as that
holder, a literal setting the field, a
declared helper returning it, ranging
holders of its type and a shadow landing
after the copy still flag, while a shadow,
reassignment, conflicting or scalar
declaration and a range variable of another
type stay clean in the assigned, direct and
ranged spellings. Pinned by
`test_source_go_held_assigned_element_chain_shadowed_base_clean`.

Rule: who chooses the target decides the
finding, and a name shadowed away from the
declared holder chooses nothing.

## 2026-12-17 — Contradictory authorization record scored one half

An authorization observation carrying both
keys was scored on the recorded outcome
alone, so observed deny beside status 200
read clean and buried a recorded cross-owner
allow, while allow beside 403 invented the
bug; a garbage observed value beside a
usable status was silently dropped the same
way.

- Rejected: each contradictory pair above
scored as if only one half of the record
existed, clean or high by whichever half
was read first.

- Corrected: a definitive status
contradicting the recorded outcome, and a
garbage observed value beside any status,
are rejected as a broken record; agreeing
pairs and an inconclusive status the
researcher followed to the outcome still
score exactly as before. Pinned by
`test_contradictory_observed_and_status_rejected`.

Rule: an ambiguous response is never
inflated into a bug, and a contradictory
record is never read as a clean result.

## 2026-12-18 — ffuf and Nikto JSON beside log lines dropped whole

A ffuf results document or a Nikto
vulnerabilities document sitting beside log
lines, or concatenated with the next run's
document in one file, was parsed as one
whole document or not at all, so every
genuine route and finding in the file was
dropped; auto-detection also routed the
ffuf spelling to Nikto because the file did
not open with the document, losing the
routes a second way.

- Rejected: log lines around a results or
vulnerabilities document, and two such
documents concatenated with or without a
newline, each imported zero findings while
the lone document imported every one.

- Corrected: each scanned JSON document is
judged on its own shape and every stated
route and finding is kept, in the named
and auto spellings alike, while garbage, an
unrelated object and a document buried
inside a log line still invent nothing.
Pinned by
`test_ffuf_and_nikto_json_beside_log_lines_and_concatenated_kept`.

Rule: where a document sits in the file
never decides whether its findings exist;
the shape it states does.

## 2026-12-18 — Nikto JSONL rows dropped whole

One bare Nikto row per line stated the same
findings as the vulnerabilities container,
but the whole file parsed as neither one
document nor plain text, so every row was
dropped and the text fallback never saw
them either.

- Rejected: JSONL bare rows, JSONL
container documents and pretty-printed
rows one after another each imported zero
findings while the lone container imported
every one.

- Corrected: every stated row is kept in
the named and auto spellings, the plain
text spelling still reads, an empty JSON
container beside text rows buries nothing,
and garbage or empty input still invents
no finding. Pinned by
`test_nikto_jsonl_rows_keep_every_finding`.

Rule: one finding per line states the same
finding as the container that lists them.

## 2026-12-18 — Zero-width and non-breaking separators dropped JSON documents whole

A zero-width character copied ahead of a
ffuf, Nuclei or Nikto JSON document dropped
it whole, and a non-breaking or zero-width
separator between concatenated documents or
ahead of a JSONL row dropped every document
stated after it, while the same output with
an ordinary space kept every finding;
auto-detection also routed the zero-width
ffuf spelling to Nikto, losing the route a
second way.

- Rejected: a zero-width prefix imported
zero findings in all three JSON spellings,
and a non-breaking or zero-width separator
between two documents, or ahead of the
second JSONL row, imported only the first
document's findings.

- Corrected: Unicode whitespace and
invisible format characters separate and
pad documents exactly as an ordinary space
does, in the named and auto spellings alike,
while the separator alone, ahead of garbage,
or burying a document inside a log line
still invents nothing. Pinned by
`test_invisible_and_nonbreaking_separators_keep_json_documents`.

Rule: padding that states nothing never
decides whether a stated finding exists.

## 2026-12-18 — Padded gobuster and Nikto text lines dropped whole

A gobuster line padded with indentation, a
non-breaking space or a zero-width character
was dropped whole, and a zero-width pad that
did match was carried into the evidence as
if the path stated it; a Nikto text row
padded the same way after the first line was
dropped too, while both flush-left spellings
were kept.

- Rejected: indented and non-breaking-space
padded gobuster lines imported zero paths,
a zero-width padded line stated evidence
the path never carried, and a zero-width
padded second Nikto text row was lost.

- Corrected: line padding, zero-width
characters included, is not content in
either text spelling, the stated path and
title read exactly as flush-left, and
padding alone or ahead of garbage still
invents no finding. Pinned by
`test_padded_text_lines_keep_gobuster_and_nikto_findings`.

Rule: where a stated line sits on its line
never decides whether its finding exists.

## 2026-12-19 — Invisible characters inside JSON keys and values dropped or buried findings

A zero-width or format character copied
inside a JSON key or string value split it
into a spelling no parser recognised: a
results, vulnerabilities or msg key dropped
the finding whole, a status or severity key
or value buried it at info, the evidence
carried the character as if stated, and
auto-detection lost the template-id route,
while the same output without the character
kept every finding at its stated severity.
The escaped spelling, which only appears
once the JSON is decoded, failed the same
way.

- Rejected: zero findings for a results key
  carrying the character, info severity for
  a status stated "2<zwsp>00" and a severity
  stated "hi<zwsp>gh", and no route for a
  template-id key carrying it.
- Corrected: format characters state
  nothing wherever they sit, in keys, values
  and the punctuation between them, literal
  or escaped, in the named and auto spellings
  alike, while garbage, empty and log-buried
  spellings still invent nothing. Pinned by
  `test_invisible_inside_json_keys_and_values_keeps_findings`.

Rule: a character that states nothing never
decides whether a stated finding exists, or
at what severity.

## 2026-12-19 — Invisible characters inside gobuster and sqlmap words dropped findings

A zero-width or format character copied
inside the gobuster status word matched
nothing, inside the path it was carried
into the evidence, and inside the sqlmap
vulnerable, injection and back-end phrases
it lost the stated finding whole, while
both plain spellings were kept;
auto-detection routed both spellings away
as well.

- Rejected: no finding for
  "/admin (sta<zwsp>tus: 200)", for a
  parameter stated "is vul<zwsp>nerable",
  and for "back-end DB<zwsp>MS: MySQL".
- Corrected: the character is removed
  before either text spelling is read, so
  the stated path, status and phrases read
  exactly as plain, in the named and auto
  spellings alike, while garbage and
  log-buried spellings still invent no
  finding. Pinned by
  `test_invisible_inside_gobuster_and_sqlmap_words_keeps_findings`.

Rule: a character that states nothing never
splits a stated word into no word at all.

## 2026-12-19 — Invisible characters inside Nikto text evaded the banner guard

A zero-width or format character copied
inside a Nikto text row was carried into
the title and evidence as if stated, and
inside the Target or Start Time wording it
hid the banner row from the guard that
keeps banners out of the findings, so the
banner was reported as a finding while the
plain spelling was kept out and the plain
title read clean.

- Rejected: a finding titled
  "Tar<zwsp>get IP: 192.0.2.1" and a title
  stated "Ser<zwsp>ver header leaks"
  carrying the character.
- Corrected: the whole Nikto output is
  read cleaned, in the JSON and text
  spellings alike, so the stated title
  reads exactly as plain and the banner
  guard judges the wording stated, while
  banner-only, garbage, empty and
  log-buried spellings still invent no
  finding. Pinned by
  `test_invisible_inside_nikto_text_title_and_banner_guard`.

Rule: a character that states nothing never
hides a banner from its guard, or rides
into a stated title.

## 2026-12-19 — Non-breaking, bidi and variation-selector characters inside words dropped findings

A non-breaking space, bidi control or
variation selector copied inside a JSON
key or token value, the gobuster status
word or the sqlmap phrases split it into
a spelling no parser recognised: a
results, vulnerabilities or template-id
key dropped or misrouted the finding, a
status or severity key or value buried it
at info, and the text phrases matched
nothing, while the plain spellings were
kept at their stated severity. The escaped
spelling, which only appears once the
JSON is decoded, failed the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, and info
  severity for a severity stated
  "hi<nbsp>gh".
- Corrected: bidi controls and variation
  selectors state nothing wherever they
  sit, and a non-breaking space inside a
  key, token or stated word states nothing
  either, in the named and auto spellings
  alike, while one separating words or
  tokens still separates them and garbage,
  empty and log-buried spellings still
  invent nothing. Pinned by
  `test_nbsp_bidi_and_variation_selectors_inside_words_keep_findings`.

Rule: a character that states nothing, and
a space stated inside a word, never decide
whether a stated finding exists.

## 2026-12-19 — Unicode spaces inside Nikto text evaded the banner guard

A non-breaking or other Unicode space
copied inside the Target or Start Time
wording of a Nikto text row hid the banner
row from the guard that keeps banners out
of the findings, so the banner was reported
as a finding while the plain spelling was
kept out, and one separating the title's
words was carried into the title and
evidence as if stated.

- Rejected: findings titled "Tar<nbsp>get
  IP: 192.0.2.1" and "Start<em-space>Time:
  now", and a title stated with the
  character between its words.
- Corrected: the banner guard judges the
  joined spelling, so the banner is kept
  out wherever the character sits inside
  its wording, and a Unicode space
  separating the title's words reads as
  the space it states, in the named and
  auto spellings alike, while banner-only,
  garbage, empty and log-buried spellings
  still invent no finding. Pinned by
  `test_unicode_spaces_inside_nikto_text_title_and_banner_guard`.

Rule: a space stated inside a banner's
wording never hides the banner from its
guard.

## 2026-12-19 — Other Unicode spaces inside words dropped findings

An em, thin, narrow, ideographic or ogham
space copied inside a JSON key or token
value, the gobuster status word or the
sqlmap phrases split it into a spelling no
parser recognised: a results,
vulnerabilities or template-id key dropped
or misrouted the finding, a status or
severity key or value buried it at info,
one between JSON tokens broke the document
whole, and the text phrases matched
nothing, while the non-breaking and plain
spellings were kept at their stated
severity. The escaped spelling, which only
appears once the JSON is decoded, failed
the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, and info
  severity for a severity stated
  "hi<em-space>gh".
- Corrected: every Unicode space separator
  is read as the non-breaking space already
  was — removed from a key, token or stated
  word it split, kept as the separator it
  states between words or tokens — in the
  named and auto spellings alike, while
  garbage, empty and log-buried spellings
  still invent nothing. Pinned by
  `test_other_unicode_spaces_inside_words_keep_findings`.

Rule: which space was copied inside a word
never decides whether a stated finding
exists.

## 2026-12-19 — Tag, letter-mark, operator and joiner characters inside words dropped findings

A tag character, the Arabic letter mark,
an invisible operator or the combining
grapheme joiner copied inside a JSON key
or token value, the gobuster status word
or the sqlmap phrases split it into a
spelling no parser recognised: a results,
vulnerabilities or template-id key dropped
or misrouted the finding, a status or
severity key or value buried it at info,
one between JSON tokens broke the document
whole, and the text phrases matched
nothing, while the zero-width and plain
spellings were kept at their stated
severity. Inside the Target or Start Time
wording of a Nikto text row it hid the
banner row from the guard that keeps
banners out of the findings, so the banner
was reported as a finding. The escaped
spelling, which only appears once the
JSON is decoded, failed the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, info
  severity for a severity stated
  "hi<tag>gh", and findings titled
  "Tar<tag>get IP: 192.0.2.1" and
  "Start<operator> Time: now".
- Corrected: a character that states
  nothing states nothing wherever it sits,
  in the named and auto spellings alike,
  while garbage, empty and log-buried
  spellings still invent nothing. Pinned by
  `test_tag_alm_invisible_operators_and_cgj_inside_words`.

Rule: which invisible character was copied
inside a word never decides whether a
stated finding exists.

## 2026-12-19 — Line separators inside words dropped findings

A line or paragraph separator or the next
line character copied inside a JSON key
or token value, the gobuster status word
or the sqlmap phrases split it into a
spelling no parser recognised: a results,
vulnerabilities or template-id key dropped
or misrouted the finding, a status or
severity key or value buried it at info,
one between JSON tokens broke the document
whole, and the text phrases matched
nothing, while the other Unicode space
and plain spellings were kept at their
stated severity. Inside a Nikto text row
it cut the row into a fragment title, and
inside the Target or Start Time wording
the fragment hid the banner row from the
guard that keeps banners out of the
findings, so the banner was reported as a
finding. The escaped spelling, which only
appears once the JSON is decoded, failed
the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, info
  severity for a severity stated
  "hi<line-separator>gh", and fragment
  findings titled "Server", "Tar" and
  "Start".
- Corrected: every line separator is read
  as the other Unicode spaces already
  were — removed from a key, token or
  stated word it split, kept as the
  separator it states between words or
  tokens, and ending the row it follows
  between rows — in the named and auto
  spellings alike, while garbage, empty
  and log-buried spellings still invent
  nothing. Pinned by
  `test_line_separators_inside_words_keep_findings`.

Rule: a line separator stated inside a
word never decides whether a stated
finding exists.

## 2026-12-19 — Fullwidth gobuster status clause dropped findings

Fullwidth parentheses, colon, status
letters or digits copied into the gobuster
status clause matched nothing, so the
discovered path was dropped in the named
and auto spellings alike, while the plain
clause was kept at its stated severity.

- Rejected: zero findings for a path whose
  status clause was stated with fullwidth
  punctuation, letters or digits.
- Corrected: a parenthesised clause that
  reads as a status clause once its
  fullwidth letters, digits and punctuation
  are respelled plain is read as that
  clause, in the named and auto spellings
  alike, while the path is carried as
  stated and garbage, empty, log-buried,
  squashed and non-status clauses still
  invent nothing. Pinned by
  `test_fullwidth_gobuster_status_clause_keeps_finding`.

Rule: which width the status clause was
copied in never decides whether a stated
finding exists.

## 2026-12-19 — Other format and blank characters inside words dropped findings

A deprecated format character, an
interlinear annotation mark, a shorthand
or musical format character, a Khmer
inherent vowel, a blank Hangul or braille
filler or the object replacement character
copied inside a JSON key or token value,
the gobuster status word or the sqlmap
phrases split it into a spelling no parser
recognised: a results, vulnerabilities or
template-id key dropped or misrouted the
finding, a status or severity key or value
buried it at info, one between JSON tokens
broke the document whole, and the text
phrases matched nothing, while the
zero-width and plain spellings were kept
at their stated severity. Inside the
Target or Start Time wording of a Nikto
text row it hid the banner row from the
guard that keeps banners out of the
findings, so the banner was reported as a
finding. The escaped spelling, which only
appears once the JSON is decoded, failed
the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, info
  severity for a severity stated
  "hi<blank-filler>gh", and findings titled
  "Tar<blank-filler>get IP: 192.0.2.1" and
  "Start<format> Time: now".
- Corrected: a character that states
  nothing states nothing wherever it sits,
  in the named and auto spellings alike,
  while garbage, empty and log-buried
  spellings still invent nothing. Pinned by
  `test_other_format_and_blank_characters_inside_words`.

Rule: which invisible character was copied
inside a word never decides whether a
stated finding exists.

## 2026-12-19 — ASCII separators inside words dropped findings

A tab, vertical tab, form feed, carriage
return or file, group or record separator
copied inside a JSON key or token value,
the gobuster status word or the sqlmap
phrases split it into a spelling no parser
recognised: a results, vulnerabilities or
template-id key dropped or misrouted the
finding, a status or severity key or value
buried it at info, a literal one inside a
JSON string broke the document whole, and
the text phrases matched nothing, while
the plain spelling was kept at its stated
severity. Inside the Target or Start Time
wording of a Nikto text row it cut the
banner row into a fragment the guard never
saw, so the banner was reported as a
finding. The escaped spelling, which only
appears once the JSON is decoded, failed
the same way. A run of separators inside a
word, and one ending a complete gobuster
row ahead of the next path, dropped the
finding stated after it too.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the separator, info
  severity for a severity stated
  "hi<separator>gh", and a finding titled
  "Tar" for a banner row carrying one
  inside its Target wording.
- Corrected: a separator copied inside a
  word states nothing, between words it is
  the separator it looks like, and after a
  complete row it ends the row, in the
  named and auto spellings alike, while
  garbage, empty, log-buried and squashed
  spellings still invent nothing. Pinned
  by `test_ascii_separators_inside_words_keep_findings`.

Rule: which separator was copied inside a
word never decides whether a stated
finding exists.

## 2026-12-19 — Remaining format characters inside words dropped findings

The last format characters still splitting
a word -- the Arabic and Kaithi number
signs, the end-of-ayah and abbreviation
marks and the Egyptian hieroglyph format
controls -- copied inside a JSON key or
token value, the gobuster status word or
the sqlmap phrases split it into a
spelling no parser recognised: a results,
vulnerabilities or template-id key dropped
or misrouted the finding, a status or
severity key or value buried it at info,
one between JSON tokens broke the document
whole, and the text phrases matched
nothing, while the plain spelling was kept
at its stated severity. Inside the Target
or Start Time wording of a Nikto text row
it hid the banner row from the guard that
keeps banners out of the findings, so the
banner was reported as a finding. The
escaped spelling, which only appears once
the JSON is decoded, failed the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, info
  severity for a severity stated
  "hi<format>gh", and findings titled
  "Tar<format>get IP: 192.0.2.1" and
  "Start<format> Time: now".
- Corrected: a character that states
  nothing states nothing wherever it sits,
  in the named and auto spellings alike,
  while garbage, empty and log-buried
  spellings still invent nothing. Pinned
  by `test_remaining_format_characters_inside_words`.

Rule: which invisible character was copied
inside a word never decides whether a
stated finding exists.

## 2026-12-19 — Fullwidth keys, severity and phrases dropped findings

Past the gobuster status clause, a
fullwidth spelling still matched nothing:
a results, template-id or vulnerabilities
key dropped the finding or misrouted it, a
status or severity key or value buried it
at info or low, the sqlmap phrases matched
nothing, and a fullwidth Target or Start
Time wording hid the Nikto banner row from
the guard that keeps banners out of the
findings, so the banner was reported as a
finding, while the plain spelling was kept
at its stated severity. The escaped
spelling, which only appears once the JSON
is decoded, failed the same way.

- Rejected: zero findings for a fullwidth
  results key and a fullwidth vulnerable
  phrase, info severity for a severity
  stated fullwidth, and a finding titled
  with the fullwidth Target banner wording.
- Corrected: a fullwidth key, token value
  or stated phrase reads as the plain
  spelling it states, in the named and auto
  spellings alike, while free text states
  what it stated and garbage, empty,
  log-buried and squashed spellings still
  invent nothing. Pinned by
  `test_fullwidth_keys_severity_and_phrases_keep_findings`.

Rule: which width a stated word was copied
in never decides whether a stated finding
exists.

## 2026-12-19 — Remaining C0 controls and DEL inside words dropped findings

The last control characters still splitting
a word -- every C0 control beside the
separators and the newline, and DEL --
copied inside a JSON key or token value,
the gobuster status word or the sqlmap
phrases split it into a spelling no parser
recognised: a results or vulnerabilities
key dropped the finding, a status or
severity key or value buried it at info, a
literal one inside a JSON string broke the
document whole, and the text phrases
matched nothing, while the plain spelling
was kept at its stated severity. Inside the
Target or Start Time wording of a Nikto
text row it hid the banner row from the
guard that keeps banners out of the
findings, so the banner was reported as a
finding. The escaped spelling, which only
appears once the JSON is decoded, failed
the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, info
  severity for a severity stated with one
  inside it, and findings titled with the
  banner wording carrying one.
- Corrected: a character that states
  nothing states nothing wherever it sits,
  in the named and auto spellings alike,
  while garbage, empty, log-buried and
  squashed spellings still invent nothing.
  Pinned by
  `test_c0_controls_and_del_inside_words_keep_findings`.

Rule: which control character was copied
inside a word never decides whether a
stated finding exists.

## 2026-12-19 — C1 controls inside words dropped findings

The C1 controls beside the next-line
character -- which already read as a
separator -- copied inside a JSON key or
token value, the gobuster status word or
the sqlmap phrases split it into a spelling
no parser recognised: a results or
vulnerabilities key dropped the finding, a
status or severity key or value buried it
at info, and the text phrases matched
nothing, while the plain spelling was kept
at its stated severity. Inside the Target
or Start Time wording of a Nikto text row
it hid the banner row from the guard that
keeps banners out of the findings, so the
banner was reported as a finding. The
escaped spelling, which only appears once
the JSON is decoded, failed the same way.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the character, info
  severity for a severity stated with one
  inside it, and findings titled with the
  banner wording carrying one.
- Corrected: a character that states
  nothing states nothing wherever it sits,
  in the named and auto spellings alike,
  while garbage, empty, log-buried and
  squashed spellings still invent nothing.
  Pinned by
  `test_c1_controls_inside_words_keep_findings`.

Rule: which control character was copied
inside a word never decides whether a
stated finding exists.

## 2026-12-19 — Terminal escape sequences in text output dropped findings

Colour and hyperlink sequences in copied
gobuster and sqlmap text were read one
character at a time: removing the escape
character alone left its bracketed
parameters behind, splitting the status
word and clause and the vulnerable and
back-end phrases so the stated finding was
dropped, and where the line still matched
the parameters were carried into the
evidence as if the path or the database
name stated them, while the plain spelling
was kept at its stated severity with clean
evidence. The single character control
introducer with parameters stated failed
the same way.

- Rejected: zero findings for a coloured
  status clause and a coloured vulnerable
  phrase, and evidence reading
  "[32m/admin[0m status=200" and
  "back-end DBMS: [32mMySQL[0m".
- Corrected: a terminal sequence states
  nothing and is read whole to its final
  byte or terminator, in the named and
  auto spellings alike, while garbage,
  empty, log-buried and squashed spellings
  still invent nothing and an unterminated
  sequence swallows no stated finding.
  Pinned by
  `test_ansi_sequences_in_text_output_keep_findings`.

Rule: how the terminal coloured a stated
finding never decides whether it exists.

## 2026-12-19 — Terminal sequences in Nikto rows and JSON keys buried findings

Colour, hyperlink and charset-switch
sequences in copied Nikto text rows were
read one character at a time: removing the
escape character alone left the bracketed
parameters in the title and evidence, a
sequence around the row marker dropped the
row whole, and a charset switch left its
set name behind. Inside a JSON key or
severity value, literal or escaped, the
parameters split the word the same way, so
a template key was lost and a stated high
severity was buried at info, while the
plain spelling was kept at its stated
severity with clean evidence.

- Rejected: a Nikto row titled
  "[31m/admin[0m", zero findings for a
  coloured row marker, and info severity
  for a severity stated with a sequence
  inside it.
- Corrected: a terminal sequence states
  nothing wherever it sits and is read
  whole, in the named and auto spellings
  alike, while garbage, empty, log-buried
  and banner spellings still invent
  nothing and an unterminated sequence
  swallows no stated finding. Pinned by
  `test_ansi_sequences_in_nikto_and_json_keep_findings`.

Rule: how the terminal coloured a stated
finding never decides whether it exists.

## 2026-12-19 — Fullwidth JSON structure dropped every finding

Fullwidth structural punctuation in a
copied JSON document -- the braces,
brackets, colon and comma between tokens,
a fullwidth quote delimiting a string and
fullwidth digits in a number -- failed the
whole parse, so every ffuf, nuclei and
Nikto finding in the document dropped,
while the plain spelling was kept at its
stated severity. The same characters
inside a string are stated text, and a
message carrying them was already kept
exactly as stated.

- Rejected: zero findings for a results,
  template and vulnerabilities document
  whose structure was spelled fullwidth.
- Corrected: structure spelled fullwidth
  states the same structure, respelled
  only between tokens so stated text
  stays, in the named and auto spellings
  alike, while garbage, empty and
  log-buried spellings still invent
  nothing. Pinned by
  `test_fullwidth_json_structure_keeps_findings`.

Rule: which width the punctuation was
copied in never decides whether a stated
finding exists.

## 2026-12-19 — Decorative letters in JSON keys and severity buried findings

Mathematical bold and circled letters
copied into a JSON key or severity value
matched nothing: a results or template key
dropped the finding whole and a stated
high severity was buried at the default,
while the plain spelling was kept at its
stated severity. The same spelling in the
gobuster status word and the sqlmap
phrases dropped those findings, and in
the Nikto Target wording it hid the banner
row from its guard, so a banner was
reported as a finding.

- Rejected: zero findings for a circled
  results key and a mathematical template
  key, info severity for a severity stated
  in mathematical or circled letters, and
  a banner titled with the Target wording
  in mathematical letters.
- Corrected: a decorative letter states
  the letter it looks like wherever a word
  is judged, in the named and auto
  spellings alike, while garbage, empty,
  log-buried, squashed and banner
  spellings still invent nothing, free
  text and paths stay as stated, and a
  superscript digit is never respelled
  into a count. Pinned by
  `test_decorative_letters_in_keys_and_severity_keep_findings`.

Rule: which decorative spelling a stated
word was copied in never decides whether
the finding exists.

## 2026-12-19 — Combining marks inside words dropped findings

A combining mark copied inside a word
split a JSON key, a severity or status
value, the gobuster status word and the
sqlmap phrases into spellings no parser
recognised, dropping or burying the
finding, and one inside the Nikto Target
wording hid the banner row from its guard,
while the plain spelling was kept at its
stated severity with the banner kept out.

- Rejected: zero findings for a results
  key, a status word and a vulnerable
  phrase carrying the mark, info severity
  for a severity stated with one inside
  it, and a banner titled with the Target
  wording carrying one.
- Corrected: a mark between two letters
  of a judged word states nothing, in the
  named and auto spellings alike, while
  garbage, empty, log-buried, squashed and
  banner spellings still invent nothing
  and a mark closing a word in free text
  stays as stated. Pinned by
  `test_combining_marks_inside_words_keep_findings`.

Rule: an accent copied inside a word
never decides whether a stated finding
exists.

## 2026-12-19 — Carriage-return progress line buried findings

A progress line ends at its carriage
return, so the row or document stated
after one starts its own line, exactly
as after a newline. Reading the return
as a space buried a gobuster row inside
the progress line and dropped every
ffuf, nuclei and Nikto finding in a
document stated after one, while the
same spellings after a newline were
kept at their stated severity.

- Rejected: zero findings for a path
  stated after a progress return, and
  zero findings for a results, template
  and vulnerabilities document stated
  after one.
- Corrected: a progress return ends its
  line in the named and auto spellings
  alike, while garbage, empty, log-buried,
  squashed and banner spellings still
  invent nothing and a return inside a
  word still states nothing. Pinned by
  `test_carriage_return_progress_line_keeps_findings`.

Rule: how a progress line ended never
decides whether a stated finding exists.

## 2026-12-19 — Ligature letters in keys dropped findings

A ligature letter copied into a judged
word states the letters it joins: left
in place a findings key dropped the
Nikto finding whole and a status key
or status word buried or dropped the
route, while the plain spelling was
kept at its stated severity. The same
spelling in free text and paths is
stated text and was already kept
exactly as stated.

- Rejected: zero findings for a findings
  key carrying the fi ligature, and info
  severity or zero findings for a status
  stated with the st ligature.
- Corrected: a ligature letter states
  the letters it joins wherever a word
  is judged, in the named and auto
  spellings alike, while garbage, empty,
  log-buried, squashed and banner
  spellings still invent nothing, free
  text and paths stay as stated, and a
  superscript digit or a symbol spelling
  a word is never respelled into a count
  or a severity. Pinned by
  `test_ligature_letters_in_keys_keep_findings`.

Rule: which joined spelling a stated
word was copied in never decides
whether the finding exists.

## 2026-12-19 — Single-character terminal sequences left residue

A single-character terminal sequence --
a reset or a line move -- was read one
character at a time, so removing the
escape alone left its final letter ahead
of the gobuster status word, a severity,
the sqlmap phrases and the Nikto row
marker, and ahead of the Target wording
it hid the banner row from its guard,
while the plain spelling was kept at its
stated severity with the banner kept out.

- Rejected: zero findings for a status
  word and a vulnerable phrase stated
  after the sequence, info severity for a
  severity stated after one, and a banner
  titled with the Target wording stated
  after one.
- Corrected: a sequence a terminal
  actually states is read whole at a word
  boundary, in the named and auto
  spellings alike, while garbage, empty,
  log-buried, squashed and banner
  spellings still invent nothing and a
  bare escape inside a word, whose next
  letter states the word, still states
  nothing on its own. Pinned by
  `test_single_character_terminal_sequences_keep_findings`.

Rule: which terminal sequence copied
output carries never decides whether a
stated finding exists.

## 2026-12-19 — Single-quoted and trailing-comma documents dropped

A document copied with single-quoted
strings, or a comma trailing the last
member or element, failed the whole
parse, so every ffuf, nuclei and Nikto
finding in it dropped, while the plain
spelling was kept at its stated
severity.

- Rejected: zero findings for a results,
  template and vulnerabilities document
  stated with single quotes or a trailing
  comma.
- Corrected: the delimiters read as the
  plain spelling states them and a comma
  before a closing bracket states
  nothing, in the named and auto
  spellings alike, while garbage, empty,
  log-buried and banner spellings still
  invent nothing, an apostrophe or comma
  inside a string stays as stated, and a
  doubled or leading comma, a missing
  comma or an unquoted key still states
  no document. Pinned by
  `test_single_quoted_and_trailing_comma_json_keep_findings`.

Rule: which quoting spelling a stated
document was copied in never decides
whether the finding exists.

## 2026-12-19 — Small capital words dropped or buried

A small capital letter copied into a
judged word matched nothing, so a
results, findings or template key
dropped the finding whole, a high or
critical severity was buried at the
default, the gobuster status word and
the sqlmap vulnerable phrase matched
nothing, and the banner wording hid its
row from the guard, while the plain
spelling was kept at its stated
severity.

- Rejected: zero findings for a results
  and a status word stated in small
  capitals, info and low severity for a
  high and a critical severity stated in
  small capitals, and a banner titled
  with the Target wording stated in
  small capitals.
- Corrected: a small capital letter
  states its letter wherever a word is
  judged, in the named and auto
  spellings alike, while garbage, empty,
  log-buried, squashed and banner
  spellings still invent nothing, free
  text and paths stay as stated, and a
  hooked small capital states no plain
  letter. Pinned by
  `test_small_capital_words_keep_findings`.

Rule: which small capital spelling a
stated word was copied in never decides
whether the finding exists.

## 2026-12-19 — Curly-quoted documents dropped

A document copied with curly quotes
delimiting its strings, the double or
the single pair, failed the whole
parse, so every ffuf, nuclei and Nikto
finding in it dropped, while the plain
spelling was kept at its stated
severity.

- Rejected: zero findings for a results,
  template and vulnerabilities document
  stated with curly-quoted strings.
- Corrected: the curly delimiters read
  as the plain spelling states them, in
  the named and auto spellings alike,
  while garbage, empty, log-buried and
  banner spellings still invent nothing,
  a curly quote or an apostrophe inside
  a string stays as stated, and a
  doubled or missing comma or an
  unquoted key still states no document.
  Pinned by
  `test_curly_quoted_json_keeps_findings`.

Rule: which quoting spelling a stated
document was copied in never decides
whether the finding exists.

## 2026-12-19 — Commented documents dropped

A line or block comment stated between
tokens of a copied document failed the
whole parse, so every ffuf, nuclei and
Nikto finding in it dropped, while the
plain spelling was kept at its stated
severity.

- Rejected: zero findings for a results,
  template and vulnerabilities document
  stated with comments between tokens.
- Corrected: a comment between tokens
  states nothing, in the named and auto
  spellings alike, while garbage, empty,
  commented-out, log-buried and banner
  spellings still invent nothing, a
  comment marker inside a string stays
  as stated, and an unterminated block
  comment swallows no document stated
  after it. Pinned by
  `test_commented_json_keeps_findings`.

Rule: which commenting spelling a stated
document was copied in never decides
whether the finding exists.

## 2026-12-19 — Capitalised-literal documents dropped

A True, False or None literal stated
between tokens of a copied document
failed the whole parse, so every ffuf,
nuclei and Nikto finding in it dropped,
while the plain spelling was kept at
its stated severity.

- Rejected: zero findings for a results,
  template and vulnerabilities document
  stated with capitalised literals.
- Corrected: the capitalised literal
  reads as the plain spelling states it,
  in the named and auto spellings alike,
  while garbage, empty, log-buried and
  banner spellings still invent nothing,
  the same word inside a string stays
  as stated, and a longer word carrying
  it or an unquoted key still states no
  document. Pinned by
  `test_capitalised_literal_json_keeps_findings`.

Rule: which literal spelling a stated
document was copied in never decides
whether the finding exists.

## 2026-12-19 — Circled-digit statuses dropped or buried

A status stated in circled digits
matched no count, so the gobuster row
dropped whole and the ffuf route was
buried at info with no status stated,
while the plain spelling was kept at
medium.

- Rejected: zero findings for a
  gobuster row stated with a circled
  status, and info severity with no
  status for the same ffuf route.
- Corrected: a circled digit states
  the digit it circles in a judged
  count field, alone or mixed with
  plain digits, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, a
  superscript, subscript, parenthesised
  or full-stop digit or a circled
  number stating two digits at once
  stays unjudged, and a circled digit
  in a path stays as stated. Pinned by
  `test_circled_digit_status_keeps_findings`.

Rule: which digit spelling a stated
status was copied in never decides
whether the finding exists.

## 2026-12-19 — Bracketed severities buried

A severity stated parenthesised or
bracketed matched no severity word, so
every nuclei and Nikto finding stating
one was buried at the default severity,
while the plain spelling was kept at
its stated severity.

- Rejected: info and low severity for
  a high and a critical severity stated
  in parentheses or brackets.
- Corrected: a matching pair wrapping
  the whole severity word states that
  severity, however many pairs wrap it,
  in the named and auto spellings
  alike, while garbage, empty and
  commented-out spellings still invent
  nothing, and an unbalanced or
  mismatched spelling, an empty pair,
  an unknown word or a bracketed word
  beside other text keeps the default.
  Pinned by
  `test_bracketed_severity_keeps_findings`.

Rule: which bracketing spelling a
stated severity was copied in never
decides the severity it states.

## 2026-12-19 — Quoted severities and wrapped statuses buried

A severity stated quoted matched no
severity word and a status stated
wrapped in parentheses, brackets or
quotes matched no count, so nuclei and
Nikto findings were buried at the
default, the ffuf route was buried at
info with no status stated and the
gobuster row dropped whole, while the
plain spellings were kept.

- Rejected: info and low severity for a
  quoted high and critical severity,
  info with no status for a wrapped ffuf
  status, and zero findings for a
  gobuster row stating a wrapped status.
- Corrected: a matching pair wrapping
  the whole judged token states that
  word or count, however many pairs wrap
  it, in the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried spellings
  still invent nothing, and an unbalanced
  or mismatched spelling, an empty pair,
  an unknown word or a wrapped token
  beside other text keeps the default.
  Pinned by
  `test_quoted_severity_and_wrapped_status_keep_findings`.

Rule: which wrapping spelling a stated
severity or status was copied in never
decides whether the finding exists.

## 2026-12-19 — Double-circled-digit statuses dropped or buried

A status stated in double-circled
digits matched no count, so the
gobuster row dropped whole and the ffuf
route was buried at info with no status
stated, while the plain and circled
spellings were kept at medium.

- Rejected: zero findings for a
  gobuster row stated with a
  double-circled status, and info
  severity with no status for the same
  ffuf route.
- Corrected: a double-circled digit
  states the digit it circles in a
  judged count field, alone or mixed
  with plain or circled digits, in the
  named and auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and the double-circled ten
  stating two digits at once or the
  negative circled zero stays unjudged.
  Pinned by
  `test_double_circled_digit_status_keeps_findings`.

Rule: which digit spelling a stated
status was copied in never decides
whether the finding exists.

## 2026-12-20 — Extra field before the gobuster status dropped

A known numeric extra field stated
before the status inside a gobuster
clause matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same field after the count
was kept at medium.

- Rejected: zero findings for a
  gobuster row stating a size field
  before its status.
- Corrected: a known numeric extra
  field states the same clause before
  the status as after the count, alone
  or beside other known fields, its
  reason phrase and further fields
  after the count, in the named and
  auto spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and
  an unknown, repeated or non-numeric
  field, a field repeated across the
  count, a trailing separator or other
  text inside the clause states no
  clause. Pinned by
  `test_extra_field_before_status_gobuster_clause_keeps_findings`.

Rule: which side of the status a known
extra field was copied on never decides
whether the finding exists.

## 2026-12-20 — Long key variants and tilde gobuster clauses dropped

A status stated under an
http-status-code or response-code key
variant, or after a tilde separator,
matched no clause, so the gobuster row
dropped whole and routed away from
gobuster in the auto spelling too,
while the plain spelling was kept at
medium.

- Rejected: zero findings for a
  gobuster row stated under a long key
  variant or after a tilde separator.
- Corrected: an http-status-code or
  response-code key variant, in its
  hyphen, underscore or camel-case
  spelling, and a tilde separator state
  the same clause, in the named and
  auto spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and
  an unknown key variant, a doubled or
  compound tilde, a greater-than sign
  or a count of the wrong length states
  no clause. Pinned by
  `test_long_key_variant_and_tilde_separator_gobuster_clause_keeps_findings`.

Rule: which key or separator spelling a
stated status was copied in never
decides whether the finding exists.

## 2026-12-20 — Quoted reason phrase gobuster clauses dropped

A count stated with its reason phrase
quoted -- `200 "OK"` -- matched no
clause, so the gobuster row dropped
whole and routed away from gobuster in
the auto spelling too, while the same
phrase unquoted was kept at medium.

- Rejected: zero findings for a
  gobuster row stating its reason
  phrase quoted beside the count.
- Corrected: a reason phrase stated
  quoted beside its own count, alone
  or beside known extra fields, states
  the same clause, in the named and
  auto spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and
  a quoted phrase belonging to another
  count, a mismatched or empty quote,
  a trailing separator or other text
  inside the clause states no clause.
  Pinned by
  `test_quoted_reason_phrase_gobuster_clause_keeps_findings`.

Rule: whether a stated reason phrase
was copied quoted never decides
whether the finding exists.

## 2026-12-20 — Non-numeric extra field gobuster clauses dropped

A clause stating a known non-numeric
extra field -- `type: html` or
`server: nginx` -- on either side of
the status matched no clause, so the
gobuster row dropped whole and routed
away from gobuster in the auto
spelling too, while a numeric field
beside the count was kept at medium.

- Rejected: zero findings for a
  gobuster row stating a type, server
  or content-type field beside its
  status.
- Corrected: a known non-numeric extra
  field states the same clause on
  either side of the status, alone or
  beside numeric fields and its reason
  phrase, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and
  an unknown or repeated field, an
  empty or purely numeric value for a
  word field, a word value for a
  numeric field, a unit after a word
  value, a trailing separator or other
  text inside the clause states no
  clause. Pinned by
  `test_non_numeric_extra_field_gobuster_clause_keeps_findings`.

Rule: whether a known extra field
states a word or a number never
decides whether the finding exists.

## 2026-12-20 — Reason-only gobuster clause dropped

A gobuster status stated as its reason
phrase alone, with no count, matched
no clause, so the row dropped whole
and routed away from gobuster in the
auto spelling too, while the same
phrase beside its count was kept at
medium.

- Rejected: zero findings for a
  gobuster row stating a reason-only
  status clause.
- Corrected: a reason phrase belonging
  to one count alone states that count,
  itself possibly quoted and beside
  known extra fields on either side,
  in the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing, and
  an unknown phrase, a mismatched
  quote, other text beside the phrase
  or a count of the wrong length
  states no clause. Pinned by
  `test_reason_only_gobuster_clause_keeps_findings`.

Rule: whether a stated status carries
its count or only its phrase never
decides whether the finding exists.

## 2026-12-20 — Greater-than and at-sign gobuster separators dropped

A gobuster count stated after a
greater-than, doubled greater-than or
at-sign separator matched no clause,
so the row dropped whole and routed
away from gobuster in the auto
spelling too, while the same count
after a tilde separator was kept at
medium.

- Rejected: zero findings for a
  gobuster row stating a greater-than
  or at-sign status separator.
- Corrected: a greater-than, doubled
  greater-than or at-sign separator
  states the same clause, spaced or
  joined to the key and count, in the
  named and auto spellings alike,
  while garbage, empty, commented-out
  and log-buried spellings still invent
  nothing, and a tripled greater-than,
  a doubled at-sign, a
  greater-than-or-equal or other
  doubled separator, or a count of the
  wrong length after one states no
  clause. Pinned by
  `test_greater_than_and_at_separator_gobuster_clause_keeps_findings`.

Rule: which separator a copied status
was stated after never decides
whether the finding exists.
## 2026-12-20 — Tilde extra-field gobuster separator dropped

A gobuster extra field stated after a
tilde separator matched no clause, so
the row dropped whole and routed away
from gobuster in the auto spelling too,
while the same field after a colon was
kept at medium.

- Rejected: zero findings for a
  gobuster row stating a tilde
  extra-field separator.
- Corrected: a tilde separator states
  the same extra field, spaced or
  joined to the key and value, on
  either side of the status, in the
  named and auto spellings alike,
  while garbage, empty, commented-out
  and log-buried spellings still invent
  nothing, and a doubled tilde, a
  tilde beside another separator, a
  value of the wrong kind for its
  field, a repeated field or a count
  of the wrong length states no
  clause. Pinned by
  `test_tilde_extra_field_gobuster_clause_keeps_findings`.

Rule: which separator a copied extra
field was stated after never decides
whether the finding exists.

## 2026-12-20 — Charset, location and redirect gobuster fields dropped

A gobuster clause stating a charset,
location or redirect extra field
matched no clause, so the row dropped
whole and routed away from gobuster in
the auto spelling too, while a type or
size field beside the count was kept
at medium.

- Rejected: zero findings for a
  gobuster row stating a charset,
  location or redirect extra field.
- Corrected: a charset field stating
  a word value, and a location or
  redirect field stating a path or
  address value, state the same
  clause on either side of the
  status, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and log-buried
  spellings still invent nothing, and
  an unknown or repeated field, an
  empty or purely numeric value, a
  unit after a word value, address
  punctuation in a word value, a
  trailing separator or a count of
  the wrong length states no clause.
  Pinned by
  `test_charset_location_redirect_extra_field_gobuster_clause_keeps_findings`.

Rule: which known extra field a copied
clause states beside its status never
decides whether the finding exists.
## 2026-12-20 — Comma-then-quoted-reason gobuster clause dropped

A gobuster clause stating its reason
phrase after a comma, itself quoted,
matched no clause, so the row dropped
whole and routed away from gobuster in
the auto spelling too, while the same
phrase after spacing was kept at
medium.

- Rejected: zero findings for a
  gobuster row stating a quoted reason
  phrase after a comma.
- Corrected: a reason phrase stated
  quoted after a comma or semicolon,
  beside known extra fields,
  states the same clause in the named
  and auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a phrase belonging to
  another count, a mismatched quote, a
  trailing separator, an unknown field
  or a count of the wrong length
  states no clause. Pinned by
  `test_comma_quoted_reason_gobuster_clause_keeps_findings`.

Rule: which separator a copied reason
phrase was stated after never decides
whether the finding exists.

## 2026-12-20 — Apostrophe reason phrase gobuster clause dropped

A gobuster clause stating a reason
phrase carrying an apostrophe inside a
word matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while a phrase without one was kept.

- Rejected: zero findings for a
  gobuster row stating an apostrophe
  reason phrase.
- Corrected: an apostrophe inside a
  word states the word and opens no
  quoted pair, so the phrase states
  the same clause quoted or not, alone
  in place of its count or beside it
  and known extra fields, in the named
  and auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a phrase belonging to
  another count, an unknown phrase or
  a mismatched quote states no clause.
  Pinned by
  `test_apostrophe_reason_phrase_gobuster_clause_keeps_findings`.

Rule: an apostrophe inside a copied
reason phrase never decides whether
the finding exists.
## 2026-12-20 — Unbracketed extra field before gobuster clause dropped

A gobuster row stating a known extra
field before the bracketed status,
without brackets of its own, matched
no clause, so the row dropped whole
and routed away from gobuster in the
auto spelling too, while the same
field inside the brackets was kept at
medium.

- Rejected: zero findings for a
  gobuster row stating a known extra
  field unbracketed before its
  bracketed status clause.
- Corrected: a known extra field
  stated before the bracketed clause,
  beside further known fields, states
  the same clause in the named and
  auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and an unknown, repeated
  or non-numeric field, a field
  repeated inside the clause, a
  trailing separator, other text
  before the clause or a count of the
  wrong length states no clause.
  Pinned by
  `test_unbracketed_extra_before_gobuster_clause_keeps_findings`.

Rule: whether a copied extra field
stated before the status carries
brackets of its own never decides
whether the finding exists.

## 2026-12-20 — Reason phrase before status gobuster clause dropped

A gobuster clause stating its reason
phrase before the status, inside the
clause or before the bracketed
clause, quoted or not, matched no
clause, so the row dropped whole and
routed away from gobuster in the auto
spelling too, while the same phrase
after the count was kept at medium.

- Rejected: zero findings for a
  gobuster row stating its reason
  phrase before the status.
- Corrected: a reason phrase stated
  before the status, quoted or not
  and beside known extra fields,
  states the same clause in the named
  and auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a phrase belonging to
  another count, a phrase stated
  twice, a mismatched quote, an
  unknown field or phrase, or a count
  of the wrong length states no
  clause. Pinned by
  `test_reason_before_status_gobuster_clause_keeps_findings`.

Rule: whether a copied reason phrase
was stated before or after the status
never decides whether the finding
exists.

## 2026-12-20 — Bracketed or quoted group before gobuster status dropped

A gobuster row stating a known extra
field or its reason phrase in a
bracketed or quoted group of its own
before the status, inside the clause
or before the bracketed clause,
matched no clause, so the row dropped
whole and routed away from gobuster
in the auto spelling too, while the
same items stated without the group
were kept at medium.

- Rejected: zero findings for a
  gobuster row stating a known extra
  field or reason phrase grouped
  before its status.
- Corrected: a bracketed or quoted
  group of known extra fields and the
  reason phrase stated before the
  status states the same items in the
  named and auto spellings alike,
  while garbage, empty, commented-out
  and log-buried spellings still
  invent nothing, and an unknown,
  repeated or non-numeric item inside
  a group, an empty or mismatched
  group, a field or phrase repeated
  beside it, a trailing separator
  inside one, other text before the
  clause or a count of the wrong
  length states no clause. Pinned by
  `test_grouped_extra_or_reason_before_gobuster_clause_keeps_findings`.

Rule: whether a copied extra field or
reason phrase stated before the
status carries a bracketed or quoted
group of its own never decides
whether the finding exists.

## 2026-12-20 — Pipe-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a pipe, before or
after the status or before the
bracketed clause, matched no clause,
so the row dropped whole and routed
away from gobuster in the auto
spelling too, while the same items
separated by a comma were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating pipe-separated
  clause items.
- Corrected: a pipe separates clause
  items wherever a comma or semicolon
  separates them, in the named and
  auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading or
  trailing pipe, an unknown, repeated
  or non-numeric item beside one, a
  phrase belonging to another count,
  an unquoted phrase after a pipe
  beside its count or a count of the
  wrong length states no clause.
  Pinned by
  `test_pipe_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a pipe or a comma
never decides whether the finding
exists.

## 2026-12-20 — Bracketed or quoted group after gobuster status dropped

A gobuster row stating a known extra
field or its reason phrase in a
bracketed or quoted group of its own
after the status matched no clause,
so the row dropped whole and routed
away from gobuster in the auto
spelling too, while the same items
stated without the group, or grouped
before the status, were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating a known extra
  field or reason phrase grouped
  after its status.
- Corrected: a bracketed or quoted
  group of known extra fields and the
  reason phrase stated after the
  status states the same items in the
  named and auto spellings alike,
  while garbage, empty, commented-out
  and log-buried spellings still
  invent nothing, and an unknown,
  repeated or non-numeric item inside
  a group, an empty or mismatched
  group, a field or phrase repeated
  beside it, a phrase belonging to
  another count, a trailing separator
  inside one, other text after it or
  a count of the wrong length states
  no clause. Pinned by
  `test_grouped_extra_or_reason_after_gobuster_clause_keeps_findings`.

Rule: whether a copied extra field or
reason phrase stated after the status
carries a bracketed or quoted group
of its own never decides whether the
finding exists.

## 2026-12-20 — Ampersand-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by an ampersand,
before or after the status or before
the bracketed clause, matched no
clause, so the row dropped whole and
routed away from gobuster in the auto
spelling too, while the same items
separated by a comma were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating
  ampersand-separated clause items.
- Corrected: an ampersand separates
  clause items wherever a comma,
  semicolon or pipe separates them,
  in the named and auto spellings
  alike, while an ampersand inside an
  address value states part of the
  value, garbage, empty,
  commented-out and log-buried
  spellings still invent nothing, and
  a doubled, leading or trailing
  ampersand, an unknown, repeated or
  non-numeric item beside one, a
  phrase belonging to another count,
  an unquoted phrase after an
  ampersand beside its count or a
  count of the wrong length states no
  clause. Pinned by
  `test_ampersand_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by an ampersand or a
comma never decides whether the
finding exists.

## 2026-12-20 — Plus-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a plus, before
or after the status or before the
bracketed clause, matched no
clause, so the row dropped whole
and routed away from gobuster in
the auto spelling too, while the
same items separated by an
ampersand were kept at medium.

- Rejected: zero findings for a
  gobuster row stating
  plus-separated clause items.
- Corrected: a plus separates
  clause items wherever a comma,
  semicolon, pipe or ampersand
  separates them, in the named and
  auto spellings alike, while a
  plus inside an address or word
  value states part of the value,
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing plus, an unknown,
  repeated or non-numeric item
  beside one, a phrase belonging
  to another count, an unquoted
  phrase after a plus beside its
  count or a count of the wrong
  length states no clause. Pinned
  by
  `test_plus_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a plus or an
ampersand never decides whether
the finding exists.

## 2026-12-20 — Ampersand status-key separator gobuster clause dropped

A gobuster row stating its count
after an ampersand beside the
status key matched no clause, so
the row dropped whole and routed
away from gobuster in the auto
spelling too, while the same
count after a colon, or clause
items separated by an ampersand,
were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its count
  after an ampersand beside the
  status key.
- Corrected: an ampersand
  separates the status key or a
  key variant of it from its count
  or reason phrase wherever a
  colon or another stated
  separator does, in the named and
  auto spellings alike, while
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled ampersand
  after the key, no count or an
  unknown word after one, an
  unknown key or a count of the
  wrong length states no clause.
  Pinned by
  `test_ampersand_status_key_separator_gobuster_clause_keeps_findings`.

Rule: whether a copied count was
stated after an ampersand or a
colon beside the status key never
decides whether the finding
exists.

## 2026-12-20 — Plus status-key separator gobuster clause dropped

A gobuster row stating its count
after a plus beside the status key
matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same count after an
ampersand, or clause items
separated by a plus, were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating its count
  after a plus beside the status
  key.
- Corrected: a plus separates the
  status key or a key variant of
  it from its count or reason
  phrase wherever a colon or
  another stated separator does, in
  the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled plus after the
  key, no count or an unknown word
  after one, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_plus_status_key_separator_gobuster_clause_keeps_findings`.

Rule: whether a copied count was
stated after a plus or an
ampersand beside the status key
never decides whether the finding
exists.

## 2026-12-20 — Items between separator and count gobuster clause dropped

A gobuster row stating a known
extra field, the reason phrase or
a bracketed or quoted group of
them between the separator and the
count matched no clause, so the
row dropped whole and routed away
from gobuster in the auto spelling
too, while the same items stated
before the status were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating clause
  items between the separator and
  the count.
- Corrected: a known extra field,
  the reason phrase or a bracketed
  or quoted group of them states
  the same clause between the
  separator and the count as
  before the status, beside the
  count it belongs to or in place
  of it, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and
  log-buried spellings still invent
  nothing, and an unknown or
  repeated item there, a phrase
  belonging to another count or
  stated twice there, a doubled or
  trailing separator there, an item
  glued to the count, an unquoted
  phrase after a separator beside
  its count or a count of the
  wrong length states no clause.
  Pinned by
  `test_items_between_separator_and_count_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were stated before the status or
between the separator and the
count never decides whether the
finding exists.

## 2026-12-20 — Star-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a star matched
no clause, so the row dropped
whole and routed away from
gobuster in the auto spelling too,
while the same items separated by
a plus were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a star.
- Corrected: a star separates
  clause items wherever a comma,
  semicolon, pipe, ampersand or
  plus separates them, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing star, an unknown,
  repeated or non-numeric item
  beside one, a phrase belonging
  to another count or an unquoted
  phrase after a star beside its
  count states no clause. Pinned by
  `test_star_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a star or a plus
never decides whether the finding
exists.

## 2026-12-20 — Star status-key separator gobuster clause dropped

A gobuster row stating its count
after a star beside the status key
matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same count after a plus,
or clause items separated by a
star, were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its count
  after a star beside the status
  key.
- Corrected: a star separates the
  status key or a key variant of
  it from its count or reason
  phrase wherever a colon or
  another stated separator does, in
  the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled star after the
  key, no count or an unknown word
  after one, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_star_status_key_separator_gobuster_clause_keeps_findings`.

Rule: whether a copied count was
stated after a star or a plus
beside the status key never
decides whether the finding
exists.

## 2026-12-20 — Backslash-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a backslash
matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same items separated by
a star were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a backslash.
- Corrected: a backslash separates
  clause items wherever a comma,
  semicolon, pipe, ampersand, plus
  or star separates them, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing backslash, an unknown,
  repeated or non-numeric item
  beside one, a phrase belonging
  to another count or an unquoted
  phrase after a backslash beside
  its count states no clause.
  Pinned by
  `test_backslash_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a backslash or a
star never decides whether the
finding exists.

## 2026-12-20 — Backslash status-key separator gobuster clause dropped

A gobuster row stating its count
after a backslash beside the status
key matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same count after a star,
or clause items separated by a
backslash, were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its count
  after a backslash beside the
  status key.
- Corrected: a backslash separates
  the status key or a key variant
  of it from its count or reason
  phrase wherever a colon or
  another stated separator does, in
  the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled backslash after the
  key, no count or an unknown word
  after one, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_backslash_status_key_separator_gobuster_clause_keeps_findings`.

Rule: whether a copied count was
stated after a backslash or a star
beside the status key never
decides whether the finding
exists.

## 2026-12-20 — Hash-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a hash
matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same items separated by
a backslash were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a hash.
- Corrected: a hash separates
  clause items wherever a comma,
  semicolon, pipe, ampersand, plus,
  star or backslash separates them,
  in the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing hash, an unknown,
  repeated or non-numeric item
  beside one, a phrase belonging
  to another count or an unquoted
  phrase after a hash beside
  its count states no clause.
  Pinned by
  `test_hash_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a hash or a
backslash never decides whether the
finding exists.

## 2026-12-20 — Hash status-key separator gobuster clause dropped

A gobuster row stating its count
after a hash beside the status
key matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same count after a backslash,
or clause items separated by a
hash, were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its count
  after a hash beside the
  status key.
- Corrected: a hash separates
  the status key or a key variant
  of it from its count or reason
  phrase wherever a colon or
  another stated separator does, in
  the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled hash after the
  key, no count or an unknown word
  after one, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_hash_status_key_separator_gobuster_clause_keeps_findings`.

Rule: whether a copied count was
stated after a hash or a backslash
beside the status key never
decides whether the finding
exists.

## 2026-12-20 — Slash/caret-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a slash or a
caret matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same items separated by
a hash were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a slash or
  a caret.
- Corrected: a slash or a caret
  separates clause items wherever
  a comma, semicolon, pipe,
  ampersand, plus, star, backslash
  or hash separates them, in the
  named and auto spellings alike,
  while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing slash or caret, an
  unknown, repeated or non-numeric
  item beside one, a phrase
  belonging to another count or an
  unquoted phrase after a slash or
  a caret beside its count states
  no clause. Pinned by
  `test_slash_caret_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a slash, a caret
or a hash never decides whether
the finding exists.

## 2026-12-20 — Caret status-key separator gobuster clause dropped

A gobuster row stating its count
after a caret beside the status
key matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same count after a hash,
or clause items separated by a
caret, were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its count
  after a caret beside the
  status key.
- Corrected: a caret separates
  the status key or a key variant
  of it from its count or reason
  phrase wherever a colon or
  another stated separator does, in
  the named and auto spellings
  alike, while garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled caret after the
  key, no count or an unknown word
  after one, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_caret_status_key_separator_gobuster_clause_keeps_findings`.

Rule: whether a copied count was
stated after a caret or a hash
beside the status key never
decides whether the finding
exists.

## 2026-12-20 — Tilde/at-sign-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a tilde or an
at-sign matched no clause, so the
row dropped whole and routed away
from gobuster in the auto spelling
too, while the same items
separated by a caret, or a count
after a tilde or an at-sign beside
the status key, were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a tilde or
  an at-sign.
- Corrected: a tilde or an at-sign
  separates clause items wherever
  a comma, semicolon, pipe,
  ampersand, plus, star, backslash,
  hash, slash or caret separates
  them, in the named and auto
  spellings alike, while garbage,
  empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing tilde or at-sign, an
  unknown, repeated or non-numeric
  item beside one, a phrase
  belonging to another count or an
  unquoted phrase after a tilde or
  an at-sign beside its count
  states no clause. Pinned by
  `test_tilde_at_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a tilde, an
at-sign or a caret never decides
whether the finding exists.

## 2026-12-20 — Underscore/dot-separated gobuster clause dropped

A gobuster row stating its clause
items separated by an underscore
or a dot, or its count after an
underscore or a dot beside the
status key, matched no clause, so
the row dropped whole and routed
away from gobuster in the auto
spelling too, while the same
items separated by a tilde, or a
count after a tilde beside the
key, were kept at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by an underscore
  or a dot, or its count after an
  underscore or a dot beside the
  status key.
- Corrected: an underscore or a
  dot separates clause items
  wherever a comma, semicolon,
  pipe, ampersand, plus, star,
  backslash, hash, slash, caret,
  tilde or at-sign separates them,
  and separates the status key or
  a key variant of it from its
  count or reason phrase wherever
  a colon or another stated
  separator does, in the named and
  auto spellings alike, while an
  underscore or a dot inside a
  word value and a dot inside a
  decimal value state part of that
  value as written, garbage,
  empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing underscore or dot, a
  doubled underscore or dot after
  the key, an unknown, repeated or
  non-numeric item beside one, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, an unknown
  key or a count of the wrong
  length states no clause. Pinned
  by
  `test_underscore_dot_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by an underscore, a
dot or a tilde, or a copied count
was stated after an underscore or
a dot beside the status key,
never decides whether the finding
exists.

## 2026-12-20 — Percent/dollar-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a percent or a
dollar matched no clause, so the
row dropped whole and routed away
from gobuster in the auto spelling
too, while the same items
separated by an underscore were
kept at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a percent or
  a dollar.
- Corrected: a percent or a dollar
  separates clause items wherever
  a comma, semicolon, pipe,
  ampersand, plus, star, backslash,
  hash, slash, caret, tilde,
  at-sign, underscore or dot
  separates them, in the named and
  auto spellings alike, while a
  percent or a dollar inside an
  address value states part of that
  value as written, garbage,
  empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing percent or dollar,
  an unknown, repeated or
  non-numeric item beside one, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count or address
  punctuation in a word value
  states no clause. Pinned by
  `test_percent_dollar_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a percent, a
dollar or an underscore never
decides whether the finding
exists.

## 2026-12-20 — Percent/dollar status-key separator gobuster clause dropped

A gobuster row stating its count
after a percent or a dollar
beside the status key matched no
clause, so the row dropped whole
and routed away from gobuster in
the auto spelling too, while the
same count after an underscore
beside the key was kept at
medium.

- Rejected: zero findings for a
  gobuster row stating its count
  after a percent or a dollar
  beside the status key.
- Corrected: a percent or a dollar
  separates the status key or a
  key variant of it from its count
  or reason phrase wherever a
  colon or another stated
  separator does, in the named and
  auto spellings alike, while
  garbage, empty, commented-out
  and log-buried spellings still
  invent nothing, and a doubled
  percent or dollar after the key,
  no count or an unknown word
  after one, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_percent_dollar_status_key_separator_gobuster_clause_keeps_findings`.

Rule: whether a copied count was
stated after a percent, a dollar
or an underscore beside the
status key never decides whether
the finding exists.

## 2026-12-20 — Colon/equals-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a colon or an
equals sign matched no clause, so
the row dropped whole and routed
away from gobuster in the auto
spelling too, while the same items
separated by a percent were kept
at medium and a colon or an equals
sign beside the status key already
stated its count.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a colon or an
  equals sign.
- Corrected: a colon or an equals
  sign separates clause items
  wherever a percent or another
  stated separator does, in the
  named and auto spellings alike,
  while a colon or an equals sign
  inside an address value states
  part of that value as written,
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing colon or equals sign,
  an unknown, repeated or
  non-numeric item beside one, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count or address
  punctuation in a word value
  states no clause. Pinned by
  `test_colon_equals_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a colon, an
equals sign or a percent never
decides whether the finding
exists.

## 2026-12-20 — Bang/question-mark gobuster clause dropped

A gobuster row stating its clause
items separated by a bang or a
question mark, or its count after
a bang or a question mark beside
the status key, matched no
clause, so the row dropped whole
and routed away from gobuster in
the auto spelling too, while the
same items separated by a percent
and the same count after a
percent beside the key were kept
at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a bang or a
  question mark, or its count after
  a bang or a question mark beside
  the status key.
- Corrected: a bang or a question
  mark separates clause items, and
  the status key or a key variant
  of it from its count or reason
  phrase, wherever a percent or
  another stated separator does,
  in the named and auto spellings
  alike, while a bang or a
  question mark inside an address
  value states part of that value
  as written, garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing bang or question mark,
  a doubled bang or question mark
  after the key, an unknown,
  repeated or non-numeric item
  beside one, a phrase belonging
  to another count, an unquoted
  phrase after one beside its
  count, address punctuation in a
  word value, no count or an
  unknown word after the key, an
  unknown key or a count of the
  wrong length states no clause.
  Pinned by
  `test_bang_question_mark_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a bang, a
question mark or a percent, or a
copied count was stated after a
bang, a question mark or a
percent beside the status key,
never decides whether the finding
exists.

## 2026-12-20 — Hyphen/greater-than-separated gobuster clause items dropped

A gobuster row stating its clause
items separated by a hyphen or a
greater-than sign matched no
clause, so the row dropped whole
and routed away from gobuster in
the auto spelling too, while the
same items separated by a percent
were kept at medium and a hyphen
or a greater-than sign beside the
status key already stated its
count.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a hyphen or a
  greater-than sign.
- Corrected: a hyphen or a
  greater-than sign separates
  clause items wherever a percent
  or another stated separator
  does, in the named and auto
  spellings alike, while one
  inside an address value states
  part of that value as written, a
  greater-than sign closing an
  angle-bracketed group still
  closes it, garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing hyphen or greater-than
  sign, an unknown, repeated or
  non-numeric item beside one, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value or
  an angle-bracket pair stating no
  items between its signs or never
  closed states no clause. Pinned
  by
  `test_hyphen_greater_than_separated_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a hyphen, a
greater-than sign or a percent
never decides whether the finding
exists.

## 2026-12-20 — Less-than gobuster clause dropped

A gobuster row stating its clause
items separated by a less-than
sign, or its count after a
less-than sign beside the status
key, matched no clause, so the
row dropped whole and routed away
from gobuster in the auto
spelling too, while the same
items separated by a percent and
the same count after a percent
beside the key were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a less-than
  sign, or its count after a
  less-than sign beside the status
  key.
- Corrected: a less-than sign
  separates clause items, and the
  status key or a key variant of
  it from its count or reason
  phrase, wherever a percent or
  another stated separator does,
  in the named and auto spellings
  alike, while a less-than sign
  inside an address value states
  part of that value as written,
  one opening an angle-bracketed
  group still opens it, garbage,
  empty, commented-out and
  log-buried spellings still
  invent nothing, and a doubled,
  leading or trailing less-than
  sign, a doubled less-than sign
  after the key, an unknown,
  repeated or non-numeric item
  beside one, a phrase belonging
  to another count, an unquoted
  phrase after one beside its
  count, address punctuation in a
  word value, no count or an
  unknown word after the key, an
  unknown key or a count of the
  wrong length states no clause.
  Pinned by
  `test_less_than_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a less-than sign
or a percent, or a copied count
was stated after a less-than sign
or a percent beside the status
key, never decides whether the
finding exists.

## 2026-12-20 — Backtick gobuster clause dropped

A gobuster row stating its clause
items separated by a backtick, or
its count after a backtick beside
the status key, matched no clause,
so the row dropped whole and
routed away from gobuster in the
auto spelling too, while the same
items separated by a percent and
the same count after a percent
beside the key were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a backtick,
  or its count after a backtick
  beside the status key.
- Corrected: a backtick separates
  clause items, and the status key
  or a key variant of it from its
  count or reason phrase, wherever
  a percent or another stated
  separator does, in the named and
  auto spellings alike, while a
  backtick inside an address value
  states part of that value as
  written, one opening or closing
  a backtick-quoted group, phrase
  or count still opens or closes
  it, garbage, empty, commented-out
  and log-buried spellings still
  invent nothing, and a doubled,
  leading or trailing backtick, a
  doubled backtick after the key,
  an unknown, repeated or
  non-numeric item beside one, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value, no
  count or an unknown word after
  the key, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_backtick_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a backtick or a
percent, or a copied count was
stated after a backtick or a
percent beside the status key,
never decides whether the finding
exists.

## 2026-12-20 — Double-quote gobuster clause dropped

A gobuster row stating its clause
items separated by a double quote,
or its count after a double quote
beside the status key, matched no
clause, so the row dropped whole
and routed away from gobuster in
the auto spelling too, while the
same items separated by a percent
and the same count after a percent
beside the key were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a double
  quote, or its count after a
  double quote beside the status
  key.
- Corrected: a double quote
  separates clause items, and the
  status key or a key variant of
  it from its count or reason
  phrase, wherever a percent or
  another stated separator does,
  in the named and auto spellings
  alike, while a double quote
  inside an address value states
  part of that value as written,
  one opening or closing a
  double-quoted group, phrase or
  count still opens or closes it,
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing double quote, a
  doubled double quote after the
  key, an unknown, repeated or
  non-numeric item beside one, a
  phrase belonging to another
  count, an unquoted phrase after
  one beside its count, address
  punctuation in a word value, no
  count or an unknown word after
  the key, an unknown key or a
  count of the wrong length states
  no clause. Pinned by
  `test_double_quote_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a double quote
or a percent, or a copied count
was stated after a double quote
or a percent beside the status
key, never decides whether the
finding exists.

## 2026-12-20 — Single-quote gobuster clause dropped

A gobuster row stating its clause
items separated by a single quote,
or its count after a single quote
beside the status key, matched no
clause, so the row dropped whole and
routed away from gobuster in the
auto spelling too, while the same
items separated by a percent and
the same count after a percent
beside the key were kept at
medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a single
  quote, or its count after a
  single quote beside the status
  key.
- Corrected: a single quote
  separates clause items, and the
  status key or a key variant of it
  from its count or reason phrase,
  wherever a percent or another
  stated separator does, in the
  named and auto spellings alike,
  while a single quote inside an
  address value states part of that
  value as written, one opening or
  closing a single-quoted group,
  phrase or count still opens or
  closes it, garbage, empty,
  commented-out and log-buried
  spellings still invent nothing,
  and a doubled, leading or
  trailing single quote, a doubled
  single quote after the key, an
  unknown, repeated or non-numeric
  item beside one, a phrase
  belonging to another count, an
  unquoted phrase after one beside
  its count, address punctuation in
  a word value, no count or an
  unknown word after the key, an
  unknown key or a count of the
  wrong length states no clause.
  Pinned by
  `test_single_quote_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a single quote
or a percent, or a copied count
was stated after a single quote or
a percent beside the status key,
never decides whether the finding
exists.

## 2026-12-20 — Bracket, brace and paren opener gobuster clause dropped

A gobuster row stating its clause
items separated by a bracket,
brace or paren opener, or its
count after one beside the status
key, matched no clause, so the row
dropped whole and routed away from
gobuster in the auto spelling too,
while the same items separated by
a percent and the same count after
a percent beside the key were kept
at medium.

- Rejected: zero findings for a
  gobuster row stating its clause
  items separated by a bracket,
  brace or paren opener, or its
  count after one beside the status
  key.
- Corrected: a bracket, brace or
  paren opener separates clause
  items, and the status key or a
  key variant of it from its count
  or reason phrase, wherever a
  percent or another stated
  separator does, in the named and
  auto spellings alike, while one
  inside an address value states
  part of that value as written,
  one opening a bracketed group,
  phrase or count still opens it,
  garbage, empty, commented-out and
  log-buried spellings still invent
  nothing, and a doubled, leading
  or trailing opener, a doubled
  opener after the key, an unknown,
  repeated or non-numeric item
  beside one, a phrase belonging to
  another count, an unquoted phrase
  after one beside its count,
  address punctuation in a word
  value, no count or an unknown
  word after the key, an unknown
  key or a count of the wrong
  length states no clause. Pinned
  by
  `test_bracket_brace_paren_gobuster_clause_keeps_findings`.

Rule: whether copied clause items
were separated by a bracket, brace
or paren opener or a percent, or a
copied count was stated after an
opener or a percent beside the
status key, never decides whether
the finding exists.

## 2026-12-29 — Wildcard over a shared suffix scoped as owned

A wildcard over a bare top-level
label, a shared second-level suffix
or a shared hosting suffix passed
the scope gate as an owned domain,
though it names every registrant or
tenant beneath that suffix, none of
whom the record holder owns.

- Rejected: "*.com", "*.co.uk" and
  "*.github.io" accepted as scoped
  authorizations.
- Corrected: a wildcard that leaves
  fewer than two named labels, or
  only a known shared suffix, is
  overly broad, while a wildcard
  over a named domain beneath such
  a suffix ("*.example.com",
  "*.myproject.github.io") stays
  scoped. Pinned by
  `test_wildcard_over_suffix_is_not_a_scoped_authorization`.

Rule: a wildcard scopes only the
named domain still standing under
it, never the shared suffix itself.

## 2026-12-29 — Mid-host wildcard and half-internet network scoped as owned

The scope gate counted every named
label in a wildcard host, so a
mid-host wildcard over a top-level
or shared suffix passed as owned,
though it ranges over every
registrant or tenant beneath that
suffix. A /1 network likewise
passed unless its network address
was the unspecified spelling,
though half the address space is
held by no single owner.

- Rejected: "foo.*.com",
  "foo.*.co.uk", "foo.*.github.io",
  "128.0.0.0/1" and "8000::/1"
  accepted as scoped
  authorizations.
- Corrected: the suffix after the
  last wildcard label decides, so a
  wildcard over a bare or shared
  suffix is overly broad wherever
  it sits, while "api.*.example.com"
  stays inside the owner's domain;
  a network of /1 or wider is
  overly broad in either half,
  while an owned range such as
  "10.0.0.0/8" stays scoped. Pinned
  by
  `test_wildcard_over_suffix_is_not_a_scoped_authorization`
  and
  `test_overly_broad_targets_are_not_a_scoped_authorization`.

Rule: a wildcard scopes only the
named domain standing after it,
and no authorization record owns
half the address space.

## 2026-12-29 — Placeholder substring silenced a real secret

Placeholder markers matched as
bare substrings, so a real bearer
token or key whose random
characters spelled "xxx" or "todo"
inside a longer alphanumeric run
was dropped as documentation,
though it leaks exactly like any
other literal.

- Rejected: a bearer token carrying
  "xxx" mid-run and an assignment
  value carrying "todo" mid-run
  reported as no secret.
- Corrected: a marker counts as a
  placeholder only as its own
  delimited segment
  ("your-api-key-here",
  "my-example-key"), while the same
  letters buried in a longer run
  still flag. Pinned by
  `test_secret_scan_placeholder_marker_inside_real_value_still_flags`.

Rule: a placeholder word must
stand as a segment, never as
letters a real value happens to
contain.

## 2026-12-30 — Encoded delimiter narrowed a broad scope target

The scope gate read labels and network
prefixes only in their plain spelling, so a
percent-encoded dot, a unicode full stop or
a percent-encoded slash turned a bare shared
suffix or a half-internet network into what
read as one named target. The same spellings
also made a scoped wildcard read as a
wildcard over a single label.

- Rejected: "github%2eio", "*.co.uk%2e",
  "github。io", "128.0.0.0%2f1" and
  "0.0.0.0%2F0" accepted as scoped
  authorizations, while "*.example%2ecom"
  read as overly broad.
- Corrected: encoded dots, unicode full
  stops and an encoded slash normalize in
  the segment before the first query,
  fragment or parameter delimiter, so the
  broad spellings reject and the scoped
  spellings pass; a query value naming a
  suffix or a broad network, and an encoded
  slash inside userinfo, stay scoped. Pinned
  by
  `test_encoded_or_unicode_delimiter_does_not_narrow_a_broad_target`.

Rule: a delimiter counts in every spelling
that still separates, never only in the
plain one.

## 2026-12-30 — Unlisted Authorization schemes leaked clean

The secret scan enumerated Authorization
schemes one by one, so a header under any
unlisted scheme carried its credential past
the scan, and the parameter-style schemes
carried replayable mac or signature
material no token shape or keyword
assignment saw.

- Rejected: Custom, OAuth2, MAC and
  SCRAM-SHA-256 headers with a full-length
  value, and Hawk, Signature,
  AWS4-HMAC-SHA256 and OAuth headers with a
  full-length mac or signature, reported as
  no secret.
- Corrected: any scheme word in an
  Authorization header followed by a
  full-length credential-shaped value flags,
  and a full-length mac or signature
  parameter in the parameter-style schemes
  flags, while a bare challenge, a short or
  placeholder value and prose stay clean and
  no value reaches the evidence. Pinned by
  `test_secret_scan_flags_unlisted_auth_schemes_and_signatures`.

Rule: an Authorization header is judged by
the credential material it carries, never
by whether its scheme was listed.

## 2026-12-30 — Authority prefix spelling narrowed a broad scope target

A protocol-relative target and a special
scheme missing its slashes name the same
authority as the full URL spelling, yet the
host read stopped at the first slash and saw
an empty host, so a bare shared suffix, a
wildcard over a top-level label and a
half-internet network each passed as a named
target behind those prefixes.

- Rejected: "//github.io", "//*.com",
  "//128.0.0.0/1", "https:/github.io",
  "https:github.io" and "%2f%2fgithub.io"
  accepted as scoped authorizations.
- Corrected: the special-scheme colon and a
  leading run of two or more slashes or
  backslashes strip before the authority is
  read, again after encoded-delimiter
  normalization, so the broad spellings reject
  while a scoped authority behind the same
  prefixes, a query or path value naming a
  broad span, an encoded slash inside
  userinfo and a single leading slash stay
  scoped. Pinned by
  `test_authority_prefix_spelling_does_not_narrow_a_broad_target`.

Rule: an authority counts behind every prefix
spelling that still introduces it, never only
behind the full URL one.

## 2026-12-30 — Session cookie headers leaked clean

A session cookie is a bearer credential in
cookie spelling, yet the secret scan saw no
keyword assignment in a pasted Cookie or
Set-Cookie header, since "sessionid" names no
secret keyword, so a full-length session
value carried past the scan ready to replay.

- Rejected: Cookie and Set-Cookie headers
  carrying a full-length session, sessionid,
  PHPSESSID, connect.sid, JSESSIONID or auth
  value reported as no secret.
- Corrected: a cookie header carrying a
  session-named cookie with a full-length
  value flags, while preference cookies, a
  short or placeholder value and prose stay
  clean and no value reaches the evidence.
  Pinned by
  `test_secret_scan_flags_session_cookie_headers`.

Rule: a credential is judged by the replay
material it carries, whatever header spelling
carries it.

## 2026-12-30 — Hyphen range spanning half the address space passed as scoped

A hyphen range names the same span as the
network spelling, yet neither endpoint alone
parses as a network, so a whole-space and a
half-space range each passed the scope gate
as one scoped address.

- Rejected: "0.0.0.0-255.255.255.255" and
  "128.0.0.0-255.255.255.255" accepted as
  scoped authorizations.
- Corrected: a range whose endpoints both
  parse as addresses of one family and whose
  span covers at least half that address
  space rejects, whichever endpoint comes
  first, while an owned range and a
  hyphenated host name stay scoped. Pinned by
  `test_hyphen_range_spanning_half_the_space_is_not_scoped`.

Rule: a target is judged by the span it
names, whatever notation names it.

## 2026-12-30 — Mapping-spelled Authorization headers leaked clean

A pasted Authorization header also arrives
in mapping spelling, with an equals
separator or with a quoted value, carrying
the same credential as the colon spelling,
yet the secret scan only read the bare colon
form, so those headers carried past it ready
to replay.

- Rejected: a mapping-spelled Token or
  Custom header, an equals-separated header,
  a quoted token value and a single-quoted
  or escaped-quote Digest response reported
  as no secret.
- Corrected: the header name may be quoted,
  the separator may be "=" and the scheme,
  parameter and session-cookie values may
  wear single, double or escaped quotes,
  while a placeholder, a short value and
  prose stay clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_mapping_spelled_authorization_headers`.

Rule: a credential is judged by the replay
material it carries, whatever quoting
spelling carries it.

## 2026-12-30 — Percent-encoded authority narrowed a broad scope target

Percent-encoding the authority's own
characters names the same span as the plain
spelling, yet only the encoded dot and slash
decoded before the host was read, so an
encoded wildcard, suffix letter, network
digit, port colon, range hyphen or scheme
each passed as a named target.

- Rejected: "%2a.com", "%67ithub.io",
  "github.io%3a443", "%31%32%38.0.0.0/1",
  "0.0.0.0%2d255.255.255.255" and
  "%68ttps://github.io" accepted as scoped
  authorizations.
- Corrected: percent-encoded characters that
  can stand in the authority itself decode
  before it is read, and the scheme strip
  runs again after decoding, while a scoped
  authority behind the same encoding, a query
  or path value naming a broad span and an
  encoded "@" inside userinfo stay scoped.
  Pinned by
  `test_percent_encoded_authority_does_not_narrow_a_broad_target`.

Rule: an authority counts in every encoding
that still decodes to it, never only in the
plain spelling.

## 2026-12-30 — Mapping-spelled Cookie headers leaked clean

A pasted session cookie also arrives in
mapping spelling, with an equals separator or
with escaped quotes, carrying the same
replayable value as the bare colon form, yet
the secret scan only read the bare colon
form, so those headers carried past it ready
to replay.

- Rejected: a mapping-spelled Cookie or
  Set-Cookie header, an equals-separated
  header and an escaped-quote header carrying
  a full-length session value reported as no
  secret.
- Corrected: the cookie header name may be
  quoted, the separator may be "=" and the
  quotes may be escaped, while a preference
  cookie, a short or placeholder value and
  prose stay clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_mapping_spelled_cookie_headers`.

Rule: a credential is judged by the replay
material it carries, whatever header spelling
carries it.

## 2026-12-30 — Numeric IPv4 spellings narrowed a broad scope target

A numeric IPv4 authority in hexadecimal,
octal, single-integer or shorthand spelling
names the same address as its dotted form,
yet none of them parses as a dotted network,
so a half-space prefix, the unspecified
address and a whole-space range in those
spellings each passed as one scoped target.

- Rejected: "0x80000000/1", "2147483648/1",
  "0200.0.0.0/1", "128.1/1", "0x0" and
  "0x0-0xffffffff" accepted as scoped
  authorizations.
- Corrected: a numeric IPv4 authority is read
  in every spelling a host parser accepts
  before its prefix or range span is judged,
  while a scoped numeric authority, a query
  or path value naming the same span, numeric
  userinfo and an ordinary host name stay
  scoped. Pinned by
  `test_numeric_ipv4_spelling_does_not_narrow_a_broad_target`.

Rule: an address counts in every numeric
spelling that still decodes to it, never only
in the dotted spelling.

## 2026-12-30 — Compound assignment names leaked clean

The assignment keyword also carries a
compound suffix naming the material itself,
in snake or camel spelling, with the same
literal behind it as the bare keyword, yet
the separator had to follow the bare keyword,
so those assignments carried past the secret
scan ready to use.

- Rejected: a full-length literal assigned to
  secret_key, secretKey, token_value,
  tokenValue or password_hash reported as no
  secret.
- Corrected: a suffix naming the material
  (key, value or hash) may follow the keyword
  before the separator, while a path or file
  variable, an ordinary word the keyword
  merely starts, a short or placeholder value,
  a loader call and prose stay clean and no
  value reaches the evidence. Pinned by
  `test_secret_scan_flags_compound_assignment_names`.

Rule: a credential is judged by the material
it carries, whatever compound name carries it.

## 2026-12-30 — Control characters narrowed a broad scope target

A URL parser removes every tab, carriage
return and line feed before it reads the
authority, and strips leading or trailing
control characters, so those spellings name
the same broad span as the plain spelling,
yet the host read kept the control glued to
a label and each passed as a named target.

- Rejected: "github<TAB>.io", "git<LF>hub.io",
  "github<CR>.io", "*.co<TAB>.uk",
  "128.0.0.0<TAB>/1", "https://github<TAB>.io",
  "ht<TAB>tps://github.io" and a
  control-wrapped "github.io" accepted as
  scoped authorizations.
- Corrected: tab, carriage return and line
  feed are removed and leading or trailing
  control characters stripped before the
  authority is read, while a scoped authority
  carrying the same controls, a query or path
  value naming a broad span and userinfo
  naming one stay scoped. Pinned by
  `test_control_characters_do_not_narrow_a_broad_target`.

Rule: an authority counts after the control
characters a parser removes, never only in
the plain spelling.

## 2026-12-30 — Passphrase and material-key names leaked clean

A passphrase names the same credential as a
password, and a material-key name carries the
same literal as a private_key assignment, in
snake or camel spelling, yet neither held an
assignment keyword, so those assignments
carried past the secret scan ready to use.

- Rejected: a full-length literal assigned to
  passphrase, passPhrase, pass_phrase,
  encryption_key, signingKey, master_key or
  decryption_key reported as no secret.
- Corrected: passphrase spellings and key
  names naming secret material (encryption,
  decryption, signing or master) are
  assignment keywords, while a public key, a
  path or file variable, a short or
  placeholder value, a loader call and prose
  stay clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_passphrase_and_material_key_names`.

Rule: a credential is judged by the material
it carries, whatever passphrase or key name
carries it.

## 2026-12-30 — Compatibility characters narrowed a broad scope target

A host parser maps fullwidth spellings onto
the plain letters, dot, wildcard, digits,
slash, colon and percent sign, so those
spellings name the same broad span as the
plain one, yet the host read kept the
fullwidth characters glued to the labels and
each passed as a named target.

- Rejected: "ｇｉｔｈｕｂ．ｉｏ", "＊．ｃｏｍ",
  "*.ｃｏ．ｕｋ", "１２８．０．０．０／１",
  "https：／／github.io" and "％２ａ．ｃｏｍ"
  accepted as scoped authorizations.
- Corrected: compatibility characters are
  normalized before the authority is read,
  while a scoped authority in the same
  spelling, a query or path value naming a
  broad span and userinfo naming one stay
  scoped. Pinned by
  `test_compatibility_characters_do_not_narrow_a_broad_target`.

Rule: an authority counts after the
compatibility characters a parser maps, never
only in the plain spelling.

## 2026-12-30 — Credential and seed material names leaked clean

A credential name, a session-key name and a
seed-phrase or mnemonic name carry the same
literal as a password assignment, in snake or
camel spelling, yet none of them held an
assignment keyword, so those assignments
carried past the secret scan ready to use.

- Rejected: a full-length literal assigned to
  credential, credentials, session_key,
  sessionKey, seed_phrase, seedPhrase or
  mnemonic reported as no secret.
- Corrected: credential, session-key and
  seed-phrase or mnemonic names are assignment
  keywords, while an identifier, a path or
  file variable, a short or placeholder value,
  a loader call and prose stay clean and no
  value reaches the evidence. Pinned by
  `test_secret_scan_flags_credential_and_seed_material_names`.

Rule: a credential is judged by the material
it carries, whatever credential or seed name
carries it.

## 2027-01-01 — Teredo prefix narrowed a broad scope target

The Teredo prefix embeds the server IPv4
address in the 32 bits after it, so
"2001::/32" is the whole embedded IPv4
space and "2001:0:8000::/33" its half,
yet neither read as unspecified or as a
/1 in the IPv6 space, so each passed as
one scoped target.

- Rejected: "2001::", "2001::/32",
  "2001:0:8000::/33" and the embedded
  range spellings accepted as scoped
  authorizations.
- Corrected: a Teredo authority naming
  the unspecified embedded address, the
  whole embedded space or its half, in
  network or range spelling, is overly
  broad, while an owned embedded
  address, range or network, an
  ordinary address under the
  neighbouring prefix and a query,
  path or userinfo value naming the
  same span stay scoped. Pinned by
  `test_teredo_prefix_does_not_narrow_a_broad_target`.

Rule: an embedded address space counts
at its embedded width, whatever prefix
embeds it.

## 2027-01-01 — Service and host key names leaked clean

A key name naming the private key
material of a service or host carries
the same literal as a private_key
assignment, in snake or camel spelling,
yet none of those spellings held an
assignment keyword, so those
assignments carried past the secret
scan ready to use.

- Rejected: a full-length literal
  assigned to ssh_key, sshKey, gpg_key,
  pgpKey, tls_key, ssl_key, host_key,
  deploy_key or deployKey reported as
  no secret.
- Corrected: service and host key names
  naming private key material are
  assignment keywords, while an
  ordinary key, a public key or
  fingerprint, a path or file
  variable, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_service_and_host_key_names`.

Rule: a credential is judged by the
material it carries, whatever service
or host key name carries it.

## 2027-01-01 — Local-use NAT64 prefix narrowed a broad scope target

The local-use NAT64 prefix embeds the
IPv4 space in the 32 bits after it, so
"64:ff9b:1::/48" is the whole embedded
IPv4 space and "64:ff9b:1:8000::/49"
its half, yet neither read as
unspecified or as a /1 in the IPv6
space, so each passed as one scoped
target.

- Rejected: "64:ff9b:1::",
  "64:ff9b:1::/48",
  "64:ff9b:1:8000::/49" and the
  embedded range spellings accepted
  as scoped authorizations.
- Corrected: a local-use NAT64
  authority naming the unspecified
  embedded address, the whole
  embedded space or its half, in
  network or range spelling, is
  overly broad, while an owned
  embedded address, range or
  network, an ordinary address under
  the neighbouring prefix and a
  query, path or userinfo value
  naming the same span stay scoped.
  Pinned by
  `test_local_nat64_prefix_does_not_narrow_a_broad_target`.

Rule: an embedded address space counts
at its embedded width, whatever prefix
embeds it.

## 2027-01-01 — Session and connection string names leaked clean

A session identifier, a session
cookie name and a connection string
name carry replayable or
credential-bearing material, in snake
or camel spelling, yet none of those
spellings held an assignment keyword,
so those assignments carried past the
secret scan ready to use.

- Rejected: a full-length literal
  assigned to session_id, sessionId,
  session_cookie, sessionCookie,
  connection_string or
  connectionString reported as no
  secret.
- Corrected: session identifier,
  session cookie and connection
  string names are assignment
  keywords in assignment, XML element
  and name/value pair spellings,
  while an ordinary key, a public
  key or fingerprint, a path or file
  variable, a short or placeholder
  value, a loader call and prose
  stay clean and no value reaches
  the evidence. Pinned by
  `test_secret_scan_flags_session_and_connection_string_names`.

Rule: a credential is judged by the
material it carries, whatever session
or connection name carries it.

## 2027-01-01 — Discard-only prefix narrowed a broad target

The discard-only prefix is set aside
for discard use and holds no owned
host, so its base address, the whole
discard space and its half scope
nothing owned, yet none read as
unspecified or as a /1 in the IPv6
space, so each passed as one scoped
target.

- Rejected: "100::", "100::/64",
  "100:0:0:0:8000::/65" and the range
  spellings accepted as scoped
  authorizations.
- Corrected: a discard-only authority
  naming the base address, the whole
  discard space or its half, in
  network or range spelling, is overly
  broad, while a host-scoped address,
  range or network, an ordinary
  address under the neighbouring
  prefix and a query, path or userinfo
  value naming the same span stay
  scoped. Pinned by
  `test_discard_only_prefix_does_not_narrow_a_broad_target`.

Rule: a prefix set aside for discard
holds no owned host, whatever width
names it.

## 2027-01-01 — DSN and database URL names leaked clean

A DSN name and a database or
connection URL or URI name carry
credential-bearing material, in snake
or camel spelling, yet none of those
spellings held an assignment keyword,
so those assignments carried past the
secret scan ready to use.

- Rejected: a full-length literal
  assigned to dsn, database_url,
  databaseUrl, database_uri, db_url,
  dbUrl, connection_uri or
  connectionUri reported as no secret.
- Corrected: DSN and database or
  connection URL or URI names are
  assignment keywords in assignment,
  XML element and name/value pair
  spellings, while a database host or
  name, a public or home page URL, a
  public key or fingerprint, a path or
  file variable, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_dsn_and_database_url_names`.

Rule: a credential is judged by the
material it carries, whatever DSN or
database name carries it.

## 2027-01-01 — Benchmarking prefix narrowed a broad target

The benchmarking prefix is set aside
for benchmarking and holds no owned
host, so its base address, the whole
benchmarking space and its half
scope nothing owned, yet none read
as unspecified or as a /1 in the
IPv6 space, so each passed as one
scoped target.

- Rejected: "2001:2::", "2001:2::/48",
  "2001:2:0:8000::/49" and the range
  spellings accepted as scoped
  authorizations.
- Corrected: a benchmarking
  authority naming the base address,
  the whole benchmarking space or
  its half, in network or range
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address under
  the neighbouring prefix and a
  query, path or userinfo value
  naming the same span stay scoped.
  Pinned by
  `test_benchmarking_prefix_does_not_narrow_a_broad_target`.

Rule: a prefix set aside for
benchmarking holds no owned host,
whatever width names it.

## 2027-01-01 — Entitlement key names leaked clean

An entitlement key name carries a
usable credential, in snake or
camel spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to license_key,
  licence_key, licenseKey,
  activation_key, activationKey,
  registration_key or product_key
  reported as no secret.
- Corrected: entitlement key names
  are assignment keywords in
  assignment, XML element and
  name/value pair spellings, while
  an ordinary key, a public key or
  fingerprint, a license type or
  activation status, a path or file
  variable, a short or placeholder
  value, a loader call and prose
  stay clean and no value reaches
  the evidence. Pinned by
  `test_secret_scan_flags_entitlement_key_names`.

Rule: a credential is judged by the
material it carries, whatever
entitlement name carries it.

## 2027-01-01 — Documentation prefix narrowed a broad target

The documentation prefix is set aside
for documentation examples and holds
no owned host, so its base address,
the whole documentation space and its
half scope nothing owned, yet none
read as unspecified or as a /1 in the
IPv6 space, so each passed as one
scoped target.

- Rejected: "2001:db8::",
  "2001:db8::/32",
  "2001:db8:8000::/33" and the range
  spellings accepted as scoped
  authorizations.
- Corrected: a documentation
  authority naming the base address,
  the whole documentation space or
  its half, in network or range
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address under
  the neighbouring prefix and a
  query, path or userinfo value
  naming the same span stay scoped.
  Pinned by
  `test_documentation_prefix_does_not_narrow_a_broad_target`.

Rule: a prefix set aside for
documentation holds no owned host,
whatever width names it.

## 2027-01-01 — Account and service key names leaked clean

An account, storage or service key
name, and a vault, admin or root key
name, carry a usable credential, in
snake or camel spelling, yet none of
those spellings held an assignment
keyword, so those assignments carried
past the secret scan ready to use.

- Rejected: a full-length literal
  assigned to account_key,
  storage_key, service_key,
  vault_key, admin_key, root_key,
  accountKey, storageAccountKey or
  serviceAccountKey reported as no
  secret.
- Corrected: account and service key
  names are assignment keywords in
  assignment, XML element and
  name/value pair spellings, while
  an ordinary key, a public key or
  fingerprint, an account identifier
  or name, a storage type or service
  name, a path or file variable, a
  short or placeholder value, a
  loader call and prose stay clean
  and no value reaches the evidence.
  Pinned by
  `test_secret_scan_flags_account_and_service_key_names`.

Rule: a credential is judged by the
material it carries, whatever account
or service name carries it.

## 2027-01-01 — Identifier prefix read as a scoped target

The identifier prefix is set aside
for cryptographic host identifiers
and holds no owned host, yet its
base address, whole space, half and
range spellings read as neither
unspecified nor a /1 in the IPv6
space, so each passed as one
scoped target.

- Rejected: "2001:20::",
  "2001:20::/28", "2001:28::/29" and
  the range spellings accepted as
  scoped authorizations.
- Corrected: an identifier
  authority naming the base address,
  the whole identifier space or its
  half, in network or range
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address under
  the neighbouring prefix and a
  query, path or userinfo value
  naming the same span stay scoped.
  Pinned by
  `test_identifier_prefix_does_not_narrow_a_broad_target`.

Rule: a prefix set aside for
cryptographic identifiers holds no
owned host, whatever width names it.

## 2027-01-01 — Webhook and client key names leaked clean

A webhook, shared, client, server
or device key name, and an app,
application or tenant key name,
carry a usable credential, in
snake or camel spelling, yet none
of those spellings held an
assignment keyword, so those
assignments carried past the secret
scan ready to use.

- Rejected: a full-length literal
  assigned to webhook_key,
  shared_key, client_key,
  server_key, device_key, app_key,
  application_key, tenant_key,
  webhookKey, clientKey or
  serverKey reported as no secret.
- Corrected: webhook and client key
  names are assignment keywords in
  assignment, XML element and
  name/value pair spellings, while
  an ordinary key, a public key or
  fingerprint, a client, server,
  device, tenant or app identifier
  or name, a webhook URL, a path or
  file variable, a count, a
  comparison, a short or
  placeholder value, a loader call
  and prose stay clean and no value
  reaches the evidence. Pinned by
  `test_secret_scan_flags_webhook_and_client_key_names`.

Rule: a credential is judged by the
material it carries, whatever
endpoint or client name carries it.

## 2027-01-01 — Second documentation prefix read as a scoped target

The second documentation prefix is
set aside for documentation examples
and holds no owned host, yet its
base address, whole space, half and
range spellings read as neither
unspecified nor a /1 in the IPv6
space, so each passed as one
scoped target.

- Rejected: "3fff::", "3fff::/20",
  "3fff:800::/21" and the range
  spellings accepted as scoped
  authorizations.
- Corrected: a second documentation
  authority naming the base address,
  the whole documentation space or
  its half, in network or range
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address under
  the neighbouring prefix and a
  query, path or userinfo value
  naming the same span stay scoped.
  Pinned by
  `test_second_documentation_prefix_does_not_narrow_a_broad_target`.

Rule: a prefix set aside for
documentation holds no owned host,
whatever width names it.

## 2027-01-01 — Partner and vendor key names leaked clean

A partner, vendor, merchant or
customer key name, and a reseller,
supplier, affiliate or contractor
key name, carry a usable credential,
in snake or camel spelling, yet none
of those spellings held an
assignment keyword, so those
assignments carried past the secret
scan ready to use.

- Rejected: a full-length literal
  assigned to partner_key,
  vendor_key, merchant_key,
  customer_key, reseller_key,
  supplier_key, affiliate_key,
  contractor_key, partnerKey,
  vendorKey, merchantKey or
  customerKey reported as no secret.
- Corrected: partner and vendor key
  names are assignment keywords in
  assignment, XML element and
  name/value pair spellings, while
  an ordinary key, a public key or
  fingerprint, a partner, vendor,
  merchant, customer, reseller,
  supplier, affiliate or contractor
  identifier or name, a partner URL,
  a path or file variable, a count,
  a comparison, a short or
  placeholder value, a loader call
  and prose stay clean and no value
  reaches the evidence. Pinned by
  `test_secret_scan_flags_partner_and_vendor_key_names`.

Rule: a credential is judged by the
material it carries, whatever partner
or vendor name carries it.

## 2027-01-02 — Anycast name-service prefix read as a scoped target

The anycast name-service prefix is
set aside for anycast name service
and holds no owned host, yet its
base address, whole space, half and
range spellings read as neither
unspecified nor a /1 in the IPv6
space, so each passed as one
scoped target.

- Rejected: "2001:4:112::",
  "2001:4:112::/48",
  "2001:4:112:8000::/49" and the
  range spellings accepted as
  scoped authorizations.
- Corrected: an anycast authority
  naming the base address, the
  whole anycast space or its half,
  in network or range spelling, is
  overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  under the neighbouring prefix
  and a query, path or userinfo
  value naming the same span stay
  scoped. Pinned by
  `test_anycast_name_service_prefix_does_not_narrow_a_broad_target`.

Rule: a prefix set aside for
anycast name service holds no owned
host, whatever width names it.

## 2027-01-02 — Integration and plugin key names leaked clean

An integration, plugin, extension
or module key name, and an addon,
connector, gateway or proxy key
name, carry a usable credential,
in snake or camel spelling, yet
none of those spellings held an
assignment keyword, so those
assignments carried past the secret
scan ready to use.

- Rejected: a full-length literal
  assigned to integration_key,
  plugin_key, extension_key,
  module_key, addon_key,
  connector_key, gateway_key,
  proxy_key, integrationKey,
  pluginKey, extensionKey or
  moduleKey reported as no secret.
- Corrected: integration and plugin
  key names are assignment
  keywords in assignment, XML
  element and name/value pair
  spellings, while an ordinary
  key, a public key or
  fingerprint, an integration,
  plugin, extension, module, addon,
  connector, gateway or proxy
  identifier or name, a gateway or
  proxy URL, a path or file
  variable, a count, a comparison,
  a short or placeholder value, a
  loader call and prose stay clean
  and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_integration_and_plugin_key_names`.

Rule: a credential is judged by the
material it carries, whatever
integration or plugin name carries
it.

## 2027-01-02 — Segment-routing, multicast and link-local prefixes read as scoped targets

The segment-routing, multicast and
link-local prefixes are set aside for
those uses and hold no owned host,
yet their base address, whole space,
half, wider and range spellings read
as neither unspecified nor a /1 in
the IPv6 space, so each passed as
one scoped target.

- Rejected: "5f00::", "5f00::/16",
  "5f00:8000::/17", "ff00::",
  "ff00::/8", "ff80::/9", "fe80::",
  "fe80::/10", "fea0::/11", the
  wider spellings and the range
  spellings accepted as scoped
  authorizations.
- Corrected: an authority naming the
  base address, the whole space, its
  half or a wider network covering
  it, in network or range spelling,
  is overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  outside them and a query, path or
  userinfo value naming the same
  span stay scoped. Pinned by
  `test_special_use_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside for
segment routing, multicast or link
use holds no owned host, whatever
width names it.

## 2027-01-02 — Employee, production and payment key names leaked clean

An employee or staff key name, a
production or staging key name and
a payment or checkout key name
carry a usable credential, in snake
or camel spelling, yet none of
those spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to employee_key,
  staff_key, production_key,
  staging_key, payment_key,
  checkout_key, employeeKey,
  staffKey, productionKey,
  stagingKey, paymentKey or
  checkoutKey reported as no secret.
- Corrected: employee, production
  and payment key names are
  assignment keywords in assignment,
  XML element and name/value pair
  spellings, while an ordinary key,
  a public key or fingerprint, an
  employee, staff, production,
  staging, payment or checkout
  identifier or name, a production
  or checkout URL, a path or file
  variable, a count, a comparison, a
  short or placeholder value, a
  loader call and prose stay clean
  and no value reaches the evidence.
  Pinned by
  `test_secret_scan_flags_employee_production_and_payment_key_names`.

Rule: a credential is judged by the
material it carries, whatever
employee, production or payment
name carries it.

## 2027-01-02 — Unique-local, site-local and reserved prefixes read as scoped targets

The unique-local, site-local and
reserved prefixes are set aside for
those uses and hold no owned host,
yet their base address, whole space,
half, wider, range and numeric
spellings read as neither unspecified
nor a /1 in their address space, so
each passed as one scoped target.

- Rejected: "fc00::", "fc00::/7",
  "fd00::/8", "fec0::", "fec0::/10",
  "fee0::/11", "240.0.0.0",
  "240.0.0.0/4", "248.0.0.0/5", the
  wider, range and numeric spellings
  accepted as scoped authorizations.
- Corrected: an authority naming the
  base address, the whole space, its
  half or a wider network covering
  it, in network, range or numeric
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  outside them and a query, path or
  userinfo value naming the same
  span stay scoped. Pinned by
  `test_unique_site_local_and_reserved_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside for unique
local, site local or reserved use
holds no owned host, whatever width
names it.

## 2027-01-02 — Internal, billing and sandbox key names leaked clean

An internal or external key name, a
billing or invoice key name and a
sandbox or live key name carry a
usable credential, in snake or camel
spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to internal_key,
  external_key, billing_key,
  invoice_key, sandbox_key, live_key,
  internalKey, externalKey,
  billingKey, invoiceKey, sandboxKey
  or liveKey reported as no secret.
- Corrected: internal, billing and
  sandbox key names are assignment
  keywords in assignment, XML element
  and name/value pair spellings,
  while an ordinary key, a public key
  or fingerprint, an internal,
  external, billing, invoice, sandbox
  or live identifier, name or number,
  a billing, sandbox or live URL, a
  path or file variable, a count, a
  comparison, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_internal_billing_and_sandbox_key_names`.

Rule: a credential is judged by the
material it carries, whatever
internal, billing or sandbox name
carries it.

## 2027-01-02 — Link-local, benchmarking, shared-address and protocol-assignment prefixes read as scoped targets

The link-local, benchmarking,
shared-address and
protocol-assignment prefixes are set
aside for those uses and hold no
owned host, yet their base address,
whole space, half, wider, range and
numeric spellings read as neither
unspecified nor a /1 in the IPv4
space, so each passed as one scoped
target.

- Rejected: "169.254.0.0",
  "169.254.0.0/16",
  "169.254.128.0/17", "198.18.0.0",
  "198.18.0.0/15", "198.19.0.0/16",
  "100.64.0.0", "100.64.0.0/10",
  "100.96.0.0/11", "192.0.0.0",
  "192.0.0.0/24", "192.0.0.128/25",
  the wider, range and numeric
  spellings accepted as scoped
  authorizations.
- Corrected: an authority naming the
  base address, the whole space, its
  half or a wider network covering
  it, in network, range or numeric
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  outside them and a query, path or
  userinfo value naming the same
  span stay scoped. Pinned by
  `test_link_local_benchmarking_shared_and_protocol_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside for link
local, benchmarking, shared address
or protocol assignment use holds no
owned host, whatever width names it.

## 2027-01-02 — Operations, security and analytics key names leaked clean

An operations or ops key name, a
security or compliance key name and
an analytics or tracking key name
carry a usable credential, in snake
or camel spelling, yet none of
those spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to operations_key,
  ops_key, security_key,
  compliance_key, analytics_key,
  tracking_key, operationsKey,
  opsKey, securityKey,
  complianceKey, analyticsKey or
  trackingKey reported as no secret.
- Corrected: operations, security
  and analytics key names are
  assignment keywords in assignment,
  XML element and name/value pair
  spellings, while an ordinary key,
  a public key or fingerprint, an
  operations, ops, security,
  compliance, analytics or tracking
  identifier, name or number, an
  operations, analytics or tracking
  URL, a path or file variable, a
  count, a comparison, a short or
  placeholder value, a loader call
  and prose stay clean and no value
  reaches the evidence. Pinned by
  `test_secret_scan_flags_operations_security_and_analytics_key_names`.

Rule: a credential is judged by the
material it carries, whatever
operations, security or analytics
name carries it.

## 2027-01-02 — Documentation prefixes read as scoped targets

The documentation prefixes are set
aside for documentation examples and
hold no owned host, yet their base
address, whole space, half, wider,
range and numeric spellings read as
neither unspecified nor a /1 in the
IPv4 space, so each passed as one
scoped target.

- Rejected: "192.0.2.0",
  "192.0.2.0/24", "192.0.2.128/25",
  "198.51.100.0", "198.51.100.0/24",
  "198.51.100.128/25", "203.0.113.0",
  "203.0.113.0/24",
  "203.0.113.128/25", the wider,
  range and numeric spellings
  accepted as scoped authorizations.
- Corrected: an authority naming the
  base address, the whole space, its
  half or a wider network covering
  it, in network, range or numeric
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  outside them and a query, path or
  userinfo value naming the same
  span stay scoped. Pinned by
  `test_documentation_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside for
documentation examples holds no
owned host, whatever width names it.

## 2027-01-02 — Support, marketing and finance key names leaked clean

A support or helpdesk key name, a
marketing or sales key name and a
finance or accounting key name carry
a usable credential, in snake or
camel spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to support_key,
  helpdesk_key, marketing_key,
  sales_key, finance_key,
  accounting_key, supportKey,
  helpdeskKey, marketingKey,
  salesKey, financeKey or
  accountingKey reported as no
  secret.
- Corrected: support, marketing and
  finance key names are assignment
  keywords in assignment, XML
  element and name/value pair
  spellings, while an ordinary key,
  a public key or fingerprint, a
  support, helpdesk, marketing,
  sales, finance or accounting
  identifier, name or number, a
  support, marketing or sales URL, a
  path or file variable, a count, a
  comparison, a short or placeholder
  value, a loader call and prose
  stay clean and no value reaches
  the evidence. Pinned by
  `test_secret_scan_flags_support_marketing_and_finance_key_names`.

Rule: a credential is judged by the
material it carries, whatever
support, marketing or finance name
carries it.

## 2027-01-02 — Anycast-service prefixes read as scoped targets

The anycast-service prefixes are set
aside for shared anycast service and
hold no owned host, yet their base
address, whole space, half, wider,
range and numeric spellings read as
neither unspecified nor a /1 in the
IPv4 space, so each passed as one
scoped target.

- Rejected: "192.31.196.0",
  "192.31.196.0/24",
  "192.31.196.128/25", "192.52.193.0",
  "192.52.193.0/24",
  "192.52.193.128/25", "192.175.48.0",
  "192.175.48.0/24",
  "192.175.48.128/25", the wider,
  range and numeric spellings
  accepted as scoped authorizations.
- Corrected: an authority naming the
  base address, the whole space, its
  half or a wider network covering
  it, in network, range or numeric
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  outside them and a query, path or
  userinfo value naming the same
  span stay scoped. Pinned by
  `test_anycast_service_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside for shared
anycast service holds no owned host,
whatever width names it.

## 2027-01-02 — HR, procurement and design key names leaked clean

An hr or people key name, a
procurement or supply key name and a
design or creative key name carry a
usable credential, in snake or camel
spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to hr_key, people_key,
  procurement_key, supply_key,
  design_key, creative_key, hrKey,
  peopleKey, procurementKey,
  supplyKey, designKey or
  creativeKey reported as no secret.
- Corrected: hr, procurement and
  design key names are assignment
  keywords in assignment, XML element
  and name/value pair spellings,
  while an ordinary key, a public key
  or fingerprint, an hr, people,
  procurement, supply, design or
  creative identifier, name or
  number, an hr, procurement or
  design URL, a path or file
  variable, a count, a comparison, a
  short or placeholder value, a
  loader call and prose stay clean
  and no value reaches the evidence.
  Pinned by
  `test_secret_scan_flags_hr_procurement_and_design_key_names`.

Rule: a credential is judged by the
material it carries, whatever hr,
procurement or design name carries
it.

## 2027-01-02 — Deprecated-relay and multicast-relay prefixes read as scoped targets

The deprecated-relay prefix, the
multicast-relay prefix and the
direct-delegation name-service prefix
are set aside for those uses and hold
no owned host, yet their base
address, whole space, half, wider,
range and numeric spellings read as
neither unspecified nor a /1 in
their address space, so each passed
as one scoped target. The
benchmarking guard also named the
multicast-relay base as an ordinary
neighbouring address.

- Rejected: "192.88.99.0",
  "192.88.99.0/24",
  "192.88.99.128/25", "2001:3::",
  "2001:3::/32", "2001:3:8000::/33",
  "2620:4f:8000::",
  "2620:4f:8000::/48",
  "2620:4f:8000:8000::/49", the
  wider, range and numeric spellings
  accepted as scoped authorizations.
- Corrected: an authority naming the
  base address, the whole space, its
  half or a wider network covering
  it, in network, range or numeric
  spelling, is overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  outside them, a mapped host
  address and a query, path or
  userinfo value naming the same
  span stay scoped. Pinned by
  `test_deprecated_relay_and_multicast_relay_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside for a relay
or shared name service holds no
owned host, whatever width names it.

## 2027-01-02 — Media, data, legal, recruiting and payroll key names leaked clean

A media or content key name, a data
or warehouse key name, a legal key
name, a recruiting or hiring key
name and a payroll key name carry a
usable credential, in snake or camel
spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to media_key, content_key,
  data_key, warehouse_key, legal_key,
  recruiting_key, hiring_key,
  payroll_key, mediaKey, contentKey,
  dataKey, warehouseKey, legalKey,
  recruitingKey, hiringKey or
  payrollKey reported as no secret.
- Corrected: media, data, legal,
  recruiting and payroll key names
  are assignment keywords in
  assignment, XML element and
  name/value pair spellings, while an
  ordinary key, a public key or
  fingerprint, a media, content,
  data, warehouse, legal, recruiting,
  hiring or payroll identifier, name
  or number, a media, data, legal or
  payroll URL, a path or file
  variable, a count, a comparison, a
  short or placeholder value, a
  loader call and prose stay clean
  and no value reaches the evidence.
  Pinned by
  `test_secret_scan_flags_media_data_legal_recruiting_and_payroll_key_names`.

Rule: a credential is judged by the
material it carries, whatever media,
data, legal, recruiting or payroll
name carries it.

## 2027-01-02 — Protocol pool, entity-tag and dummy prefixes narrowed a broad target

The protocol-assignment pool, the
entity-tag prefix and the dummy
prefix are set aside for those uses
and hold no owned host, yet an
authority naming the base address,
the whole space, its half, a wider
network covering it or a range
spanning it, in network or range
spelling, passed as one scoped
target. The pool base and whole
width already read broad through a
narrower prefix inside it, while its
upper half and pool-spanning ranges
did not.

- Rejected: "2001:100::/24", the
  pool-spanning ranges, "2001:30::",
  "2001:30::/28", "2001:38::/29",
  "100:0:0:1::", "100:0:0:1::/64"
  and "100:0:0:1:8000::/65" reported
  as scoped targets.
- Corrected: an authority naming the
  base address, the whole space, its
  half or a wider network covering
  it, in network or range spelling,
  is overly broad, while a
  host-scoped address, range or
  network, an ordinary address
  outside them and a query, path or
  userinfo value naming the same
  span stay scoped. Pinned by
  `test_protocol_pool_entity_tag_and_dummy_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside for protocol
assignment, entity tags or dummy use
holds no owned host, whatever width
names it.

## 2027-01-02 — Logistics, shipping, training, learning and research key names leaked clean

A logistics or shipping key name, a
training or learning key name and a
research key name carry a usable
credential, in snake or camel
spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to logistics_key,
  shipping_key, training_key,
  learning_key, research_key,
  logisticsKey, shippingKey,
  trainingKey, learningKey or
  researchKey reported as no secret.
- Corrected: logistics, shipping,
  training, learning and research
  key names are assignment keywords
  in assignment, XML element and
  name/value pair spellings, while an
  ordinary key, a public key or
  fingerprint, a logistics,
  shipping, training, learning or
  research identifier, name or
  number, a logistics, shipping,
  training or research URL, a path
  or file variable, a count, a
  comparison, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_logistics_shipping_training_learning_and_research_key_names`.

Rule: a credential is judged by the
material it carries, whatever
logistics, shipping, training,
learning or research name carries
it.

## 2027-01-02 — Withdrawn identifier and this-network prefixes narrowed a broad target

The withdrawn host-identifier prefix
sits inside the protocol-assignment
pool yet is no named exception to it,
and the this-network prefix is set
aside the same way, so their base,
whole, half, range and numeric
spellings read neither as unspecified
nor as a /1, so each passed as one
scoped target. The "3ffe::/16" space
holds no such local record and stays
ordinary scoped space.

- Rejected: "2001:10::",
  "2001:10::/28", "2001:18::/29",
  "0.128.0.0/9", the whole and half
  range spellings and "0x00800000/9"
  accepted as scoped authorizations.
- Corrected: the withdrawn
  host-identifier and this-network
  prefixes are special-use prefixes
  whose base, whole and half spans
  read as broad in network, range and
  numeric spellings, while a
  host-scoped address, range or
  network, an ordinary address
  outside them, the unverified
  "3ffe::/16" space and a query, path
  or userinfo value naming the same
  span stay scoped. Pinned by
  `test_withdrawn_identifier_and_this_network_prefixes_do_not_narrow_a_broad_target`.

Rule: a prefix set aside inside a
wider special pool still names its
own whole span, and a prefix with no
verified record is not set aside by
guesswork.

## 2027-01-02 — Travel, booking, education, admissions, manufacturing and factory key names leaked clean

A travel or booking key name, an
education or admissions key name and
a manufacturing or factory key name
carry a usable credential, in snake
or camel spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to travel_key, booking_key,
  education_key, admissions_key,
  manufacturing_key, factory_key,
  travelKey, bookingKey, educationKey,
  admissionsKey, manufacturingKey or
  factoryKey reported as no secret.
- Corrected: travel, booking,
  education, admissions, manufacturing
  and factory key names are assignment
  keywords in assignment, XML element
  and name/value pair spellings, while
  an ordinary key, a public key or
  fingerprint, a travel, booking,
  education, admissions, manufacturing
  or factory identifier, name or
  number, a travel, booking, education
  or factory URL, a path or file
  variable, a count, a comparison, a
  short or placeholder value, a loader
  call and prose stay clean and no
  value reaches the evidence. Pinned
  by
  `test_secret_scan_flags_travel_booking_education_admissions_manufacturing_and_factory_key_names`.

Rule: a credential is judged by the
material it carries, whatever travel,
booking, education, admissions,
manufacturing or factory name
carries it.

## 2027-01-02 — Anycast, discovery and broadcast addresses narrowed a broad target

Single addresses set aside with a
protocol role of their own name no
owned host, yet the dummy, anycast and
discovery addresses inside the
protocol-assignment prefix and pool
and the limited broadcast read as one
scoped address each, in address,
network, range, numeric and mapped
spellings. The loopback block names
the owner's own host and stays
scoped, as it was already pinned.

- Rejected: "192.0.0.8", "192.0.0.9",
  "192.0.0.10", "192.0.0.170/31",
  "2001:1::1", "2001:1::2",
  "255.255.255.255",
  "255.255.255.254/31" and the range,
  numeric and mapped spellings
  accepted as scoped authorizations.
- Corrected: a span made only of
  dummy, anycast or discovery
  addresses, and any span naming the
  limited broadcast, read as broad,
  while a wider network or range
  merely containing an anycast or
  discovery address, an owned subnet,
  the loopback block and a query, path
  or userinfo value naming the same
  span stay scoped. Pinned by
  `test_anycast_discovery_and_broadcast_addresses_do_not_narrow_a_broad_target`.

Rule: an address with a protocol role
of its own is no owned host, however
small the span naming it.

## 2027-01-02 — Hospitality, hotel, insurance, claims, energy, utility, healthcare, medical, property and estate key names leaked clean

A hospitality or hotel key name, an
insurance or claims key name, an
energy or utility key name, a
healthcare or medical key name and a
property or estate key name carry a
usable credential, in snake or camel
spelling, yet none of those spellings
held an assignment keyword, so those
assignments carried past the secret
scan ready to use.

- Rejected: a full-length literal
  assigned to hospitality_key,
  hotel_key, insurance_key,
  claims_key, energy_key, utility_key,
  healthcare_key, medical_key,
  property_key, estate_key,
  hospitalityKey, hotelKey,
  insuranceKey, claimsKey, energyKey,
  utilityKey, healthcareKey,
  medicalKey, propertyKey or
  estateKey reported as no secret.
- Corrected: hospitality, hotel,
  insurance, claims, energy, utility,
  healthcare, medical, property and
  estate key names are assignment
  keywords in assignment, XML element
  and name/value pair spellings, while
  an ordinary key, a public key, a
  hospitality, hotel, insurance,
  claims, energy, utility, healthcare,
  medical, property or estate
  identifier, name or number, a hotel,
  energy or property URL, a path or
  file variable, a count, a
  comparison, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_hospitality_insurance_energy_healthcare_and_property_key_names`.

Rule: a credential is judged by the
material it carries, whatever
hospitality, hotel, insurance, claims,
energy, utility, healthcare, medical,
property or estate name carries it.

## 2027-01-02 — Embedded anycast and broadcast addresses narrowed a broad target

The NAT64, 6to4 and Teredo prefixes
embed an IPv4 address in a fixed field,
so an embedded dummy, anycast or
discovery address and the embedded
limited broadcast name that same
protocol-role address, yet each read as
one scoped address in address, network
and range spellings. The embedded
loopback names the owner's own host and
stays scoped, as it was already pinned.

- Rejected: "64:ff9b::c000:aa",
  "64:ff9b::c000:aa/127",
  "64:ff9b::ffff:ffff",
  "64:ff9b:1:c000:aa::",
  "2002:c000:aa::", "2002:c000:aa::/47",
  "2002:ffff:ffff::",
  "2001:0:c000:aa::",
  "2001:0:c000:aa::/63" and the range
  spellings accepted as scoped
  authorizations.
- Corrected: an embedded-form span made
  only of dummy, anycast or discovery
  addresses, and any embedded-form span
  naming the limited broadcast, read as
  broad, while a wider network or range
  merely containing an embedded anycast
  or discovery address, an owned
  embedded address or network, the
  embedded loopback and a query, path or
  userinfo value naming the same span
  stay scoped. Pinned by
  `test_embedded_anycast_and_broadcast_do_not_narrow_a_broad_target`.

Rule: an embedded address with a
protocol role of its own is no owned
host, however the prefix wrapping it
spells it.

## 2027-01-02 — Agriculture, automotive, aviation, construction, entertainment, gaming, government, nonprofit, pharmaceutical, retail, telecom and transportation key names leaked clean

An agriculture, automotive, aviation,
construction, entertainment, gaming,
government, nonprofit, pharmaceutical,
retail, telecom or transportation key
name carries a usable credential, in
snake or camel spelling, yet none of
those spellings held an assignment
keyword, so those assignments carried
past the secret scan ready to use.

- Rejected: a full-length literal
  assigned to agriculture_key,
  automotive_key, aviation_key,
  construction_key, entertainment_key,
  gaming_key, government_key,
  nonprofit_key, pharmaceutical_key,
  retail_key, telecom_key,
  transportation_key, agricultureKey,
  automotiveKey, aviationKey,
  constructionKey, entertainmentKey,
  gamingKey, governmentKey,
  nonprofitKey, pharmaceuticalKey,
  retailKey, telecomKey or
  transportationKey reported as no
  secret.
- Corrected: agriculture, automotive,
  aviation, construction, entertainment,
  gaming, government, nonprofit,
  pharmaceutical, retail, telecom and
  transportation key names are
  assignment keywords in assignment,
  XML element and name/value pair
  spellings, while an ordinary key, a
  public key, an agriculture,
  automotive, aviation, construction,
  entertainment, gaming, government,
  nonprofit, pharmaceutical, retail,
  telecom or transportation identifier,
  name or number, an aviation, gaming
  or retail URL, a path or file
  variable, a count, a comparison, a
  short or placeholder value, a loader
  call and prose stay clean and no
  value reaches the evidence. Pinned by
  `test_secret_scan_flags_agriculture_to_transportation_key_names`.

Rule: a credential is judged by the
material it carries, whatever
agriculture, automotive, aviation,
construction, entertainment, gaming,
government, nonprofit, pharmaceutical,
retail, telecom or transportation name
carries it.

## 2027-01-02 — Translated, compatible and Teredo-client embedded addresses narrowed a broad target

The IPv4-translated and deprecated
IPv4-compatible prefixes embed an IPv4
address in their last 32 bits, and a
Teredo address embeds its client
external address obfuscated in its
last 32 bits, so an embedded dummy,
anycast or discovery address and the
embedded limited broadcast name that
same protocol-role address, yet each
read as one scoped address in address,
network and range spellings. The
embedded loopback names the owner's
own host and stays scoped. A wider
network whose base merely names a
special address was also read as that
one address instead of its whole span.

- Rejected: "::ffff:0:c000:aa",
  "::ffff:0:c000:aa/127",
  "::ffff:0:ffff:ffff", "::c000:aa",
  "::c000:aa/127", "::ffff:ffff",
  "2001:0:a00:1:0:ffff:3fff:ff55",
  "2001:0:a00:1:0:ffff:3fff:ff54/127",
  "2001:0:a00:1:0:ffff::" and the range
  spellings accepted as scoped
  authorizations.
- Corrected: a translated, compatible
  or Teredo-client span made only of
  dummy, anycast or discovery
  addresses, and any such span naming
  the limited broadcast, read as
  broad, while a wider network or
  range merely containing an embedded
  anycast or discovery address, an
  owned embedded address or network,
  the embedded loopback and a query,
  path or userinfo value naming the
  same span stay scoped. Pinned by
  `test_translated_compatible_and_teredo_client_do_not_narrow_a_broad_target`.

Rule: an embedded address with a
protocol role of its own is no owned
host, however the prefix wrapping it
spells it, and a network is judged by
its whole span, not its base alone.

## 2027-01-02 — Aerospace, defense, maritime, mining, petroleum and wholesale key names leaked clean

An aerospace, defense, maritime,
mining, petroleum or wholesale key
name carries a usable credential, in
snake or camel spelling, yet none of
those spellings held an assignment
keyword, so those assignments carried
past the secret scan ready to use.

- Rejected: a full-length literal
  assigned to aerospace_key,
  defense_key, maritime_key,
  mining_key, petroleum_key,
  wholesale_key, aerospaceKey,
  defenseKey, maritimeKey, miningKey,
  petroleumKey or wholesaleKey
  reported as no secret.
- Corrected: aerospace, defense,
  maritime, mining, petroleum and
  wholesale key names are assignment
  keywords in assignment, XML element
  and name/value pair spellings, while
  an ordinary key, a public key, an
  aerospace, defense, maritime,
  mining, petroleum or wholesale
  identifier, name or number, a
  maritime, mining or wholesale URL,
  a path or file variable, a count, a
  comparison, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_aerospace_to_wholesale_key_names`.

Rule: a credential is judged by the
material it carries, whatever
aerospace, defense, maritime, mining,
petroleum or wholesale name carries
it.

## 2027-01-02 — ISATAP embedded addresses narrowed a broad target

An ISATAP interface identifier
("0000:5efe:" plus an IPv4 address)
embeds that address in its last 32
bits under any subnet prefix, so an
embedded dummy, anycast or discovery
address, the embedded limited
broadcast, the unspecified embedded
address and a whole or half embedded
space name that same protocol-role
span, yet each read as one scoped
address in address, network and range
spellings. A bare subnet-router form
names no subnet boundary without a
prefix length, so an ordinary "::"
address was guard-pinned scoped
instead of rejected; only a
special-prefix base stays broad.

- Rejected:
  "2001:4860:1234:5678:0:5efe:c000:aa",
  "2001:4860:1234:5678:0:5efe:c000:aa/127",
  "2001:4860:1234:5678:0:5efe:ffff:ffff",
  "fe80::5efe:c000:aa",
  "2001:4860:1234:5678:0:5efe:0:0",
  "2001:4860:1234:5678:0:5efe:0:0/96",
  "2001:4860:1234:5678:0:5efe:0:0/97" and
  the range spellings accepted as
  scoped authorizations.
- Corrected: an ISATAP span made only
  of dummy, anycast or discovery
  addresses, any such span naming the
  limited broadcast, the unspecified
  embedded address and a whole or
  half embedded space read as broad,
  while a wider network or range
  merely containing an embedded
  anycast or discovery address, an
  owned embedded address or network,
  the embedded loopback, a non-ISATAP
  identifier, an ordinary
  subnet-router form and a query,
  path or userinfo value naming the
  same span stay scoped. Pinned by
  `test_isatap_embedded_do_not_narrow_a_broad_target`.

Rule: an embedded address with a
protocol role of its own is no owned
host, however the identifier wrapping
it spells it, and a form naming no
subnet boundary is not rejected on
its shape alone.

## 2027-01-02 — Chemical, semiconductor, software, technology, textile and beverage key names leaked clean

A chemical, semiconductor, software,
technology, textile or beverage key
name carries a usable credential, in
snake or camel spelling, yet none of
those spellings held an assignment
keyword, so those assignments carried
past the secret scan ready to use.

- Rejected: a full-length literal
  assigned to chemical_key,
  semiconductor_key, software_key,
  technology_key, textile_key,
  beverage_key, chemicalKey,
  semiconductorKey, softwareKey,
  technologyKey, textileKey or
  beverageKey reported as no secret.
- Corrected: chemical, semiconductor,
  software, technology, textile and
  beverage key names are assignment
  keywords in assignment, XML element
  and name/value pair spellings, while
  an ordinary key, a public key, a
  chemical, semiconductor, software,
  technology, textile or beverage
  identifier, name or number, a
  chemical, software or beverage URL,
  a path or file variable, a count, a
  comparison, a short or placeholder
  value, a loader call and prose stay
  clean and no value reaches the
  evidence. Pinned by
  `test_secret_scan_flags_chemical_to_beverage_key_names`.

Rule: a credential is judged by the
material it carries, whatever
chemical, semiconductor, software,
technology, textile or beverage name
carries it.

## 2027-01-02 — Reserved subnet anycast identifiers narrowed a broad target

The highest 128 interface identifiers
("fdff:ffff:ffff:ff80" through
"fdff:ffff:ffff:ffff") are reserved
subnet anycast identifiers under any
subnet prefix, so each names an
anycast service on the subnet, not an
owned unicast host, yet each read as
one scoped address in address,
network and range spellings. Unlike a
bare subnet-router form, whose
all-zero identifier also spells an
ordinary "::" address and names no
subnet boundary without a prefix
length, this identifier is reserved
for the anycast role alone, so it is
rejected on its shape.

- Rejected:
  "2001:4860:1234:5678:fdff:ffff:ffff:ff80",
  "2001:4860:1234:5678:fdff:ffff:ffff:ffff",
  "2001:4860:1234:5678:fdff:ffff:ffff:ff80/121",
  "2001:4860:1234:5678:fdff:ffff:ffff:ff80/122",
  "fe80::fdff:ffff:ffff:ff80" and the
  range spellings accepted as scoped
  authorizations.
- Corrected: an address, a network
  made only of reserved subnet
  anycast identifiers and a range
  made only of them in one subnet
  read as broad, while a wider
  network or range merely containing
  a reserved identifier among
  ordinary addresses, a range
  crossing into another subnet, the
  identifier just below the reserved
  span, an ordinary host identifier
  and a query, path or userinfo value
  naming the same span stay scoped.
  Pinned by
  `test_reserved_subnet_anycast_do_not_narrow_a_broad_target`.

Rule: an identifier reserved for an
anycast role of its own is no owned
host, however ordinary the subnet
prefix beside it spells it, and a
form naming no subnet boundary is
not rejected on its shape alone.

## 2027-01-02 — Electronics, machinery, furniture, apparel, footwear and cosmetics key names leaked clean

An electronics, machinery,
furniture, apparel, footwear or
cosmetics key name carries a usable
credential, in snake or camel
spelling, yet none of those
spellings held an assignment
keyword, so those assignments
carried past the secret scan ready
to use.

- Rejected: a full-length literal
  assigned to electronics_key,
  machinery_key, furniture_key,
  apparel_key, footwear_key,
  cosmetics_key, electronicsKey,
  machineryKey, furnitureKey,
  apparelKey, footwearKey or
  cosmeticsKey reported as no secret.
- Corrected: electronics, machinery,
  furniture, apparel, footwear and
  cosmetics key names are assignment
  keywords in assignment, XML element
  and name/value pair spellings,
  while an ordinary key, a public
  key, an electronics, machinery,
  furniture, apparel, footwear or
  cosmetics identifier, name or
  number, an electronics, cosmetics
  or footwear URL, a path or file
  variable, a count, a comparison, a
  short or placeholder value, a
  loader call and prose stay clean
  and no value reaches the evidence.
  Pinned by
  `test_secret_scan_flags_electronics_to_cosmetics_key_names`.

Rule: a credential is judged by the
material it carries, whatever
electronics, machinery, furniture,
apparel, footwear or cosmetics name
carries it.

## 2027-01-02 — Deprecated relay anycast host narrowed a broad target

"192.88.99.1" is the deprecated relay
anycast host: its prefix is set aside
as deprecated relay anycast and must
not be reassigned, so it names that
relay service, not an owned unicast
host, yet it read as one scoped
address in address, network, range,
numeric, mapped and URL spellings,
while its prefix at whole or half
width already read as broad.

- Rejected: "192.88.99.1",
  "192.88.99.1/32",
  "192.88.99.1-192.88.99.1",
  "0xc0586301", "::ffff:192.88.99.1"
  and "https://192.88.99.1/" accepted
  as scoped authorizations.
- Corrected: the deprecated relay
  anycast host reads as broad in
  every spelling, while a
  neighbouring host-scoped address or
  network, a range merely containing
  the relay host among ordinary
  addresses, the loopback and an
  owned host, and a query, path or
  userinfo value naming the same host
  stay scoped. Pinned by
  `test_deprecated_relay_anycast_host_do_not_narrow_a_broad_target`.

Rule: a host set aside for an anycast
relay role of its own is no owned
host, however small the span naming
it spells it.

## 2027-01-02 — Jewelry, toys, sporting, pet, food and grocery key names leaked clean

A jewelry, toys, sporting, pet, food
or grocery key name carries a usable
credential, in snake or camel
spelling, yet none of those spellings
held an assignment keyword, so those
assignments carried past the secret
scan ready to use.

- Rejected: a full-length literal
  assigned to jewelry_key, toys_key,
  sporting_key, pet_key, food_key,
  grocery_key, jewelryKey, toysKey,
  sportingKey, petKey, foodKey or
  groceryKey reported as no secret.
- Corrected: jewelry, toys, sporting,
  pet, food and grocery key names are
  assignment keywords in assignment,
  XML element and name/value pair
  spellings, while an ordinary key, a
  public key, a jewelry, toys,
  sporting, pet, food or grocery
  identifier, name or number, a
  carpet, trumpet or seafood key
  whose spelling merely ends in pet
  or food, a jewelry, pet or grocery
  URL, a path or file variable, a
  count, a comparison, a short or
  placeholder value, a loader call
  and prose stay clean and no value
  reaches the evidence. Pinned by
  `test_secret_scan_flags_jewelry_to_grocery_key_names`.

Rule: a credential is judged by the
material it carries, whatever jewelry,
toys, sporting, pet, food or grocery
name carries it.
