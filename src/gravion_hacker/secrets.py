"""Local secret scanning with redacted findings only."""

from __future__ import annotations

import base64
import binascii
import re

from .findings import Finding

# A pasted Authorization header also arrives in
# mapping spelling ("Authorization": "Token ...",
# {'Authorization': 'Custom ...'}) or with an
# equals separator, carrying the same credential
# as the colon spelling: the header name may be
# quoted, the separator may be "=" and the value
# may open with a quote before the scheme word.
_AUTH_HEADER = r"(?i)authorization[\"']?\s*[:=]\s*[\"']?"

_PATTERNS = [
    # AKIA ids are long-lived keys; ASIA ids are temporary
    # session keys, which leak the same way in source.
    ("AWS access key id", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    (
        "Private key block",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
        ),
    ),
    # Provider token formats are unambiguous shapes, so
    # they flag wherever they appear: a bare token pasted
    # into a comment, a log line or an Authorization
    # header carries no keyword assignment for the generic
    # pattern below to see, yet leaks exactly the same.
    ("GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    # Payment and model-provider keys carry the same
    # unambiguous shapes: a live secret key pasted into
    # a comment or a config file leaks exactly like a
    # GitHub token, under spellings no keyword
    # assignment needs to be present to see. The
    # publishable pk_ spelling is designed to ship in
    # client code, so only the secret and restricted
    # spellings flag.
    ("Stripe secret key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("Model provider API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}")),
    ("Bearer token", re.compile(r"(?i)bearer\s+[\"']?[A-Za-z0-9._\-+/=]{20,}")),
    # Basic credentials are only base64-encoded, so a
    # pasted Authorization header leaks the password
    # itself. The captured value is decoded below and
    # flags only when it really carries a
    # user:password pair, so the word "basic" followed
    # by ordinary prose stays clean.
    (
        "Basic auth credentials",
        re.compile(r"(?i)basic\s+(?P<basic>[A-Za-z0-9+/]{8,}={0,2})"),
    ),
    # Token and ApiKey are Authorization schemes
    # beside Bearer and Basic: a pasted header in
    # either spelling carries the credential itself,
    # yet no keyword assignment or bearer shape sees
    # it. Negotiate and NTLM carry the same kind of
    # material one step further: the base64 value is
    # ticket or challenge-response credential
    # material, not a public identifier. The scheme
    # word only counts inside an Authorization
    # header, so prose naming a token or a
    # negotiation stays clean, a bare challenge with
    # no value stays clean, and the value is
    # captured so a documentation placeholder can be
    # told apart from a leaked literal below.
    (
        "Authorization token",
        re.compile(
            _AUTH_HEADER
            + r"(?:token|api[-_]?key|negotiate|ntlm)\s+[\"']?"
            r"(?P<auth_token>[A-Za-z0-9._\-+/=]{20,})"
        ),
    ),
    # Digest is an Authorization scheme beside the
    # ones above: its response value is a hash of
    # the password with the server nonce, so a
    # pasted header carries replayable credential
    # material even though the password itself is
    # not in the clear. Only an Authorization
    # header carrying a full-length hex response
    # counts: a bare challenge naming the scheme
    # and nonce, a short response and prose stay
    # clean, and the value is captured so a
    # documentation placeholder can be told apart
    # from a leaked literal below.
    (
        "Digest auth credentials",
        re.compile(
            _AUTH_HEADER
            + r"digest\b[^\r\n]*?"
            r"\bresponse\s*=\s*\\?[\"']?(?P<digest_response>[0-9a-f]{32,})\\?[\"']?"
        ),
    ),
    # Enumerating schemes one by one leaves every
    # other spelling clean: a pasted header under
    # a scheme nobody listed yet ("Custom",
    # "OAuth2", "MAC", "SCRAM-SHA-256") carries
    # the credential itself exactly like a Token
    # header does. Any scheme word inside an
    # Authorization header followed by a
    # full-length credential-shaped value counts,
    # so the next scheme name needs no new entry.
    # The value carries no "=" except base64
    # padding, so a parameter-style header
    # ("Digest username=...", "Hawk id=...") is
    # not misread as a token, a challenge naming
    # the scheme stays clean, and prose after the
    # header name stays clean because its first
    # word never reaches credential length. The
    # value is captured so a documentation
    # placeholder can be told apart below.
    (
        "Authorization token",
        re.compile(
            _AUTH_HEADER
            + r"[a-z][a-z0-9_-]*\s+[\"']?"
            r"(?P<auth_token>[A-Za-z0-9._\-+/]{20,}={0,2})"
        ),
    ),
    # Hawk, Signature, AWS4-HMAC-SHA256 and OAuth
    # headers carry their credential material as
    # a named parameter instead of a bare token:
    # the mac or signature value is keyed hash
    # material a pasted header leaks for replay,
    # yet no token shape or keyword assignment
    # sees it. Only an Authorization header
    # carrying a full-length value counts: a bare
    # challenge naming the scheme, a short value
    # and prose stay clean, and the value is
    # captured so a documentation placeholder can
    # be told apart from a leaked literal below.
    (
        "Authorization signature",
        re.compile(
            _AUTH_HEADER
            + r"(?:hawk|signature|aws4-hmac-sha256|oauth)\b[^\r\n]*?"
            r"\b(?:mac|signature|oauth_signature)\s*=\s*\\?[\"']?"
            r"(?P<auth_signature>[A-Za-z0-9._\-+/%]{20,}={0,2})\\?[\"']?"
        ),
    ),
    # A session cookie is a bearer credential in
    # cookie spelling: a pasted Cookie or
    # Set-Cookie header carrying a full-length
    # session value replays exactly like an
    # Authorization token, yet no keyword
    # assignment sees it, since "sessionid" names
    # no secret keyword. Only a cookie header
    # carrying a session-named cookie (session,
    # sessionid, an *_session name, sid,
    # connect.sid, PHPSESSID, JSESSIONID or auth)
    # with a full-length value counts: preference
    # cookies, a short value and prose stay
    # clean, and the value is captured so a
    # documentation placeholder can be told apart
    # from a leaked literal below. The header
    # also arrives in mapping spelling
    # ("Cookie": "sessionid=..."), with an
    # equals separator or with escaped quotes,
    # carrying the same replayable value as the
    # bare colon form, so the header name may be
    # quoted and the separator may be "=".
    (
        "Session cookie",
        re.compile(
            r"(?i)\b(?:set-)?cookie\\?[\"']?\s*[:=]\s*\\?[\"']?[^\r\n]*?"
            r"\b(?:[a-z0-9_-]*session[a-z0-9_-]*|sid|connect\.sid"
            r"|phpsessid|auth)\s*=\s*\\?[\"']?"
            r"(?P<cookie_session>[A-Za-z0-9._\-+/=%~:]{16,})\\?[\"']?"
        ),
    ),
    (
        "Generic API key assignment",
        # Quoted values in code and JSON (the key itself may
        # be quoted there), plus unquoted values in env-style
        # files. An unquoted value that is really a function
        # call loading the secret is not a leaked literal.
        # The value is captured so documentation placeholders
        # can be told apart from leaked literals below.
        # passwd names the same password as password, and a
        # private_key or access_key assignment carries the
        # same literal as an api_key one, so those spellings
        # are assignment keywords too. The keyword also
        # carries a compound suffix naming the material
        # itself ("secret_key", "secretKey", "token_value",
        # "password_hash"): the same literal sits behind
        # those names, yet the separator had to follow the
        # bare keyword, so each leaked clean. Only a suffix
        # naming the material counts, so a path or file
        # variable ("secret_key_path", "passwd_file") and
        # an ordinary word the keyword merely starts
        # ("secretary", "tokenizer") stay clean. A
        # passphrase names the same credential as a
        # password, and a material-key name
        # ("encryption_key", "signingKey",
        # "master_key") carries the same literal as
        # a private_key one, yet neither spelling
        # held a keyword, so each leaked clean. Only
        # a key name naming secret material counts,
        # so a public_key assignment, a path or
        # file variable ("encryption_key_path",
        # "passphrase_file") and prose stay clean.
        # A credential name, a session-key name and
        # a seed-phrase or mnemonic name carry the
        # same literal again, in snake or camel
        # spelling, yet none of them held a keyword,
        # so each leaked clean. Only a name naming
        # the material itself counts, so an
        # identifier ("credential_id"), a path or
        # file variable ("credentials_path",
        # "session_key_path", "mnemonic_file"), a
        # short or placeholder value, a loader call
        # and prose stay clean. The literal itself
        # also arrives in other string spellings: a
        # backtick template or raw string, a
        # triple-quoted string and a prefixed string
        # (f"...", r"...", b"...") carry the same
        # value as the plain quoted one, and the
        # assignment separator is spelled ":=" in
        # Go-style declarations and "=>" in
        # hash-style mappings, yet only the plain
        # quote after ":" or "=" was read, so each
        # of those leaked clean. A comparison
        # ("secret == ...") is not an assignment
        # and stays clean beside the short,
        # placeholder, loader and prose guards.
        # The name itself also arrives plural
        # ("tokens", "passwords", "api_keys",
        # "secret_keys", "password_hashes"),
        # holding the same literal, usually as
        # the first entry of a list or tuple
        # spelling, yet the separator had to
        # follow the singular name and the quote
        # had to follow the separator, so each
        # leaked clean. Only a plural ending on
        # the material name itself counts, so a
        # count, a path or file variable
        # ("token_count", "secrets_path",
        # "api_keys_file"), a short or
        # placeholder value, a loader call and
        # prose stay clean. The name also sits
        # behind a subscript
        # (config["api_key"] = "...",
        # os.environ['API_KEY'] = '...'),
        # carrying the same literal as the plain
        # assignment, yet the separator had to
        # follow the name itself, so the closing
        # bracket let each leak clean. Only the
        # bracket closing that subscript counts,
        # so a comparison, a path or count
        # subscript, a short or placeholder
        # value, a loader call and prose stay
        # clean. A typed declaration also puts
        # the type between the name and the
        # value (api_key: str = "...",
        # let secret: &'static str = "...",
        # var apiKey string = "..."), carrying
        # the same literal as the plain
        # assignment, yet the separator had to
        # follow the name itself, so the type
        # let each leak clean. Only a string
        # type naming the value counts, so a
        # comparison, a path, count or hint
        # name, a short or placeholder value, a
        # loader call and prose stay clean. A
        # code name naming credential material
        # ("recovery_code", "backupCode",
        # "access_code", "authCode",
        # "verification_code", "secret_code")
        # and a key name naming it
        # ("recovery_key", "hmacKey",
        # "consumer_key", "jwtKey",
        # "auth_key") carry the same literal
        # again, yet neither held a keyword,
        # so each leaked clean. Only a code or
        # key name naming the material itself
        # counts, so an ordinary code
        # ("status_code", "country_code"), a
        # public key, a path or hint variable,
        # a short or placeholder value, a
        # loader call and prose stay clean.
        # A key name naming the private key
        # material of a service or host
        # ("ssh_key", "gpgKey", "tls_key",
        # "host_key", "deploy_key") carries
        # the same literal again, yet none of
        # those spellings held a keyword, so
        # each leaked clean. Only a key name
        # naming that material counts, so an
        # ordinary key ("primary_key",
        # "cache_key"), a public key or
        # fingerprint, a path or file
        # variable, a short or placeholder
        # value, a loader call and prose stay
        # clean. A session identifier, a
        # session cookie name and a connection
        # string name carry replayable or
        # credential-bearing material the same
        # way ("session_id", "sessionCookie",
        # "connection_string"), yet none held a
        # keyword, so each leaked clean. Only
        # a name naming that material counts,
        # so an ordinary key, a public key or
        # fingerprint, a path or file
        # variable, a short or placeholder
        # value, a loader call and prose stay
        # clean. A DSN name and a database or
        # connection URL or URI name carry the
        # same credential-bearing material the
        # connection string name does ("dsn",
        # "database_url", "dbUrl",
        # "connection_uri"), yet none held a
        # keyword, so each leaked clean. Only
        # a name naming that material counts,
        # so a database host or name, a public
        # or home page URL, a path or file
        # variable, a short or placeholder
        # value, a loader call and prose stay
        # clean. An entitlement key name
        # carries a usable credential the
        # same way ("license_key",
        # "licenceKey", "activation_key",
        # "registration_key", "product_key"),
        # yet none of those spellings held a
        # keyword, so each leaked clean. Only
        # a key name naming that material
        # counts, so an ordinary key, a
        # license type or activation status,
        # a path or file variable, a short
        # or placeholder value, a loader
        # call and prose stay clean. An
        # account, storage or service key
        # name, and a vault, admin or root
        # key name, carry the same usable
        # credential again ("account_key",
        # "storageAccountKey", "service_key",
        # "vault_key", "admin_key",
        # "root_key"), yet none of those
        # spellings held a keyword, so each
        # leaked clean. Only a key name
        # naming that material counts, so
        # an ordinary key, a public key or
        # fingerprint, an account identifier
        # or name, a storage type or service
        # name, a path or file variable, a
        # short or placeholder value, a
        # loader call and prose stay clean.
        # A webhook, shared, client, server
        # or device key name, and an app,
        # application or tenant key name,
        # carry the same usable credential
        # again ("webhook_key",
        # "shared_key", "clientKey",
        # "server_key", "device_key",
        # "app_key", "application_key",
        # "tenant_key"), yet none of those
        # spellings held a keyword, so each
        # leaked clean. Only a key name
        # naming that material counts, so
        # an ordinary key, a public key or
        # fingerprint, a client, server,
        # device, tenant or app identifier
        # or name, a webhook URL, a path or
        # file variable, a count, a
        # comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean. A partner,
        # vendor, merchant or customer key
        # name, and a reseller, supplier,
        # affiliate or contractor key
        # name, carry the same usable
        # credential again ("partner_key",
        # "vendor_key", "merchantKey",
        # "customer_key", "reseller_key",
        # "supplier_key", "affiliate_key",
        # "contractor_key"), yet none of
        # those spellings held a keyword,
        # so each leaked clean. Only a key
        # name naming that material
        # counts, so an ordinary key, a
        # public key or fingerprint, a
        # partner, vendor, merchant,
        # customer, reseller, supplier,
        # affiliate or contractor
        # identifier or name, a partner
        # URL, a path or file variable, a
        # count, a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean. An
        # integration, plugin, extension
        # or module key name, and an
        # addon, connector, gateway or
        # proxy key name, carry the same
        # usable credential again
        # ("integration_key",
        # "plugin_key", "extensionKey",
        # "module_key", "addon_key",
        # "connector_key", "gateway_key",
        # "proxy_key"), yet none of those
        # spellings held a keyword, so
        # each leaked clean. Only a key
        # name naming that material
        # counts, so an ordinary key, a
        # public key or fingerprint, an
        # integration, plugin, extension,
        # module, addon, connector,
        # gateway or proxy identifier or
        # name, a gateway or proxy URL, a
        # path or file variable, a count,
        # a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean. An employee
        # or staff key name, a production
        # or staging key name and a payment
        # or checkout key name carry the
        # same usable credential again
        # ("employee_key", "staffKey",
        # "production_key", "staging_key",
        # "payment_key", "checkoutKey"),
        # yet none of those spellings held
        # a keyword, so each leaked clean.
        # Only a key name naming that
        # material counts, so an ordinary
        # key, a public key or fingerprint,
        # an employee, staff, production,
        # staging, payment or checkout
        # identifier or name, a production
        # or checkout URL, a path or file
        # variable, a count, a comparison,
        # a short or placeholder value, a
        # loader call and prose stay clean.
        # An internal or external key name,
        # a billing or invoice key name and
        # a sandbox or live key name carry
        # the same usable credential again
        # ("internal_key", "external_key",
        # "billing_key", "invoice_key",
        # "sandbox_key", "live_key"), yet
        # none of those spellings held a
        # keyword, so each leaked clean.
        # Only a key name naming that
        # material counts, so an ordinary
        # key, a public key or fingerprint,
        # an internal, external, billing,
        # invoice, sandbox or live
        # identifier, name or number, a
        # billing, sandbox or live URL, a
        # path or file variable, a count, a
        # comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean.
        # An operations or ops key name, a
        # security or compliance key name
        # and an analytics or tracking key
        # name carry the same usable
        # credential again
        # ("operations_key", "ops_key",
        # "security_key",
        # "compliance_key",
        # "analytics_key",
        # "tracking_key"), yet none of
        # those spellings held a keyword,
        # so each leaked clean. Only a key
        # name naming that material
        # counts, so an ordinary key, a
        # public key or fingerprint, an
        # operations, ops, security,
        # compliance, analytics or
        # tracking identifier, name or
        # number, an operations, analytics
        # or tracking URL, a path or file
        # variable, a count, a comparison,
        # a short or placeholder value, a
        # loader call and prose stay clean.
        # A support or helpdesk key name, a
        # marketing or sales key name and a
        # finance or accounting key name
        # carry the same usable credential
        # again ("support_key",
        # "helpdesk_key", "marketing_key",
        # "sales_key", "finance_key",
        # "accounting_key"), yet none of
        # those spellings held a keyword,
        # so each leaked clean. Only a key
        # name naming that material
        # counts, so an ordinary key, a
        # public key or fingerprint, a
        # support, helpdesk, marketing,
        # sales, finance or accounting
        # identifier, name or number, a
        # support, marketing or sales URL,
        # a path or file variable, a count,
        # a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean.
        # An hr or people key name, a
        # procurement or supply key name
        # and a design or creative key name
        # carry the same usable credential
        # again ("hr_key", "people_key",
        # "procurement_key", "supply_key",
        # "design_key", "creative_key"), yet
        # none of those spellings held a
        # keyword, so each leaked clean.
        # Only a key name naming that
        # material counts, so an ordinary
        # key, a public key or fingerprint,
        # an hr, people, procurement,
        # supply, design or creative
        # identifier, name or number, an
        # hr, procurement or design URL, a
        # path or file variable, a count, a
        # comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean.
        # A media or content key name, a
        # data or warehouse key name, a
        # legal key name, a recruiting or
        # hiring key name and a payroll key
        # name carry the same usable
        # credential again ("media_key",
        # "content_key", "data_key",
        # "warehouse_key", "legal_key",
        # "recruiting_key", "hiring_key",
        # "payroll_key"), yet none of those
        # spellings held a keyword, so each
        # leaked clean. Only a key name
        # naming that material counts, so
        # an ordinary key, a public key or
        # fingerprint, a media, content,
        # data, warehouse, legal,
        # recruiting, hiring or payroll
        # identifier, name or number, a
        # media, data, legal or payroll
        # URL, a path or file variable, a
        # count, a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean.
        # A logistics or shipping key name,
        # a training or learning key name
        # and a research key name carry the
        # same usable credential again
        # ("logistics_key", "shipping_key",
        # "training_key", "learning_key",
        # "research_key"), yet none of those
        # spellings held a keyword, so each
        # leaked clean. Only a key name
        # naming that material counts, so an
        # ordinary key, a public key or
        # fingerprint, a logistics,
        # shipping, training, learning or
        # research identifier, name or
        # number, a logistics, shipping,
        # training or research URL, a path
        # or file variable, a count, a
        # comparison, a short or placeholder
        # value, a loader call and prose
        # stay clean.
        # A travel or booking key name, an
        # education or admissions key name
        # and a manufacturing or factory key
        # name carry the same usable
        # credential again ("travel_key",
        # "booking_key", "education_key",
        # "admissions_key",
        # "manufacturing_key", "factory_key"),
        # yet none of those spellings held a
        # keyword, so each leaked clean. Only
        # a key name naming that material
        # counts, so an ordinary key, a
        # public key or fingerprint, a
        # travel, booking, education,
        # admissions, manufacturing or
        # factory identifier, name or number,
        # a travel, booking, education or
        # factory URL, a path or file
        # variable, a count, a comparison, a
        # short or placeholder value, a
        # loader call and prose stay clean.
        # A hospitality or hotel key name, an
        # insurance or claims key name, an
        # energy or utility key name, a
        # healthcare or medical key name and
        # a property or estate key name carry
        # the same usable credential again
        # ("hospitality_key", "hotel_key",
        # "insurance_key", "claims_key",
        # "energy_key", "utility_key",
        # "healthcare_key", "medical_key",
        # "property_key", "estate_key"), yet
        # none of those spellings held a
        # keyword, so each leaked clean. Only
        # a key name naming that material
        # counts, so an ordinary key, a
        # public key or fingerprint, a
        # hospitality, hotel, insurance,
        # claims, energy, utility, healthcare,
        # medical, property or estate
        # identifier, name or number, a
        # hotel, energy or property URL, a
        # path or file variable, a count, a
        # comparison, a short or placeholder
        # value, a loader call and prose stay
        # clean. An agriculture, automotive,
        # aviation, construction,
        # entertainment, gaming, government,
        # nonprofit, pharmaceutical, retail,
        # telecom or transportation key name
        # carries the same usable credential
        # again ("agriculture_key",
        # "automotive_key", "aviation_key",
        # "construction_key",
        # "entertainment_key", "gaming_key",
        # "government_key", "nonprofit_key",
        # "pharmaceutical_key", "retail_key",
        # "telecom_key",
        # "transportation_key"), yet none of
        # those spellings held a keyword, so
        # each leaked clean. Only a key name
        # naming that material counts, so an
        # ordinary key, a public key, an
        # agriculture, automotive, aviation,
        # construction, entertainment,
        # gaming, government, nonprofit,
        # pharmaceutical, retail, telecom or
        # transportation identifier, name or
        # number, an aviation, gaming or
        # retail URL, a path or file
        # variable, a count, a comparison, a
        # short or placeholder value, a
        # loader call and prose stay clean.
        # An aerospace, defense, maritime,
        # mining, petroleum or wholesale key
        # name carries the same usable
        # credential again ("aerospace_key",
        # "defense_key", "maritime_key",
        # "mining_key", "petroleum_key",
        # "wholesale_key"), yet none of
        # those spellings held a keyword, so
        # each leaked clean. Only a key
        # name naming that material counts,
        # so an ordinary key, a public key,
        # an aerospace, defense, maritime,
        # mining, petroleum or wholesale
        # identifier, name or number, a
        # maritime, mining or wholesale
        # URL, a path or file variable, a
        # count, a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean. A chemical,
        # semiconductor, software,
        # technology, textile or beverage key
        # name carries the same usable
        # credential again ("chemical_key",
        # "semiconductor_key", "software_key",
        # "technology_key", "textile_key",
        # "beverage_key"), yet none of those
        # spellings held a keyword, so each
        # leaked clean. Only a key name
        # naming that material counts, so an
        # ordinary key, a public key, a
        # chemical, semiconductor, software,
        # technology, textile or beverage
        # identifier, name or number, a
        # chemical, software or beverage URL,
        # a path or file variable, a count,
        # a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean. An
        # electronics, machinery, furniture,
        # apparel, footwear or cosmetics key
        # name carries the same usable
        # credential again ("electronics_key",
        # "machinery_key", "furniture_key",
        # "apparel_key", "footwear_key",
        # "cosmetics_key"), yet none of those
        # spellings held a keyword, so each
        # leaked clean. Only a key name
        # naming that material counts, so an
        # ordinary key, a public key, an
        # electronics, machinery, furniture,
        # apparel, footwear or cosmetics
        # identifier, name or number, an
        # electronics, cosmetics or footwear
        # URL, a path or file variable, a
        # count, a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean. A jewelry,
        # toys, sporting, pet, food or
        # grocery key name carries the same
        # usable credential again
        # ("jewelry_key", "toys_key",
        # "sporting_key", "pet_key",
        # "food_key", "grocery_key"), yet
        # none of those spellings held a
        # keyword, so each leaked clean.
        # Only a key name naming that
        # material counts, so an ordinary
        # key, a public key, a jewelry,
        # toys, sporting, pet, food or
        # grocery identifier, name or
        # number, a carpet, trumpet or
        # seafood key whose spelling merely
        # ends in pet or food, a jewelry,
        # pet or grocery
        # URL, a path or file variable, a
        # count, a comparison, a short or
        # placeholder value, a loader call
        # and prose stay clean.
        re.compile(
            r"(?i)(?:api[_-]?key|secret|token|password|passwd"
            r"|pass[_-]?phrase|private[_-]?key|access[_-]?key"
            r"|credentials?|session[_-]?key|session[_-]?id|session[_-]?cookie|connection[_-]?string|dsn|(?:database|db|connection)[_-]?(?:url|uri)|seed[_-]?phrase|mnemonic"
            r"|(?:encryption|decryption|signing|master|recovery|hmac|consumer|jwt|auth|ssh|gpg|pgp|tls|ssl|host|deploy|license|licence|activation|registration|product|account|storage|service|vault|admin|root|webhook|shared|client|server|device|app|application|tenant|partner|vendor|merchant|customer|reseller|supplier|affiliate|contractor|integration|plugin|extension|module|addon|connector|gateway|proxy|employee|staff|production|staging|payment|checkout|internal|external|billing|invoice|sandbox|live|operations|ops|security|compliance|analytics|tracking|support|helpdesk|marketing|sales|finance|accounting|hr|people|procurement|supply|design|creative|media|content|data|warehouse|legal|recruiting|hiring|payroll|logistics|shipping|training|learning|research|travel|booking|education|admissions|manufacturing|factory|hospitality|hotel|insurance|claims|energy|utility|healthcare|medical|property|estate|agriculture|automotive|aviation|construction|entertainment|gaming|government|nonprofit|pharmaceutical|retail|telecom|transportation|aerospace|defense|maritime|mining|petroleum|wholesale|chemical|semiconductor|software|technology|textile|beverage|electronics|machinery|furniture|apparel|footwear|cosmetics|jewelry|toys|sporting|(?<![A-Za-z])pet|(?<![A-Za-z])food|grocery)[_-]?key|(?:recovery|backup|access|auth|verification|secret)[_-]?code)"
            r"(?:[_-]?(?:key|value|hash))?(?:e?s)?['\"]?\s*\]?"
            r"(?:\s*:\s*(?:&(?:'static\s+)?)?"
            r"(?:str|string|bytes|bytearray)"
            r"(?:\s*\|\s*(?:none|null|undefined))?\s*="
            r"|\s*:\s*(?:optional|final|classvar)"
            r"\[\s*(?:str|string|bytes)\s*\]\s*="
            r"|\s+(?:string|\[\]byte|\[\]rune)\s*="
            r"|\s*(?:[:=]|:=|=>))\s*"
            r"(?:[\[({]\s*)?(?:[fFrRbBuU]{1,2})?"
            r"(?:(?P<triple>'''|\"\"\")(?P<quoted3>[\s\S]{8,}?)(?P=triple)"
            r"|['\"`](?P<quoted>[^'\"`]{8,})['\"`]"
            r"|(?P<bare>[A-Za-z0-9_\-]{12,})(?![A-Za-z0-9_\-]*\())"
        ),
    ),
    (
        "Secret in XML element",
        # An XML config carries the same literal as
        # element text (<api_key>...</api_key>,
        # <password>...</password>) instead of an
        # assignment, so no separator follows the
        # name and the assignment pattern above
        # never sees it. Only an element naming the
        # material itself counts, with its own
        # closing tag, so a path, count or hint
        # element, a short or placeholder value, an
        # env reference and prose stay clean. A
        # namespace prefix, attributes and a CDATA
        # wrapper carry the same text again. The
        # value rides in the quoted group so the
        # placeholder gate below reads it.
        re.compile(
            r"(?i)<\s*(?:[a-z][a-z0-9_-]*:)?"
            r"(?P<xml_name>(?:api[_-]?key|secret|token|password|passwd"
            r"|pass[_-]?phrase|private[_-]?key|access[_-]?key"
            r"|credentials?|session[_-]?key|session[_-]?id|session[_-]?cookie|connection[_-]?string|dsn|(?:database|db|connection)[_-]?(?:url|uri)|seed[_-]?phrase|mnemonic"
            r"|(?:encryption|decryption|signing|master|recovery|hmac|consumer|jwt|auth|ssh|gpg|pgp|tls|ssl|host|deploy|license|licence|activation|registration|product|account|storage|service|vault|admin|root|webhook|shared|client|server|device|app|application|tenant|partner|vendor|merchant|customer|reseller|supplier|affiliate|contractor|integration|plugin|extension|module|addon|connector|gateway|proxy|employee|staff|production|staging|payment|checkout|internal|external|billing|invoice|sandbox|live|operations|ops|security|compliance|analytics|tracking|support|helpdesk|marketing|sales|finance|accounting|hr|people|procurement|supply|design|creative|media|content|data|warehouse|legal|recruiting|hiring|payroll|logistics|shipping|training|learning|research|travel|booking|education|admissions|manufacturing|factory|hospitality|hotel|insurance|claims|energy|utility|healthcare|medical|property|estate|agriculture|automotive|aviation|construction|entertainment|gaming|government|nonprofit|pharmaceutical|retail|telecom|transportation|aerospace|defense|maritime|mining|petroleum|wholesale|chemical|semiconductor|software|technology|textile|beverage|electronics|machinery|furniture|apparel|footwear|cosmetics|jewelry|toys|sporting|(?<![A-Za-z])pet|(?<![A-Za-z])food|grocery)[_-]?key|(?:recovery|backup|access|auth|verification|secret)[_-]?code)"
            r"(?:[_-]?(?:key|value|hash))?(?:e?s)?)"
            r"(?:\s[^>]*)?>\s*(?:<!\[CDATA\[)?\s*"
            r"(?P<quoted>[^<\s]{8,}?)\s*(?:\]\]>)?\s*"
            r"</\s*(?:[a-z][a-z0-9_-]*:)?(?P=xml_name)\s*>"
        ),
    ),
    (
        "Secret in name/value pair",
        # A config entry also carries the same
        # literal split across a name/value pair
        # (<add key="api_key" value="..."/>, a
        # hidden form field, a mapping entry
        # {"name": "api_key", "value": "..."}
        # or a list entry naming the variable
        # on one line and its value on the
        # next): the credential name is itself
        # a quoted value, so no separator
        # follows it and the assignment pattern
        # above never sees the literal beside
        # it. Only a pair whose name names the
        # material itself counts, with the
        # value in the same entry, so a path,
        # count or hint name, an ordinary
        # variable name, a short or placeholder
        # value, an env reference, a loader
        # call and prose stay clean. The value
        # rides in the quoted or bare group so
        # the placeholder gate below reads it.
        re.compile(
            r"(?i)[\"']?(?:name|key)[\"']?\s*[:=]\s*[\"']?"
            r"(?:[a-z0-9]+[_-])*?"
            r"(?:api[_-]?key|secret|token|password|passwd"
            r"|pass[_-]?phrase|private[_-]?key|access[_-]?key"
            r"|credentials?|session[_-]?key|session[_-]?id|session[_-]?cookie|connection[_-]?string|dsn|(?:database|db|connection)[_-]?(?:url|uri)|seed[_-]?phrase|mnemonic"
            r"|(?:encryption|decryption|signing|master|recovery|hmac|consumer|jwt|auth|ssh|gpg|pgp|tls|ssl|host|deploy|license|licence|activation|registration|product|account|storage|service|vault|admin|root|webhook|shared|client|server|device|app|application|tenant|partner|vendor|merchant|customer|reseller|supplier|affiliate|contractor|integration|plugin|extension|module|addon|connector|gateway|proxy|employee|staff|production|staging|payment|checkout|internal|external|billing|invoice|sandbox|live|operations|ops|security|compliance|analytics|tracking|support|helpdesk|marketing|sales|finance|accounting|hr|people|procurement|supply|design|creative|media|content|data|warehouse|legal|recruiting|hiring|payroll|logistics|shipping|training|learning|research|travel|booking|education|admissions|manufacturing|factory|hospitality|hotel|insurance|claims|energy|utility|healthcare|medical|property|estate|agriculture|automotive|aviation|construction|entertainment|gaming|government|nonprofit|pharmaceutical|retail|telecom|transportation|aerospace|defense|maritime|mining|petroleum|wholesale|chemical|semiconductor|software|technology|textile|beverage|electronics|machinery|furniture|apparel|footwear|cosmetics|jewelry|toys|sporting|(?<![A-Za-z])pet|(?<![A-Za-z])food|grocery)[_-]?key|(?:recovery|backup|access|auth|verification|secret)[_-]?code)"
            r"(?:[_-]?(?:key|value|hash))?(?:e?s)?"
            r"[\"']?(?=[\s,}\]>/]|$)"
            r"(?:(?![\"']?(?:name|key|value)[\"']?\s*[:=])[^<>{}]){0,120}?"
            r"[\"']?value[\"']?\s*[:=]\s*"
            r"(?:[\"'](?P<quoted>[^\"']{8,})[\"']"
            r"|(?P<bare>[A-Za-z0-9_\-]{12,})(?![A-Za-z0-9_\-]*\())"
        ),
    ),
    (
        "Secret in name/value pair",
        # The same entry also spells the value
        # before the name
        # (<add value="..." key="api_key"/>),
        # carrying the same literal in the same
        # entry, so the reversed pair counts
        # under the same guards.
        re.compile(
            r"(?i)[\"']?value[\"']?\s*[:=]\s*"
            r"(?:[\"'](?P<quoted>[^\"']{8,})[\"']"
            r"|(?P<bare>[A-Za-z0-9_\-]{12,})(?![A-Za-z0-9_\-]*\())"
            r"(?:(?![\"']?(?:name|key|value)[\"']?\s*[:=])[^<>{}]){0,120}?"
            r"[\"']?(?:name|key)[\"']?\s*[:=]\s*[\"']?"
            r"(?:[a-z0-9]+[_-])*?"
            r"(?:api[_-]?key|secret|token|password|passwd"
            r"|pass[_-]?phrase|private[_-]?key|access[_-]?key"
            r"|credentials?|session[_-]?key|session[_-]?id|session[_-]?cookie|connection[_-]?string|dsn|(?:database|db|connection)[_-]?(?:url|uri)|seed[_-]?phrase|mnemonic"
            r"|(?:encryption|decryption|signing|master|recovery|hmac|consumer|jwt|auth|ssh|gpg|pgp|tls|ssl|host|deploy|license|licence|activation|registration|product|account|storage|service|vault|admin|root|webhook|shared|client|server|device|app|application|tenant|partner|vendor|merchant|customer|reseller|supplier|affiliate|contractor|integration|plugin|extension|module|addon|connector|gateway|proxy|employee|staff|production|staging|payment|checkout|internal|external|billing|invoice|sandbox|live|operations|ops|security|compliance|analytics|tracking|support|helpdesk|marketing|sales|finance|accounting|hr|people|procurement|supply|design|creative|media|content|data|warehouse|legal|recruiting|hiring|payroll|logistics|shipping|training|learning|research|travel|booking|education|admissions|manufacturing|factory|hospitality|hotel|insurance|claims|energy|utility|healthcare|medical|property|estate|agriculture|automotive|aviation|construction|entertainment|gaming|government|nonprofit|pharmaceutical|retail|telecom|transportation|aerospace|defense|maritime|mining|petroleum|wholesale|chemical|semiconductor|software|technology|textile|beverage|electronics|machinery|furniture|apparel|footwear|cosmetics|jewelry|toys|sporting|(?<![A-Za-z])pet|(?<![A-Za-z])food|grocery)[_-]?key|(?:recovery|backup|access|auth|verification|secret)[_-]?code)"
            r"(?:[_-]?(?:key|value|hash))?(?:e?s)?"
            r"[\"']?(?=[\s,}\]>/]|$)"
        ),
    ),
    ("JWT-shaped token", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    (
        "URL-embedded credentials",
        # Connection strings carry the password in the
        # URL userinfo (scheme://user:password@host),
        # which no keyword-assignment shape sees. A plain
        # host:port URL does not match: its port is not
        # followed by "@", so ordinary links stay clean.
        re.compile(
            r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:(?P<url_password>[^/\s@]+)@"
        ),
    ),
]


# Documentation and template files declare assignments with
# stand-in values ("your-api-key-here", "xxxxxxxxxxxx").
# Flagging those as leaked secrets buries real findings in
# noise, so a captured assignment value that only names a
# placeholder is not reported. The markers stay narrow:
# a value that merely looks weak is still a leaked literal.
_PLACEHOLDER_MARKERS = (
    "your-",
    "your_",
    "example",
    "placeholder",
    "changeme",
    "change-me",
    "replace-me",
    "insert-",
    "insert_",
    "todo",
    "xxx",
    "dummy",
    "sample-",
    "sample_",
    "lorem",
)


def _has_delimited_marker(lowered: str, marker: str) -> bool:
    # A placeholder marker names a stand-in only when
    # it stands as its own word or segment
    # ("your-api-key-here", "changeme-now-please",
    # "my-example-key"). The same letters buried
    # inside a longer alphanumeric run are part of a
    # real literal: a bearer token or key whose
    # random characters happen to spell "xxx" or
    # "todo" mid-run leaks exactly like any other,
    # so a bare substring match must not silence it.
    # Markers already ending in a separator
    # ("your-", "sample-") carry their right-hand
    # boundary with them.
    start = 0
    while True:
        index = lowered.find(marker, start)
        if index == -1:
            return False
        before = lowered[index - 1] if index else ""
        after_index = index + len(marker)
        after = lowered[after_index] if after_index < len(lowered) else ""
        if not before.isalnum() and (
            marker.endswith(("-", "_")) or not after.isalnum()
        ):
            return True
        start = index + 1


def _is_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(
        _has_delimited_marker(lowered, marker)
        for marker in _PLACEHOLDER_MARKERS
    ):
        return True
    # Interpolation and template spellings name a value
    # loaded elsewhere, not a leaked literal: an env
    # reference ("${API_KEY}"), a template slot
    # ("{{api_key}}") or an angle-bracket stand-in
    # ("<paste-token>") carries no secret material.
    stripped = value.strip()
    if stripped.startswith(("${", "{{")) or (
        stripped.startswith("<") and stripped.endswith(">")
    ):
        return True
    # A value built from one repeated character, or only
    # from mask characters, carries no secret material.
    if len(set(lowered)) == 1:
        return True
    return all(ch in "*-_. " for ch in lowered)


def _basic_password(encoded: str) -> str | None:
    """Return the password inside a Basic value, or None.

    Only a value that decodes to printable
    ``user:password`` text counts: random base64-shaped
    prose, a bare username and an empty password carry
    no credential.
    """
    padded = encoded + "=" * (-len(encoded) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    user, separator, password = decoded.partition(":")
    if not separator or not user or not password:
        return None
    if not all(32 <= ord(char) < 127 for char in decoded):
        return None
    return password


def redact(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:3]}***{value[-2:]} (len {len(value)})"


def scan_secrets(text: str, *, source: str = "input") -> list[Finding]:
    findings: list[Finding] = []
    claimed: list[tuple[int, int]] = []
    # The same leaked literal pasted several times in
    # one source is one secret to rotate, not several
    # findings: identical repeats fold into the first
    # finding with an occurrence count, while distinct
    # values under the same label stay separate.
    seen: dict[tuple[str, str], list] = {}
    for label, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            groups = match.groupdict()
            assigned = (
                groups.get("quoted")
                or groups.get("quoted3")
                or groups.get("bare")
            )
            if assigned is not None and _is_placeholder(assigned):
                continue
            # Template values wear credential shapes
            # too: a sample connection string carries
            # the literal password "password" or
            # "changeme", and a sample bearer header
            # names a your-token-here slot. Neither
            # carries secret material, so neither is
            # a leaked literal; a value that merely
            # looks weak still flags, and a provider
            # key shape still flags wherever it sits,
            # since the evidence redaction gate reads
            # shapes, not documentation intent.
            matched = match.group(0)
            url_password = groups.get("url_password")
            if url_password is not None and (
                url_password.lower() in {"password", "passwd", "pass"}
                or _is_placeholder(url_password)
            ):
                continue
            if label == "Bearer token" and _is_placeholder(
                matched.split(None, 1)[-1]
            ):
                continue
            auth_token = groups.get("auth_token")
            if auth_token is not None and _is_placeholder(auth_token):
                continue
            digest_response = groups.get("digest_response")
            if digest_response is not None and _is_placeholder(
                digest_response
            ):
                continue
            auth_signature = groups.get("auth_signature")
            if auth_signature is not None and _is_placeholder(
                auth_signature
            ):
                continue
            cookie_session = groups.get("cookie_session")
            if cookie_session is not None and _is_placeholder(
                cookie_session
            ):
                continue
            basic = groups.get("basic")
            if basic is not None:
                password = _basic_password(basic)
                # Documentation headers carry the literal
                # sample pair user:password; that names a
                # slot, not a leaked credential, exactly
                # like a sample connection string above.
                if password is None or password.lower() in {
                    "password",
                    "passwd",
                    "pass",
                } or _is_placeholder(password):
                    continue
            start, end = match.span()
            # One secret can match several shapes at once: a
            # bearer header carrying a JWT-shaped token, or a
            # quoted assignment holding a key id. Report each
            # span once, under the first pattern that claimed
            # it, instead of repeating the same secret under
            # every matching label.
            if any(start < kept_end and kept_start < end for kept_start, kept_end in claimed):
                continue
            claimed.append((start, end))
            key = (label, matched)
            if key in seen:
                entry = seen[key]
                entry[1] += 1
                entry[0].evidence = (
                    f"{source}: {redact(matched)} ({entry[1]} occurrences)"
                )
                continue
            finding = Finding(
                "secrets",
                f"Possible secret: {label}",
                "high",
                f"{source}: {redact(matched)}",
                "Remove the secret from source, rotate it, and load it from a secret manager.",
            )
            seen[key] = [finding, 1]
            findings.append(finding)
    return findings
