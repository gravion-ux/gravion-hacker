"""Defensive source-code risky-pattern review for local files."""

from __future__ import annotations

import re

from .findings import Finding
from .secrets import scan_secrets

# A PHP value that holds a URL rather than a local path: a variable whose
# name says so ($url, $targetUrl, $remoteUri, $endpoint and friends), a
# request superglobal read with a URL-ish key ($_GET['url']), or a string
# built from an http(s) URL plus concatenation, % formatting or
# interpolation. A bare variable with any other name stays clean — a
# local file read such as file_get_contents($path) is not a request —
# exactly as a bare variable stays clean for the other request clients.
_PHP_URL_VAR = r"\$[\w]*(?:url|uri|endpoint|remote|link)[\w]*"
_PHP_URL_INPUT = (
    r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*['\"][^'\"]*"
    r"(?:url|uri|endpoint|remote|link)[^'\"]*['\"]"
)
_PHP_BUILT_URL = (
    r"(?:['\"][^'\"]*https?://[^'\"]*['\"]\s*(?:\.|%)"
    r"|\"[^\"]*https?://[^\"]*\$(?:\{)?[A-Za-z_]\w*)"
)
# A URL built by sprintf/vsprintf: the format string carries the
# http(s) URL and a % placeholder whose value rides in a later
# argument (a variable — a literal value would make the URL fixed),
# or a double-quoted format string interpolating a variable. A
# sprintf with no placeholder, a literal-only argument, or a local
# path format string builds no dynamic URL and stays clean. %% is
# an escaped literal percent, not a placeholder, so it must not
# match: the placeholder is a % neither preceded nor followed by %.
_PHP_SPRINTF_URL = (
    r"(?:sprintf|vsprintf)\s*\(\s*"
    r"(?:['\"][^'\"]*https?://[^'\"]*(?<!%)%(?!%)[^'\"]*['\"]\s*,\s*[^)]*\$"
    r"|\"[^\"]*https?://[^\"]*\$(?:\{)?[A-Za-z_]\w*[^\"]*\")"
)
_PHP_DYNAMIC_URL = (
    r"(?:" + _PHP_URL_VAR + r"|" + _PHP_URL_INPUT + r"|" + _PHP_BUILT_URL
    + r"|" + _PHP_SPRINTF_URL + r")"
)
# A dynamic URL argument for the Ruby request clients: a string
# literal carrying an http(s) URL joined to a value with +, a
# double-quoted URL interpolating a value with #{}, or a request
# parameter read. Ruby's URI.open and open double as file openers,
# so the scheme must ride in the literal — a joined local path is
# a file read, not a request — while a params read is URL-shaped
# by name, as the PHP superglobal reads are.
_RUBY_DYNAMIC_URL = (
    r"(?:['\"][^'\"]*https?://[^'\"]*['\"]\s*\+|\"[^\"]*https?://[^\"]*#\{"
    r"|params\s*\[|request\.params\s*\[)"
)
# A dynamic URL argument for the C# request clients: a string
# literal joined to a value with +, an interpolated $"..." string,
# a Request value read, or a new Uri built from a joined string.
_CSHARP_DYNAMIC_URL = (
    r"(?:['\"][^'\"]*['\"]\s*\+|\$\"[^\"]*\{|Request(?:\.Query)?\s*\["
    r"|new\s+Uri\s*\(\s*['\"][^'\"]*['\"]\s*\+)"
)
# A dynamic URL argument for the Java request clients: a string
# literal joined to a value with +, a String.format call, a new
# URI built from a joined string, or a request parameter read.
# URI.create is generic, so its own fragment requires the http(s)
# scheme in the literal — a joined non-URL string builds some
# other kind of URI, not a request.
_JAVA_CLIENT_DYNAMIC_URL = (
    r"(?:['\"][^'\"]*['\"]\s*\+|String\.format\s*\(|new\s+URI\s*\(\s*['\"][^'\"]*['\"]\s*\+"
    r"|request\.getParameter\s*\()"
)
_JAVA_URI_CREATE_DYNAMIC_URL = (
    r"(?:['\"][^'\"]*https?://[^'\"]*['\"]\s*\+"
    r"|String\.format\s*\(\s*['\"][^'\"]*https?://[^'\"]*['\"]"
    r"|request\.getParameter\s*\()"
)
# A Go address that binds every interface: ":8080", "",
# "0.0.0.0:8080" or "[::]:8080", as a double-quoted or
# back-quoted literal. A loopback, hostname or variable
# address is not one of these, so it stays clean.
_GO_WILDCARD_ADDR = (
    r"(?:\"(?:(?::\d+)?|0\.0\.0\.0(?::\d+)?|\[::\](?::\d+)?)\""
    r"|`(?:(?::\d+)?|0\.0\.0\.0(?::\d+)?|\[::\](?::\d+)?)`)"
)
# A Go stream network for a listener: tcp, tcp4, tcp6,
# udp, udp4 or udp6, as a double-quoted or back-quoted
# literal. A unix-socket network is not one of these,
# so a socket path stays clean.
_GO_LISTEN_NETWORK = (
    r"(?:\"(?:tcp4|tcp6|tcp|udp4|udp6|udp)\""
    r"|`(?:tcp4|tcp6|tcp|udp4|udp6|udp)`)"
)
# A gin handler can also read the request straight off
# the net/http request its context wraps — c.Request.URL.
# Query().Get and friends are the same request reads as
# r.* — so the call-site patterns and the taint pass accept
# either receiver. One handler style hands the request back
# through a method instead of a field — c.Request() — so
# that spelling reads the same request data too. The context rides the usual handler
# names (c, ctx, gc, gctx, ginCtx, context); a Request
# field on any other receiver stays out, so a config or
# database read never taints.
_GO_GIN_CONTEXT = r"(?:c|ctx|gc|gctx|ginCtx|context)"
# The collections behind those getters answer the
# same reads under their own accessors: the query
# and form collections are url.Values, so
# URL.Query().Values, Form.Get / Form.Values and
# PostForm.Get / PostForm.Values hand back the
# same caller-chosen values as FormValue, and
# Header.Values is the whole-slice twin of
# Header.Get. Each taints exactly like the getter
# it twins, inline or via a variable.
_GO_REQUEST_READ_CALL = (
    r"(?:r|" + _GO_GIN_CONTEXT + r"\.Request(?:\(\))?)"
    r"\.(?:URL\.Query\(\)\.(?:Get|Values)|FormValue|PostFormValue"
    r"|(?:Form|PostForm)\.(?:Get|Values)|(?:Header|Trailer)\.(?:Get|Values)"
    r"|PathValue)\s*\("
)
_GO_REQUEST_READ_INDEX = (
    r"(?:r|" + _GO_GIN_CONTEXT + r"\.Request(?:\(\))?)"
    r"\.(?:URL\.Query\(\)|Form|PostForm|Header|Trailer)"
    r"\s*\[\s*['\"][^'\"]*['\"]\s*\]"
)
# The request also hands its data over as plain
# fields and header-backed methods, not only as
# FormValue-style calls: r.URL.Path, r.RequestURI
# and r.Host are caller-chosen strings, and
# r.UserAgent(), r.Referer() and r.Cookie(name)
# read header values the caller sent. The peer
# address (r.RemoteAddr), the authority and
# userinfo inside the URL (r.URL.Host,
# r.URL.User.Username() / Password()) and the
# trailer values read through the call/index
# spellings above are caller-supplied the same
# way. So are the request line itself — the
# method, protocol and transfer encoding the
# caller sent, the scheme and escaped path
# inside the URL — and the credentials
# BasicAuth decodes from the caller's
# Authorization header. Each is the same
# untrusted data as a query read, so each
# taints the same way. No call-site pattern
# covers these spellings, so the taint pass
# owns them outright, inline and via a
# variable.
_GO_REQUEST_FIELD_READ = (
    r"(?:r|" + _GO_GIN_CONTEXT + r"\.Request(?:\(\))?)"
    r"\.(?:URL\.(?:Path|RawPath|RawQuery|Fragment|Host|Opaque|Scheme)\b"
    r"|URL\.User\.(?:Username|Password|String)\s*\("
    r"|URL\.(?:String|EscapedPath)\s*\(|RequestURI\b|Host\b|RemoteAddr\b"
    r"|Method\b|Proto\b|TransferEncoding\b"
    r"|UserAgent\s*\(|Referer\s*\(|Cookies?\s*\(|BasicAuth\s*\("
    r"|MultipartForm\.(?:Value|File)\b)"
)
# Path parameters also arrive through the router
# package instead of the request: chi.URLParam(r,
# "id") (and its FromCtx twin) and mux.Vars(r),
# whose returned map is indexed for the same
# caller-chosen value. No call-site pattern covers
# either spelling, so the taint pass owns them
# outright, inline and via a variable.
_GO_ROUTER_READ = r"(?:chi\.URLParam(?:FromCtx)?|mux\.Vars)\s*\("
# One context getter is ambiguous by name alone:
# c.Get reads a request header in one handler
# style but the handler's own context store in
# others, where the value was put there by the
# program, not the caller. The import block is
# the only safe tell, so the header spelling
# taints only when the file imports the header
# style and neither store style; with no import
# to read, c.Get stays clean rather than guess.
_GO_FIBER_HEADER_GET = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.Get\s*\("
)
_GO_FIBER_IMPORT = re.compile(
    r'"github\.com/gofiber/fiber(?:/v\d+)?"'
)
_GO_CONTEXT_STORE_IMPORT = re.compile(
    r'"github\.com/(?:gin-gonic/gin|labstack/echo)(?:/v\d+)?"'
)
# The SQL pattern allows one leading argument
# before the query string (mysqli_query's
# connection), but that argument must stay inside
# its own call: a segment that may cross a closing
# parenthesis or a semicolon borrows the comma and
# concatenated string of the next call, so a
# request read followed by a two-argument client
# call drew a spurious SQL title beside the real
# finding. One nested call inside the leading
# argument (a connection getter) still counts.
_SQL_LEADING_ARG = r"(?:[^,();]+(?:\([^()]*\))?[^,();]*,\s*)?"
# A handler context's Query / GetQuery /
# DefaultQuery reads a request key, not SQL, so a
# built key there is not string-built SQL either;
# the query alternative stands down for the usual
# context receiver names, while execute and a
# database receiver's query keep flagging.
_SQL_GIN_QUERY_GUARD = "".join(
    rf"(?<!\b{name}\.)(?<!\b{name}\.Get)(?<!\b{name}\.Default)"
    for name in ("c", "ctx", "gc", "gctx", "ginCtx", "context")
)

_PATTERNS = [
    (
        "eval/exec usage",
        re.compile(r"\b(?:eval|exec)\s*\("),
        "high",
        "Avoid eval/exec on untrusted input; use safe parsers.",
    ),
    (
        # Code built from a string runs with the same
        # reach as eval under spellings the eval check
        # never sees: the Function constructor compiles
        # its argument, and a timer handed a string
        # evaluates it when it fires. A timer handed a
        # function reference runs no string and stays
        # clean.
        "Dynamic code construction",
        re.compile(
            r"\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*['\"`]"
        ),
        "high",
        "Never build code from strings; pass functions and safe parsers instead.",
    ),
    (
        "Unsafe deserialization",
        # The safe YAML loaders keep their protection
        # under module-qualified spellings too
        # (Loader=yaml.SafeLoader, yaml.CSafeLoader):
        # only the final component decides, so a
        # qualified SafeLoader must not flag while an
        # unsafe Loader or UnsafeLoader still does.
        # The loader may also ride as the second
        # positional argument, behind a first argument
        # containing nested calls, so the argument
        # scan allows nested parenthesised groups
        # before the loader, as the shell check below
        # does. The multi-document entry points load
        # the same way: load_all takes the same Loader
        # argument, and unsafe_load / unsafe_load_all
        # name the unsafe loader outright, so neither
        # spelling may slip past the load check.
        # torch.load unpickles the checkpoint it reads
        # unless weights_only=True restricts it to
        # tensors, and numpy only unpickles array data
        # when allow_pickle=True asks it to, so both
        # spellings carry the same risk under names
        # the pickle check never sees. The
        # weights_only scan allows nested
        # parenthesised groups before the flag, as
        # above, so a flag nested inside another
        # call's arguments does not clear the load.
        # dill and cloudpickle serialise with the
        # pickle protocol, so their loads entry
        # points execute the same unpickling under
        # names the pickle check never sees. joblib
        # loads persisted objects through pickle by
        # default, and shelve stores its values
        # pickled, so opening a shelve database
        # unpickles whatever the file holds. The
        # Unpickler class and the read_pickle entry
        # point unpickle the same way under names
        # the loads check never sees.
        re.compile(
            r"\b(?:pickle\.(?:loads?|Unpickler\s*\()|(?:dill|cloudpickle)\.loads?|joblib\.load\s*\(|shelve\.open\s*\(|read_pickle\s*\(|yaml\.(?:unsafe_load(?:_all)?\s*\(|load(?:_all)?\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*(?:Loader\s*=\s*(?:\w+\.)*C?SafeLoader\b|,\s*(?:\w+\.)*C?SafeLoader\b)))|marshal\.loads?|unserialize\s*\(|torch\.load\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*weights_only\s*=\s*True)|allow_pickle\s*=\s*True)"
        ),
        "high",
        "Never deserialize untrusted data with unsafe loaders.",
    ),
    (
        "Shell command execution",
        # The shell flag may sit behind nested call
        # parentheses (subprocess.run(build_cmd(x),
        # shell=True)): a [^)]* scan stops at the first
        # closing parenthesis and never reaches the
        # flag, so the argument scan allows nested
        # parenthesised groups before shell=True.
        # check_call and check_output take the same
        # flag, so their spellings are entry points too.
        # os.popen and the getoutput helpers run their
        # command through a shell unconditionally, with
        # no shell=True spelling to catch, so the entry
        # points themselves flag. The synchronous Node
        # entry point runs through a shell the same way
        # (execSync), and spawn/spawnSync join it when
        # their options ask for a shell (shell: true);
        # a spawn with an argument array and no shell
        # option stays clean.
        re.compile(
            r"\b(?:os\.system|os\.popen\s*\(|(?:subprocess|commands)\.(?:getoutput|getstatusoutput)\s*\(|subprocess\.(?:call|run|Popen|check_call|check_output)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*shell\s*=\s*True|child_process\.(?:exec|execSync)\s*\(|\bexecSync\s*\(|(?:child_process\.)?(?:spawn|spawnSync)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*shell\s*:\s*true)"
        ),
        "medium",
        "Avoid shell=True; pass argument arrays and validate input.",
    ),
    (
        # shell=True is not the only way request
        # data reaches a command: the list form
        # of subprocess still executes whatever
        # program the first element names, and
        # the Node spawn and execFile spellings
        # do the same, so a request value in the
        # argument list hands the caller the
        # command even with no shell involved.
        # The scan allows nested parenthesised
        # groups before the request reference,
        # as the shell check does, and a request
        # reference wrapped in one helper call
        # flags too. A fixed command with fixed
        # arguments stays clean, and a bare
        # variable is left alone because its
        # origin cannot be seen at the call site.
        # The same request data reaches a command
        # in Ruby and Go under names the Python /
        # Node spellings never see: Ruby's system
        # runs a single-string argument through a
        # shell, and Go's exec.Command runs
        # whatever program — or "sh -c" command
        # string — its arguments name, so a request
        # value anywhere in those argument lists
        # flags the same way. The same request data
        # reaches a command in PHP under names the
        # other spellings never see: system,
        # shell_exec, passthru, popen and proc_open
        # all run their first argument through a
        # shell, so a request superglobal anywhere
        # in those argument lists flags too — direct,
        # concatenated or interpolated — and a
        # backtick string carrying a superglobal read
        # runs through a shell the same way. A fixed
        # command stays clean, and a bare variable
        # is left alone because its origin cannot be
        # seen at the call site. Plain exec() is not
        # listed here because the generic eval/exec
        # check already flags it; listing it again
        # would report the same line twice.
        "Command execution from request input",
        re.compile(
            r"\bsubprocess\.(?:call|run|Popen|check_call|check_output)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\brequest\.(?:args|form|values|headers|GET|POST|query_params|path_params|data|json)\b"
            r"|\bsubprocess\.(?:call|run|Popen|check_call|check_output)\s*\([^()]*\([^()]*\brequest\.(?:args|form|values|headers|GET|POST|query_params|path_params|data|json)\b"
            r"|\bchild_process\.(?:spawn|spawnSync|execFile|execFileSync)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\breq\.(?:query|body|params|headers)\b"
            r"|\bchild_process\.(?:spawn|spawnSync|execFile|execFileSync)\s*\([^()]*\([^()]*\breq\.(?:query|body|params|headers)\b"
            r"|\bexecFile(?:Sync)?\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\breq\.(?:query|body|params|headers)\b"
            r"|\bexecFile(?:Sync)?\s*\([^()]*\([^()]*\breq\.(?:query|body|params|headers)\b"
            r"|\bsystem\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\bparams\s*\["
            r"|\b(?:exec\.(?:Command|CommandContext)|syscall\.(?:Exec|ForkExec)"
            r"|os\.StartProcess)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b(?:"
            + _GO_REQUEST_READ_CALL
            + r"|params\s*\[)"
            r"|\b(?:system|shell_exec|passthru|popen|proc_open)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\$_"
            r"(?:GET|POST|REQUEST|COOKIE)\s*\["
            r"|`[^`]*\$_(?:GET|POST|REQUEST|COOKIE)\s*\["
        ),
        "high",
        "Never pass request data to a command; use a fixed command "
        "and validate request values against an allow-list first.",
    ),
    (
        "SQL string formatting",
        # A %s placeholder inside the query string is
        # the parameterized form when the values ride
        # in a separate argument, so the placeholder
        # alone must not flag; only string-building
        # shapes flag: an f-string, or a string literal
        # fed through the % operator, concatenation or
        # .format(). The same substitution rides
        # sprintf/vsprintf: the values are merged into
        # the string before the query runs, so a
        # sprintf-built query with a % placeholder and
        # a variable argument flags too — unlike the
        # parameterized form, no separate-values
        # argument exists. A sprintf with no
        # placeholder, a literal-only argument, or a
        # double-quoted format string with no variable
        # builds a fixed query and stays clean. PHP
        # concatenates with `.`, not `+`, so a query
        # string joined to a variable with `.` flags
        # too; and mysqli_query carries the connection
        # as its first argument, so one leading
        # argument before the query string is allowed.
        # The same string-building rides other stacks:
        # Go's fmt.Sprintf (double-quoted or raw
        # backtick format string) with a SQL keyword
        # and a % placeholder feeding a variable, C#'s
        # $"..." interpolation and string.Format with
        # a {0} placeholder, Java's String.format, and
        # a SQL string literal concatenated with a
        # variable at the assignment site. A SQL
        # keyword must ride in the literal, so
        # non-SQL formatting stays clean, and the
        # parameterized spellings (Go $1, C# @param,
        # Java ?) carry no built string and stay clean.
        re.compile(
            r"(?i)(?:executemany|execute)\s*\(\s*"
            + _SQL_LEADING_ARG
            + r"(?:f['\"]|['\"][^'\"]*['\"]\s*(?:%|\+|\.\s*format\s*\(|\.\s*\$))"
            r"|" + _SQL_GIN_QUERY_GUARD + r"query\s*\(\s*"
            + _SQL_LEADING_ARG
            + r"(?:f['\"]|['\"][^'\"]*['\"]\s*(?:%|\+|\.\s*format\s*\(|\.\s*\$))"
            r"|(?:executemany|execute)\s*\(\s*"
            + _SQL_LEADING_ARG
            + r"(?:sprintf|vsprintf)\s*\(\s*"
            r"(?:['\"](?:\\.|[^'\"\\])*(?<!%)%(?!%)(?:\\.|[^'\"\\])*['\"]\s*,\s*[^)]*\$"
            r"|\"[^\"]*\$(?:\{)?[A-Za-z_]\w*[^\"]*\")"
            r"|" + _SQL_GIN_QUERY_GUARD + r"query\s*\(\s*"
            + _SQL_LEADING_ARG
            + r"(?:sprintf|vsprintf)\s*\(\s*"
            r"(?:['\"](?:\\.|[^'\"\\])*(?<!%)%(?!%)(?:\\.|[^'\"\\])*['\"]\s*,\s*[^)]*\$"
            r"|\"[^\"]*\$(?:\{)?[A-Za-z_]\w*[^\"]*\")"
            r"|\bfmt\.Sprintf\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*(?<!%)%(?!%)[^\"]*\"\s*,\s*[A-Za-z_$]"
            r"|\bfmt\.Sprintf\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*(?<!%)%(?!%)[^`]*`\s*,\s*[A-Za-z_$]"
            r"|\$\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*(?<!\{)\{(?!\{)[A-Za-z_]"
            r"|\bstring\.Format\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\{\d+[^\"]*\"\s*,"
            r"|\bString\.format\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*(?<!%)%(?!%)[^\"]*\"\s*,\s*[A-Za-z_$]"
            r"|\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+\s*[A-Za-z_$][\w.]*"
        ),
        "high",
        "Use parameterized queries; never build SQL by string formatting.",
    ),
    (
        "innerHTML assignment",
        re.compile(r"\.innerHTML\s*\+?="),
        "medium",
        "Prefer textContent or a sanitizer to prevent XSS.",
    ),
    (
        # innerHTML is only one HTML injection sink:
        # outerHTML assignment, insertAdjacentHTML,
        # document.write and the React escape hatch
        # dangerouslySetInnerHTML parse markup the same
        # way, so code that avoids the innerHTML spelling
        # must not read as sink-free. The framework
        # spellings parse markup too: a .html() call
        # carrying an argument sets innerHTML (the
        # argument-free getter only reads it and stays
        # clean), a v-html binding renders raw markup,
        # and a bypassSecurityTrustHtml/Script call
        # marks untrusted text as trusted markup.
        "Unsafe HTML sink",
        re.compile(
            r"\.outerHTML\s*\+?=|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(|\bdangerouslySetInnerHTML\b|\.html\s*\(\s*[^)\s]|\bv-html\s*=|\bbypassSecurityTrust(?:Html|Script)\s*\("
        ),
        "medium",
        "Prefer textContent or a sanitizer to prevent XSS.",
    ),
    (
        # The same reflected XSS wears server-side
        # spellings the JS sink never sees: PHP
        # echoes a superglobal straight to the page
        # (echo, print, printf / vprintf, or the
        # <?= short tag, with concatenation joining
        # it to fixed text), and Java writes a
        # request parameter to the response writer
        # (response.getWriter() or a JSP out.print).
        # An echo of a fixed string or a bare
        # variable stays clean, and the escaped
        # spellings — htmlspecialchars in PHP,
        # Encode.forHtml / escapeHtml in Java —
        # stay clean too, because the value is
        # encoded before it reaches the page.
        "Reflected XSS in PHP output",
        re.compile(
            r"\becho\s+(?![^;\n]*htmlspecialchars\s*\()[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b"
            r"|\bprint\s+(?![^;\n]*htmlspecialchars\s*\()[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b"
            r"|\bprintf\s*\((?![^;\n]*htmlspecialchars\s*\()[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b"
            r"|\bvprintf\s*\((?![^;\n]*htmlspecialchars\s*\()[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b"
            r"|<\?=\s*(?![^?]*htmlspecialchars\s*\()[^?]*\$_(?:GET|POST|REQUEST|COOKIE)\b"
        ),
        "medium",
        "Escape request values with htmlspecialchars before echoing them.",
    ),
    (
        "Reflected XSS in Java output",
        re.compile(
            r"(?:\bgetWriter\s*\(\)\s*\.\s*(?:write|print|println)|\bout\s*\.\s*(?:print|println))"
            r"\s*\((?![^)]*(?:Encode\.forHtml|escapeHtml)\s*\()[^)]*(?:getParameter|getParameterValues|getHeader|getQueryString)\s*\("
        ),
        "medium",
        "Escape request values before writing them to the response.",
    ),
    (
        # Marking a value trusted bypasses the
        # template engine's escaping entirely, so
        # the same unescaped write rides other
        # engines: Jinja2/Django's |safe filter,
        # Django's mark_safe() helper, and Rails'
        # html_safe. A fixed literal marked safe is
        # the developer's own markup and stays
        # clean — only a variable or expression
        # value flags, exactly as template.HTML
        # treats fixed markup in the Go taint pass.
        "Trusted markup bypass",
        re.compile(
            r"\|\s*safe\b|\bmark_safe\s*\(\s*(?!['\"])|(?<![\"'])\.html_safe\b"
        ),
        "medium",
        "Escape user input; mark only fixed markup you wrote as safe.",
    ),
    (
        "Disabled TLS verification",
        # CERT_NONE and the unverified-context factory
        # switch verification off just as surely as
        # verify=False, under spellings the flag checks
        # alone never see. The same switch wears other
        # names in other stacks: Go's
        # InsecureSkipVerify skips the whole handshake
        # check, curl's VERIFYPEER and VERIFYHOST
        # options turn peer and hostname checking off
        # (VERIFYHOST below 2 never matches the
        # hostname), and check_hostname=False leaves a
        # Python context verifying the chain but not
        # the name it connected to. The Node runtime
        # kill switch turns verification off for every
        # connection in the process when set to 0, in
        # code or in an env file; set to 1 it leaves
        # verification on and stays clean.
        re.compile(
            r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|ssl\.CERT_NONE|_create_unverified_context\s*\(|InsecureSkipVerify\s*[:=]\s*true|CURLOPT_SSL_VERIFYPEER\s*(?:,|=>)\s*(?:false|0)\b|CURLOPT_SSL_VERIFYHOST\s*(?:,|=>)\s*(?:false|0|1)\b|check_hostname\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0\b"
        ),
        "high",
        "Never disable TLS certificate verification in production.",
    ),
    (
        "Weak hash for security",
        # The weak algorithm also rides as a string
        # argument (createHash('md5'), hashlib.new,
        # MessageDigest.getInstance("SHA-1")) under
        # spellings the bare md5(/sha1( check never
        # sees; the closing quote keeps sha256 and
        # SHA-256 spellings from flagging. The
        # hyphenated sha-1 spelling names the same
        # algorithm in the string forms, and the
        # CryptoJS entry points carry it in
        # uppercase under names the bare check
        # never sees.
        re.compile(
            r"\b(?:md5|sha1)\s*\(|createHash\s*\(\s*['\"](?:md5|sha-?1)['\"]|hashlib\.new\s*\(\s*['\"](?:md5|sha-?1)['\"]|getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]|CryptoJS\.(?:MD5|SHA1)\s*\("
        ),
        "low",
        "Use SHA-256+ for integrity and a password KDF for passwords.",
    ),
    ("Debug mode enabled", re.compile(r"(?i)debug\s*[:=]\s*(?:true|1)"), "medium", "Disable debug mode in production."),
    (
        # extractall writes every member at the path the
        # archive names, so a crafted ../ member escapes
        # the destination (Zip/Tar Slip). The filtered
        # form (filter="data") rejects escaping members
        # and stays clean; the filter scan allows nested
        # parenthesised groups before the flag, as the
        # shell check does.
        "Unsafe archive extraction",
        re.compile(
            r"\.extractall\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*filter\s*=\s*['\"](?:data|tar)['\"])"
        ),
        "high",
        "Extract archives with filter='data' or validate member paths first.",
    ),
    (
        # An XML parser told to resolve entities, load
        # the DTD or reach the network expands external
        # entities from untrusted documents (XXE); the
        # hardened spellings (resolve_entities=False,
        # no_network=True) stay clean.
        "XML external entities enabled",
        re.compile(
            r"resolve_entities\s*=\s*True|load_dtd\s*=\s*True|no_network\s*=\s*False"
        ),
        "high",
        "Parse untrusted XML with entities unresolved and network access off.",
    ),
    (
        # mktemp and tmpnam only invent a name: the file
        # is created later, so another process can claim
        # the path first and redirect the write. The
        # mkstemp/NamedTemporaryFile spellings create the
        # file atomically and stay clean.
        "Insecure temporary file",
        re.compile(r"\btempfile\.mktemp\s*\(|\bos\.tmpnam\s*\("),
        "medium",
        "Create temporary files atomically with mkstemp or NamedTemporaryFile.",
    ),
    (
        # A token decoded without signature checking is
        # trusted on its own say-so: verify_signature
        # off, a decode call told not to verify, or the
        # "none" algorithm all accept forged tokens.
        # The decode scan allows nested parenthesised
        # groups before the flag, as the shell check
        # does. Pinned algorithm lists stay clean.
        "JWT verification disabled",
        re.compile(
            r"(?i)verify_signature\s*['\"]?\s*[:=]\s*False|\bjwt\.decode\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*verify\s*=\s*False|algorithms?\s*=\s*\[?\s*['\"]none['\"]"
        ),
        "high",
        "Verify JWT signatures and pin the allowed algorithms; never accept unsigned tokens.",
    ),
    (
        # ECB encrypts equal plaintext blocks to equal
        # ciphertext blocks, leaking the message shape,
        # and the DES and RC4 spellings name ciphers
        # with broken key strength: all three ride as
        # mode or algorithm strings the hash check
        # never sees. The same ECB choice rides the
        # C# CipherMode.ECB property spelling. DES,
        # RC4 and Blowfish stay broken in every mode,
        # so the weak algorithm name flags wherever
        # it is chosen, not only in ECB: Node
        # createCipher/createCipheriv, Java
        # getInstance with DESede (3DES) and
        # Blowfish, PHP openssl_encrypt/decrypt,
        # Go des/rc4 NewCipher, Ruby
        # OpenSSL::Cipher.new, and PyCryptodome
        # Blowfish.new. Authenticated modes stay clean.
        "Weak cipher mode",
        re.compile(
            r"\bMODE_ECB\b|\bCipherMode\.ECB\b|['\"][A-Za-z0-9]+/ECB(?:/[A-Za-z0-9]+)?['\"]|createCipher(?:iv)?\s*\(\s*['\"][^'\"]*-ecb['\"]|createCipher(?:iv)?\s*\(\s*['\"](?i:des(?:-ede3?)?|3des|rc4|arcfour|arc4|blowfish|bf)[^'\"]*['\"]|getInstance\s*\(\s*['\"](?:DES|DESede|TripleDES|3DES|RC4|ARCFOUR|Blowfish)(?:/[^'\"]*)?['\"]|\b(?:DES|ARC4|Blowfish)\.new\s*\(|\bopenssl_(?:en|de)crypt\s*\([^,]+,\s*['\"](?i:des(?:-ede3?)?|3des|rc4|arcfour|blowfish|bf)[^'\"]*['\"]|\bdes\.New(?:TripleDES)?Cipher\s*\(|\brc4\.NewCipher\s*\(|\bOpenSSL::Cipher\.new\s*\(\s*['\"](?i:des(?:-ede3?)?|3des|rc4|arcfour|blowfish|bf)[^'\"]*['\"]"
        ),
        "medium",
        "Use an authenticated cipher mode with a modern algorithm and a fresh nonce.",
    ),
    (
        # A world-writable mode lets any local account
        # rewrite the file, so a config, key or upload
        # made 777 can be replaced by whoever shares
        # the host. The mode rides as an octal literal
        # (0o777), a legacy octal (0777) or a shell
        # argument (chmod 777); owner-only modes such
        # as 0o600 stay clean. The same mode rides
        # Go's os.Chmod and the os.File.Chmod
        # method (capital C), and the mode argument
        # of os.OpenFile, os.WriteFile, os.Mkdir
        # and os.MkdirAll — the mode is the last
        # argument, and one level of nested call is
        # allowed before it.
        "World-writable permissions",
        re.compile(
            r"\b[Cc]hmod\s*\(\s*[^,()]+,\s*0o?777\b|\.[Cc]hmod\s*\(\s*0o?777\b|\bchmod\s+777\b|mode\s*=\s*0o?777\b"
            r"|\b(?:os|ioutil)\.(?:OpenFile|WriteFile|Mkdir|MkdirAll)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*,\s*0o?777\b"
        ),
        "medium",
        "Grant the narrowest permissions the owner needs; never make files world-writable.",
    ),
    (
        # A wildcard CORS origin lets any website read
        # the response in a visitor's browser, so an
        # API answering * hands its data to every
        # origin that asks. The wildcard rides as a
        # header value or an allow-list entry; a
        # named origin stays clean.
        "Permissive CORS wildcard",
        re.compile(
            r"(?i)access-control-allow-origin['\"\]]*\s*[:=,]\s*['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*['\"]|origins\s*=\s*['\"]\*['\"]|\borigin\s*:\s*['\"]\*['\"]"
        ),
        "medium",
        "Allow only the named origins the API serves; never answer every origin with a wildcard.",
    ),
    (
        # General-purpose generators are predictable:
        # their output can be reproduced from a seed
        # or a short run of values, so a token,
        # password or session identifier drawn from
        # one can be guessed. The same weakness rides
        # Go's math/rand calls, Java's Random, and
        # the C/PHP/Ruby rand and mt_rand calls; the
        # cryptographic spellings draw from the system
        # generator and stay clean. The shared
        # crypto/rand Read and Int call spellings are
        # left out because the call site cannot tell
        # them from the insecure math/rand ones.
        "Insecure randomness",
        re.compile(
            r"\bMath\.random\s*\(|\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|shuffle|sample|Random)\s*\("
            r"|\brand\.(?:Intn|Int63n|Int63|Int31|Uint32|Uint64|Float64|Float32|Seed|Shuffle|Perm|NormFloat64|ExpFloat64)\s*\("
            r"|\bnew\s+Random\s*\(|\brand\s*\(|\bmt_rand\s*\("
        ),
        "medium",
        "Use a cryptographic random generator for tokens, passwords and session identifiers.",
    ),
    (
        # A seeded generator replays its whole
        # sequence from the seed, so a token,
        # password or session identifier drawn
        # after seeding with a fixed or
        # time-derived value can be guessed. The
        # seed rides as an explicit argument to
        # Python's random.seed, the C/PHP/Ruby
        # srand and srandom calls, PHP's
        # mt_srand and Ruby's Random.new; the
        # Go rand.Seed spelling is already
        # caught by the randomness check, and an
        # unseeded random.seed() draws from the
        # operating system and stays clean, as
        # does a seed drawn from a cryptographic
        # source.
        "Predictable PRNG seeding",
        re.compile(
            r"\brandom\.seed\s*\((?!\s*(?:os\.urandom|secrets\.))[^)\s]"
            r"|\bsrand\s*\("
            r"|\bsrandom\s*\("
            r"|\bmt_srand\s*\("
            r"|\bRandom\.new\s*\([^)\s]"
        ),
        "medium",
        "Seed generators only from a cryptographic random source; never use a fixed or time-derived seed.",
    ),
    (
        # A request URL built by string formatting lets
        # whoever controls the interpolated value steer
        # the request to another host or path (SSRF):
        # an f-string, concatenation, % formatting or
        # .format() inside the fetch call is the
        # string-building shape, exactly as with SQL.
        # The same shape rides axios, Go http/https and
        # got calls, so those clients flag too. Java
        # builds the request the other way round: a
        # URL object made from a variable or a
        # concatenated string and then opened with
        # openConnection/openStream, so that shape
        # flags too. PHP fetches URLs through
        # file_get_contents, curl_init, fopen and
        # readfile instead of a request client, and
        # curl_setopt sets the URL as its third
        # argument, so a URL-ish variable, a request
        # superglobal, a string-built URL or a
        # sprintf/vsprintf-built URL in any of those
        # sinks flags too. The same dynamic URL rides
        # Ruby's open-uri and Net::HTTP clients
        # (URI.open, Net::HTTP.get over a URI, and
        # bare open with a built http URL — a bare
        # open not preceded by a dot, so window.open
        # and File.open stay out), the C# clients
        # (HttpClient's *Async methods and WebClient's
        # Download*/OpenRead/UploadString), and the
        # Java clients (RestTemplate's getForObject and
        # friends, and URI.create feeding HttpClient).
        # A literal URL stays
        # clean, and a bare variable is left alone
        # because its origin cannot be seen at the
        # call site — except in the PHP sinks, where
        # a URL-named variable is the sink's whole
        # argument and a local-path variable stays
        # clean by name.
        # The same dynamic URL rides Go's clients
        # under spellings the generic branch never
        # sees: a fmt.Sprintf-built URL (double-quoted
        # or raw backtick format string) handed to
        # http.Get or a named client, a URL read
        # straight from the request
        # (r.URL.Query().Get / r.FormValue / r.PostFormValue / r.Header.Get) as the
        # whole URL argument, or a NewRequest built
        # from either shape — and C#'s string.Format
        # builds the same dynamic URL for the *Async
        # clients. A fmt.Sprintf with no placeholder,
        # a literal-only argument, or a local path
        # format string builds no dynamic URL and
        # stays clean, exactly as the PHP sprintf
        # spelling does.
        "SSRF-prone dynamic URL",
        re.compile(
            r"(?i)\b(?:(?:requests|httpx|session|client|axios|https?)\.(?:get|post|put|patch|delete|head|request)|urlopen|fetch|got)\s*\(\s*"
            r"(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.\s*format\s*\())"
            r"|\b(?:fetch|(?:axios|https?)\.(?:get|post|put|patch|delete|head|request))\s*\(\s*`[^`]*\$\{"
            r"|\bnew\s+URL\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))(?:[^()]|\([^()]*\))*\)\s*\.(?:openConnection|openStream)\s*\("
            r"|\bfile_get_contents\s*\(\s*" + _PHP_DYNAMIC_URL
            + r"|\b(?:curl_init|fopen|readfile)\s*\(\s*" + _PHP_DYNAMIC_URL
            + r"|\bcurl_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,\s*" + _PHP_DYNAMIC_URL
            + r"|\bURI\.open\s*\(\s*" + _RUBY_DYNAMIC_URL
            + r"|\bNet::HTTP\.(?:get|post|head|put|delete|patch|get_response|request)"
            + r"\s*\(\s*URI\s*\(\s*" + _RUBY_DYNAMIC_URL
            + r"|(?<!\.)\bopen\s*\(\s*(?:['\"][^'\"]*https?://[^'\"]*['\"]\s*\+|params\s*\[)"
            + r"|\b(?:GetAsync|PostAsync|PutAsync|DeleteAsync|PatchAsync|SendAsync"
            + r"|GetStringAsync|GetStreamAsync|GetByteArrayAsync)\s*\(\s*" + _CSHARP_DYNAMIC_URL
            + r"|\b(?:DownloadString|DownloadData|DownloadFile|DownloadStringTaskAsync"
            + r"|OpenRead|UploadString)\s*\(\s*" + _CSHARP_DYNAMIC_URL
            + r"|\b(?:getForObject|postForObject|getForEntity|postForEntity|exchange"
            + r"|headForHeaders|optionsForAllow)\s*\(\s*" + _JAVA_CLIENT_DYNAMIC_URL
            + r"|\bURI\.create\s*\(\s*" + _JAVA_URI_CREATE_DYNAMIC_URL
            + r"|\b(?:http|client|session|[A-Za-z_]\w*Client)\.(?:Get|Post|Head|PostForm)\s*\(\s*"
            r"(?:fmt\.Sprintf\s*\(\s*(?:\"|`)[^\"`]*https?://[^\"`]*(?<!%)%(?!%)[^\"`]*(?:\"|`)\s*,\s*[A-Za-z_$]"
            r"|string\.Format\s*\(\s*\"[^\"]*https?://[^\"]*\{\d+[^\"]*\"\s*,"
            r"|" + _GO_REQUEST_READ_CALL + r")"
            + r"|\bhttp\.NewRequest(?:WithContext)?\s*\((?:[^,]*,){1,2}\s*"
            r"(?:fmt\.Sprintf\s*\(\s*(?:\"|`)[^\"`]*https?://[^\"`]*(?<!%)%(?!%)[^\"`]*(?:\"|`)\s*,\s*[A-Za-z_$]"
            r"|['\"][^'\"]*https?://[^'\"]*['\"]\s*\+"
            r"|" + _GO_REQUEST_READ_CALL + r")"
            + r"|\b(?:GetAsync|PostAsync|PutAsync|DeleteAsync|PatchAsync|SendAsync"
            r"|GetStringAsync|GetStreamAsync|GetByteArrayAsync)\s*\(\s*"
            r"string\.Format\s*\(\s*\"[^\"]*https?://[^\"]*\{\d+[^\"]*\"\s*,"
        ),
        "high",
        "Build request URLs from validated parts; never interpolate untrusted input into the URL.",
    ),
    (
        # A cookie set without HttpOnly can be read by
        # any script on the page, so one injected script
        # exfiltrates the session value. The flag scan
        # allows nested parenthesised groups before the
        # flag, as the shell check does, and the
        # httponly=True spelling stays clean. A
        # document.cookie assignment is script-readable
        # by construction, so the entry point itself
        # flags.
        "Cookie without HttpOnly",
        re.compile(
            r"(?i)\bset_cookie\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*httponly\s*=\s*True)"
            r"|\bdocument\.cookie\s*\+?="
        ),
        "medium",
        "Set session cookies with HttpOnly (and Secure) so scripts cannot read them.",
    ),
    (
        # A Go server started with ListenAndServe on
        # ":8080", "0.0.0.0:8080", "[::]:8080" or ""
        # listens on every interface, so the service
        # is reachable from the whole network, not
        # just the local machine. The same holds for
        # ListenAndServeTLS, whose first argument is
        # the same address, and for an http.Server
        # composite literal whose Addr field carries
        # one of those addresses — the literal is
        # where the binding is decided when the
        # server is started later with
        # srv.ListenAndServe(). The Addr field may
        # sit after other fields, and one level of
        # nested literal is allowed before it. The
        # same binding rides net.Listen and
        # tls.Listen (network, address, ...), a
        # ListenConfig receiver's Listen (context,
        # network, address), and net.ListenTCP /
        # net.ListenUDP handed an address literal
        # whose IP is missing, nil or a wildcard
        # (ParseIP("0.0.0.0"), IPv4zero) — a nil
        # IP binds every interface exactly like
        # ":8080" does. An Addr assigned after
        # construction (srv.Addr = ":8080") binds
        # the same way. A loopback or hostname
        # address ("127.0.0.1:8080",
        # "localhost:8080"), a unix-socket network,
        # or an address read from configuration
        # stays clean.
        "Binding to all network interfaces",
        re.compile(
            r"\b(?:http\.)?ListenAndServe(?:TLS)?\s*\(\s*"
            + _GO_WILDCARD_ADDR
            + r"|\bhttp\.Server\s*\{(?:[^{}]|\{[^{}]*\})*?Addr\s*:\s*"
            + _GO_WILDCARD_ADDR
            + r"|\b(?:(?:net|tls)\.)?Listen\s*\(\s*"
            + _GO_LISTEN_NETWORK
            + r"\s*,\s*"
            + _GO_WILDCARD_ADDR
            + r"|\bListen\s*\(\s*(?:[^(),]|\([^()]*\))+\s*,\s*"
            + _GO_LISTEN_NETWORK
            + r"\s*,\s*"
            + _GO_WILDCARD_ADDR
            + r"|\bnet\.Listen(?:TCP|UDP)\s*\(\s*"
            + _GO_LISTEN_NETWORK
            + r"\s*,\s*&\s*net\.(?:TCP|UDP)Addr\s*"
            + r"\{(?:(?!\bIP\s*:)[^{}])*\}"
            + r"|\bnet\.Listen(?:TCP|UDP)\s*\(\s*"
            + _GO_LISTEN_NETWORK
            + r"\s*,\s*&\s*net\.(?:TCP|UDP)Addr\s*"
            + r"\{(?:[^{}]|\{[^{}]*\})*?IP\s*:\s*(?:nil"
            + r"|net\.ParseIP\s*\(\s*(?:\"(?:0\.0\.0\.0|::)\""
            + r"|`(?:0\.0\.0\.0|::)`)\s*\)"
            + r"|net\.IPv[46]zero|net\.IPv6unspecified)"
            + r"|\b[A-Za-z_]\w*\.Addr\s*=(?!=)\s*"
            + _GO_WILDCARD_ADDR
        ),
        "medium",
        "Bind the server to localhost (127.0.0.1) unless it must be reachable from the network.",
    ),
    (
        # A redirect target taken straight from the
        # request lets a crafted link bounce a
        # signed-in visitor to an attacker's site
        # under this site's name (open redirect): the
        # target rides as request.args/form/values, a
        # GET/POST lookup or the Node req.query
        # spelling. The same target rides Go's
        # http.Redirect from a request read
        # (r.URL.Query().Get / r.FormValue / r.PostFormValue / r.Header.Get), Ruby's
        # redirect_to from a params read, and PHP's
        # header("Location: ...") built from a
        # request superglobal by concatenation or by
        # interpolation inside the double-quoted
        # string. The scan allows nested
        # parenthesised groups before the request
        # reference, as the shell check does. A fixed
        # path or a url_for-built target stays clean,
        # and a bare variable is left alone because
        # its origin cannot be seen at the call site.
        "Open redirect from request input",
        re.compile(
            r"\b(?:redirect|HttpResponseRedirect)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\brequest\.(?:args|form|values|headers|GET|POST)\b"
            r"|\bRedirectResponse\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\brequest\."
            r"|\bres\.redirect\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\breq\.(?:query|body|params|headers)\b"
            r"|\bhttp\.Redirect\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b" + _GO_REQUEST_READ_CALL
            + r"|\bredirect_to\s*\(?\s*(?:params\s*\[|request\.params\s*\[)"
            r"|\bheader\s*\(\s*['\"]Location:\s*['\"]\s*\.\s*\$_(?:GET|POST|REQUEST)\s*\["
            r"|\bheader\s*\(\s*\"Location:[^\"]*\$_(?:GET|POST|REQUEST)\s*\["
        ),
        "medium",
        "Redirect only to fixed paths or an allow-listed set of targets.",
    ),
    (
        # Pinning a context to TLS 1.0, TLS 1.1 or an
        # SSL version negotiates a handshake modern
        # peers have dropped for known weaknesses, so
        # the connection can be forced onto the broken
        # protocol. The version rides as a PROTOCOL_*
        # constant or a TLSVersion floor; the trailing
        # lookahead keeps the TLS 1.2 and 1.3 spellings
        # (_2, _3) from matching, so they stay clean.
        "Weak TLS protocol version",
        re.compile(
            r"\bPROTOCOL_(?:SSLv2|SSLv3|SSLv23|TLSv1(?:_1)?)(?!\w)|\bTLSVersion\.TLSv1(?:_1)?(?!\w)"
        ),
        "medium",
        "Require TLS 1.2 or newer; never pin a context to TLS 1.0, TLS 1.1 or SSL.",
    ),
    (
        # A file path taken straight from the
        # request lets a crafted ../ value read
        # files outside the intended directory
        # (path traversal): the path rides into
        # open/send_file/FileResponse, a path join
        # or the Node sendFile/readFile spellings.
        # The same path rides Go's file openers
        # (os.Open / os.OpenFile / os.ReadFile /
        # ioutil.ReadFile) and its write sinks
        # (os.Create / os.WriteFile /
        # ioutil.WriteFile — a request-named write
        # overwrites files outside the directory
        # just as a request-named read leaks them)
        # and filepath.Join from a request read
        # (r.URL.Query().Get / r.FormValue / r.PostFormValue / r.Header.Get), http.ServeFile and
        # http.ServeContent from a request read
        # (r.URL.Query().Get / r.FormValue / r.PostFormValue / r.Header.Get — ServeContent serves
        # the file its name argument names, so a request-named file leaks exactly like ServeFile),
        # Ruby's
        # File.read / File.open from a params read,
        # and PHP's file readers (readfile,
        # file_get_contents, fopen) from a request
        # superglobal. A superglobal read whose key
        # names a URL stays out of this rule — the
        # SSRF rule already flags that read as a
        # request — so a URL-shaped read reports
        # once, as a request, not as a file read.
        # The scan allows nested parenthesised
        # groups before the request reference, as
        # the shell check does. A fixed path stays
        # clean, a bare variable is left alone
        # because its origin cannot be seen at the
        # call site, and send_from_directory stays
        # clean because it confines the name to
        # the directory it is given.
        "Path traversal from request input",
        re.compile(
            r"\b(?:open|send_file|FileResponse)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\brequest\.(?:args|form|values|headers|GET|POST|query_params|path_params)\b"
            r"|\bos\.path\.join\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\brequest\.(?:args|form|values|headers|GET|POST|query_params|path_params)\b"
            r"|\b(?:res\.sendFile|fs\.(?:readFile|readFileSync|createReadStream))\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\breq\.(?:query|body|params|headers)\b"
            r"|\bos\.(?:Open|OpenFile|ReadFile)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b" + _GO_REQUEST_READ_CALL
            + r"|\bioutil\.ReadFile\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b" + _GO_REQUEST_READ_CALL
            + r"|\b(?:os|ioutil)\.(?:Create|WriteFile)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b"
            + _GO_REQUEST_READ_CALL
            + r"|\bhttp\.ServeFile\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b" + _GO_REQUEST_READ_CALL
            + r"|\bhttp\.ServeContent\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b" + _GO_REQUEST_READ_CALL
            + r"|\bfilepath\.Join\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\b" + _GO_REQUEST_READ_CALL
            + r"|\bFile\.(?:read|open)\s*\(?\s*(?:params\s*\[|request\.params\s*\[)"
            r"|\b(?:readfile|file_get_contents|fopen)\s*\(\s*\$_(?:GET|POST|REQUEST)\s*\[\s*['\"](?!(?:url|uri|endpoint|remote|link)\b)[^'\"]*['\"]"
        ),
        "high",
        "Resolve request-supplied names inside a fixed directory and reject paths that escape it.",
    ),
    (
        # An equality check on a secret returns as
        # soon as a character differs, so response
        # timing leaks how much of a guessed
        # password, token or signature is right.
        # Only an identifier-to-identifier
        # comparison flags: a literal or empty
        # check compares no secret material, a
        # length check never reaches the operator
        # from the name, and metadata names such
        # as token_type name no secret either.
        # A constant-time comparison call stays
        # clean because it uses no operator. The
        # pwd and hmac spellings name the same
        # secret material, and a _status suffix
        # names metadata rather than a secret.
        "Timing-unsafe secret comparison",
        re.compile(
            r"(?i)\b\w*(?:password|passwd|pwd|token|secret|api_?key|signature|hmac)(?!(?:_type|_hint|_count|_len|_length|_id|_status)\b)\w*\s*(?:===?|!==?)\s*(?!None\b|True\b|False\b)[A-Za-z_][\w.]*"
            r"|\b[A-Za-z_][\w.]*\s*(?:===?|!==?)\s*\w*(?:password|passwd|pwd|token|secret|api_?key|signature|hmac)(?!(?:_type|_hint|_count|_len|_length|_id|_status)\b)\w*\b"
        ),
        "medium",
        "Compare secrets with a constant-time comparison such as hmac.compare_digest.",
    ),
    (
        # Switching the CSRF check off lets any site
        # submit state-changing requests in a signed-in
        # visitor's name: the exemption decorator, the
        # framework switch set to False and the Rails
        # skip spellings all remove the token check
        # under names no cookie flag reveals. The
        # protective spellings (csrf_protect, the
        # switch set to True, protect_from_forgery)
        # stay clean, and a longer identifier that
        # merely starts with the exemption name is not
        # the exemption itself.
        "CSRF protection disabled",
        re.compile(
            r"\bcsrf_exempt\b|WTF_CSRF_ENABLED['\"]?\s*\]?\s*[:=]\s*False"
            r"|\bskip_forgery_protection\b|\bskip_before_action\s+:verify_authenticity_token\b"
        ),
        "medium",
        "Keep CSRF checks on state-changing views; exempt only endpoints that verify their own signatures.",
    ),
    (
        # A template whose source is built from
        # input lets whoever controls that input
        # write template expressions, which the
        # engine then evaluates with the full
        # reach of the rendering context (server-
        # side template injection): the source
        # rides in as request data or as a string-
        # building shape (an f-string, concatenation,
        # % formatting or .format()), exactly as
        # with SQL. Only the first argument is the
        # template source, so the request reference
        # must sit there, behind at most one
        # wrapper call; request data passed later
        # as a context value stays clean because
        # the engine escapes it instead of
        # evaluating it. A fixed template stays
        # clean, and a bare variable is left alone
        # because its origin cannot be seen at
        # the call site.
        "Server-side template injection",
        re.compile(
            r"\b(?:render_template_string|Template|from_string)\s*\(\s*"
            r"(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.\s*format\s*\())"
            r"|\b(?:render_template_string|Template|from_string)\s*\(\s*(?:[A-Za-z_][\w.]*\s*\(\s*)?\brequest\.(?:args|form|values|headers|GET|POST|query_params|path_params|data|json)\b"
            r"|\b(?:render_template_string|Template|from_string)\s*\(\s*(?:[A-Za-z_][\w.]*\s*\(\s*)?\breq\.(?:query|body|params|headers)\b"
        ),
        "high",
        "Render fixed templates with user data as context values; never build template source from input.",
    ),
    (
        # Binding a service to the wildcard
        # address answers on every network
        # interface the host has, so a tool meant
        # for local use becomes reachable from
        # the whole network. The wildcard rides
        # as a host assignment or inside a bind,
        # listen or server-run call; the scan
        # allows nested parenthesised groups
        # before it, as the shell check does, so
        # a tuple argument does not hide it. A
        # loopback or named-host binding stays
        # clean, and a client connection is not
        # a binding, so connect calls stay clean.
        "Binding to all network interfaces",
        re.compile(
            r"(?i)\bhost['\"]?\s*[:=]\s*['\"](?:0\.0\.0\.0|::)['\"]"
            r"|\.(?:bind|listen)\s*\((?:[^()]|\(|\((?:[^()]|\([^()]*\))*\))*['\"](?:0\.0\.0\.0|::)['\"]"
            r"|\b(?:app|server)\.run\s*\((?:[^()]|\(|\((?:[^()]|\([^()]*\))*\))*['\"](?:0\.0\.0\.0|::)['\"]"
        ),
        "medium",
        "Bind services to a specific interface; expose all interfaces only behind a firewall or proxy.",
    ),
    (
        # An LDAP search filter built by string
        # building lets input break out of the
        # filter value and rewrite the query, so
        # a login lookup can match entries it
        # should never reach. The filter rides
        # into a search call as concatenation, an
        # f-string, % formatting or .format();
        # a fixed filter or an escaped value
        # built with an escape helper stays
        # clean because no building shape sits
        # in the call.
        "LDAP injection",
        re.compile(
            r"\b(?:search_s|search_ext_s|search)\s*\([^)]*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+(?!\s*escape_filter_chars\b)|%|\.\s*format\s*\())"
        ),
        "high",
        "Escape filter values with the LDAP escape helper; never build search filters by string formatting.",
    ),
    (
        # Passing request data straight into a
        # document query lets the caller send
        # operator objects instead of values, so
        # a login lookup matches records it
        # should never reach; a $where clause
        # built from strings runs caller-shaped
        # code inside the database. A fixed
        # query with named fields stays clean,
        # and request data read field by field
        # into named values stays clean too.
        "NoSQL injection",
        re.compile(
            r"\.(?:find|findOne|find_one|updateOne|update_one|deleteOne|delete_one)\s*\(\s*(?:req\.(?:body|query|params)|request\.(?:json|args|form|data|GET|POST))\b"
            r"|['\"]\$where['\"]\s*:\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.\s*format\s*\())"
        ),
        "high",
        "Query with named fields and validated values; never pass request data or built $where strings into queries.",
    ),
    (
        # An XPath expression built by string
        # building lets input break out of the
        # value it sits in and rewrite the query,
        # so a lookup can reach nodes it should
        # never return. The expression rides into
        # an xpath call as an f-string,
        # concatenation, % formatting or
        # .format(), exactly as with SQL; a fixed
        # expression, or one whose values ride
        # as named variables beside it, stays
        # clean because no building shape sits
        # in the call.
        "XPath injection",
        re.compile(
            r"\b(?:xpath|XPath)(?:\.(?:evaluate|compile))?\s*\([^)]*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.\s*format\s*\())"
        ),
        "high",
        "Pass values as XPath variables; never build XPath expressions by string formatting.",
    ),
    (
        # Merging a whole request object into a
        # shared object lets the caller choose
        # the keys, so a crafted __proto__ or
        # constructor key rewrites defaults for
        # every later request (prototype
        # pollution). Only a request object
        # passed whole as a merge source flags:
        # merging fixed defaults, or copying
        # named fields one by one, stays clean
        # because the caller never picks a key.
        "Prototype pollution from request input",
        re.compile(
            r"\b(?:Object\.assign|_\.(?:merge|defaultsDeep)|deepMerge|mergeDeep)\s*\([^)]*,\s*(?:req\.(?:body|query|params)|request\.(?:json|data|args|form))\b"
            r"|\$\.extend\s*\([^)]*,\s*(?:req\.(?:body|query|params)|request\.(?:json|data|args|form))\b"
        ),
        "high",
        "Copy only named, validated fields from request data; never merge whole request objects into shared objects.",
    ),
    (
        # A general-purpose hash runs fast enough to
        # test billions of guesses, so a password fed
        # through one falls to offline cracking once
        # the digest leaks; only a password-named
        # argument flags, because the same functions
        # hashing file data for integrity stay clean.
        # The slow password KDF spellings
        # (pbkdf2_hmac, bcrypt, argon2, scrypt) name
        # no fast hash and stay clean.
        # The same fast hash on a password rides
        # other spellings: Go's Sum helpers take the
        # password bytes directly, PHP's hash() takes
        # the algorithm name and the password, C#'s
        # SHA.Create().ComputeHash() takes the encoded
        # password, and Java's MessageDigest only
        # names its algorithm at getInstance while
        # the password reaches digest() a statement
        # later, so the bridge between the two calls
        # stays short. Only a password argument
        # flags: hashing file bytes or other data
        # with the same calls stays clean.
        "Fast hash for passwords",
        re.compile(
            r"(?i)\bhashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512|new)\s*\([^)]*\b\w*(?:password|passwd|pwd)\w*"
            r"|\bcreateHash\s*\(\s*['\"](?:md5|sha-?1|sha-?256|sha-?512)['\"]\s*\)\s*\.update\s*\([^)]*\b\w*(?:password|passwd|pwd)\w*"
            r"|\b(?:md5|sha1|sha256|sha512)\.Sum\d*\s*\(\s*\[\]byte\s*\(\s*\w*(?:password|passwd|pwd)\w*"
            r"|\bhash\s*\(\s*['\"](?:md5|sha-?1|sha-?256|sha-?512)['\"]\s*,\s*\$?\w*(?:password|passwd|pwd)\w*"
            r"|\bSHA(?:1|256|384|512)\.Create\s*\(\s*\)\s*\.ComputeHash\s*\([^)]*\b\w*(?:password|passwd|pwd)\w*"
            r"|\bMessageDigest\.getInstance\s*\(\s*['\"](?:SHA-?256|SHA-?512|SHA-?1|MD5)['\"]\s*\)[\s\S]{0,160}?\.digest\s*\([^)]*\b\w*(?:password|passwd|pwd)\w*"
        ),
        "medium",
        "Hash passwords with a slow password KDF such as Argon2, bcrypt or PBKDF2; never a fast general-purpose hash.",
    ),
    (
        # Unpacking a whole request mapping into a
        # model or record lets the caller choose the
        # fields, so a crafted is_admin or role key
        # sets attributes the form never offered
        # (mass assignment). Only a whole request
        # mapping unpacked with ** flags: named
        # fields read one by one, and fixed
        # defaults unpacked the same way, stay
        # clean because the caller picks no key.
        "Mass assignment from request input",
        re.compile(
            r"\*\*\s*(?:request\.(?:json|form|data|args|values|GET|POST)|req\.(?:body|query|params))\b"
        ),
        "high",
        "Assign only named, validated fields from request data; never unpack whole request mappings into records.",
    ),
    (
        # An HTTP call with no timeout waits forever
        # on a stalled peer, so one hung upstream
        # pins every worker behind it; the timeout
        # may sit behind nested call parentheses,
        # so the argument scan allows nested groups
        # before timeout=, as the shell check does.
        # A call that names its timeout stays clean.
        # The same wait rides the Node clients: an
        # axios call names its timeout in the options
        # object, a fetch call bounds the wait only
        # through AbortSignal.timeout, a got call
        # names timeout in its options, and Node's
        # https.get/request take a timeout option too,
        # so those spellings flag the same way and
        # stay clean under the same shapes. Go's
        # DefaultClient carries no timeout, so a bare
        # http.Get call flags; a method call on a
        # named client is left alone because the
        # client may carry its own Timeout.
        "HTTP request without timeout",
        re.compile(
            r"\b(?:(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request)|urlopen)\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*timeout\s*=)"
            r"|\baxios\.(?:get|post|put|patch|delete|head|request)\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*(?:timeout\s*:|AbortSignal\.timeout))"
            r"|\b(?:https?)\.(?:get|request)\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*(?:timeout\s*:|AbortSignal\.timeout))"
            r"|\bfetch\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*(?:timeout\s*:|AbortSignal\.timeout))"
            r"|\bgot\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*timeout\s*:)"
            r"|\bhttp\.Get\s*\("
        ),
        "medium",
        "Pass an explicit timeout to every HTTP request so a stalled peer cannot hang the caller.",
    ),
    (
        # Request data built into a log message lets
        # the caller forge log lines with embedded
        # newlines, so a fake entry can bury the
        # real one; only building shapes carrying
        # request data flag: an f-string naming
        # request fields, or a literal joined to
        # them by concatenation, % or .format().
        # Structured arguments beside a fixed
        # message stay clean because the logger
        # escapes them as values.
        "Log injection from request input",
        re.compile(
            r"\b(?:logger|logging|log)\.(?:debug|info|warning|error|critical|exception)\s*\([^)]*(?:f['\"][^'\"]*\{(?:req|request)\.|['\"][^'\"]*['\"]\s*(?:\+|%|\.\s*format\s*\()[^)]*(?:req\.|request\.))"
        ),
        "medium",
        "Log request values as structured arguments beside a fixed message; never build log text from request input.",
    ),
    (
        # A pattern compiled from request data lets the
        # caller choose the expression itself, so a
        # crafted pattern can match far beyond the
        # intended text or stall the matcher on
        # backtracking (regex injection / ReDoS): the
        # pattern rides in as request data, a built
        # string, or a template literal. A fixed
        # pattern stays clean, and request data passed
        # through an escape helper stays clean because
        # the request reference no longer sits in the
        # pattern position.
        "Regex injection from request input",
        re.compile(
            r"\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|split)\s*\(\s*(?:request\.(?:args|form|values|headers|GET|POST|query_params|path_params|data|json)|req\.(?:query|body|params|headers))\b"
            r"|\bnew\s+RegExp\s*\(\s*(?:req\.(?:query|body|params|headers)|request\.)"
            r"|\bre\.compile\s*\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.\s*format\s*\())"
            r"|\bnew\s+RegExp\s*\(\s*`[^`]*\$\{"
        ),
        "medium",
        "Escape request values before using them in patterns; never compile request data as a regular expression.",
    ),
    (
        # A cookie set without Secure travels over
        # plain HTTP too, so anyone on the network path
        # can read or replace it even when HttpOnly
        # keeps scripts away. The flag scan allows
        # nested parenthesised groups before the flag,
        # as the HttpOnly check does, and the
        # secure=True spelling stays clean.
        "Cookie without Secure",
        re.compile(
            r"(?i)\bset_cookie\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*secure\s*=\s*True)"
        ),
        "medium",
        "Set cookies with Secure so they only travel over HTTPS.",
    ),
    (
        # An assert guarding an access decision
        # vanishes when the interpreter runs with
        # optimisations enabled, so the check that
        # kept a route private silently stops
        # running. Only assert statements whose
        # condition names an authentication or
        # authorisation fact flag; ordinary asserts
        # about values, lengths and status codes
        # stay clean, as do the unittest assertIn
        # spellings, which never match the bare
        # keyword form.
        "Assert used for security check",
        re.compile(
            r"\bassert\s+(?:not\s+)?[^\n;]*\b(?:is_admin|is_staff|is_authenticated|is_superuser|is_owner|has_perm|has_permission|check_permission|verify_token|authenticated|authorized|request\.user|current_user|role\s*==)"
        ),
        "medium",
        "Guard access with an explicit check that raises or returns an error; never rely on assert.",
    ),
    (
        # A stack trace sent back to the caller
        # hands out file paths, library versions
        # and the shape of the code behind the
        # error, which is exactly the map an
        # attacker wants. Only traces flowing into
        # a response flag: a trace written to the
        # server log, or printed for the operator,
        # stays clean.
        "Stack trace exposed in response",
        re.compile(
            r"\b(?:return|jsonify|Response|make_response|send|write)\b[^\n]*\btraceback\.format_exc\s*\("
            r"|\b(?:res|response)\.(?:send|json|end)\s*\([^)]*\b(?:err|error|e)\.stack\b"
        ),
        "medium",
        "Return a generic error message to callers and keep stack traces in server-side logs.",
    ),
    (
        # A response header built from request input
        # lets a caller smuggle carriage returns into
        # the header block and split the response, or
        # overwrite headers the application set for
        # safety. Only values flowing from the
        # request flag; fixed header values stay
        # clean.
        "Header injection from request input",
        re.compile(
            r"\.headers\s*\[[^\]]*\]\s*=[^\n]*\b(?:request|req)\."
            r"|\b(?:set_header|add_header|setHeader)\s*\([^)]*\b(?:request|req)\."
        ),
        "medium",
        "Set headers to fixed or validated values; never copy request input into a header.",
    ),
    (
        # A template engine told not to escape
        # writes every interpolated value into the
        # page as markup, so one untrusted value
        # becomes script in a visitor's browser:
        # the switch rides as an environment
        # argument, an assignment or a template
        # tag. The protective spellings
        # (autoescape=True, select_autoescape())
        # stay clean.
        "Template autoescaping disabled",
        re.compile(
            r"autoescape['\"]?\s*[:=]\s*(?:False|false)\b|\bautoescape\s+off\b"
        ),
        "medium",
        "Keep template autoescaping on; mark only trusted markup as safe explicitly.",
    ),
    (
        # A password, token or key written to a log
        # outlives the request: logs are copied,
        # shipped and read far more widely than the
        # secret should ever travel. Only secret-
        # named values passed as log arguments
        # flag: a fixed message that merely names
        # the word, metadata such as token_type,
        # and redacted or masked values stay clean.
        "Sensitive data written to logs",
        re.compile(
            r"\b(?:logger|logging|log|console)\.(?:debug|info|warning|warn|error|critical|exception|log)\s*\("
            r"(?:\s*(?:(?!(?:redact|mask)\w*\s*\()[A-Za-z_][\w.]*\s*\(\s*)?"
            r"|[^)]*?(?:,\s*|\{\s*|\+\s*|%\s*\(?\s*|\.format\s*\(\s*))"
            r"(?!\w*(?i:redacted|masked)\w*\b)(?:[A-Za-z_][\w.]*?)?"
            r"(?i:password|passwd|pwd|token|secret|api_?key|private_?key|credential)"
            r"s?(?![a-z])(?!(?:_type|_hint|_count|_len|_length|_id)\b)\w*"
            r"|\b(?:logger|logging|log|console)\.(?:debug|info|warning|warn|error|critical|exception|log)\s*\("
            r"[^)]*\[\s*['\"]"
            r"(?i:password|passwd|pwd|token|secret|api_?key|private_?key|credential)"
            r"s?(?![a-z])(?!(?:_type|_hint|_count|_len|_length|_id)\b)['\"]\s*\]"
        ),
        "medium",
        "Never log passwords, tokens or keys; log fixed messages with non-sensitive identifiers.",
    ),
    (
        # Pinning a legacy protocol version reopens
        # attacks the modern versions closed, even
        # when certificate verification stays on:
        # the version constants name TLS 1.0, TLS 1.1
        # or SSLv3 outright, and the minimum-version
        # spellings floor the handshake at the same
        # legacy versions. A floor at TLS 1.2 or
        # above, and the negotiate-anything default
        # context, stay clean.
        "Legacy TLS protocol version",
        re.compile(
            r"ssl\.PROTOCOL_(?:TLSv1(?:_1)?|SSLv[23])\b|TLSVersion\.(?:TLSv1(?:_1)?|SSLv3)\b|MinVersion\s*[:=]\s*tls\.Version(?:TLS1[01]|SSL30)\b|minVersion\s*:\s*['\"]TLSv1(?:\.1)?['\"]|secureProtocol\s*:\s*['\"](?:TLSv1(?:_1)?|SSLv3)_method['\"]"
        ),
        "medium",
        "Require TLS 1.2 or newer; never pin or floor the handshake at TLS 1.0, TLS 1.1 or SSLv3.",
    ),
    (
        # Saving an upload under the name the
        # client sent lets that name carry path
        # separators or an executable extension
        # into the upload directory. Only a save
        # whose target names the client filename
        # flags: a sanitised name, a fixed server
        # path and an argument-free model save
        # stay clean.
        "Uploaded file saved under client name",
        re.compile(
            r"\.save\s*\((?![^)]*secure_filename\s*\()[^)]*"
            r"(?:\.filename\b|request\.files\b)"
        ),
        "high",
        "Save uploads under a server-generated name; never trust the client filename.",
    ),
    (
        # Including a file named by request input
        # runs whatever file the caller points at,
        # so a page parameter becomes code
        # execution. Only an include or require
        # handed a variable or a request value
        # flags: a fixed quoted path stays clean.
        "File inclusion from request input",
        re.compile(
            r"\b(?:include|require)(?:_once)?\b\s*\(?\s*"
            r"(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$[A-Za-z_]\w*)"
            r"|\bimport_module\s*\([^)]*request\b"
        ),
        "high",
        "Include only fixed paths or an allow-listed set; never include a request-named file.",
    ),
    (
        # An RSA key below 2048 bits can be factored
        # with effort an attacker can buy, so the
        # private key stops being private. The weak
        # size rides as the key_size argument of the
        # Python constructors, as the second argument
        # of Go's rsa.GenerateKey (and the third of
        # GenerateMultiPrimeKey), as the argument of
        # Java's KeyPairGenerator.initialize bridged
        # from a getInstance("RSA") call, as the
        # argument of C#'s RSACryptoServiceProvider,
        # as the private_key_bits option of PHP's
        # openssl_pkey_new, and as the modulusLength
        # option of Node's generateKeyPair. Only the
        # weak sizes flag: 2048 bits and above stay
        # clean.
        "Weak RSA key size",
        re.compile(
            r"\bgenerate_private_key\s*\([^)]*key_size\s*=\s*(?:512|1024)\b"
            r"|\bRSA\.generate\s*\(\s*(?:512|1024)\b"
            r"|\brsa\.GenerateKey\s*\([^,]+,\s*(?:512|1024)\b"
            r"|\brsa\.GenerateMultiPrimeKey\s*\([^,]+,\s*[^,]+,\s*(?:512|1024)\b"
            r"|\bgetInstance\s*\(\s*['\"]RSA['\"]\s*\)[\s\S]{0,300}?\.initialize\s*\(\s*(?:512|1024)\b"
            r"|\bRSACryptoServiceProvider\s*\(\s*(?:512|1024)\b"
            r"|\bopenssl_pkey_new\s*\([^)]*['\"]?private_key_bits['\"]?\s*=>\s*(?:512|1024)\b"
            r"|\bgenerateKeyPair(?:Sync)?\s*\([^)]*['\"]rsa['\"][^)]*modulusLength\s*:\s*(?:512|1024)\b"
        ),
        "medium",
        "Generate RSA keys of at least 2048 bits; never use 512- or 1024-bit keys.",
    ),
    (
        # A directory listing hands every visitor a
        # map of the files the server holds, including
        # backups and uploads nobody linked to. Only
        # the enabling spellings flag: autoindex off
        # and -Indexes stay clean.
        "Directory listing enabled",
        re.compile(
            r"\bautoindex\s+on\b"
            r"|\bOptions\b[^\n]*?(?<!-)\+?Indexes\b"
        ),
        "medium",
        "Disable directory listing; serve only named files and an index page.",
    ),
    (
        # A password KDF only slows guessing by its
        # work factor: PBKDF2 under 100,000 iterations,
        # bcrypt under 12 rounds, scrypt with n under
        # 16,384, or Argon2 with time_cost 1 or under
        # 12 MiB of memory falls to offline cracking at
        # fast-hash speed. Node's crypto.pbkdf2 and
        # pbkdf2Sync carry the count as the third
        # argument, so the same floor applies there.
        # The same count rides as the third argument
        # of Java's PBEKeySpec, C#'s
        # Rfc2898DeriveBytes (and its static Pbkdf2),
        # and Go's pbkdf2.Key, as the fourth argument
        # of PHP's hash_pbkdf2, as the cost of Go's
        # bcrypt.GenerateFromPassword, and as the
        # cost option of PHP's password_hash.
        # Only the weak counts flag: 600,000 PBKDF2
        # iterations, the bcrypt default, scrypt n of
        # 16,384 or more (including the 2**14
        # spelling), and Argon2 at time_cost 2+ with
        # 12 MiB+ of memory stay clean.
        "Weak password KDF work factor",
        re.compile(
            r"\bpbkdf2_hmac\s*\((?:[^()]|\([^()]*\))*,\s*[1-9]\d{0,4}\s*\)"
            r"|\bPBKDF2HMAC\s*\((?:[^()]|\([^()]*\))*iterations\s*=\s*[1-9]\d{0,4}\b"
            r"|\bpbkdf2(?:Sync)?\s*\((?:[^(),]|\([^()]*\))*,\s*(?:[^(),]|\([^()]*\))*,\s*[1-9]\d{0,4}\b"
            r"|\bgensalt\s*\(\s*(?:rounds\s*=\s*)?(?:[4-9]|1[01])\b"
            r"|\b[Ss]crypt\s*\((?:[^()]|\([^()]*\))*n\s*=\s*(?:[1-9]\d{0,3}|1[0-5]\d{3})(?![\d*])"
            r"|\b(?:argon2\.low_level\.hash_secret|PasswordHasher|hash_secret)\s*\((?:[^()]|\([^()]*\))*time_cost\s*=\s*1\b"
            r"|\b(?:argon2\.low_level\.hash_secret|PasswordHasher|hash_secret)\s*\((?:[^()]|\([^()]*\))*memory_cost\s*=\s*(?:[1-9]\d{0,3}|1[01]\d{3}|12[01]\d{2}|122[0-7]\d|1228[0-7])(?![\d*])"
            r"|\bPBEKeySpec\s*\((?:[^(),]|\([^()]*\))*,\s*(?:[^(),]|\([^()]*\))*,\s*[1-9]\d{0,4}\b"
            r"|\bRfc2898DeriveBytes(?:\.Pbkdf2)?\s*\((?:[^(),]|\([^()]*\))*,\s*(?:[^(),]|\([^()]*\))*,\s*[1-9]\d{0,4}\b"
            r"|\bbcrypt\.GenerateFromPassword\s*\((?:[^(),]|\([^()]*\))*,\s*(?:[4-9]|1[01])\b"
            r"|\bpbkdf2\.Key\s*\((?:[^(),]|\([^()]*\))*,\s*(?:[^(),]|\([^()]*\))*,\s*[1-9]\d{0,4}\b"
            r"|\bhash_pbkdf2\s*\((?:[^(),]|\([^()]*\))*,\s*(?:[^(),]|\([^()]*\))*,\s*(?:[^(),]|\([^()]*\))*,\s*[1-9]\d{0,4}\b"
            r"|\bpassword_hash\s*\((?:[^()]|\([^()]*\))*['\"]cost['\"]\s*=>\s*(?:[4-9]|1[01])\b"
        ),
        "medium",
        "Raise the password KDF work factor: at least 100,000 PBKDF2 iterations, "
        "12 bcrypt rounds, scrypt n of 16,384+, or Argon2 with time_cost 2+ and "
        "memory_cost 12 MiB+.",
    ),
    (
        # An IV or nonce written into the source is
        # the same for every message, so reused-IV
        # modes leak plaintext relationships and a
        # repeated GCM nonce breaks authentication.
        # Only literal values flag: a fresh random IV
        # from os.urandom or get_random_bytes stays
        # clean.
        "Hardcoded encryption IV or nonce",
        re.compile(r"\b(?:iv|nonce)\s*=\s*b?['\"][^'\"]+['\"]"),
        "high",
        "Generate a fresh random IV or nonce per message and store it beside the ciphertext; never hardcode it.",
    ),
    (
        # A salt written into the source is the same
        # for every password, so one precomputed table
        # cracks every account at once and equal
        # passwords hash alike. Only literal values
        # flag: a fresh random salt from os.urandom
        # or gensalt stays clean.
        "Hardcoded password salt",
        re.compile(r"\bsalt\s*=\s*b?['\"][^'\"]+['\"]"),
        "high",
        "Generate a fresh random salt per password and store it beside the hash; never hardcode it.",
    ),
    (
        # A cipher key written into the source is the
        # same for every deployment, so anyone who
        # reads the code can decrypt every message it
        # protects. Only a literal key at the call
        # site flags: a key loaded from the
        # environment, a vault, or a key file stays
        # clean. The literal rides as the first
        # argument of the PyCryptodome constructors
        # and Fernet, as the argument of the
        # cryptography library's AES, as the second
        # argument of Node's createCipheriv (directly
        # or wrapped in Buffer.from), as Go's
        # aes.NewCipher byte slice, and as the string
        # behind Java's SecretKeySpec bytes.
        "Hardcoded encryption key",
        re.compile(
            r"\b(?:AES|DES|DES3|ARC2|ARC4|Blowfish|ChaCha20)\.new\s*\(\s*b?['\"]"
            r"|\bFernet\s*\(\s*b?['\"]"
            r"|\balgorithms\.AES\s*\(\s*b?['\"]"
            r"|\bcreateCipheriv\s*\((?:[^(),]|\([^()]*\))*,\s*(?:Buffer\.from\s*\(\s*)?b?['\"]"
            r"|\baes\.NewCipher\s*\(\s*\[\]byte\s*\(\s*['\"]"
            r"|\bSecretKeySpec\s*\(\s*['\"][^'\"]+['\"]\s*\.\s*getBytes\s*\("
        ),
        "high",
        "Load the encryption key from the environment or a secret store; never hardcode it in source.",
    ),
    (
        # A JWT signed with a key written into the
        # source lets anyone who reads the code mint
        # tokens for any identity, so the signature
        # proves nothing. Only a literal secret at
        # the call site flags: a secret loaded from
        # the environment or a vault stays clean.
        # The literal rides as the second argument
        # of Python's jwt.encode and Node's
        # jwt.sign, on either side of Java's
        # signWith, as Go's SignedString bytes,
        # and as the argument of JJWT's
        # hmacShaKeyFor.
        "Hardcoded JWT signing secret",
        re.compile(
            r"\bjwt\.encode\s*\((?:[^(),]|\([^()]*\))*,\s*b?['\"]"
            r"|\b(?:jwt|jsonwebtoken)\.sign\s*\((?:[^(),]|\([^()]*\))*,\s*['\"]"
            r"|\bsignWith\s*\(\s*['\"]"
            r"|\bsignWith\s*\((?:[^(),]|\([^()]*\))*,\s*['\"]"
            r"|\bSignedString\s*\(\s*(?:\[\]byte\s*\(\s*)?['\"]"
            r"|\bhmacShaKeyFor\s*\(\s*['\"]"
        ),
        "high",
        "Load the JWT signing secret from the environment or a secret store; never hardcode it in source.",
    ),
    (
        # Curves under 256 bits fall to discrete-log
        # attacks at practical cost, so keys on them
        # protect nothing for long. Only the small
        # spellings flag: SECP256R1 and stronger
        # curves stay clean.
        "Weak elliptic curve",
        re.compile(
            r"\b(?:SECP192R1|SECP224R1|SECP192K1|SECP224K1|prime192v1|prime224v1|secp192r1|secp224r1|brainpoolP192r1|brainpoolP224r1)\b"
        ),
        "medium",
        "Use an elliptic curve of at least 256 bits such as SECP256R1; never use 192- or 224-bit curves.",
    ),
    (
        # A request sent over plain HTTP crosses the
        # network readable and rewritable by anyone on
        # the path, so tokens and payloads leak and
        # responses can be forged. Only remote plain
        # HTTP flags: HTTPS and loopback development
        # addresses stay clean. The Go and Node
        # spellings carry the same risk under names
        # the Python client check never sees: Go's
        # http.Get/Post/Head and a named client's
        # Get/Post/Head, and Node's http/https
        # get/request, all take the URL as their
        # first argument.
        "Plaintext HTTP request",
        re.compile(
            r"\b(?:requests\.(?:get|post|put|patch|delete|head|request)"
            r"|urlopen|fetch|axios\.(?:get|post|put|patch|delete))"
            r"\s*\(\s*['\"]http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])"
            r"|\bcurl\b[^\n'\"]*\bhttp://(?!localhost\b|127\.0\.0\.1\b|\[::1\])"
            r"|\bhttps?\.(?:get|request)\s*\(\s*['\"]http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])"
            r"|\b(?:http|client)\.(?:Get|Post|Head)\s*\(\s*['\"]http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])"
        ),
        "medium",
        "Send requests over HTTPS; use plain HTTP only for loopback development addresses.",
    ),
    (
        # A token kept in browser local storage is
        # readable by every script on the origin, so
        # one injected script steals the session for
        # good. Only credential-shaped keys flag:
        # storing a theme or language preference stays
        # clean.
        "Token stored in browser local storage",
        re.compile(
            r"(?i)\blocalStorage\s*\.\s*setItem\s*\(\s*['\"][^'\"]*"
            r"(?:token|jwt|session|auth|refresh)[^'\"]*['\"]"
        ),
        "medium",
        "Keep session tokens in HttpOnly cookies; never store them in browser local storage.",
    ),
    (
        # A wildcard host list accepts any Host
        # header, so forged hosts reach the app and
        # poison caches and password-reset links.
        # Only the wildcard entry flags: naming the
        # served hostnames stays clean.
        "Wildcard host allowed",
        re.compile(r"\bALLOWED_HOSTS\s*=\s*[\[\(][^\]\)]*['\"]\*['\"]"),
        "medium",
        "List only the hostnames the site serves; never allow every host with a wildcard.",
    ),
    (
        # GraphQL introspection hands the whole
        # schema to any caller, mapping every field
        # and mutation for an attacker. Only the
        # enabling spelling flags: introspection
        # switched off stays clean.
        "GraphQL introspection enabled",
        re.compile(r"\bintrospection\s*[:=]\s*(?:True|true)\b"),
        "low",
        "Disable GraphQL introspection in production so the schema is not disclosed to unauthenticated callers.",
    ),
    (
        # Plain FTP and Telnet send credentials and
        # data without encryption, so anyone on the
        # path can read or alter the session. The
        # encrypted spellings (FTP_TLS, SSH-based
        # clients) stay clean.
        "Plaintext FTP or Telnet protocol",
        re.compile(r"\bftplib\.FTP\s*\(|\btelnetlib\.Telnet\s*\("),
        "medium",
        "Use FTPS, SFTP or SSH instead of plaintext FTP or Telnet.",
    ),
    (
        # Reflecting the caller's Origin header into
        # Access-Control-Allow-Origin trusts every
        # site that asks, so any page can read the
        # response. Naming a fixed allowlisted origin
        # stays clean.
        "CORS origin reflected from request",
        re.compile(
            r"(?i)Access-Control-Allow-Origin[^\n]*(?:request|req)\.headers"
        ),
        "medium",
        "Allow only named trusted origins; never reflect the request Origin header unchecked.",
    ),
    (
        # A cookie set without SameSite rides on
        # cross-site requests too, so a forged
        # cross-site form can act with the
        # visitor's session attached. The flag
        # scan allows nested parenthesised groups
        # before the flag, as the Secure check
        # does, and an explicit samesite spelling
        # stays clean.
        "Cookie without SameSite",
        re.compile(
            r"(?i)\bset_cookie\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*samesite\s*=)"
        ),
        "medium",
        "Set cookies with SameSite=Lax or Strict so cross-site requests cannot ride the session.",
    ),
    (
        # A secret carried in a URL query string
        # leaks wherever URLs are kept: server
        # logs, browser history and referrer
        # headers all record the full address.
        # Only named secret parameters with a
        # real value flag; ordinary parameters
        # and header-carried secrets stay clean.
        "Secret in URL query string",
        re.compile(
            r"(?i)[?&](?:password|passwd|token|access[_-]?token|api[_-]?key|secret)=[^\s'\"&]{4,}"
        ),
        "medium",
        "Send secrets in headers or request bodies; never place them in URL query strings.",
    ),
    (
        # A password embedded in a URL's userinfo
        # leaks wherever the URL is kept, and the
        # whole address is committed beside the
        # code that uses it. Only a literal
        # password flags: template placeholders
        # and variable spellings stay clean.
        "Credentials embedded in URL",
        re.compile(
            r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s'\"@:{}]+:[^/\s'\"@{}%$]{3,}@"
        ),
        "high",
        "Keep credentials out of URLs; load them from a secret store or the environment.",
    ),
    (
        # A version banner in a response header
        # tells an attacker exactly which release
        # to target. Only a header set to a
        # versioned value flags; removing the
        # header or naming the server without a
        # version stays clean.
        "Version disclosure header",
        re.compile(
            r"(?i)x-powered-by['\"]?\s*\]?\s*[:=]|['\"]server['\"]\s*[:=]\s*['\"][^'\"]*\d+\.\d+"
        ),
        "low",
        "Remove version banners such as X-Powered-By and versioned Server headers.",
    ),
    (
        # A script or stylesheet loaded from
        # another origin runs with full page
        # trust, so a tampered file at that
        # origin becomes code execution here.
        # Only external resources without an
        # integrity hash flag; hashed or local
        # resources stay clean.
        "External resource without integrity check",
        re.compile(
            r"(?i)<(?:script|link)\b(?![^>]*\bintegrity\s*=)"
            r"[^>]*\b(?:src|href)\s*=\s*['\"]https?://"
        ),
        "low",
        "Add an integrity hash to external scripts and styles so tampered files are refused.",
    ),
    (
        # A time-based UUID encodes the clock
        # and the host address, so tokens built
        # from one are guessable in order and
        # leak the generating host. Only
        # credential-shaped names flag: random
        # UUIDs and plain trace ids stay clean.
        "Time-based UUID used for token",
        re.compile(
            r"(?i)['\"]?[\w-]*(?:token|session|secret|otp|auth|reset)[\w-]*['\"]?"
            r"\s*[:=]\s*(?:str\s*\(\s*)?(?:uuid\.uuid1|uuid1|uuidv1)\s*\("
        ),
        "medium",
        "Generate tokens with a cryptographic random source; never use time-based UUIDs.",
    ),
    (
        # A link opened in a new tab keeps a
        # handle back to this page unless the
        # rel severs it, so the opened page can
        # navigate this one to a lookalike. Only
        # new-tab links without noopener or
        # noreferrer flag; same-tab links and
        # severed handles stay clean.
        "New-tab link without noopener",
        re.compile(
            r"(?i)<a\b(?![^>]*\brel\s*=\s*['\"][^'\"]*\b(?:noopener|noreferrer)\b)"
            r"[^>]*\btarget\s*=\s*['\"]_blank['\"]"
        ),
        "low",
        "Add rel=noopener noreferrer to links that open in a new tab.",
    ),
    (
        # A password field told to autocomplete
        # invites the browser to fill and keep
        # the credential beyond the sign-in the
        # user asked for. Only an explicit
        # autocomplete=on flags: the scoped
        # current-password and new-password
        # values and plain text fields stay
        # clean.
        "Password field with autocomplete enabled",
        re.compile(
            r"(?i)<input\b[^>]*\btype\s*=\s*['\"]password['\"][^>]*"
            r"\bautocomplete\s*=\s*['\"]on['\"]"
            r"|<input\b[^>]*\bautocomplete\s*=\s*['\"]on['\"][^>]*"
            r"\btype\s*=\s*['\"]password['\"]"
        ),
        "low",
        "Scope password fields with autocomplete=current-password or new-password; never leave them on.",
    ),
    (
        # A javascript: URL runs script in the
        # page when the link or form is used,
        # so stored or reflected values become
        # code execution. Only an attribute
        # value starting with the scheme flags;
        # real destinations and anchors stay
        # clean.
        "JavaScript URL in link or form",
        re.compile(
            r"(?i)\b(?:href|src|action)\s*=\s*['\"]\s*javascript:"
        ),
        "medium",
        "Never use javascript: URLs; bind click handlers in script and keep links to real destinations.",
    ),
    (
        # A resource embedded over plain HTTP
        # can be replaced in transit even on
        # an HTTPS page. Only embedded tags
        # flag; navigation links and loopback
        # development addresses stay clean.
        "Mixed-content HTTP resource",
        re.compile(
            r"(?i)<(?:img|script|link|iframe|audio|video|source)\b[^>]*"
            r"\b(?:src|href)\s*=\s*['\"]http://(?!localhost\b|127\.0\.0\.1\b)"
        ),
        "medium",
        "Load page resources over HTTPS; plain HTTP resources can be tampered with in transit.",
    ),
    (
        # An inline event handler keeps executable
        # script inside markup, where stored values
        # can break out of the attribute and run.
        # Only known handler attributes inside a
        # tag flag; script-bound listeners and
        # data attributes stay clean.
        "Inline event handler attribute",
        re.compile(
            r"(?i)<[a-z][^>]*\son(?:click|dblclick|load|error|submit|change|input|keyup|keydown|keypress|mouseover|mouseout|focus|blur|toggle|animationstart)\s*="
        ),
        "medium",
        "Bind handlers in script with addEventListener; never place executable handlers in markup attributes.",
    ),
    (
        # An unsandboxed frame inherits the
        # embedding page's reach for navigation
        # and plugins. Only frames without a
        # sandbox attribute flag; sandboxed
        # frames and other embeds stay clean.
        "Iframe without sandbox",
        re.compile(
            r"(?i)<iframe\b(?![^>]*\bsandbox\s*=)[^>]*>"
        ),
        "low",
        "Add a sandbox attribute to frames with only the permissions the embedded page needs.",
    ),
    (
        # A message sent with a wildcard target
        # origin can be received by any origin
        # that gets hold of the window, so data
        # in the message leaks beyond the
        # intended frame. Only the wildcard
        # second argument or targetOrigin option
        # flags; a named origin stays clean.
        "Wildcard postMessage target origin",
        re.compile(
            r"\.postMessage\s*\((?:[^()]|\([^()]*\))*,\s*['\"]\*['\"]"
            r"|\btargetOrigin\s*:\s*['\"]\*['\"]"
        ),
        "medium",
        "Send window messages to a named target origin; never use a wildcard.",
    ),
    (
        # A form submitted over plain HTTP sends
        # every field value readable and rewritable
        # on the network path, including passwords
        # and tokens. Only a remote plain-HTTP
        # action flags; HTTPS, relative actions
        # and loopback development actions stay
        # clean.
        "Form submits over plaintext HTTP",
        re.compile(
            r"(?i)<form\b[^>]*\baction\s*=\s*['\"]http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])"
        ),
        "medium",
        "Submit forms over HTTPS so field values cannot be read or changed in transit.",
    ),
    (
        # A policy that lets inline or evaluated
        # scripts run removes the script-injection
        # barrier the policy exists to provide. Only
        # the script and default directives flag;
        # style directives and nonce-scoped script
        # sources stay clean.
        "CSP allows unsafe inline or eval scripts",
        re.compile(
            r"(?i)\b(?:script-src|default-src)\b[^;\n]*"
            r"['\"]unsafe-(?:inline|eval)['\"]"
        ),
        "medium",
        "Remove unsafe-inline and unsafe-eval from script directives; use nonces or hashes instead.",
    ),
    (
        # Session storage is readable by every
        # script on the origin, so a token kept
        # there is exfiltrated by any script
        # injection, exactly as with local
        # storage. Only token-shaped keys flag;
        # ordinary preferences stay clean.
        "Token stored in browser session storage",
        re.compile(
            r"(?i)\bsessionStorage\s*\.\s*setItem\s*\(\s*['\"][^'\"]*"
            r"(?:token|jwt|session|auth|refresh)[^'\"]*['\"]"
        ),
        "medium",
        "Keep session tokens in HttpOnly cookies; never store them in browser session storage.",
    ),
    (
        # Assigning through the __proto__ key
        # rewrites the prototype every object
        # inherits from, the direct spelling of
        # the merge-based pollution above. The
        # bracket and dotted spellings both
        # reach it; reading the key stays clean.
        "Prototype pollution via __proto__ assignment",
        re.compile(
            r"(?:\.\s*__proto__|\[\s*['\"]__proto__['\"]\s*\])\s*=(?!=)"
        ),
        "high",
        "Never assign through __proto__; copy only named, validated fields into fresh objects.",
    ),
    (
        # A plaintext websocket carries every
        # message readable and changeable in
        # transit, exactly as plain HTTP does
        # for requests. Only remote plaintext
        # connections flag: wss:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext websocket connection",
        re.compile(
            r"(?i)\bws://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Open websockets over wss://; use plain ws:// only for loopback development addresses.",
    ),
    (
        # A password sent by GET rides in the
        # address itself, so it is kept in
        # browser history, server logs and
        # referrer headers long after sign-in.
        # A form with no method submits by GET
        # too, so only a POST form holding the
        # password field stays clean, as does
        # a GET form with no password field.
        "Password form submits over GET",
        re.compile(
            r"(?i)<form\b(?![^>]*\bmethod\s*=\s*['\"]?post\b)[^>]*>"
            r"(?:(?!</form>)[\s\S]){0,600}?"
            r"<input\b[^>]*\btype\s*=\s*['\"]?password\b"
        ),
        "medium",
        "Submit password forms with method=post so credentials never ride in the address.",
    ),
    (
        # A password field rendered as plain
        # text shows the credential on screen
        # and is treated as ordinary text by
        # browsers and password managers. An
        # input with no type renders as text
        # too, so a password-named field with
        # no type flags beside the explicit
        # text spelling; a masked password
        # field and ordinary text fields stay
        # clean.
        "Password field shown as plain text",
        re.compile(
            r"(?i)<input\b[^>]*\btype\s*=\s*['\"]text['\"][^>]*"
            r"\b(?:name|id)\s*=\s*['\"][^'\"]*(?:password|passwd|pwd)[^'\"]*['\"]"
            r"|<input\b[^>]*\b(?:name|id)\s*=\s*['\"][^'\"]*(?:password|passwd|pwd)[^'\"]*['\"]"
            r"[^>]*\btype\s*=\s*['\"]text['\"]"
            r"|<input\b(?![^>]*\btype\s*=)[^>]*"
            r"\b(?:name|id)\s*=\s*['\"][^'\"]*(?:password|passwd|pwd)[^'\"]*['\"]"
        ),
        "low",
        "Render password fields with type=password so the credential stays masked.",
    ),
    (
        # A page any site may frame can be
        # overlaid with a look-alike interface
        # that harvests clicks meant for the
        # real page. A wildcard frame-ancestors
        # value and an ALLOWALL framing header
        # both switch that protection off,
        # while a named ancestor list and a
        # DENY or SAMEORIGIN header keep the
        # page unframable by strangers.
        "Clickjacking protection disabled",
        re.compile(
            r"(?i)\bframe-ancestors\s+(?:'[^']*'\s+|[\w.:/-]+\s+)*\*(?=[\s;'\"<]|$)"
            r"|\bx-frame-options\s*[:=]\s*['\"]?allowall\b"
        ),
        "medium",
        "Allow framing only from named origins; never use a wildcard or ALLOWALL.",
    ),
    (
        # An unsafe-url referrer policy sends
        # the full page address, query string
        # included, to every destination the
        # page links to, so tokens or private
        # identifiers riding in the address
        # leak to third parties. The header
        # and the meta spelling carry the same
        # policy; origin-only and no-referrer
        # values stay clean.
        "Unsafe referrer policy",
        re.compile(
            r"(?i)\breferrer-policy\s*[:=]\s*['\"]?unsafe-url\b"
            r"|<meta\b[^>]*\bname\s*=\s*['\"]referrer['\"][^>]*"
            r"\bcontent\s*=\s*['\"]unsafe-url['\"]"
            r"|<meta\b[^>]*\bcontent\s*=\s*['\"]unsafe-url['\"][^>]*"
            r"\bname\s*=\s*['\"]referrer['\"]"
        ),
        "low",
        "Send only the origin as referrer; never use the unsafe-url policy.",
    ),
    (
        # A delete or rename aimed by request
        # input lets a crafted ../ value remove
        # or move files far outside the intended
        # directory, the destructive twin of the
        # read-side traversal above. The scan
        # allows nested parenthesised groups
        # before the request reference, as the
        # shell check does, so a path join inside
        # the call does not hide it. Go's
        # os.Remove / os.RemoveAll / os.Rename
        # from a request read flag the same way,
        # and a tainted variable handed to them
        # flags in the taint pass. A fixed path
        # stays clean, and a bare variable is
        # left alone because its origin cannot
        # be seen at the call site.
        "File deletion or rename from request input",
        re.compile(
            r"\b(?:os\.(?:remove|unlink|rename|replace|rmdir)|shutil\.rmtree)\s*\((?:[^()]|\(|\((?:[^()]|\([^()]*\))*\))*\brequest\.(?:args|form|values|headers|GET|POST|query_params|path_params)\b"
            r"|\bPath\s*\((?:[^()]|\(|\((?:[^()]|\([^()]*\))*\))*\brequest\.(?:args|form|values|headers|GET|POST|query_params|path_params)\b(?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*\.\s*(?:unlink|rename|replace|rmdir)\s*\("
            r"|\bfs\.(?:unlink|unlinkSync|rm|rmSync|rename|renameSync)\s*\((?:[^()]|\(|\((?:[^()]|\([^()]*\))*\))*\breq\.(?:query|body|params|headers)\b"
            r"|\b(?:os\.(?:Remove|RemoveAll|Rename)"
            r"|syscall\.(?:Unlink|Rmdir|Rename))"
            r"\s*\((?:[^()]|\(|\((?:[^()]|\([^()]*\))*\))*\b"
            + _GO_REQUEST_READ_CALL
        ),
        "high",
        "Resolve request-supplied names inside a fixed directory and reject paths "
        "that escape it before deleting or renaming.",
    ),
    (
        # Switching the Secure or HttpOnly flag
        # off in settings strips the protection
        # from every session and CSRF cookie the
        # application sets, under a spelling the
        # per-cookie checks never see because no
        # cookie is set on that line. The flag
        # rides as a plain assignment, a config
        # subscript or a config mapping entry;
        # the same flags switched on, and the
        # neighbouring cookie settings, stay
        # clean.
        "Session cookie security flag disabled",
        re.compile(
            r"\b(?:SESSION|CSRF)_COOKIE_(?:SECURE|HTTPONLY)['\"]?\s*\]?\s*[:=]\s*False\b"
        ),
        "medium",
        "Keep session and CSRF cookies Secure and HttpOnly; never switch those flags off in settings.",
    ),
    (
        # Credentialed CORS with a wildcard origin
        # lets any website read authenticated
        # responses: the wildcard alone is flagged
        # above, but pairing it with credentials
        # switched on is the combination that leaks
        # private data, under spellings the wildcard
        # check never joins together. A named origin
        # with credentials, and a wildcard without
        # credentials, stay with the checks above.
        "CORS credentials allowed with wildcard origin",
        re.compile(
            r"(?i)allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\][^)]*allow_credentials\s*=\s*True"
            r"|allow_credentials\s*=\s*True[^)]*allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]"
            r"|origin\s*:\s*['\"]\*['\"][^}]*credentials\s*:\s*true"
            r"|credentials\s*:\s*true[^}]*origin\s*:\s*['\"]\*['\"]"
        ),
        "high",
        "Never pair credentialed CORS with a wildcard origin; name the trusted origins instead.",
    ),
    (
        # Java native deserialization rebuilds
        # objects from a byte stream with the
        # stream deciding the classes, so a crafted
        # stream runs gadget code during the read
        # itself, under spellings the Python and PHP
        # deserialization checks never see. A
        # filtered stream still starts from the
        # same constructor, so the constructor is
        # the point to review.
        "Java native deserialization",
        re.compile(
            r"\bnew\s+(?:ObjectInputStream|XMLDecoder)\s*\("
        ),
        "high",
        "Avoid Java native deserialization of untrusted bytes; use a data-only format with a strict schema.",
    ),
    (
        # .NET binary formatters rebuild objects from
        # a byte stream with the stream deciding the
        # types, so a crafted stream runs gadget code
        # during the read itself, under spellings the
        # Java, Python and PHP deserialization checks
        # never see. BinaryFormatter, SoapFormatter,
        # LosFormatter, ObjectStateFormatter and
        # NetDataContractSerializer are unsafe by
        # design on untrusted input, so the
        # constructor is the point to review, as with
        # the Java check. Data-only serializers such
        # as System.Text.Json stay clean.
        ".NET unsafe deserialization",
        re.compile(
            r"\bnew\s+(?:BinaryFormatter|SoapFormatter|LosFormatter|ObjectStateFormatter|NetDataContractSerializer)\s*\("
        ),
        "high",
        "Avoid .NET binary formatters on untrusted bytes; use a data-only format with a strict schema.",
    ),
    (
        # A database connection with TLS switched
        # off sends credentials and rows in
        # plaintext, under connection-string
        # spellings the HTTP TLS checks never see.
        # Required and verified modes keep the
        # encrypted path and stay clean.
        "Database TLS disabled",
        re.compile(
            r"(?i)\bsslmode\s*=\s*disable\b"
            r"|\bssl-mode\s*=\s*disabled\b"
            r"|\btls\s*=\s*false\b"
            r"|\bssl\s*=\s*false\b"
        ),
        "medium",
        "Require verified TLS for database connections; never disable it in connection strings.",
    ),
    (
        # Reading a whole upload into memory with
        # no size argument lets one oversized file
        # exhaust the worker before any validation
        # runs. A bounded chunk read stays clean
        # because the caller can stop at its limit.
        "Unbounded upload read",
        re.compile(
            r"\brequest\.files\s*(?:\[[^\]]+\]|\.get\s*\([^)]*\))\s*\.read\s*\(\s*\)"
            r"|\b(?:uploaded_file|upload_file|upload)\.read\s*\(\s*\)"
        ),
        "medium",
        "Read uploads in bounded chunks and enforce a maximum size before storing them.",
    ),
    (
        # A cell value taken straight from the
        # request can start with =, +, - or @,
        # so a spreadsheet opening the export
        # runs it as a formula instead of
        # showing text (CSV injection). Only
        # request data written into a row
        # flags: the scan allows nested
        # parenthesised groups before the
        # request reference, as the shell
        # check does, and a row passed
        # through an escape or sanitize
        # helper stays clean. Fixed rows
        # stay clean, and a bare variable is
        # left alone because its origin
        # cannot be seen at the call site.
        "CSV formula injection from request input",
        re.compile(
            r"\bwriterows?\s*\((?!(?:[^()]|\((?:[^()]|\([^()]*\))*\))*"
            r"\b\w*(?:escape|sanitize)\w*\s*\()"
            r"(?:[^()]|\((?:[^()]|\([^()]*\))*\))*"
            r"\brequest\.(?:args|form|values|GET|POST|json|data)\b"
            r"|\bfputcsv\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*"
            r"\$(?:_GET|_POST|_REQUEST|_COOKIE)\b"
        ),
        "medium",
        "Strip or quote leading =, +, - and @ in cells built from request data before writing CSV.",
    ),
    (
        # A directory connection over ldap://
        # sends bind credentials and entries
        # without encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: ldaps:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext LDAP connection",
        re.compile(
            r"(?i)\bldap://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over LDAPS (ldaps://) so directory credentials never cross the network in plaintext.",
    ),
    (
        # A broker connection over amqp://
        # sends credentials and messages
        # without encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: amqps:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext AMQP connection",
        re.compile(
            r"(?i)\bamqp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over AMQPS (amqps://) so broker credentials and messages never cross the network in plaintext.",
    ),
    (
        # A broker connection over mqtt://
        # sends credentials and messages
        # without encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: mqtts:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext MQTT connection",
        re.compile(
            r"(?i)\bmqtt://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over MQTTS (mqtts://) so broker credentials and messages never cross the network in plaintext.",
    ),
    (
        # A cache connection over redis://
        # sends credentials and data without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: rediss:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext Redis connection",
        re.compile(
            r"(?i)\bredis://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over rediss:// so cache credentials and data never cross the network in plaintext.",
    ),
    (
        # Accepting whatever host key an SSH
        # server presents lets any machine on
        # the path impersonate that server, so
        # the session and its credentials go
        # to whoever answers first. The
        # auto-accept policies, the ignore
        # callback and the checking switch
        # set to no all skip the known-hosts
        # comparison under different
        # spellings. A reject policy, the
        # switch set to yes and loading the
        # system known-hosts file keep the
        # comparison and stay clean.
        "SSH host key verification disabled",
        re.compile(
            r"(?i)\b(?:AutoAddPolicy|WarningPolicy|InsecureIgnoreHostKey)\s*\("
            r"|\bStrictHostKeyChecking[\s=]+(?:no|false)\b"
        ),
        "high",
        "Verify SSH host keys against a known-hosts file; never auto-accept unknown host keys.",
    ),
    (
        # An insecure gRPC channel sends
        # every RPC without TLS, so anyone
        # on the network path can read or
        # alter calls and metadata. Only
        # remote plaintext channels flag:
        # secure channels and loopback
        # development targets stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext gRPC connection",
        re.compile(
            r"(?i)\bgrpc\.insecure_channel\s*\(\s*"
            r"(?![\"'](?:localhost(?::|[\"'])"
            r"|127\.0\.0\.1(?::|[\"'])|\[::1\]))"
        ),
        "medium",
        "Use grpc.secure_channel with TLS credentials so RPCs never cross the network in plaintext.",
    ),
    (
        # A token whose expiry is not
        # checked stays valid after its
        # lifetime ends, so a leaked token
        # keeps working instead of expiring.
        # The expiry switch set to false
        # and the ignore-expiration option
        # set to true both accept expired
        # tokens under different spellings.
        # Leaving expiry verification on
        # keeps expired tokens rejected and
        # stays clean.
        "JWT expiry verification disabled",
        re.compile(
            r"(?i)\bverify_exp\s*['\"]?\s*[:=]\s*False\b"
            r"|\bignoreExpiration\s*:\s*true\b"
        ),
        "high",
        "Keep JWT expiry verification on; reject expired tokens instead of accepting them indefinitely.",
    ),
    (
        # A Diffie-Hellman group below
        # 2048 bits falls to discrete-log
        # attacks at practical cost, so
        # the exchanged secret stops being
        # secret. Only the weak sizes
        # flag: 2048 bits and above stay
        # clean, and a weak size named
        # only inside an output filename
        # stays clean because the size
        # argument itself is strong.
        "Weak Diffie-Hellman key size",
        re.compile(
            r"\bgenerate_parameters\s*\([^)]*key_size\s*=\s*(?:512|1024)\b"
            r"|\bdhparam\b(?:\s+-\w+(?:\s+\S+)?)*\s+(?:512|1024)\b"
        ),
        "medium",
        "Generate Diffie-Hellman parameters of at least 2048 bits; never use 512- or 1024-bit groups.",
    ),
    (
        # A security token drawn from
        # fewer than 16 random bytes
        # holds under 128 bits, so an
        # attacker can brute-force it
        # instead of stealing it. Only
        # literal short counts flag: 16
        # bytes and above and the
        # no-argument default stay
        # clean, and a bare variable is
        # left alone because its value
        # cannot be seen at the call
        # site.
        "Short security token",
        re.compile(
            r"\btoken_(?:hex|urlsafe|bytes)\s*\(\s*(?:[1-9]|1[0-5])\s*\)"
        ),
        "medium",
        "Generate security tokens from at least 16 random bytes; shorter tokens can be brute-forced.",
    ),
    (
        # An HSTS max-age of zero tells
        # browsers to forget the HTTPS
        # pin at once, so the next visit
        # can be downgraded to plaintext
        # again. Only the zero value
        # flags: a positive max-age in
        # any spelling stays clean, and
        # a zero cookie max-age is left
        # alone because it names a
        # session cookie, not the pin.
        "HSTS disabled with zero max-age",
        re.compile(
            r"(?i)\bstrict-transport-security\b[^\n]*\bmax-age\s*=\s*0\b"
            r"|\bSECURE_HSTS_SECONDS['\"]?\s*\]?\s*[:=]\s*0\b"
            r"|\bhsts\s*:\s*\{[^}]*\bmaxAge\s*:\s*0\b"
        ),
        "medium",
        "Set a positive HSTS max-age such as 31536000; a zero max-age switches the HTTPS pin off.",
    ),
    (
        # An allow-any permission opens
        # the endpoint to unauthenticated
        # callers, so anyone can read or
        # change what the view serves
        # without an account. Only the
        # named allow-any spelling
        # flags: authenticated-only
        # permissions stay clean.
        "Allow-any permission on endpoint",
        re.compile(r"\bAllowAny\b"),
        "high",
        "Require authenticated permissions on endpoints; never allow any caller by default.",
    ),
    (
        # A message listener that never
        # checks where a message came
        # from trusts data from any
        # window or frame that can reach
        # it, so a hostile page can feed
        # it crafted payloads. Only
        # inline handlers flag: a named
        # handler's origin check cannot
        # be seen at the registration
        # site and stays clean, as does
        # a handler that checks the
        # origin or the source window
        # before trusting the data.
        "postMessage listener without origin check",
        re.compile(
            r"(?:\baddEventListener\s*\(\s*['\"]message['\"]\s*,\s*"
            r"|\bonmessage\s*=\s*)"
            r"(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>)"
            r"(?![\s\S]{0,500}?(?:\.\s*origin\b"
            r"|\.\s*source\s*(?:!==|===|!=|==)"
            r"|\borigin\s*(?:!==|===|!=|==)))"
        ),
        "medium",
        "Check event.origin against an allow-list before trusting message data.",
    ),
    (
        # createCipher derives both the
        # key and the IV from a password
        # with an unsalted MD5 stretch,
        # so the same password always
        # produces the same keystream
        # and equal plaintexts encrypt
        # alike. createCipheriv takes an
        # explicit key and IV and stays
        # clean.
        "Deprecated password-based cipher creation",
        re.compile(r"\bcreateCipher\s*\("),
        "medium",
        "Use createCipheriv with a random key and a fresh IV; never derive both from a password.",
    ),
    (
        # Accepting the none algorithm
        # treats an unsigned token as
        # signed, so anyone can forge
        # claims the verifier trusts.
        # Only the none spelling flags:
        # pinned signing algorithms
        # stay clean.
        "JWT none algorithm accepted",
        re.compile(
            r"(?i)\b(?:algorithms?|alg)\s*[:=]\s*"
            r"(?:\[[^\]\n]*)?['\"]none['\"]"
        ),
        "high",
        "Pin an explicit signing algorithm such as HS256 or RS256; never accept the none algorithm.",
    ),
    (
        # A cipher list naming RC4, 3DES,
        # null or export ciphers keeps
        # broken encryption on offer
        # even when the protocol version
        # is current. Negated cipher
        # tokens switch those ciphers
        # off and stay clean.
        "Weak TLS cipher suite",
        re.compile(
            r"(?i)\b(?:ssl_ciphers|ciphers?|cipher_suites?)\b[^\n]*?"
            r"(?<![!-])\b(?:RC4|3DES|DES-CBC3|eNULL|aNULL|NULL-SHA|EXPORT)\b"
        ),
        "medium",
        "Offer only strong cipher suites; remove RC4, 3DES, null and export ciphers.",
    ),
    (
        # Switching audience or issuer
        # verification off accepts tokens
        # minted for another service or by
        # another issuer, so a token from
        # a neighbouring system is trusted
        # here. Leaving both checks on
        # keeps foreign tokens rejected
        # and stays clean.
        "JWT audience or issuer verification disabled",
        re.compile(
            r"(?i)\bverify_(?:aud|iss)\s*['\"]?\s*[:=]\s*False\b"
        ),
        "high",
        "Keep JWT audience and issuer verification on; accept only tokens issued for this service by a trusted issuer.",
    ),
    (
        # The plain POP3 and IMAP
        # constructors open the mail
        # session without encryption, so
        # credentials and messages cross
        # the network readable. The SSL
        # spellings encrypt the session
        # and stay clean.
        "Plaintext POP3 or IMAP connection",
        re.compile(r"\bpoplib\.POP3\s*\(|\bimaplib\.IMAP4\s*\("),
        "medium",
        "Use POP3_SSL or IMAP4_SSL so mail credentials and messages never cross the network in plaintext.",
    ),
    (
        # A database connection over
        # mongodb:// sends credentials and
        # data without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # mongodb+srv:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext MongoDB connection",
        re.compile(
            r"(?i)\bmongodb://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over mongodb+srv:// or with TLS so database credentials never cross the network in plaintext.",
    ),
    (
        # The plain SMTP constructor
        # opens the mail session without
        # encryption, so credentials and
        # messages cross the network
        # readable. The SSL spelling
        # encrypts the session and stays
        # clean.
        "Plaintext SMTP connection",
        re.compile(r"\bsmtplib\.SMTP\s*\("),
        "medium",
        "Use SMTP_SSL so mail credentials and messages never cross the network in plaintext.",
    ),
    (
        # The plain NNTP constructor opens
        # the news session without
        # encryption, so credentials and
        # articles cross the network
        # readable. The SSL spelling
        # encrypts the session and stays
        # clean.
        "Plaintext NNTP connection",
        re.compile(r"\bnntplib\.NNTP\s*\("),
        "medium",
        "Use NNTP_SSL so news credentials and articles never cross the network in plaintext.",
    ),
    (
        # A Kafka client configured with
        # the PLAINTEXT protocol sends
        # credentials and messages without
        # encryption, and SASL_PLAINTEXT
        # authenticates the client but
        # still leaves the transport
        # readable. The SSL and SASL_SSL
        # spellings encrypt the connection
        # and stay clean.
        "Plaintext Kafka protocol",
        re.compile(r"(?i)\bsecurity[._]protocol['\"]?\s*[:=]\s*['\"]?(?:SASL_)?PLAINTEXT\b"),
        "medium",
        "Use SASL_SSL or SSL so Kafka credentials and messages never cross the network in plaintext.",
    ),
    (
        # A database connection over
        # bolt:// sends credentials and
        # queries without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # bolt+s:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Bolt connection",
        re.compile(
            r"(?i)\bbolt://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over bolt+s:// so database credentials and queries never cross the network in plaintext.",
    ),
    (
        # A messaging connection over
        # stomp:// sends credentials and
        # messages without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # stomp+ssl:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext STOMP connection",
        re.compile(
            r"(?i)\bstomp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over stomp+ssl:// so messaging credentials and messages never cross the network in plaintext.",
    ),
    (
        # A messaging connection over
        # nats:// sends credentials and
        # messages without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # tls:// and loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext NATS connection",
        re.compile(
            r"(?i)\bnats://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over tls:// so messaging credentials and messages never cross the network in plaintext.",
    ),
    (
        # A stream connection over
        # rtsp:// sends credentials and
        # media without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # rtsps:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext RTSP connection",
        re.compile(
            r"(?i)\brtsp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over rtsps:// so stream credentials and media never cross the network in plaintext.",
    ),
    (
        # A voice connection over sip://
        # sends credentials and call
        # signalling without encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: sips:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext SIP connection",
        re.compile(
            r"(?i)\bsip://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over sips:// so voice credentials and call signalling never cross the network in plaintext.",
    ),
    (
        # A chat connection over irc://
        # sends credentials and messages
        # without encryption, so anyone
        # on the network path can read or
        # alter them. Only remote
        # plaintext connections flag:
        # ircs:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext IRC connection",
        re.compile(
            r"(?i)\birc://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over ircs:// so chat credentials and messages never cross the network in plaintext.",
    ),
    (
        # A messaging connection over
        # xmpp:// sends credentials and
        # messages without encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: xmpps:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext XMPP connection",
        re.compile(
            r"(?i)\bxmpp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over xmpps:// so messaging credentials and messages never cross the network in plaintext.",
    ),
    (
        # A device connection over
        # coap:// sends device data and
        # commands without encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: coaps:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext CoAP connection",
        re.compile(
            r"(?i)\bcoap://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over coaps:// so device data and commands never cross the network in plaintext.",
    ),
    (
        # A media relay connection over
        # turn:// sends relay credentials
        # and session setup without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: turns:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host
        # such as localhost.evil.test is
        # remote, so it flags.
        "Plaintext TURN connection",
        re.compile(
            r"(?i)\bturn://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over turns:// so relay credentials and session setup never cross the network in plaintext.",
    ),
    (
        # A device management connection
        # over snmp:// sends community
        # strings and device data without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext SNMP connection",
        re.compile(
            r"(?i)\bsnmp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use SNMPv3 with authentication and privacy so community strings "
        "and device data never cross the network in plaintext.",
    ),
    (
        # A remote desktop connection
        # over vnc:// sends screen
        # contents and keystrokes without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext VNC connection",
        re.compile(
            r"(?i)\bvnc://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Tunnel VNC over SSH or use a TLS-secured remote desktop so screen "
        "contents and keystrokes never cross the network in plaintext.",
    ),
    (
        # A file sync connection over
        # rsync:// sends file contents
        # without encryption, so anyone
        # on the network path can read
        # or alter them. Only remote
        # plaintext connections flag:
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host
        # such as localhost.evil.test is
        # remote, so it flags.
        "Plaintext rsync connection",
        re.compile(
            r"(?i)\brsync://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Sync over SSH (rsync -e ssh) so file contents never cross the "
        "network in plaintext.",
    ),
    (
        # A file sharing connection over
        # smb:// sends file contents and
        # authentication exchanges without
        # transport encryption, so anyone
        # on the network path can read or
        # alter them. Only remote
        # plaintext connections flag:
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host
        # such as localhost.evil.test is
        # remote, so it flags.
        "Plaintext SMB connection",
        re.compile(
            r"(?i)\bsmb://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Require SMB encryption and signing, or tunnel file sharing "
        "over a VPN, so file contents and authentication exchanges "
        "never cross the network in plaintext.",
    ),
    (
        # A file transfer connection over
        # tftp:// sends file contents
        # without authentication or
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext TFTP connection",
        re.compile(
            r"(?i)\btftp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Transfer files over SFTP or HTTPS instead of TFTP so file "
        "contents never cross the network without authentication "
        "or encryption.",
    ),
    (
        # A cache connection over
        # memcached:// sends cached
        # values and any authentication
        # exchange without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Memcached connection",
        re.compile(
            r"(?i)\bmemcached://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Enable Memcached TLS (or tunnel the cache traffic over a "
        "private network) so cached values and authentication "
        "exchanges never cross the network in plaintext.",
    ),
    (
        # A database connection over
        # cassandra:// sends queries,
        # results and credentials
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Cassandra connection",
        re.compile(
            r"(?i)\bcassandra://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Enable client-to-node encryption with TLS for Cassandra "
        "so queries, results and credentials never cross the "
        "network in plaintext.",
    ),
    (
        # A database connection over
        # couchbase:// sends queries,
        # results and credentials
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Couchbase connection",
        re.compile(
            r"(?i)\bcouchbase://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over couchbases:// so database credentials and "
        "queries never cross the network in plaintext.",
    ),
    (
        # A messaging connection over
        # pulsar:// sends credentials
        # and messages without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Pulsar connection",
        re.compile(
            r"(?i)\bpulsar://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over pulsar+ssl:// so messaging credentials and "
        "messages never cross the network in plaintext.",
    ),
    (
        # A repository connection over
        # git:// sends source code and
        # any credentials without
        # encryption or server
        # authentication, so anyone on
        # the network path can read or
        # alter the transfer. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Git connection",
        re.compile(
            r"(?i)\bgit://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Clone and fetch over SSH or HTTPS so source code and "
        "credentials never cross the network in plaintext.",
    ),
    (
        # A database connection over
        # clickhouse:// sends queries,
        # results and credentials
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext ClickHouse connection",
        re.compile(
            r"(?i)\bclickhouse://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over clickhouses:// so database credentials and "
        "queries never cross the network in plaintext.",
    ),
    (
        # A graph database connection over
        # neo4j:// sends queries, results
        # and credentials without
        # transport encryption, so anyone
        # on the network path can read or
        # alter them. Only remote
        # plaintext connections flag:
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is
        # remote, so it flags.
        "Plaintext Neo4j connection",
        re.compile(
            r"(?i)\bneo4j://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over neo4j+s:// or bolt+s:// so database "
        "credentials and queries never cross the network in "
        "plaintext.",
    ),
    (
        # A logging connection over
        # syslog:// sends log messages
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Syslog connection",
        re.compile(
            r"(?i)\bsyslog://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over syslog+tls:// so log messages never "
        "cross the network in plaintext.",
    ),
    (
        # A filesystem connection over
        # webhdfs:// sends file contents
        # and any credentials without
        # transport encryption, so anyone
        # on the network path can read or
        # alter them. Only remote
        # plaintext connections flag:
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is
        # remote, so it flags.
        "Plaintext WebHDFS connection",
        re.compile(
            r"(?i)\bwebhdfs://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over swebhdfs:// so file contents and "
        "credentials never cross the network in plaintext.",
    ),
    (
        # A resolver connection over
        # dns:// sends lookup queries and
        # answers without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext DNS connection",
        re.compile(
            r"(?i)\bdns://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Resolve over tls:// or https:// so lookup queries "
        "and answers never cross the network in plaintext.",
    ),
    (
        # A service connection over
        # thrift:// sends RPC payloads
        # and any credentials without
        # transport encryption, so
        # anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Thrift connection",
        re.compile(
            r"(?i)\bthrift://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use a TLS transport for Thrift so RPC payloads and "
        "credentials never cross the network in plaintext.",
    ),
    (
        # A coordination connection
        # over zookeeper:// sends
        # ensemble data and any
        # credentials without transport
        # encryption, so anyone on the
        # network path can read or
        # alter them. Only remote
        # plaintext connections flag:
        # loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext ZooKeeper connection",
        re.compile(
            r"(?i)\bzookeeper://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over the secure client port with TLS so "
        "ensemble data and credentials never cross the "
        "network in plaintext.",
    ),
    (
        # A key-value store connection
        # over etcd:// sends stored
        # values and any credentials
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext etcd connection",
        re.compile(
            r"(?i)\betcd://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over the secure client port with TLS so "
        "stored values and credentials never cross the "
        "network in plaintext.",
    ),
    (
        # A service discovery connection
        # over consul:// sends catalog
        # data and any credentials
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Consul connection",
        re.compile(
            r"(?i)\bconsul://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over the secure port with TLS so catalog "
        "data and credentials never cross the network in "
        "plaintext.",
    ),
    (
        # A database connection over
        # mysql:// sends credentials and
        # queries without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext MySQL connection",
        re.compile(
            r"(?i)\bmysql://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect with TLS required (ssl-mode=REQUIRED) so "
        "database credentials and queries never cross the "
        "network in plaintext.",
    ),
    (
        # A database connection over
        # postgres:// or postgresql://
        # sends credentials and queries
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext PostgreSQL connection",
        re.compile(
            r"(?i)\bpostgres(?:ql)?://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect with sslmode=require or stricter so "
        "database credentials and queries never cross the "
        "network in plaintext.",
    ),
    (
        # A file sharing connection over
        # nfs:// sends file contents and
        # identity assertions without
        # transport encryption, so anyone
        # on the network path can read or
        # alter them. Only remote
        # plaintext connections flag:
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext NFS connection",
        re.compile(
            r"(?i)\bnfs://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Mount with Kerberos privacy (sec=krb5p) or tunnel "
        "over a VPN so file contents and identity assertions "
        "never cross the network in plaintext.",
    ),
    (
        # A remote desktop connection
        # over rdp:// sends screen
        # contents and keystrokes without
        # transport encryption, so anyone
        # on the network path can read or
        # alter them. Only remote
        # plaintext connections flag:
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext RDP connection",
        re.compile(
            r"(?i)\brdp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Require TLS with Network Level Authentication, or "
        "tunnel the session over a VPN, so screen contents "
        "and keystrokes never cross the network in plaintext.",
    ),
    (
        # A database connection over
        # mssql:// or sqlserver:// sends
        # credentials and queries without
        # transport encryption, so anyone
        # on the network path can read or
        # alter them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext MSSQL connection",
        re.compile(
            r"(?i)\b(?:mssql|sqlserver)://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect with encryption required and certificate "
        "validation so database credentials and queries "
        "never cross the network in plaintext.",
    ),
    (
        # A database connection over
        # oracle:// sends credentials and
        # queries without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Oracle connection",
        re.compile(
            r"(?i)\boracle://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over TCPS with TLS so database credentials "
        "and queries never cross the network in plaintext.",
    ),
    (
        # A time connection over ntp://
        # sends time requests and
        # responses without authentication
        # or encryption, so anyone on the
        # network path can spoof or alter
        # them. Only remote plaintext
        # connections flag: nts:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext NTP connection",
        re.compile(
            r"(?i)\bntp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use Network Time Security (NTS) so time responses are authenticated and cannot be spoofed in plaintext.",
    ),
    (
        # A mail connection over pop3://
        # sends credentials and messages
        # without encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: pop3s:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext POP3 connection",
        re.compile(
            r"(?i)\bpop3://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over pop3s:// so mail credentials and messages never cross the network in plaintext.",
    ),
    (
        # A file-transfer connection over
        # ftp:// sends credentials and file
        # contents without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # ftps://, sftp:// and loopback
        # development addresses, with or
        # without userinfo, stay clean, and
        # a lookalike host such as
        # localhost.evil.test is remote, so
        # it flags.
        "Plaintext FTP connection",
        re.compile(
            r"(?i)\bftp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over ftps:// or sftp:// so file-transfer credentials "
        "and contents never cross the network in plaintext.",
    ),
    (
        # A mail connection over imap://
        # sends credentials and messages
        # without encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: imaps:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext IMAP connection",
        re.compile(
            r"(?i)\bimap://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over imaps:// so mail credentials and messages never cross the network in plaintext.",
    ),
    (
        # A stream connection over
        # rtmp:// sends stream keys and
        # media without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # rtmps:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext RTMP connection",
        re.compile(
            r"(?i)\brtmp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over rtmps:// so stream keys and media never cross the network in plaintext.",
    ),
    (
        # A print connection over ipp://
        # sends credentials and document
        # contents without encryption, so
        # anyone on the network path can
        # read or alter them. Only remote
        # plaintext connections flag:
        # ipps:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext IPP connection",
        re.compile(
            r"(?i)\bipp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over ipps:// so print credentials and documents never cross the network in plaintext.",
    ),
    (
        # An allow-all CORS switch answers
        # every origin without ever writing
        # the wildcard literal the wildcard
        # check looks for: the settings
        # switches (current and legacy
        # spellings) and the builder calls
        # handed "*" all trust every site
        # that asks. The switches set to
        # False and builders naming a fixed
        # origin stay clean.
        "CORS allow-all enabled",
        re.compile(
            r"(?i)\bCORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)['\"]?\s*\]?\s*[:=]\s*(?:True|true)\b"
            r"|\ballowedOrigin(?:s|Patterns)\s*\(\s*['\"]\*['\"]"
            r"|\bsetAllowedOrigins\s*\([^)]*['\"]\*['\"]"
        ),
        "medium",
        "Allow only the named origins the API serves; never switch on allow-all CORS.",
    ),
    (
        # Modbus TCP carries no encryption
        # or authentication, so anyone on
        # the network path can read device
        # data and issue control commands.
        # The plaintext spellings are the
        # modbus:// address and the TCP
        # client constructor; the TLS
        # client, a modbus+tls:// address,
        # a serial client and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Modbus connection",
        re.compile(
            r"(?i)\bmodbus://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
            r"|\bModbusTcpClient\s*\((?!\s*['\"](?:localhost|127\.0\.0\.1|\[::1\])['\"])"
        ),
        "medium",
        "Use Modbus over TLS or tunnel it over a VPN so device data and "
        "control commands never cross the network in plaintext.",
    ),
    (
        # A NAT discovery connection over
        # stun:// sends binding requests
        # and responses without
        # authentication or encryption, so
        # anyone on the network path can
        # spoof or alter them. Only remote
        # plaintext connections flag:
        # stuns:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext STUN connection",
        re.compile(
            r"(?i)\bstun://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over stuns:// so NAT discovery responses are authenticated and cannot be spoofed in plaintext.",
    ),
    (
        # A content adaptation connection
        # over icap:// sends encapsulated
        # requests and responses without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: icaps:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext ICAP connection",
        re.compile(
            r"(?i)\bicap://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over icaps:// so adapted content and credentials never cross the network in plaintext.",
    ),
    (
        # A file-sharing connection over
        # dav:// sends credentials and
        # file contents without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: davs:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext WebDAV connection",
        re.compile(
            r"(?i)\bdav://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over davs:// so file contents and credentials never cross the network in plaintext.",
    ),
    (
        # A version-control connection over
        # svn:// sends credentials and
        # repository contents without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: svn+ssh://,
        # https:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext SVN connection",
        re.compile(
            r"(?i)\bsvn://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over svn+ssh:// or https:// so repository contents and "
        "credentials never cross the network in plaintext.",
    ),
    (
        # A message relay connection over
        # msrp:// sends session messages
        # and file transfers without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: msrps:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext MSRP connection",
        re.compile(
            r"(?i)\bmsrp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over msrps:// so session messages and file contents never cross the network in plaintext.",
    ),
    (
        # A Diameter connection over
        # aaa:// sends authentication and
        # accounting records without
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: aaas:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext Diameter connection",
        re.compile(
            r"(?i)\baaa://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over aaas:// so authentication and accounting records never cross the network in plaintext.",
    ),
    (
        # A remote login connection over
        # telnet:// sends credentials and
        # session data without encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: ssh:// and loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Telnet connection",
        re.compile(
            r"(?i)\btelnet://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over ssh:// so credentials and session data never cross the network in plaintext.",
    ),
    (
        # A RADIUS connection over
        # radius:// sends authentication
        # and accounting records without
        # transport encryption, so anyone
        # on the network path can read
        # them. Only remote plaintext
        # connections flag: radsec:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext RADIUS connection",
        re.compile(
            r"(?i)\bradius://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over radsec:// (RADIUS over TLS) so authentication and accounting "
        "records never cross the network in plaintext.",
    ),
    (
        # A messaging connection over
        # smpp:// sends message bodies and
        # bind credentials without transport
        # encryption, so anyone on the network
        # path can read them. Only remote
        # plaintext connections flag: smpps://
        # and loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext SMPP connection",
        re.compile(
            r"(?i)\bsmpp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over smpps:// (SMPP over TLS) so message bodies and bind "
        "credentials never cross the network in plaintext.",
    ),
    (
        # A building-automation connection
        # over bacnet:// sends device commands
        # and readings without transport
        # encryption, so anyone on the network
        # path can read or alter them. Only
        # remote plaintext connections flag:
        # secure BACnet/SC endpoints and
        # loopback development addresses, with
        # or without userinfo, stay clean, and
        # a lookalike host such as
        # localhost.evil.test is remote, so it
        # flags.
        "Plaintext BACnet connection",
        re.compile(
            r"(?i)\bbacnet://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use a secure BACnet/SC endpoint over wss:// so device commands "
        "and readings never cross the network in plaintext.",
    ),
    (
        # A document connection over
        # gopher:// sends selectors and
        # document bodies without transport
        # encryption, so anyone on the network
        # path can read or alter them. Only
        # remote plaintext connections flag:
        # gophers:// and loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote, so it
        # flags.
        "Plaintext Gopher connection",
        re.compile(
            r"(?i)\bgopher://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over gophers:// (Gopher over TLS) so selectors and "
        "document bodies never cross the network in plaintext.",
    ),
    (
        # A dictionary connection over
        # dict:// sends lookup terms and
        # definitions without transport
        # encryption, so anyone on the network
        # path can read or alter them. Only
        # remote plaintext connections flag:
        # dicts:// and loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote, so it
        # flags.
        "Plaintext DICT connection",
        re.compile(
            r"(?i)\bdict://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over dicts:// (DICT over TLS) so lookup terms and "
        "definitions never cross the network in plaintext.",
    ),
    (
        # A search connection over
        # elasticsearch:// sends queries,
        # documents and credentials without
        # transport encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: https:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext Elasticsearch connection",
        re.compile(
            r"(?i)\belasticsearch://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over https:// (Elasticsearch over TLS) so queries and "
        "documents never cross the network in plaintext.",
    ),
    (
        # A search connection over
        # opensearch:// sends queries,
        # documents and credentials without
        # transport encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: https:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext OpenSearch connection",
        re.compile(
            r"(?i)\bopensearch://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over https:// (OpenSearch over TLS) so queries and "
        "documents never cross the network in plaintext.",
    ),
    (
        # A cluster connection over
        # spark:// submits jobs, code and
        # data to the Spark master without
        # transport encryption, so anyone on
        # the network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean, and
        # a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext Spark connection",
        re.compile(
            r"(?i)\bspark://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Enable Spark RPC encryption and authentication "
        "(spark.ssl.enabled, spark.authenticate) so jobs and "
        "data never cross the network in plaintext.",
    ),
    (
        # A search connection over solr://
        # sends queries, documents and
        # credentials without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: solrs:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext Solr connection",
        re.compile(
            r"(?i)\bsolr://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over solrs:// (Solr over TLS) so queries and "
        "documents never cross the network in plaintext.",
    ),
    (
        # An industrial connection over
        # opc.tcp:// talks OPC UA without
        # a security policy, so process
        # data and credentials cross the
        # network readable and writable.
        # Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext OPC UA connection",
        re.compile(
            r"(?i)\bopc\.tcp://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use an OPC UA SecurityPolicy with SignAndEncrypt "
        "(for example Basic256Sha256) so process data and "
        "credentials never cross the network in plaintext.",
    ),
    (
        # A remote call over rmi:// (Java
        # RMI, including JMX over RMI)
        # sends method calls, return values
        # and credentials without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext RMI connection",
        re.compile(
            r"(?i)\brmi://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use JMXMP with TLS, or tunnel RMI/JMX over TLS or SSH, "
        "so remote calls and credentials never cross the network "
        "in plaintext.",
    ),
    (
        # A database connection over
        # couchdb:// sends documents,
        # queries and credentials without
        # transport encryption, so anyone
        # on the network path can read or
        # alter them. Only remote plaintext
        # connections flag: https:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext CouchDB connection",
        re.compile(
            r"(?i)\bcouchdb://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over https:// (CouchDB over TLS) so documents, "
        "queries and credentials never cross the network in plaintext.",
    ),
    (
        # A remote call over iiop:// or
        # corbaloc:iiop: (CORBA) sends
        # method calls, return values and
        # credentials without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: SSLIOP
        # (iiops://, corbaloc:ssliop:)
        # and loopback development
        # addresses, with or without
        # userinfo, stay clean, and a
        # lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext CORBA connection",
        re.compile(
            r"(?i)\b(?:iiop://|corbaloc:iiop:)"
            r"(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use SSLIOP (iiops:// or corbaloc:ssliop:), or tunnel "
        "CORBA over TLS or SSH, so remote calls and credentials "
        "never cross the network in plaintext.",
    ),
    (
        # A broker connection over
        # kafka:// sends topics,
        # messages and credentials
        # without transport encryption,
        # so anyone on the network path
        # can read or alter them. Only
        # remote plaintext connections
        # flag: kafka+ssl:// and
        # loopback development addresses,
        # with or without userinfo, stay
        # clean, and a lookalike host such
        # as localhost.evil.test is remote,
        # so it flags.
        "Plaintext Kafka connection",
        re.compile(
            r"(?i)\bkafka://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Connect over kafka+ssl:// (SSL listener with SASL_SSL) "
        "so topics, messages and credentials never cross the "
        "network in plaintext.",
    ),
    (
        # A storage connection over
        # iscsi:// sends block data and
        # credentials without transport
        # encryption, so anyone on the
        # network path can read or alter
        # them. Only remote plaintext
        # connections flag: loopback
        # development addresses, with or
        # without userinfo, stay clean,
        # and a lookalike host such as
        # localhost.evil.test is remote,
        # so it flags.
        "Plaintext iSCSI connection",
        re.compile(
            r"(?i)\biscsi://(?!(?:[^/@\s'\"]+@)?"
            r"(?:localhost(?::|/|['\"]|$)"
            r"|127\.0\.0\.1(?::|/|['\"]|$)"
            r"|\[::1\]))"
        ),
        "medium",
        "Use iSCSI with CHAP authentication over IPsec, or "
        "through a TLS-terminating gateway, so block data and "
        "credentials never cross the network in plaintext.",
    ),
]


# A bare variable handed to a Go request client or
# exec.Command hides where its value came from, so
# the call-site regexes leave it alone — but the
# value's origin is visible a few lines earlier, in
# the same function: a request read
# (r.URL.Query().Get / r.FormValue and the same
# net/http family), a fmt.Sprintf built from a
# tainted value, or a string built by joining a
# tainted value. This light intra-procedural taint
# pass follows those assignments line by line, so
# http.Get(url), client.Get(url) and
# exec.Command("sh", "-c", cmd) flag when url/cmd
# was built from request data on an earlier line.
# Taint resets at each func declaration, so a name
# reused in another function does not carry taint
# across, and a reassignment to a fixed value
# clears it. A variable built from an unknown
# plain parameter stays clean, exactly as a bare
# variable does at the call site: only request
# reads and Sprintf/concatenation of tainted
# values taint — except that a fmt.Sprintf or a
# concatenation that builds an https:// URL from
# any variable argument is URL-tainted, mirroring
# the inline Sprintf rule which flags the same
# build at the call site. A local-path Sprintf
# ("/var/www/%s.json") is not URL-tainted, so a
# file path handed to http.Get stays clean, and a
# PHP bare-variable redirect stays clean too: the
# bare-variable convention is deliberately kept
# for PHP header("Location: " . $url). A gin
# handler reads the same request data off its
# context instead of the net/http request — c.Query
# / c.DefaultQuery for the query string, c.Param
# for a path parameter, c.PostForm /
# c.DefaultPostForm for the form body, c.Cookie
# for a cookie and c.GetHeader for a header — so
# those reads taint exactly like the r.* spellings
# and the tainted value reaches every sink below.
# The same request data is also readable straight
# off the net/http request the context wraps —
# c.Request.URL.Query().Get and friends — so those
# spellings taint exactly like r.* too, inline or
# via a variable, including the index reads
# (c.Request.URL.Query()["f"][0]).
# The context receiver rides the usual handler
# names (c, ctx, gc, gctx, ginCtx, context); a
# Query method on any other receiver (db.Query)
# stays out, so a database call never taints.
# An inline gin read handed straight to an
# exec, file, delete, SSRF or redirect sink
# flags too — the call-site patterns never see
# that spelling, so the sink-argument check
# matches it directly instead of leaving it to
# them. The same check sees a tainted variable
# inside a string conversion or a concatenation
# (string(cmd), "/var/" + f), with literals
# stripped first, so a value that only travels
# through a conversion still reaches its sink.
# A whole-body read (io.ReadAll(r.Body)) taints
# the variable it lands in exactly like a
# FormValue read, so string(body) at a sink
# flags; a decoder built over the body hands
# back a decoder or an error, never the body
# bytes, so the decoder variable itself stays
# out — but Decode(&req) fills the struct it
# is handed, so that struct taints. A gin
# bind call (c.ShouldBindJSON(&req) and the
# rest of the Bind family) fills its struct
# the same way, so the bound struct taints
# from the bind call on. A body handed to a
# streaming reader (io.Copy(&buf, r.Body),
# buf.ReadFrom(r.Body)) fills the destination
# instead, so the destination taints; copied
# straight to the response writer it reaches
# the browser unescaped.
# The Get* family returns two values — the value
# and a bool saying whether it was present
# (GetQuery, GetPostForm, GetQueryArray,
# GetQueryMap, GetPostFormArray, GetPostFormMap,
# GetCookie) — so the value they hand back is
# the same request data as the single-value
# getters, and it taints exactly the same way.
# The collection getters (QueryArray, QueryMap,
# PostFormArray, PostFormMap) hand back the same
# values as a slice or map, and GetRawData hands
# back the whole request body — each taints like
# the single-value spelling it twins.
_GO_REQUEST_READ = re.compile(
    r"\b" + _GO_REQUEST_READ_CALL
    + r"|\b" + _GO_REQUEST_READ_INDEX
    + r"|\b" + _GO_REQUEST_FIELD_READ
    + r"|\b" + _GO_GIN_CONTEXT
    + r"\.(?:QueryArray|QueryMap|PostFormArray|PostFormMap"
    + r"|QueryParams|QueryParam|QueryString|Query|DefaultQuery|AllParams|ParamValues|Params|Param"
    + r"|PostForm|DefaultPostForm|FormParams|FormValue|Queries"
    + r"|Cookies|Cookie|GetHeader|GetReqHeaders|Hostname|OriginalURL"
    + r"|GetRawData|MultipartForm|Body|ClientIP|RemoteIP|RealIP|IP)\s*\("
    + r"|\b" + _GO_GIN_CONTEXT
    + r"\.(?:GetQuery|GetPostForm|GetQueryArray|GetQueryMap"
    + r"|GetPostFormArray|GetPostFormMap|GetCookie)\s*\("
    + r"|\b" + _GO_ROUTER_READ
)
_GO_FUNC_DECL = re.compile(r"^\s*func\b")
_GO_ASSIGN = re.compile(
    r"^\s*(?:var\s+)?([A-Za-z_]\w*)\s*:?=(?!=)\s*(.+)$",
    re.DOTALL,
)
# A Go call can return several values at once, so
# an assignment can name several variables —
# name, ok := c.GetQuery("name") — and the
# single-name assignment above never matches it,
# so the value never tainted anything. The
# multi-assign is matched separately and each
# name takes the taint of its own right-hand
# side; a single call returning several values
# taints only the first name, since the rest are
# the second result (a bool or an error), never
# request data.
_GO_MULTI_ASSIGN = re.compile(
    r"^\s*(?:var\s+)?([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)+)"
    r"\s*:?=(?!=)\s*(.+)$",
    re.DOTALL,
)
_GO_APPEND_ASSIGN = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*\+=\s*(.+)$", re.DOTALL
)
_GO_STRING_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`')
_GO_FORMAT_LITERAL = re.compile(
    r"\bfmt\.Sprintf\s*\(\s*(\"(?:\\.|[^\"\\])*\"|`[^`]*`)"
)
_GO_HTTPS_LITERAL = re.compile(r'"[^"]*https?://[^"]*"|`[^`]*https?://[^`]*`')
# A file opener handed a tainted variable reads
# whatever path the request named: the path is
# the first argument for the os/ioutil openers,
# any argument for filepath.Join, and the third
# argument for http.ServeFile and http.ServeContent
# (ServeContent serves the file its name argument
# names, so a request-named file leaks exactly
# like ServeFile). A request value read by index
# (r.URL.Query()["f"][0]) hands the caller the
# same value as r.FormValue("f"), so the index
# spelling taints exactly like the call spelling.
_GO_FILE_SINK = re.compile(
    r"\b(?:os|ioutil)\.(?:Open|OpenFile|ReadFile|WriteFile|Create)\s*\("
)
_GO_FILE_JOIN_SINK = re.compile(r"\bfilepath\.Join\s*\(")
# A delete or rename aimed by a tainted variable
# removes or moves files the request named: the
# destructive twin of the read-side file sink,
# so the same tainted first argument (either
# argument of Rename, old or new name) flags.
# An inline call spelling is left to the
# call-site pattern, which _go_arg_tainted
# already excludes to avoid double-reporting.
# The syscall spellings delete and rename the
# same files under their lower-level names —
# syscall.Unlink, syscall.Rmdir and
# syscall.Rename — so they flag the same way.
_GO_DELETE_SINK = re.compile(
    r"\bos\.(?:Remove|RemoveAll|Rename)\s*\("
    r"|\bsyscall\.(?:Unlink|Rmdir|Rename)\s*\("
)
# The filesystem twins of the delete sink create,
# retime, re-own, truncate or list whatever path
# they are handed — os.MkdirAll / os.Chmod /
# os.Truncate / os.ReadDir and the filepath
# Glob / Walk spellings — so a request-named
# first argument flags exactly like a request-
# named open. Link and Symlink take two path
# arguments, and either one request-named is
# enough: the caller picks what is linked or
# where the link lands.
_GO_FS_MUTATE_SINK = re.compile(
    r"\bos\.(?:MkdirAll|Mkdir|Chmod|Chown|Lchown|Chtimes|Truncate"
    r"|Chdir|Stat|Lstat|Readlink|OpenRoot)\s*\("
    r"|\b(?:os|ioutil)\.ReadDir\s*\("
    r"|\bfilepath\.(?:Glob|WalkDir|Walk|EvalSymlinks)\s*\("
    r"|\bzip\.OpenReader\s*\("
    r"|\bhttp\.Dir\s*\("
    # The syscall spellings act on the same
    # paths under their lower-level names, so a
    # request-named first argument flags exactly
    # like the os spelling it twins.
    r"|\bsyscall\.(?:Chdir|Chmod|Chown|Lchown|Truncate|Mkdir"
    r"|Open|Creat|Stat|Lstat|Readlink|Utimes|Access)\s*\("
)
_GO_FS_LINK_SINK = re.compile(
    r"\b(?:os|syscall)\.(?:Link|Symlink)\s*\("
)
# Temp creation takes a directory and a name
# pattern, and either request-named is enough:
# the caller picks where the file lands or what
# it is called. The ioutil spellings are the
# same calls under their older names. Serving
# a request-named directory (http.Dir, usually
# inside http.FileServer) and opening a
# request-named archive (zip.OpenReader) ride
# the mutate sink above; changing into,
# stat-ing or reading the link target of a
# request-named path probes the same tree.
_GO_FS_TEMP_SINK = re.compile(
    r"\bos\.(?:CreateTemp|MkdirTemp)\s*\("
    r"|\bioutil\.(?:TempFile|TempDir)\s*\("
)
# Loading a plugin by a request-named path
# runs whatever code that file carries in this
# process, so plugin.Open is a code-load sink,
# not a plain file open.
_GO_PLUGIN_OPEN_SINK = re.compile(r"\bplugin\.Open\s*\(")
# A pattern compiled from request data lets the
# caller choose the expression itself, exactly
# like the Python and JavaScript spellings the
# call-site patterns flag, so regexp.Compile and
# its Must/POSIX twins flag on a request-derived
# pattern. Mail addressed by request data turns
# the server into a spam and phishing relay, so
# smtp.SendMail flags when the sender or the
# recipient list is request-derived; the message
# body alone stays clean. An environment
# variable set from request data poisons the
# configuration every later lookup and child
# process reads, so os.Setenv flags on either
# argument. Saving an upload to a
# request-named destination writes the file
# wherever the caller points, so the context
# SaveUploadedFile flags on its destination
# argument, while a fixed destination for the
# same uploaded file stays clean.
_GO_REGEXP_SINK = re.compile(
    r"\bregexp\.(?:MustCompilePOSIX|CompilePOSIX|MustCompile|Compile)\s*\("
)
_GO_SMTP_SEND_SINK = re.compile(r"\bsmtp\.SendMail\s*\(")
_GO_SETENV_SINK = re.compile(r"\b(?:os|syscall)\.Setenv\s*\(")
# Removing a variable by a request-chosen name
# strips configuration the same way setting one
# poisons it, so the Unsetenv spellings flag on
# their name argument.
_GO_UNSETENV_SINK = re.compile(r"\b(?:os|syscall)\.Unsetenv\s*\(")
_GO_SAVE_UPLOAD_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.SaveUploadedFile\s*\("
)
# Opening a database by a request-named driver or
# connection string hands the caller the server,
# credentials and database the process connects
# to, so sql.Open and its sqlx twins flag on
# either argument. The resolution twins of the
# dial/lookup sinks — LookupSRV / LookupPort and
# the Resolve*Addr family, package-level or on a
# resolver value — probe the same internal
# namespace by a request-named host or service.
# Serving or rooting a filesystem at a
# request-named path — http.ServeFileFS,
# os.DirFS, the io/fs helpers and a TLS key pair
# loaded from request-named files — leaks or
# trusts whatever file the caller points at,
# exactly like a request-named open.
_GO_SQL_OPEN_SINK = re.compile(
    r"\b(?:sql\.Open|sqlx\.(?:Open|Connect|MustConnect))\s*\("
)
# The same connection target wears wrapper
# spellings: a dialector constructor takes the
# connection string the mapper then connects
# with, a document-store client options chain
# takes the connection URI or host list, and a
# cache client takes a parsed URL or an options
# literal whose address fields name the server.
# Only the target argument or field is
# inspected — a fixed target with request data
# riding as a password or later option stays
# clean, as does the same method on another
# receiver. A chained setter before the target
# call — options.Client().SetAuthSource("admin").
# ApplyURI(v) — names the same server, and its
# argument may itself be a nested call, so the
# chain spelling allows balanced nested calls
# (two levels) instead of stopping at the first
# closing parenthesis.
_GO_CHAIN_CALL = (
    r"\.\w+\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)"
)
_GO_CONN_TARGET_SINKS = (
    (
        re.compile(
            r"\b(?:postgres|mysql|sqlite|sqlserver)\.Open\s*\("
        ),
        0,
    ),
    (
        re.compile(
            r"\boptions\.Client\(\)(?:" + _GO_CHAIN_CALL + r")*?"
            r"\.ApplyURI\s*\("
        ),
        0,
    ),
    (
        re.compile(
            r"\boptions\.Client\(\)(?:" + _GO_CHAIN_CALL + r")*?"
            r"\.SetHosts\s*\("
        ),
        0,
    ),
    (re.compile(r"\bredis\.ParseURL\s*\("), 0),
)
_GO_CACHE_CLIENT_SINK = re.compile(
    r"\bredis\.(?:NewClient|NewClusterClient|NewFailoverClient)\s*\("
)
_GO_CACHE_TARGET_FIELD = re.compile(
    r"\b(?:Addr|Addrs|SentinelAddrs|MasterName)\s*:\s*([^,}]+)"
)
# The options literal usually rides in a variable
# built before the client — opts :=
# &redis.Options{Addr: v}; redis.NewClient(opts)
# — or its address field is assigned after
# construction. Such a variable is remembered
# only when a target field carries request data;
# a fixed target with request data as a password
# is not, and a clean reassignment drops it.
# The literal may also span lines — the opening
# brace on the assignment or client line and the
# target field on a later line — so an unclosed
# literal is remembered until its closing brace
# and its fields are read as they arrive.
_GO_CACHE_OPTIONS_LITERAL = re.compile(
    r"^&?\s*redis\.(?:Options|ClusterOptions|FailoverOptions)\s*\{"
)
_GO_CACHE_OPTIONS_LITERAL_ANY = re.compile(
    r"&?\s*redis\.(?:Options|ClusterOptions|FailoverOptions)\s*\{"
)
_GO_CACHE_TARGET_FIELD_ASSIGN = re.compile(
    r"^\s*([A-Za-z_]\w*)\."
    r"(?:Addr|Addrs|SentinelAddrs|MasterName)\s*=(?!=)\s*(.+)$"
)
# A slice-valued target field may open on one
# line and carry its elements on the next —
# Addrs: []string{ then the value — so the
# unclosed slice is remembered like the literal.
_GO_CACHE_TARGET_SLICE_OPEN = re.compile(
    r"\b(?:Addr|Addrs|SentinelAddrs|MasterName)"
    r"\s*(?::|=)\s*\[\][A-Za-z_][\w.]*\s*\{"
)
# Alternate HTTP clients fetch a request-named
# URL exactly like http.Get: the fast client's
# package and client-value calls take the URL
# after the destination buffer, its request
# value takes it through the URI setter, and
# the fluent client's request builder takes it
# in the verb call (second for Execute) or as
# the base URL every later request resolves
# against. Client and request values are
# remembered from their constructors, so the
# same method on another receiver stays clean.
_GO_FAST_HTTP_SINK = re.compile(
    r"\bfasthttp\.(?:GetTimeout|GetDeadline|Get|Post)\s*\("
)
_GO_FAST_CLIENT_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.(?:GetTimeout|GetDeadline|Get|Post)\s*\("
)
_GO_FAST_REQUEST_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.(?:SetRequestURIBytes|SetRequestURI)\s*\("
    r"|\b([A-Za-z_]\w*)\.URI\(\)\.Update\s*\("
)
_GO_RESTY_VERBS = (
    r"(?:Get|Post|Put|Patch|Delete|Head|Options|Execute)"
)
# Chained setters between the constructor (or
# the remembered client/request value) and the
# verb or base-URL call may carry nested calls
# in their arguments; _GO_CHAIN_CALL spans them
# instead of stopping at the first parenthesis.
_GO_RESTY_CHAIN_SINK = re.compile(
    r"\bresty\.New\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)"
    r"(?:" + _GO_CHAIN_CALL + r")*?\.R\s*\(\)"
    r"(?:" + _GO_CHAIN_CALL + r")*?\.(" + _GO_RESTY_VERBS + r")\s*\("
)
_GO_RESTY_CLIENT_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.R\s*\(\)(?:" + _GO_CHAIN_CALL + r")*?"
    r"\.(" + _GO_RESTY_VERBS + r")\s*\("
)
_GO_RESTY_REQUEST_SINK = re.compile(
    r"\b([A-Za-z_]\w*)(?:" + _GO_CHAIN_CALL + r")*?"
    r"\.(" + _GO_RESTY_VERBS + r")\s*\("
)
_GO_RESTY_BASE_CHAIN_SINK = re.compile(
    r"\bresty\.New\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)"
    r"(?:" + _GO_CHAIN_CALL + r")*?"
    r"\.(?:SetBaseURL|SetHostURL)\s*\("
)
_GO_RESTY_BASE_SINK = re.compile(
    r"\b([A-Za-z_]\w*)(?:\.(?!R\s*\()\w+"
    r"\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*?"
    r"\.(?:SetBaseURL|SetHostURL)\s*\("
)
# A service client dialled at a request-named
# target reaches whatever internal service the
# caller names, exactly like a raw net.Dial:
# the remote-procedure and message-queue dial
# spellings take the target or broker URL
# first (after the context for DialContext),
# the mail dial takes the server address, and
# the websocket dialer takes the socket URL.
# Only the target argument is inspected — a
# fixed target with request data riding as a
# later option stays clean.
_GO_SERVICE_DIAL_SINKS = (
    (re.compile(r"\bgrpc\.(?:Dial|NewClient)\s*\("), 0),
    (re.compile(r"\bgrpc\.DialContext\s*\("), 1),
    (re.compile(r"\bamqp\.(?:Dial|DialConfig|DialTLS)\s*\("), 0),
    (re.compile(r"\bsmtp\.Dial\s*\("), 0),
    (re.compile(r"\bwebsocket\.Dial\s*\("), 0),
    (re.compile(r"\bwebsocket\.DefaultDialer\.Dial\s*\("), 0),
    (re.compile(r"\bwebsocket\.DefaultDialer\.DialContext\s*\("), 1),
)
_GO_RESOLVE_SINKS = (
    (re.compile(r"\bnet\.LookupSRV\s*\("), 2),
    (re.compile(r"\bnet\.LookupPort\s*\("), 1),
    (re.compile(r"\bnet\.Resolve(?:TCP|UDP|IP|Unix)Addr\s*\("), 1),
    (re.compile(r"\bresolver\.LookupSRV\s*\("), 3),
    (re.compile(r"\bresolver\.LookupPort\s*\("), 2),
)
_GO_FS_ROOT_SINKS = (
    (re.compile(r"\bos\.DirFS\s*\("), (0,)),
    (re.compile(r"\bhttp\.ServeFileFS\s*\("), (3,)),
    (re.compile(r"\bfs\.(?:ReadFile|Glob|Sub|Stat)\s*\("), (1,)),
    (re.compile(r"\btls\.LoadX509KeyPair\s*\("), (0, 1)),
)
# System targets named by request data act on
# whatever the caller picks: syscall.Kill signals
# the process its first argument names and
# os.FindProcess hands back a handle to the
# process its pid argument names, ready to
# signal or kill,
# exec.LookPath resolves the executable name it
# is handed against the search path, the
# user.Lookup family resolves the account or
# group it is handed, and net/tls.Listen (and
# ListenPacket) bind the address in their second
# argument. Only the target argument is
# inspected — a request-chosen signal beside a
# fixed pid, or a request-chosen network beside
# a fixed address, stays clean.
_GO_SYSTEM_TARGET_SINKS = (
    (
        re.compile(r"\bsyscall\.Kill\s*\("),
        0,
        "Request-controlled process signal",
        "high",
        "Signal only fixed or owned process ids; never let "
        "request data name the process to signal.",
    ),
    (
        re.compile(r"\bos\.FindProcess\s*\("),
        0,
        "Request-controlled process lookup",
        "medium",
        "Look up only fixed or owned process ids; never let "
        "request data name the process to control.",
    ),
    (
        re.compile(r"\bexec\.LookPath\s*\("),
        0,
        "Request-named executable lookup",
        "medium",
        "Resolve only fixed executable names; never let "
        "request data name a program to find on the path.",
    ),
    (
        re.compile(
            r"\buser\.(?:Lookup|LookupId|LookupGroup|LookupGroupId)\s*\("
        ),
        0,
        "Request-controlled account lookup",
        "medium",
        "Look up only fixed or allow-listed accounts; never "
        "let request data name the account or group.",
    ),
    (
        re.compile(r"\b(?:net|tls)\.(?:Listen|ListenPacket)\s*\("),
        1,
        "Request-controlled listen address",
        "high",
        "Bind only fixed or allow-listed addresses; never "
        "let request data name the interface or port.",
    ),
    (
        # The one-call server spellings bind the
        # address in their first argument, so a
        # request-named address there binds
        # whatever interface and port the caller
        # picks, exactly like net.Listen.
        re.compile(r"\bhttp\.ListenAndServe(?:TLS)?\s*\("),
        0,
        "Request-controlled listen address",
        "high",
        "Bind only fixed or allow-listed addresses; never "
        "let request data name the interface or port.",
    ),
)
_GO_SERVE_FILE_SINK = re.compile(r"\bhttp\.ServeFile\s*\(")
_GO_SERVE_CONTENT_SINK = re.compile(r"\bhttp\.ServeContent\s*\(")
# A wildcard bind address held in a variable
# (addr := ":8080", var addr = ":8080" or
# const addr = ":8080") binds every interface
# exactly like the same literal at the call
# site, so the binding sinks below read the
# variable's value back through the assignment
# instead of only matching a literal. A field
# assignment (srv.Addr = ":8080") is not a
# variable declaration, so the lookbehind keeps
# it out of the tracking set.
_GO_WILDCARD_ASSIGN = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*(?::=|=)\s*(.+)$"
)
_GO_WILDCARD_VAR_DECL = re.compile(
    r"^\s*(?:var|const)\s+([A-Za-z_]\w*)"
    r"(?:\s+[A-Za-z_][\w.\[\]*]*)?\s*=\s*(.+)$"
)
_GO_LISTEN_AND_SERVE_VAR = re.compile(
    r"\b(?:http\.)?ListenAndServe(?:TLS)?\s*\(\s*([A-Za-z_]\w*)\s*[,)]"
)
_GO_SERVER_LITERAL = re.compile(r"\bhttp\.Server\s*\{")
_GO_SERVER_ADDR_FIELD = re.compile(r"\bAddr\s*:\s*([A-Za-z_]\w*)\b")
_GO_LISTEN_VAR = re.compile(r"\b(?:(?:net|tls)\.)?Listen\s*\(")
_GO_ADDR_FIELD_ASSIGN = re.compile(
    r"\b[A-Za-z_]\w*\.Addr\s*=(?!=)\s*([A-Za-z_]\w*)\b"
)
# A redirect target handed to http.Redirect is
# the third argument, after the writer and the
# request; only a URL-tainted variable flags,
# mirroring the request-read rule.
_GO_REDIRECT_SINK = re.compile(r"\bhttp\.Redirect\s*\(")
# exec.Command is not the only process launch:
# syscall.Exec / syscall.ForkExec replace or fork
# the process image the first argument names, and
# os.StartProcess starts the program it is handed,
# so a request value in any of those argument
# lists hands the caller the command exactly as
# with exec.Command.
_GO_EXEC_SINK = re.compile(
    r"\b(?:exec\.(?:Command|CommandContext)"
    r"|syscall\.(?:Exec|ForkExec)|os\.StartProcess)\s*\("
)
# A request-derived string handed to a database
# handle as the query itself is SQL injection:
# Query / QueryRow / Exec / Prepare run whatever
# query text they are given, and the Context
# twins take the same text one argument later,
# after the context. Only the query argument is
# inspected — values riding in the arguments
# after a fixed, parameterized query are bound
# by the driver, never parsed as SQL, so they
# stay clean, and so does a prepared statement's
# Exec, whose arguments are values only. The
# receiver rides the usual database-handle names
# (db, tx, conn and friends); a Query method on
# any other receiver stays out.
# The same query execution wears wrapper
# spellings: the sqlx family (Queryx, MustExec,
# NamedExec, Preparex and friends, plus Get /
# Select whose query rides second, after the
# destination) and the raw-query spelling
# db.Raw(q) all run whatever query text they are
# handed, so a request-named query flags under
# those names too. The clause-builder spellings
# splice their first argument into the statement
# the same way — db.Where(cond), db.Order(col),
# db.Group / db.Having / db.Joins / db.Table and
# the single-argument db.Select(cols) — so a
# request-named clause flags too, while a fixed
# clause with the request value riding as a bound
# argument after it stays clean.
_GO_SQL_SINK = re.compile(
    r"\b(?:db|tx|conn|database|sqlDB|dbConn)"
    r"\.(QueryRowxContext|QueryxContext|MustExecContext"
    r"|GetContext|SelectContext|QueryContext|QueryRowContext"
    r"|ExecContext|PrepareContext|QueryRowx|Queryx|MustExec"
    r"|NamedExec|NamedQuery|PrepareNamed|Preparex|Raw|Get|Select"
    r"|Where|Or|Not|Order|Group|Having|Joins|Table"
    r"|Query|QueryRow|Exec|Prepare)\s*\("
)
# An index read handed straight to a sink
# (os.Open(r.URL.Query()["f"][0])) never lands
# in a variable, so the taint sets never see it
# — but the call-site regexes only know the call
# spellings (r.FormValue("f")), not the index
# spelling, so the inline index read audited
# clean at every sink. Only the index spelling
# is matched here: an inline call spelling is
# already flagged by the call-site pattern, and
# matching it again would double-report. The
# same holds for the gin spelling
# (c.Request.URL.Query()["f"][0]).
_GO_INDEX_READ = re.compile(r"\b" + _GO_REQUEST_READ_INDEX)
# The gin context getters (c.Query / c.Param /
# c.PostForm / c.Cookie / c.GetHeader and the
# Get* family) are request reads exactly like
# r.FormValue — but the call-site patterns only
# know the r.* and c.Request.* call spellings,
# so an inline gin read handed straight to an
# exec, file, delete, SSRF or redirect sink
# (exec.Command("sh", "-c", c.Query("cmd")),
# os.Open(c.Query("f")),
# http.Get(c.Query("u"))) audited clean: the
# variable path tainted through _go_rhs_taint,
# and the output sinks saw the read through
# _go_arg_output_tainted, but the sinks below
# only accept a bare tainted variable or an
# index read. The gin call spellings are
# matched here, where no call-site pattern can
# double-report them.
_GO_GIN_REQUEST_READ = re.compile(
    r"\b" + _GO_GIN_CONTEXT
    + r"\.(?:QueryArray|QueryMap|PostFormArray|PostFormMap"
    + r"|QueryParams|QueryParam|QueryString|Query|DefaultQuery|AllParams|ParamValues|Params|Param"
    + r"|PostForm|DefaultPostForm|FormParams|FormValue|Queries"
    + r"|Cookies|Cookie|GetHeader|GetReqHeaders|Hostname|OriginalURL"
    + r"|GetRawData|MultipartForm|Body|ClientIP|RemoteIP|RealIP|IP)\s*\("
    r"|\b" + _GO_GIN_CONTEXT
    + r"\.(?:GetQuery|GetPostForm|GetQueryArray|GetQueryMap"
    + r"|GetPostFormArray|GetPostFormMap|GetCookie)\s*\("
    r"|\b" + _GO_ROUTER_READ
)
# A URL built from a fixed https:// literal —
# fmt.Sprintf("https://%s", u), a
# "https://example.com/" + u concatenation, or
# the string.Format twin — is already flagged
# at the http.Get / http.NewRequest call site,
# so the taint pass must stand down for that
# shape there instead of reporting the same
# line twice. The redirect call-site pattern
# knows no such shape, so the guard is only
# switched on at the SSRF call sites.
_GO_HTTPS_URL_BUILD = re.compile(
    r"\bfmt\.Sprintf\s*\(\s*(?:\"|`)[^\"`]*https?://[^\"`]*(?<!%)%(?!%)[^\"`]*(?:\"|`)"
    r"|string\.Format\s*\(\s*\"[^\"]*https?://[^\"]*\{\d+[^\"]*\""
    r"|(?:\"|`)[^\"`]*https?://[^\"`]*(?:\"|`)\s*\+"
)
# The r.* / c.Request.* call spellings stay
# the call-site patterns' territory: an
# argument carrying one of them is already
# flagged there, so the gin-read and
# conversion checks below stand down for it
# instead of reporting the same line twice.
_GO_CALL_READ = re.compile(r"\b" + _GO_REQUEST_READ_CALL)
# The field/method spellings (r.URL.Path,
# r.UserAgent(), r.Cookie(name) and friends)
# have no call-site pattern, so an inline read
# at a sink flags here, exactly like the gin
# spelling above.
_GO_FIELD_READ = re.compile(r"\b" + _GO_REQUEST_FIELD_READ)
# A gin handler binds the whole request body
# into a struct — c.ShouldBindJSON(&req),
# c.BindJSON(&req), c.ShouldBindQuery(&req)
# and the rest of the Bind family — so every
# field of that struct carries request data
# exactly like a FormValue read, and the
# struct itself is tainted from the bind call
# on. A decoder over the body does the same
# fill — json.NewDecoder(r.Body).Decode(&req)
# hands the body bytes to the struct, not to
# the error it returns — so the decoded struct
# taints too, while the error stays clean.
# A body handed to a streaming reader instead
# of ReadAll — io.Copy(&buf, r.Body),
# io.CopyN(&buf, r.Body, n) or
# buf.ReadFrom(r.Body) — fills the destination
# with the same untrusted bytes, so the
# destination variable taints exactly like a
# ReadAll target. Copied straight to the
# response writer (io.Copy(w, r.Body)) the
# bytes reach the browser unescaped, so that
# spelling flags as reflected output instead.
# The Bind family is wider than its JSON spelling:
# the XML, YAML and TOML twins, the Bind-prefixed
# query/uri/header forms, and the body-with forms
# (ShouldBindBodyWith and its per-format twins,
# whose binding argument rides second) all fill
# the struct they are handed the same way, so the
# whole family taints — longest names first, so
# ShouldBindBodyWithJSON is not read as a prefix.
_GO_GIN_BIND = re.compile(
    r"\b" + _GO_GIN_CONTEXT
    + r"\.(?:ShouldBindBodyWithJSON|ShouldBindBodyWithXML"
    + r"|ShouldBindBodyWithYAML|ShouldBindBodyWithTOML"
    + r"|ShouldBindBodyWith|ShouldBindJSON|ShouldBindXML"
    + r"|ShouldBindYAML|ShouldBindTOML|ShouldBindQuery"
    + r"|ShouldBindUri|ShouldBindHeader|ShouldBindWith"
    + r"|ShouldBind|BindJSON|BindXML|BindYAML|BindTOML"
    + r"|BindQuery|BindUri|BindHeader|Bind"
    + r"|BodyParser|QueryParser|ParamsParser"
    + r"|ReqHeaderParser|CookieParser)"
    + r"\s*\(\s*&?\s*([A-Za-z_]\w*)"
)
_GO_DECODE_BODY_BIND = re.compile(
    r"\b(?:json|xml|yaml|gob)\.NewDecoder\s*\(\s*(?:r|"
    + _GO_GIN_CONTEXT + r"\.Request)"
    r"\.Body\s*\)\s*\.Decode\s*\(\s*&?\s*([A-Za-z_]\w*)"
)
# The same struct fill wears two more spellings.
# Unmarshal takes the bytes first and the struct
# second — json.Unmarshal(body, &req) and its
# xml/yaml/toml twins — so a tainted first
# argument taints the struct exactly like a bind
# call, while a fixed byte literal or an
# untainted config buffer stays clean. And a
# decoder held in a variable —
# dec := json.NewDecoder(r.Body); dec.Decode(&req)
# — fills the struct the same way as the chained
# spelling; only a decoder built over the body
# or over tainted bytes counts, so a decoder
# over a fixed reader stays clean. Both return
# only an error, never the data they fill.
_GO_UNMARSHAL_CALL = re.compile(
    r"\b(?:json|xml|yaml|toml)\.Unmarshal\s*\("
)
_GO_BODY_DECODER = re.compile(
    r"\b(?:json|xml|yaml|gob)\.NewDecoder\s*\("
)
_GO_DECODE_CALL = re.compile(
    r"\b([A-Za-z_]\w*)\.Decode\s*\(\s*&?\s*([A-Za-z_]\w*)"
)
# A buffered reader over the body hands the same
# untrusted bytes back a piece at a time —
# sc := bufio.NewScanner(r.Body); sc.Text(), or
# br := bufio.NewReader(r.Body);
# line, _ := br.ReadString('\n') — so a reader
# built over the body or tainted bytes is
# remembered like a decoder variable, and what
# its Text/Bytes/ReadString/ReadBytes/ReadLine
# calls return taints exactly like a ReadAll
# target. A reader over a fixed file or string
# stays clean, and the reader itself is not
# request data.
_GO_BUFIO_READER = re.compile(
    r"\bbufio\.(?:NewScanner|NewReaderSize|NewReader)\s*\("
)
# The same streaming shape wears two more
# spellings. A csv reader over the body hands
# back records built from the uploaded bytes —
# rd := csv.NewReader(r.Body); rec, _ := rd.Read()
# — and a multipart reader hands back parts whose
# filename and form name the caller chose —
# mr, _ := r.MultipartReader();
# part, _ := mr.NextPart(); part.FileName() — so
# both readers are remembered like the buffered
# reader, and what their Read / ReadAll /
# NextPart calls return taints. The chained
# spellings (csv.NewReader(r.Body).ReadAll(),
# multipart.NewReader(r.Body, b).NextPart())
# return the same data without a variable. A
# reader over a fixed string or file, and the
# error each call returns beside the data, stay
# clean.
_GO_CSV_READER = re.compile(r"\bcsv\.NewReader\s*\(")
# Archive and compression readers over the body
# hand back the same caller-chosen bytes and
# entry names: a tar reader's Next header names
# the entry the caller packed, and a gzip, zlib,
# flate or bzip2 reader decompresses whatever
# the caller sent, so each is remembered like a
# buffered reader. The gzip and zlib spellings
# return an error beside the reader; the error
# stays clean.
_GO_ARCHIVE_READER = re.compile(
    r"\b(?:tar|gzip|zlib|flate|bzip2)\.NewReader\s*\("
)
# A zip reader over caller-supplied bytes (or a
# caller-named archive) hands back entries
# whose names the caller packed, exactly like a
# tar header: ranging over its File slice binds
# each entry, and the entry name reaching a
# file sink is the classic archive-extraction
# traversal. The reader is remembered only
# when its input is request data; a reader over
# fixed bytes, ranging another value's File
# slice, and the range index stay clean.
_GO_ZIP_READER = re.compile(r"\bzip\.(?:NewReader|OpenReader)\s*\(")
_GO_ZIP_RANGE = re.compile(
    r"^\s*(?:[A-Za-z_]\w*\s*:\s*)?for\s+([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)"
    r"\s*:?=\s*range\s+([A-Za-z_]\w*)\.File\b"
)
_GO_MULTIPART_READER = re.compile(r"\bmultipart\.NewReader\s*\(")
_GO_MULTIPART_REQUEST_READER = re.compile(
    r"\b(?:r|" + _GO_GIN_CONTEXT + r"\.Request)\.MultipartReader\s*\("
)
_GO_STREAM_INLINE_READ = re.compile(
    r"\bcsv\.NewReader\s*\(\s*(?:r|"
    + _GO_GIN_CONTEXT
    + r"\.Request)\.Body\s*\)\s*\.(?:ReadAll|Read)\s*\("
    r"|\bmultipart\.NewReader\s*\(\s*(?:r|"
    + _GO_GIN_CONTEXT
    + r"\.Request)\.Body\s*,[^)]*\)\s*\.(?:NextRawPart|NextPart)\s*\("
    r"|\b(?:tar|flate|bzip2)\.NewReader\s*\(\s*(?:r|"
    + _GO_GIN_CONTEXT
    + r"\.Request)\.Body\s*\)"
)
# An uploaded file arrives through FormFile: the
# net/http spelling returns the file, its header
# and an error — _, hdr, _ := r.FormFile("f") —
# and the context spelling returns the header and
# an error. The header's Filename is caller-chosen
# exactly like a query value, so the file and
# header names taint and the error stays clean.
_GO_FORM_FILE_CALL = re.compile(
    r"\b(?:r|" + _GO_GIN_CONTEXT + r"\.Request(?:\(\))?)\.FormFile\s*\("
)
_GO_GIN_FORM_FILE_CALL = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.FormFile\s*\("
)
# BasicAuth decodes the caller's Authorization
# header into a username, a password and a bool
# saying whether credentials were present —
# user, pass, ok := r.BasicAuth() — so both
# credential names taint and the bool stays
# clean, unlike the single-value getters where
# only the first name carries request data.
_GO_BASIC_AUTH_CALL = re.compile(
    r"\b(?:r|" + _GO_GIN_CONTEXT + r"\.Request(?:\(\))?)\.BasicAuth\s*\("
)
_GO_STRUCT_ARG = re.compile(r"^\s*&?\s*([A-Za-z_]\w*)\s*$")
_GO_REQUEST_BODY = (
    r"(?:r|" + _GO_GIN_CONTEXT + r"\.Request)\.Body\b"
)
_GO_IO_COPY_BODY = re.compile(
    r"\bio\.CopyN?\s*\(\s*(&?\s*[A-Za-z_]\w*(?:\.Writer)?)\s*,\s*("
    + _GO_REQUEST_BODY
    + r"|[A-Za-z_]\w*)"
)
_GO_READ_FROM_BODY = re.compile(
    r"\b([A-Za-z_]\w*)\.ReadFrom\s*\(\s*("
    + _GO_REQUEST_BODY
    + r"|[A-Za-z_]\w*)"
)
_GO_RESPONSE_WRITER_NAMES = frozenset(
    {"w", "rw", "res", "resp", "writer"}
)
_GO_BODY_READ = re.compile(
    r"\b(?:io|ioutil)\.ReadAll\s*\(\s*(?:r|"
    + _GO_GIN_CONTEXT + r"\.Request)\.Body\s*\)"
)
# http.Get and friends take the URL as their
# first argument; the bare-variable regex above
# cannot see an inline index read there, so the
# call spelling is matched separately and the
# first argument is inspected directly.
_GO_HTTP_SINK_CALL = re.compile(
    r"\b(?:http|client|session|[A-Za-z_]\w*Client)\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_NEW_REQUEST_CALL = re.compile(r"\bhttp\.NewRequest\s*\(")
_GO_NEW_REQUEST_CTX_CALL = re.compile(r"\bhttp\.NewRequestWithContext\s*\(")
# SSRF does not need an HTTP client: a raw dial
# to a request-named address — net.Dial /
# DialTimeout, the tls twins, or a dialer value's
# Dial / DialContext — reaches internal services
# the caller names, and a DNS lookup of a
# request-named host (net.LookupHost and family,
# or a resolver value's Lookup* with the context
# first) probes the same internal namespace. The
# address or host argument flags; a fixed address
# and a request value riding as the network name
# or a later option stay clean.
_GO_DIAL_SINK = re.compile(
    r"\b(?:net|tls)\.(?:DialTimeout|Dial)\s*\("
)
_GO_DIAL_WITH_DIALER_SINK = re.compile(
    r"\btls\.DialWithDialer\s*\("
)
_GO_DIALER_SINK = re.compile(
    r"\b(?:dialer|netDialer)\.(DialContext|Dial)\s*\("
)
_GO_LOOKUP_SINK = re.compile(
    r"\bnet\.(?:LookupHost|LookupIP|LookupAddr|LookupCNAME"
    r"|LookupMX|LookupNS|LookupTXT)\s*\("
)
_GO_RESOLVER_LOOKUP_SINK = re.compile(
    r"\bresolver\.(?:LookupHost|LookupIPAddr|LookupAddr"
    r"|LookupCNAME|LookupMX|LookupNS|LookupTXT)\s*\("
)
# A standard client, dialer or resolver held in an
# arbitrary variable — cl := &http.Client{};
# cl.Get(v) — fetches, dials or resolves exactly
# like the named spellings above, but no receiver
# name gives it away. Such values are remembered
# from their constructors (aliases included), so
# the same method on another receiver stays clean;
# an inline literal receiver needs no memory.
_GO_HTTP_CLIENT_VAR_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_HTTP_CLIENT_INLINE_SINK = re.compile(
    r"\(\s*&\s*http\.Client\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*\)"
    r"\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_DIALER_VAR_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.(DialContext|Dial)\s*\("
)
_GO_DIALER_INLINE_SINK = re.compile(
    r"\(\s*&\s*net\.Dialer\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*\)"
    r"\.(DialContext|Dial)\s*\("
)
_GO_RESOLVER_VAR_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.(LookupHost|LookupIPAddr|LookupAddr"
    r"|LookupCNAME|LookupMX|LookupNS|LookupTXT|LookupSRV"
    r"|LookupPort)\s*\("
)
_GO_RESOLVER_INLINE_SINK = re.compile(
    r"\(\s*&\s*net\.Resolver\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*\)"
    r"\.(LookupHost|LookupIPAddr|LookupAddr|LookupCNAME"
    r"|LookupMX|LookupNS|LookupTXT|LookupSRV|LookupPort)\s*\("
)
# The same inline literal under an alias of the
# client, dialer or resolver type — (&MyClient{}).
# Get(v) — is that value under another name; the
# captured name is checked against the file's
# alias declarations where the sink is read.
_GO_HTTP_CLIENT_ALIAS_INLINE_SINK = re.compile(
    r"\(\s*&\s*([A-Za-z_]\w*)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*\)"
    r"\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_DIALER_ALIAS_INLINE_SINK = re.compile(
    r"\(\s*&\s*([A-Za-z_]\w*)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*\)"
    r"\.(DialContext|Dial)\s*\("
)
_GO_RESOLVER_ALIAS_INLINE_SINK = re.compile(
    r"\(\s*&\s*([A-Za-z_]\w*)\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*\)"
    r"\.(LookupHost|LookupIPAddr|LookupAddr|LookupCNAME"
    r"|LookupMX|LookupNS|LookupTXT|LookupSRV|LookupPort)\s*\("
)
# The same values held in a struct field under an
# arbitrary field name — s.fetch.Get(v) where fetch
# was assigned a client in a constructor or literal
# — or handed back by a helper whose declared result
# is the client, dialer or resolver type —
# cl := newClient(); cl.Get(v), or the direct
# newClient().Get(v) — fetch, dial and resolve
# exactly like the variable spellings. Field paths
# and helper names are remembered from their
# assignments and declarations, so the same method
# on another receiver stays clean.
_GO_HTTP_CLIENT_FIELD_SINK = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)"
    r"\.(?:Get|Post|Head|PostForm)\s*\("
)
# A helper call whose own argument is a call —
# newClient(makeCfg()).Get(v), wrap(newClient())
# .Get(v) — hands back the same value, so the
# argument list allows nested calls a few levels
# deep instead of stopping at the first closing
# parenthesis.
_GO_NESTED_ARGS = (
    r"(?:[^()]|\((?:[^()]"
    r"|\((?:[^()]|\([^()]*\))*\))*\))*"
)
_GO_HTTP_CLIENT_HELPER_SINK = re.compile(
    r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\("
    + _GO_NESTED_ARGS + r"\)"
    r"\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_DIALER_FIELD_SINK = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)"
    r"\.(DialContext|Dial)\s*\("
)
_GO_DIALER_HELPER_SINK = re.compile(
    r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\("
    + _GO_NESTED_ARGS + r"\)"
    r"\.(DialContext|Dial)\s*\("
)
_GO_RESOLVER_FIELD_SINK = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)"
    r"\.(LookupHost|LookupIPAddr|LookupAddr"
    r"|LookupCNAME|LookupMX|LookupNS|LookupTXT|LookupSRV"
    r"|LookupPort)\s*\("
)
_GO_RESOLVER_HELPER_SINK = re.compile(
    r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\("
    + _GO_NESTED_ARGS + r"\)"
    r"\.(LookupHost|LookupIPAddr|LookupAddr|LookupCNAME"
    r"|LookupMX|LookupNS|LookupTXT|LookupSRV|LookupPort)\s*\("
)
# The same values held as slice, array or map
# elements — clients[0].Get(v) where clients is
# []*http.Client, m["a"].Get(v) where m is
# map[string]*http.Client, the inline literal and
# helper-returned collection spellings included —
# fetch, dial and resolve exactly like the variable
# spellings. The collection is remembered from its
# literal, make, typed declaration, field or helper
# result, so an element of another collection (or
# of another element type) stays clean.
_GO_INDEX = r"\[(?:[^\[\]]|\[[^\]]*\])*\]"
_GO_HTTP_CLIENT_ELEMENT_SINK = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*" + _GO_INDEX
    + r"\s*\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_HTTP_CLIENT_FIELD_ELEMENT_SINK = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*"
    + _GO_INDEX + r"\s*\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_HTTP_CLIENT_INLINE_ELEMENT_SINK = re.compile(
    r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*\*?"
    r"http\.Client\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*"
    + _GO_INDEX + r"\s*\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_HTTP_CLIENT_HELPER_ELEMENT_SINK = re.compile(
    r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\("
    + _GO_NESTED_ARGS + r"\)\s*" + _GO_INDEX
    + r"\s*\.(?:Get|Post|Head|PostForm)\s*\("
)
_GO_DIALER_ELEMENT_SINK = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*" + _GO_INDEX
    + r"\s*\.(DialContext|Dial)\s*\("
)
_GO_DIALER_FIELD_ELEMENT_SINK = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*"
    + _GO_INDEX + r"\s*\.(DialContext|Dial)\s*\("
)
_GO_DIALER_INLINE_ELEMENT_SINK = re.compile(
    r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*\*?"
    r"net\.Dialer\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*"
    + _GO_INDEX + r"\s*\.(DialContext|Dial)\s*\("
)
_GO_DIALER_HELPER_ELEMENT_SINK = re.compile(
    r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\("
    + _GO_NESTED_ARGS + r"\)\s*" + _GO_INDEX
    + r"\s*\.(DialContext|Dial)\s*\("
)
_GO_RESOLVER_ELEMENT_SINK = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*)\s*" + _GO_INDEX
    + r"\s*\.(LookupHost|LookupIPAddr|LookupAddr"
    r"|LookupCNAME|LookupMX|LookupNS|LookupTXT|LookupSRV"
    r"|LookupPort)\s*\("
)
_GO_RESOLVER_FIELD_ELEMENT_SINK = re.compile(
    r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*"
    + _GO_INDEX
    + r"\s*\.(LookupHost|LookupIPAddr|LookupAddr"
    r"|LookupCNAME|LookupMX|LookupNS|LookupTXT|LookupSRV"
    r"|LookupPort)\s*\("
)
_GO_RESOLVER_INLINE_ELEMENT_SINK = re.compile(
    r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*\*?"
    r"net\.Resolver\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*"
    + _GO_INDEX
    + r"\s*\.(LookupHost|LookupIPAddr|LookupAddr"
    r"|LookupCNAME|LookupMX|LookupNS|LookupTXT|LookupSRV"
    r"|LookupPort)\s*\("
)
_GO_RESOLVER_HELPER_ELEMENT_SINK = re.compile(
    r"\b(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\("
    + _GO_NESTED_ARGS + r"\)\s*" + _GO_INDEX
    + r"\s*\.(LookupHost|LookupIPAddr|LookupAddr"
    r"|LookupCNAME|LookupMX|LookupNS|LookupTXT|LookupSRV"
    r"|LookupPort)\s*\("
)
_GO_ELEMENT_ASSIGN = re.compile(
    r"^\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*"
    + _GO_INDEX + r"\s*=(?!=)\s*(.+)$",
    re.DOTALL,
)
_GO_COLLECTION_RANGE = re.compile(
    r"^\s*(?:[A-Za-z_]\w*\s*:\s*)?for\s+([A-Za-z_]\w*)\s*,\s*"
    r"([A-Za-z_]\w*)\s*:?=\s*range\s+"
    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
    r"(?:\s*\{.*)?$"
)
_GO_FIELD_ASSIGN = re.compile(
    r"^\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)"
    r"\s*=(?!=)\s*(.+)$",
    re.DOTALL,
)
_GO_LITERAL_FIELD = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*:\s*(.+?)\s*,?$", re.DOTALL
)
_GO_COMPOSITE_LITERAL = re.compile(
    r"^&?\s*(?:[A-Za-z_]\w*\.)?[A-Za-z_]\w*\s*\{"
)
# A response header value copied from request
# data lets the caller steer response headers
# (cache poisoning, reflected header values):
# the header name is the first argument and the
# value the second, on the writer's Header() or
# the context Header shortcut. The context
# SetCookie shortcut writes the same response
# header: its name, value, path and domain
# arguments (0, 1, 3, 4) are header text, while
# the max-age and flag arguments are not.
_GO_HEADER_SINK = re.compile(
    r"\b(?:[A-Za-z_]\w*\.Header\(\)\.(?:Set|Add)"
    r"|" + _GO_GIN_CONTEXT + r"\.Header)\s*\("
)
_GO_GIN_SET_COOKIE_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.SetCookie\s*\("
)
# A Go template parsed from request data is
# server-side template injection: the source is
# the first argument of ParseFiles / ParseGlob,
# or of Parse chained off template.New. A fixed
# template file stays clean.
_GO_TEMPLATE_FILE_SINK = re.compile(
    r"\btemplate\.(?:ParseFiles|ParseGlob)\s*\("
)
_GO_TEMPLATE_NEW_PARSE_SINK = re.compile(
    r"\btemplate\.New\s*\([^)]*\)\.Parse\s*\("
)
# The same parse usually rides a variable —
# t := template.New("x"); t.Parse(src) — which
# the chained spelling above cannot see. A
# variable assigned template.New (or cloned /
# chained from one already tracked) is
# remembered like a decoder variable, and its
# Parse / ParseFiles / ParseGlob calls flag on
# a request-derived first argument, ParseFS on
# the patterns after the filesystem argument.
# A Parse method on any other receiver, a fixed
# template source and a clean reassignment of
# the variable stay clean.
_GO_TEMPLATE_VAR_PARSE_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.(ParseFiles|ParseGlob|ParseFS|Parse)\s*\("
)
# Choosing which template renders is its own
# sink: a request-named template lets the
# caller render templates meant for other
# audiences. The context HTML shortcut takes
# the name after the status code, and
# ExecuteTemplate takes it after the writer,
# on a tracked template variable or a plainly
# named template receiver. A fixed name, the
# same method on another receiver and request
# data riding as the render data stay clean —
# the engine escapes the data it writes.
_GO_GIN_HTML_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.HTML\s*\("
)
_GO_TEMPLATE_EXECUTE_SINK = re.compile(
    r"\b([A-Za-z_]\w*)\.ExecuteTemplate\s*\("
)
_GO_TEMPLATE_NEW = re.compile(r"\btemplate\.New\s*\(")
_GO_TEMPLATE_CLONE = re.compile(r"^\s*([A-Za-z_]\w*)\.Clone\s*\(")
# Wrapping request data in template.HTML marks
# it trusted, so the template engine writes it
# out without escaping: the request value reaches
# the page as raw markup (stored/reflected XSS).
# The siblings mark it trusted in the other
# contexts — HTMLAttr in an attribute, JS in a
# script, CSS in a style block, URL as a link
# target — so the same request value bypasses
# escaping there too. Fixed markup stays clean
# — only a request-derived argument flags,
# inline or via a tainted variable.
_GO_TEMPLATE_HTML_SINK = re.compile(r"\btemplate\.(?:HTML|HTMLAttr|JS|CSS|URL)\s*\(")
# A Go cookie is a struct literal, not a call
# argument list, so the generic set_cookie check
# never sees it: http.SetCookie(w,
# &http.Cookie{Name: ..., Value: ...}) carries
# its flags as struct fields, and a cookie
# literal with no HttpOnly field (or an explicit
# HttpOnly: false) is script-readable exactly
# like the Python set_cookie case — and one
# with no Secure field (or Secure: false) is
# sent over plain HTTP exactly like the Python
# case. The literal may ride inline in the
# SetCookie call or in a variable assigned
# earlier in the same file.
# Request data written to a log leaks whatever
# the request carried — passwords, tokens, PII —
# into log files that are rarely treated as
# sensitive, and a crafted value can forge log
# lines. The log package's Print and Fatal and
# Panic variants all write the same stream, so
# the whole family is one sink — and so do the
# same calls on a logger value (log.Default()
# or a variable holding a *log.Logger) and the
# structured slog family (slog.Info and friends,
# package-level or on a *slog.Logger value):
# the key-value pairs carry the request value
# just as directly as a Printf argument does.
# fmt.Printf stays out — that is stdout, not
# the log package.
_GO_LOG_SINK = re.compile(
    r"\blog\.(?:Print|Printf|Println|Fatal|Fatalf|Fatalln|Panic|Panicf|Panicln)\s*\("
    r"|\blog\.Default\(\)\.(?:Print|Printf|Println|Fatal|Fatalf|Fatalln|Panic|Panicf|Panicln)\s*\("
    r"|\blogger\.(?:Print|Printf|Println|Fatal|Fatalf|Fatalln|Panic|Panicf|Panicln)\s*\("
    r"|\bslog\.(?:Debug|Info|Warn|Error)\s*\("
    r"|\bslog\.Default\(\)\.(?:Debug|Info|Warn|Error)\s*\("
    r"|\blogger\.(?:Debug|Info|Warn|Error)\s*\("
)
# Writing request data to the response with
# fmt.Fprintf / Fprint / Fprintln sends it to the
# browser unescaped — the Go spelling of the
# reflected XSS the PHP and Java patterns flag.
# The first argument is the writer, so only the
# arguments after it are inspected; a fixed
# format string with fixed values stays clean.
_GO_WRITE_SINK = re.compile(r"\bfmt\.(?:Fprintf|Fprint|Fprintln)\s*\(")
# The same unescaped write wears the plain
# writer spelling: w.Write([]byte(...)) sends
# the bytes straight to the browser, and
# io.WriteString(w, ...) the string. Only the
# response-writer receivers flag (w, rw, res,
# resp, writer) — a file or buffer Write of the
# same value is a different issue, not a
# reflected write to the page. Framework
# handlers write through a nested writer
# instead — c.Writer.Write(...) in gin-style
# code — so the same Write off any .Writer
# field flags too, while a plain .Write on
# any other receiver stays clean.
_GO_RESPONSE_WRITE_SINK = re.compile(
    r"\b(?:w|rw|res|resp|writer)\.Write\s*\("
    r"|\b[A-Za-z_]\w*\.Writer\.Write\s*\("
)
_GO_WRITE_STRING_SINK = re.compile(r"\bio\.WriteString\s*\(")
# A gin handler writes its response through the
# context, not the net/http writer: c.String
# writes the arguments raw (the status code is
# the first argument, so only the arguments
# after it are inspected), c.Data writes raw
# bytes (status code, content type, then the
# data), and c.Redirect bounces the caller to
# its second argument. c.JSON and c.HTML stay
# out — the encoder and the template engine
# escape the values they write.
_GO_GIN_STRING_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.String\s*\("
)
# The raw-string write wears another spelling in
# one handler style: c.SendString writes its one
# argument to the response unescaped, with no
# status code ahead of it.
_GO_SEND_STRING_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.SendString\s*\("
)
_GO_GIN_DATA_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.Data\s*\("
)
_GO_GIN_REDIRECT_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.Redirect\s*\("
)
# A gin handler serves a file through its context
# too: c.File(path) and c.FileAttachment(path,
# name) — and the c.SendFile / c.Download /
# c.Attachment spellings of the same send — send
# whatever file the first argument
# names, so a request-named path leaks exactly
# like http.ServeFile. Only the path argument is
# inspected — the attachment name is a download
# label, not a path — and only on the context
# receiver, so a File method elsewhere stays out.
_GO_GIN_FILE_SINK = re.compile(
    r"\b" + _GO_GIN_CONTEXT + r"\.(?:FileAttachment|SendFile|Download|Attachment|File)\s*\("
)
_GO_COOKIE_LITERAL = re.compile(
    r"\b([A-Za-z_]\w*)\s*:?=\s*&?http\.Cookie\s*\{"
)
_GO_SET_COOKIE = re.compile(r"\bhttp\.SetCookie\s*\(")
_GO_COOKIE_HTTPONLY = re.compile(r"\bHttpOnly\s*:\s*true\b")
_GO_COOKIE_SECURE = re.compile(r"\bSecure\s*:\s*true\b")


def _go_balanced(text: str, start: int, open_ch: str, close_ch: str) -> str:
    """Return the balanced span starting at the opening character at
    ``start`` (quote-aware, so braces inside string literals do not
    count); the whole remainder when the span never closes."""
    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\" and quote != "`":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'`":
            quote = char
        elif char == open_ch:
            depth += 1
        elif char == close_ch:
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return text[start:]


def _go_cookie_findings(text: str, *, source: str) -> list[Finding]:
    """Flag Go cookies set without HttpOnly or without Secure. A cookie
    literal assigned to a variable is remembered with its HttpOnly and
    Secure state (a later assignment overwrites it); a SetCookie call
    flags when its cookie argument is an inline literal without
    HttpOnly: true or without Secure: true, or a variable whose literal
    lacks either flag. A literal with both flags true, and a cookie
    from an untracked source, stay clean."""
    findings: list[Finding] = []
    cookie_vars: dict[str, tuple[bool, bool]] = {}
    for match in _GO_COOKIE_LITERAL.finditer(text):
        literal = _go_balanced(text, match.end() - 1, "{", "}")
        cookie_vars[match.group(1)] = (
            bool(_GO_COOKIE_HTTPONLY.search(literal)),
            bool(_GO_COOKIE_SECURE.search(literal)),
        )
    for match in _GO_SET_COOKIE.finditer(text):
        args = _go_split_args(text[match.end():])
        if len(args) < 2:
            continue
        second = args[1].strip()
        missing_httponly = False
        missing_secure = False
        if "&http.Cookie" in second:
            missing_httponly = not _GO_COOKIE_HTTPONLY.search(second)
            missing_secure = not _GO_COOKIE_SECURE.search(second)
        else:
            name = second.lstrip("&").strip()
            if re.fullmatch(r"[A-Za-z_]\w*", name) is not None:
                flags = cookie_vars.get(name)
                if flags is not None:
                    missing_httponly = not flags[0]
                    missing_secure = not flags[1]
        line_no = text.count("\n", 0, match.start()) + 1
        if missing_httponly:
            findings.append(
                Finding(
                    "source",
                    "Cookie without HttpOnly",
                    "medium",
                    f"{source}:{line_no}",
                    "Set session cookies with HttpOnly (and Secure) "
                    "so scripts cannot read them.",
                )
            )
        if missing_secure:
            findings.append(
                Finding(
                    "source",
                    "Cookie without Secure",
                    "medium",
                    f"{source}:{line_no}",
                    "Set cookies with Secure so they only travel "
                    "over HTTPS.",
                )
            )
    return findings


def _go_wildcard_addr_findings(text: str, *, source: str) -> list[Finding]:
    """Flag all-interface bindings whose address rides in a variable.
    A variable assigned a wildcard address literal (\":8080\",
    \"0.0.0.0:8080\", \"[::]:8080\" or \"\") binds every interface exactly
    like the same literal at the call site, so the variable is tracked
    per function — package-level var/const declarations carry into
    every function — and the binding sinks (ListenAndServe, the
    http.Server Addr field, net/tls/Listen and a ListenConfig
    receiver's Listen, and an .Addr field assignment) flag when they
    take a tracked variable. A reassignment to a loopback or hostname
    literal clears the tracking, a variable never assigned a wildcard
    literal stays clean, and a literal address is left to the
    call-site pattern so nothing is reported twice."""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    wildcard: set[str] = set()
    pkg_wildcard: set[str] = set()
    in_func = False

    def wildcard_of(rhs: str) -> bool | None:
        """True when rhs is exactly a wildcard address literal, False
        when exactly some other string literal, None when it is not a
        plain string literal (an unknown value leaves tracking alone)."""
        stripped = rhs.strip()
        match = _GO_STRING_LITERAL.match(stripped)
        if match is None:
            return None
        rest = stripped[match.end():].strip()
        if rest and not rest.startswith("//"):
            return None
        return (
            re.fullmatch(_GO_WILDCARD_ADDR, match.group(0)) is not None
        )

    def flag(line_no: int) -> None:
        if ("Binding to all network interfaces", line_no) not in seen:
            seen.add(("Binding to all network interfaces", line_no))
            findings.append(
                Finding(
                    "source",
                    "Binding to all network interfaces",
                    "medium",
                    f"{source}:{line_no}",
                    "Bind the server to localhost (127.0.0.1) unless "
                    "it must be reachable from the network.",
                )
            )

    lines = text.split("\n")
    offset = 0
    line_offsets = []
    for line in lines:
        line_offsets.append(offset)
        offset += len(line) + 1
    # The pass walks statements, not lines: a line can
    # hold an assignment and its sink separated by a
    # semicolon, and the sink must see the tracking the
    # assignment on the same line just recorded — the
    # line walk used to read the whole assignment
    # (addr := ":8080"; http.ListenAndServe(addr, nil))
    # as one right-hand side, so the trailing sink text
    # made the value unrecognisable and the binding
    # audited clean. The func-decl reset reads the
    # statement too, so a body riding on the func line
    # is walked as its own statement after the reset
    # instead of being skipped with the declaration.
    for line_no, raw_line in enumerate(lines, start=1):
        for statement in _go_statements(raw_line):
            line = statement.strip()
            if not line:
                continue
            if _GO_FUNC_DECL.match(line):
                wildcard = set(pkg_wildcard)
                in_func = True
                brace = line.find("{")
                if brace < 0:
                    continue
                line = line[brace + 1:].strip()
                if not line:
                    continue
            for pattern in (_GO_WILDCARD_VAR_DECL, _GO_WILDCARD_ASSIGN):
                match = pattern.search(line)
                if match is None:
                    continue
                value = wildcard_of(match.group(2))
                if value is None:
                    continue
                name = match.group(1)
                if value:
                    wildcard.add(name)
                    if not in_func:
                        pkg_wildcard.add(name)
                else:
                    wildcard.discard(name)
                    if not in_func:
                        pkg_wildcard.discard(name)
            if not wildcard:
                continue
            match = _GO_LISTEN_AND_SERVE_VAR.search(line)
            if match is not None and match.group(1) in wildcard:
                flag(line_no)
            match = _GO_ADDR_FIELD_ASSIGN.search(line)
            if match is not None and match.group(1) in wildcard:
                flag(line_no)
            for match in _GO_LISTEN_VAR.finditer(line):
                args = _go_split_args(line[match.end():])
                if len(args) >= 2 and re.fullmatch(
                    _GO_LISTEN_NETWORK, args[0].strip()
                ):
                    # net.Listen / tls.Listen: (network, address, ...)
                    addr = args[1].strip()
                elif len(args) >= 3 and re.fullmatch(
                    _GO_LISTEN_NETWORK, args[1].strip()
                ):
                    # A ListenConfig receiver's Listen:
                    # (context, network, address)
                    addr = args[2].strip()
                else:
                    continue
                if (
                    re.fullmatch(r"[A-Za-z_]\w*", addr) is not None
                    and addr in wildcard
                ):
                    flag(line_no)
            # The server literal is searched on the raw
            # line — the statement may be one of several
            # on it — so a literal whose Addr field rides
            # a tracked variable flags wherever the
            # assignment sat on the line; the flag is
            # deduped by line, so re-running it per
            # statement still reports once.
            for match in _GO_SERVER_LITERAL.finditer(raw_line):
                brace = line_offsets[line_no - 1] + match.end() - 1
                literal = _go_balanced(text, brace, "{", "}")
                field = _GO_SERVER_ADDR_FIELD.search(literal)
                if field is not None and field.group(1) in wildcard:
                    flag(text.count("\n", 0, brace + field.start()) + 1)
    return findings


def _go_reader_read(text: str, reader_vars: set[str]) -> bool:
    """True when text reads from a remembered reader
    over the request body — sc.Text(),
    br.ReadString('\n'), a csv reader's Read /
    ReadAll records or a multipart reader's
    NextPart — or drains it whole with
    io.ReadAll(br)."""
    for name in reader_vars:
        if re.search(
            r"\b" + re.escape(name)
            + r"\.(?:Text|Bytes|ReadString|ReadBytes|ReadLine"
            + r"|ReadAll|Read|NextRawPart|NextPart|Next)\s*\(",
            text,
        ):
            return True
        if re.search(
            r"\b(?:io|ioutil)\.ReadAll\s*\(\s*&?\s*"
            + re.escape(name) + r"\b",
            text,
        ):
            return True
    return False


def _go_arg_tainted(
    arg: str,
    tainted: set[str],
    *,
    url_build_guarded: bool = False,
    reader_vars: set[str] | None = None,
    extra_read: re.Pattern[str] | None = None,
) -> bool:
    """True when a sink argument carries request data: a tainted bare
    variable, an inline request value read by index
    (r.URL.Query()["f"][0]), an inline gin context read (c.Query("f")
    — no call-site pattern covers that spelling), an inline
    request field/method read (r.URL.Path, r.UserAgent()), or a tainted
    variable inside a conversion or concatenation such as
    string(cmd) or "/var/" + f, with string literals stripped first
    so a word that only rides inside a literal cannot match. An
    inline r.* / c.Request.* call spelling (r.FormValue("f")) is
    deliberately excluded: the call-site patterns already flag it,
    and matching it here would double-report. With
    url_build_guarded, a URL built from a fixed https:// literal
    (fmt.Sprintf("https://%s", u) or "https://..." + u) also stands
    down — the SSRF call-site pattern owns that shape — so the
    guard is only switched on at the http.Get / http.NewRequest
    call sites."""
    bare = arg.strip()
    if bare.endswith("..."):
        bare = bare[:-3].strip()
    if re.fullmatch(r"[A-Za-z_]\w*", bare) is not None:
        return bare in tainted
    if _GO_INDEX_READ.search(arg):
        return True
    if _GO_CALL_READ.search(arg):
        return False
    if url_build_guarded and _GO_HTTPS_URL_BUILD.search(arg):
        return False
    if _GO_GIN_REQUEST_READ.search(arg):
        return True
    if extra_read is not None and extra_read.search(arg):
        return True
    if _GO_FIELD_READ.search(arg):
        return True
    if reader_vars and _go_reader_read(arg, reader_vars):
        return True
    stripped = _GO_STRING_LITERAL.sub('""', arg)
    words = set(re.findall(r"[A-Za-z_]\w*", stripped))
    return bool(words & tainted)


def _go_arg_request_derived(
    arg: str,
    tainted: set[str],
    reader_vars: set[str] | None = None,
    extra_read: re.Pattern[str] | None = None,
) -> bool:
    """True when a sink argument is a tainted bare variable or any inline
    request read, call spelling or index spelling. Only used by sinks no
    call-site pattern covers (response headers, Go templates), so there
    is nothing to double-report against."""
    bare = arg.strip()
    if bare.endswith("..."):
        bare = bare[:-3].strip()
    if re.fullmatch(r"[A-Za-z_]\w*", bare) is not None:
        return bare in tainted
    return (
        bool(_GO_REQUEST_READ.search(arg))
        or bool(extra_read is not None and extra_read.search(arg))
        or bool(reader_vars and _go_reader_read(arg, reader_vars))
    )


def _go_arg_output_tainted(
    arg: str,
    tainted: set[str],
    reader_vars: set[str] | None = None,
    extra_read: re.Pattern[str] | None = None,
) -> bool:
    """True when a response-write argument carries request data: an inline
    request read (call or index spelling), a tainted bare variable, or a
    tainted variable inside a conversion or concatenation such as
    []byte(x) or "Hello " + x. The plain Write sinks take a []byte or a
    built string rather than a bare argument, so the bare-variable check
    the other sinks use never sees the tainted name inside them."""
    if _GO_REQUEST_READ.search(arg):
        return True
    if extra_read is not None and extra_read.search(arg):
        return True
    if reader_vars and _go_reader_read(arg, reader_vars):
        return True
    words = set(re.findall(r"[A-Za-z_]\w*", arg))
    return bool(words & tainted)


def _go_rhs_taint(
    rhs: str,
    tainted: set[str],
    url_tainted: set[str],
    reader_vars: set[str] | None = None,
    extra_read: re.Pattern[str] | None = None,
) -> tuple[bool, bool]:
    # A bind or body-decode call returns an error,
    # never the request data it fills into its
    # struct — err := c.ShouldBindJSON(&req) must
    # not taint err, or every error print after a
    # bind would flag. The struct itself is
    # tainted separately where the call is seen.
    # Unmarshal and a decoder's Decode(&req) return
    # the same lone error, so they stand down too.
    if (
        _GO_GIN_BIND.search(rhs)
        or _GO_DECODE_BODY_BIND.search(rhs)
        or _GO_UNMARSHAL_CALL.search(rhs)
        or re.search(r"\.Decode\s*\(\s*&", rhs)
    ):
        return False, False
    stripped = _GO_STRING_LITERAL.sub('""', rhs)
    words = set(re.findall(r"[A-Za-z_]\w*", stripped))
    has_request = (
        bool(_GO_REQUEST_READ.search(rhs))
        or bool(extra_read is not None and extra_read.search(rhs))
        or bool(_GO_BODY_READ.search(rhs))
        or bool(_GO_STREAM_INLINE_READ.search(rhs))
        or bool(reader_vars and _go_reader_read(rhs, reader_vars))
    )
    taint = has_request or bool(words & tainted)
    url_taint = has_request or bool(words & url_tainted)
    format_match = _GO_FORMAT_LITERAL.search(rhs)
    if format_match is not None:
        fmt = format_match.group(1)
        if re.search(r"(?<!%)%(?!%)", fmt):
            arg_words = set(
                re.findall(
                    r"[A-Za-z_]\w*",
                    _GO_STRING_LITERAL.sub('""', rhs[format_match.end():]),
                )
            )
            if arg_words and ("https://" in fmt or "http://" in fmt):
                url_taint = True
    if _GO_HTTPS_LITERAL.search(rhs):
        if re.search(r"\+\s*[A-Za-z_]", stripped) or re.search(
            r"[A-Za-z_]\w*\s*\+", stripped
        ):
            url_taint = True
    return taint, url_taint


def _go_reader_over_request(
    reader: str,
    tainted: set[str],
    reader_vars: set[str],
    extra_read: re.Pattern[str] | None,
) -> bool:
    """True when a reader or decoder is built over the
    request body, another remembered reader, or tainted
    bytes — the input a remembered reader hands back."""
    return bool(
        re.search(_GO_REQUEST_BODY, reader)
        or reader.strip() in reader_vars
        or _go_arg_tainted(
            reader, tainted, reader_vars=reader_vars, extra_read=extra_read
        )
        or _GO_CALL_READ.search(reader)
        or _GO_BODY_READ.search(reader)
    )


def _go_archive_reader_rhs(rhs: str) -> re.Match[str] | None:
    """The archive/compression constructor match when the
    whole right-hand side is that constructor call — a
    chained read (tar.NewReader(r.Body).Next()) or a
    nested one (io.ReadAll(flate.NewReader(r.Body)))
    hands back data, not the reader, so it stays with
    the inline-read taint instead."""
    match = _GO_ARCHIVE_READER.match(rhs.strip())
    if match is None:
        return None
    stripped = rhs.strip()
    span = _go_balanced(stripped, match.end() - 1, "(", ")")
    if stripped[match.end() - 1 + len(span):].strip():
        return None
    return match


def _go_split_args(text: str) -> list[str]:
    """Split a Go call's argument text on top-level commas."""
    args: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    current: list[str] = []
    for char in text:
        if quote is not None:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\" and quote != "`":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'`":
            quote = char
            current.append(char)
        elif char in "([{":
            depth += 1
            current.append(char)
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
            current.append(char)
        elif char == "," and depth == 0:
            args.append("".join(current))
            current = []
        else:
            current.append(char)
    args.append("".join(current))
    return args


def _go_strip_comments(
    line: str, in_block: bool = False, in_raw: bool = False
) -> tuple[str, bool, bool]:
    """Remove `//` and `/* */` comments from a Go line,
    carrying an unclosed block comment (and an unclosed
    raw string, whose comment markers are literal text)
    across lines, and leaving comment markers inside
    string, raw-string and rune literals intact, so a
    chain dot or an open argument list hiding behind a
    trailing or multi-line comment is still seen — and
    the comment cannot swallow the continuation joined
    onto the line, nor flag a sink written inside it."""
    out: list[str] = []
    quote: str | None = "`" if in_raw else None
    escaped = False
    index = 0
    while index < len(line):
        if in_block:
            end = line.find("*/", index)
            if end == -1:
                return "".join(out), True, False
            out.append(" ")
            index = end + 2
            in_block = False
            continue
        char = line[index]
        if quote is not None:
            out.append(char)
            if escaped:
                escaped = False
            elif char == "\\" and quote != "`":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in "\"'`":
            quote = char
            out.append(char)
            index += 1
        elif line.startswith("//", index):
            break
        elif line.startswith("/*", index):
            end = line.find("*/", index + 2)
            if end == -1:
                out.append(" ")
                return "".join(out), True, False
            out.append(" ")
            index = end + 2
        else:
            out.append(char)
            index += 1
    return "".join(out), False, quote == "`"


def _go_statements(line: str) -> list[str]:
    """Split a Go line into `;`-separated statements, keeping
    semicolons inside string, raw-string and rune literals
    and inside parentheses and brackets intact, so an
    assignment and its sink on one line — x :=
    r.FormValue("x"); w.Write([]byte(x)) — are seen in
    order instead of the sink check running before the
    assignment taints x for the whole line. A for header
    splits too, but its fragments never match an
    assignment or a sink, so the split is harmless there.
    A semicolon inside an anonymous struct or interface
    type — var s struct { *http.Client; Getter } — is a
    field separator, not a statement separator, so it
    stays intact or the type it spells seeds nothing."""
    statements: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    depth = 0
    # Open braces, True for a struct/interface type
    # brace whose semicolons separate fields.
    braces: list[bool] = []
    for char in line:
        if quote is not None:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\" and quote != "`":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'`":
            quote = char
            current.append(char)
        elif char in "([":
            depth += 1
            current.append(char)
        elif char in ")]":
            depth = max(0, depth - 1)
            current.append(char)
        elif char == "{":
            braces.append(bool(re.search(
                r"\b(?:struct|interface)\s*$",
                "".join(current),
            )))
            current.append(char)
        elif char == "}":
            if braces:
                braces.pop()
            current.append(char)
        elif char == ";" and depth == 0 and not any(braces):
            statements.append("".join(current))
            current = []
            braces = []
        else:
            current.append(char)
    if current:
        statements.append("".join(current))
    return statements


def _go_range_header_split(statement: str) -> list[str]:
    """Split a range header riding after a block
    brace or a case colon — { for _, cl := range
    cls { ... } } or case 1: for _, cl := range
    cls { ... } — from its prefix, so the header
    walks as its own statement and the anchored
    range patterns seed its element exactly as
    the same header on its own line does; riding
    the prefix, every range pattern missed it
    and the element reached a request-named
    target clean. The prefix walks first, so
    its brace depth and clause binding land
    before the header reads them."""
    masked = _GO_STRING_LITERAL.sub(
        lambda match: " " * len(match.group(0)), statement
    )
    pattern = re.compile(
        r"(?:[A-Za-z_]\w*\s*:\s*)?for\s+"
        r"(?:[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)?"
        r"\s*:?=\s*)?range\b"
    )
    pos = 0
    while True:
        match = pattern.search(masked, pos)
        if match is None:
            return [statement]
        prefix = statement[:match.start()]
        stripped = prefix.rstrip()
        if stripped and stripped[-1] in "{:" and not (
            stripped[-1] == ":" and not re.search(
                r"\b(?:case\b[^;{]*|default\s*):$",
                masked[:match.start()].rstrip(),
            )
        ):
            return (
                _go_range_header_split(prefix)
                + [statement[match.start():]]
            )
        # A rejected match may have swallowed the
        # header as a label — case <-ch: for reads
        # ch: as one — so retry inside it.
        pos = match.start() + 1


def _go_range_body_split(statement: str) -> list[str]:
    """Split a range statement at its body
    brace, so a body riding on the range
    line — for _, ch := range chs {
    get := <-ch; get(v) } — is walked as
    its own statement after the range
    seeding, exactly as the same body on
    the next line is; riding the header
    statement, its first declaration never
    reached the assignment walk and the
    sink after it audited clean. The body
    brace is the first unmatched opening
    brace: a composite literal or closure
    in the ranged expression closes before
    it. A nested range
    body splits the same way."""
    if not re.match(
        r"\s*(?:[A-Za-z_]\w*\s*:\s*)?for\s+"
        r"(?:[^;{]*?\s*:?=\s*)?range\b",
        statement,
    ):
        return [statement]
    # Candidate body braces open at the top
    # level; a literal or closure brace in
    # the ranged expression is followed by
    # the body brace after its own close,
    # so the body brace is the first
    # candidate whose close is not followed
    # by another opening brace, or the
    # first candidate the statement leaves
    # unclosed.
    candidates: list[list[int | None]] = []
    stack: list[int] = []
    paren_depth = 0
    bracket_depth = 0
    quote: str | None = None
    escaped = False
    for index, char in enumerate(statement):
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\" and quote != "`":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'`":
            quote = char
        elif char == "(":
            paren_depth += 1
        elif char == ")":
            paren_depth = max(0, paren_depth - 1)
        elif char == "[":
            bracket_depth += 1
        elif char == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif char == "{":
            if (
                not stack
                and paren_depth == 0
                and bracket_depth == 0
            ):
                candidates.append([index, None])
            stack.append(index)
        elif char == "}" and stack:
            opening = stack.pop()
            if not stack and candidates and (
                candidates[-1][0] == opening
            ):
                candidates[-1][1] = index
    split = None
    for opening, closing in candidates:
        if closing is None:
            split = opening + 1
            break
        rest = statement[closing + 1:].lstrip()
        if not rest.startswith("{"):
            split = opening + 1
            break
    if split is None:
        return [statement]
    body = statement[split:]
    if body.strip() in ("", "}"):
        return [statement]
    return [statement[:split]] + _go_range_body_split(body)


def _go_body_brace_index(text: str) -> int:
    """Index of a func body's opening brace in the
    text after its parameter list, or -1. An
    anonymous struct or interface result type —
    func mk() struct { *http.Client; Getter } { —
    opens its own brace first, so that brace and
    its matching close are skipped or the result
    type truncates to the bare keyword."""
    quote: str | None = None
    escaped = False
    type_depth = 0
    for index, char in enumerate(text):
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\" and quote != "`":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'`":
            quote = char
        elif char == "{":
            if type_depth or re.search(
                r"\b(?:struct|interface)\s*$", text[:index]
            ):
                type_depth += 1
            else:
                return index
        elif char == "}" and type_depth:
            type_depth -= 1
    return -1


_GO_NETWORK_TYPES = {
    "http.Client": "client",
    "net.Dialer": "dialer",
    "net.Resolver": "resolver",
}
def _go_balanced_parens(
    text: str, start: int,
) -> tuple[str, int] | None:
    """The text inside the parenthesis opened just
    before start, and the index just past its
    closing parenthesis."""
    depth = 1
    index = start
    while index < len(text) and depth:
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
        index += 1
    if depth:
        return None
    return text[start:index - 1], index


def _go_typed_list_slots(
    inner: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
) -> list[tuple[list[str], tuple[str, bool] | None]]:
    """Slots of a parameter or result list, in order.

    Each slot is its names (empty for an unnamed
    result) and the network kind its type names, if
    any. Grouped names share one slot's type; a
    bare name left without a typed partner is an
    unnamed result of that type, so an alias result
    (MyClient, error) reads as the client it names
    while a grouped named result (a, cl *MyClient)
    names both variables."""
    slots: list[tuple[list[str], tuple[str, bool] | None]] = []
    pending: list[str] = []

    def flush_pending() -> None:
        for name in pending:
            slots.append(
                ([], _go_param_type_kind(name, alias_kinds))
            )
        pending.clear()

    for part in _go_split_args(inner):
        part = part.strip()
        if not part:
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", part):
            pending.append(part)
            continue
        typed = re.match(
            r"^([A-Za-z_]\w*)\s+(.+)$", part, re.DOTALL
        )
        if typed is not None and typed.group(1) not in (
            "chan", "func", "interface", "map", "struct",
        ):
            names = [*pending, typed.group(1)]
            pending = []
            slots.append((
                names,
                _go_param_type_kind(
                    typed.group(2), alias_kinds
                ),
            ))
            continue
        flush_pending()
        slots.append(
            ([], _go_param_type_kind(part, alias_kinds))
        )
    flush_pending()
    return slots


def _go_helper_return_kinds(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]] | None = None,
    *,
    collection: bool = False,
) -> dict[str, tuple[str, int]]:
    """Map helper names to the network value they return.

    A helper declared to return a standard client,
    dialer or resolver — func newClient() *http.Client,
    the (client, error) pair, a named result, a
    method spelling, or an alias of the value or of
    a collection of it — hands back that value
    whatever its body builds, so a caller holding
    the result holds the sink. The result index is
    kept for the pair spelling. A name declared
    with conflicting results is dropped rather than
    guessed."""
    alias_kinds = alias_kinds or {}
    kinds: dict[str, tuple[str, int] | None] = {}
    for match in re.finditer(
        r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
        r"\s*(?:\[[^\]]*\])?\s*\(",
        text,
    ):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        rest = text[balanced[1]:balanced[1] + 300]
        brace = _go_body_brace_index(rest)
        signature = rest[:brace] if brace >= 0 else rest
        if "func" in signature:
            continue
        signature = signature.strip()
        found: tuple[str, int] | None = None
        if signature.startswith("(") and signature.endswith(")"):
            position = 0
            for names, kind in _go_typed_list_slots(
                signature[1:-1], alias_kinds
            ):
                if kind is not None and kind[1] == collection:
                    found = (kind[0], position)
                    break
                position += max(len(names), 1)
        else:
            kind = _go_param_type_kind(signature, alias_kinds)
            if kind is not None and kind[1] == collection:
                found = (kind[0], 0)
        if found is None:
            continue
        name = match.group(1)
        if name in kinds and kinds[name] != found:
            kinds[name] = None
        else:
            kinds[name] = found
    return {
        name: kind for name, kind in kinds.items() if kind is not None
    }


def _go_struct_field_kinds(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]] | None = None,
    *,
    collection: bool = False,
) -> dict[str, str]:
    """Map struct field names to their network type.

    A field declared fetch *http.Client (or the
    dialer and resolver twins, an alias of the
    value, a collection of it, or an alias of that
    collection) is that value on any receiver of
    the struct, so s.fetch is the sink without an
    assignment to remember. A field name declared
    with conflicting types in different structs is
    dropped rather than guessed."""
    alias_kinds = alias_kinds or {}
    kinds: dict[str, str | None] = {}
    for match in re.finditer(r"\bstruct\s*\{", text):
        depth = 1
        index = match.end()
        while index < len(text) and depth:
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
            index += 1
        body = text[match.end():index - 1]
        for declaration in re.split(r"[;\n]", body):
            field_match = re.match(
                r"\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+(.+)$",
                declaration.strip(),
            )
            if field_match is None:
                continue
            type_text = field_match.group(2).split("`")[0].strip()
            kind = _go_param_type_kind(type_text, alias_kinds)
            if kind is None or kind[1] != collection:
                continue
            for name in field_match.group(1).split(","):
                name = name.strip()
                if name in kinds and kinds[name] != kind[0]:
                    kinds[name] = None
                else:
                    kinds[name] = kind[0]
    return {
        name: kind for name, kind in kinds.items() if kind is not None
    }


def _go_network_alias_kinds(
    text: str,
) -> dict[str, tuple[str, bool, bool]]:
    """Map type alias names to their network type.

    An alias declared type MyClient = http.Client (or
    the pointer, slice, array and map spellings, in a
    grouped declaration or through another alias) is
    that value under another name, so a parameter
    typed with the alias holds the sink. The tuple is
    (kind, collection, pointer). A name declared with
    conflicting types is dropped rather than guessed.
    A defined scalar type (no =) is not an alias and
    keeps its own methods, so it is not mapped; a
    defined collection type — type Clients
    []*http.Client — still holds exactly those
    elements, so ranging or indexing it hands back
    the value itself and it maps as a collection,
    through a chain of named collections included."""
    declarations: list[tuple[str, str, bool]] = [
        (match.group(1), match.group(3), bool(match.group(2)))
        for match in re.finditer(
            r"\btype\s+([A-Za-z_]\w*)\s*(=)?\s*([^\n;]+)", text
        )
    ]
    for match in re.finditer(r"\btype\s*\(", text):
        depth = 1
        index = match.end()
        while index < len(text) and depth:
            if text[index] == "(":
                depth += 1
            elif text[index] == ")":
                depth -= 1
            index += 1
        if depth:
            continue
        for declaration in re.split(
            r"[;\n]", text[match.end():index - 1]
        ):
            grouped = re.match(
                r"\s*([A-Za-z_]\w*)\s*(=)?\s*(.+)$", declaration
            )
            if grouped is not None:
                declarations.append((
                    grouped.group(1), grouped.group(3),
                    bool(grouped.group(2)),
                ))

    def classify(
        rhs: str,
        known: dict[str, tuple[str, bool, bool]],
        is_alias: bool,
    ) -> tuple[str, bool, bool] | None:
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            value = value[1:-1].strip()
        collection = re.fullmatch(
            r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*"
            r"(\*?)\s*(http\.Client|net\.Dialer"
            r"|net\.Resolver|[A-Za-z_]\w*)",
            value,
        )
        if collection is not None:
            element = collection.group(2)
            if element in _GO_NETWORK_TYPES:
                return (_GO_NETWORK_TYPES[element], True, False)
            alias = known.get(element)
            if alias is not None and not alias[1] and not (
                collection.group(1) and alias[2]
            ):
                return (alias[0], True, False)
            return None
        scalar = re.fullmatch(
            r"(\*?)\s*(http\.Client|net\.Dialer"
            r"|net\.Resolver|[A-Za-z_]\w*)",
            value,
        )
        if scalar is None:
            return None
        name = scalar.group(2)
        if name in _GO_NETWORK_TYPES:
            if not is_alias:
                return None
            return (
                _GO_NETWORK_TYPES[name],
                False,
                bool(scalar.group(1)),
            )
        alias = known.get(name)
        if alias is None:
            return None
        if alias[1]:
            # A named collection under another name,
            # alias or defined, holds the same
            # elements; a pointer to it holds none.
            if scalar.group(1):
                return None
            return alias
        if not is_alias:
            return None
        if scalar.group(1) and alias[2]:
            return None
        return (
            alias[0],
            False,
            alias[2] or bool(scalar.group(1)),
        )

    kinds: dict[str, tuple[str, bool, bool] | None] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        known = {
            name: kind
            for name, kind in kinds.items() if kind is not None
        }
        for name, rhs, is_alias in declarations:
            found = classify(rhs, known, is_alias)
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items() if kind is not None
    }


def _go_param_type_kind(
    typ: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
) -> tuple[str, bool] | None:
    """The network kind a parameter type names, if any,
    and whether the parameter holds a collection of
    that value. A variadic parameter holds a slice of
    its element type inside the function."""
    value = typ.strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    variadic = value.startswith("...")
    if variadic:
        value = value[3:].strip()
    collection = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*"
        r"(\*?)\s*(http\.Client|net\.Dialer"
        r"|net\.Resolver|[A-Za-z_]\w*)",
        value,
    )
    if collection is not None:
        if variadic:
            return None
        element = collection.group(2)
        if element in _GO_NETWORK_TYPES:
            return (_GO_NETWORK_TYPES[element], True)
        alias = alias_kinds.get(element)
        if (
            alias is not None and not alias[1]
            and not (collection.group(1) and alias[2])
        ):
            return (alias[0], True)
        return None
    scalar = re.fullmatch(
        r"\*?\s*(http\.Client|net\.Dialer|net\.Resolver)",
        value,
    )
    if scalar is not None:
        return (_GO_NETWORK_TYPES[scalar.group(1)], variadic)
    alias = re.fullmatch(r"(\*?)\s*([A-Za-z_]\w*)", value)
    if alias is None:
        return None
    found = alias_kinds.get(alias.group(2))
    if found is None:
        return None
    kind, is_collection, is_pointer = found
    if is_collection:
        if alias.group(1) or variadic:
            return None
        return (kind, True)
    if alias.group(1) and is_pointer:
        return None
    return (kind, variadic)

def _go_nested_collection_kinds(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    interface_type_map: dict[str, tuple],
    reconcile: tuple | None = None,
) -> tuple[dict[str, str], dict[str, frozenset]]:
    """Map named nested collection types to the
    sink their inner collection holds: type
    Nested [][]*http.Client, a map or array
    spelling, a collection of a named
    collection or of an interface collection,
    an alias or defined chain of one. Ranging
    the named type hands back the inner
    collection exactly as ranging the unnamed
    nested literal does. A name declared with
    conflicting types is dropped."""
    declarations = _go_full_type_declarations(text)
    empty = (None, None)

    def classify(rhs, known):
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            value = value[1:-1].strip()
        outer = re.fullmatch(
            r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
            r"\s*(.+)",
            value,
            re.DOTALL,
        )
        if outer is not None:
            inner = outer.group(1).strip()
            kind = None
            param = _go_param_type_kind(inner, alias_kinds)
            if param is not None and param[1]:
                kind = param[0]
            methods = None
            entry = _go_interface_type_entry(
                inner, interface_type_map, reconcile
            )
            if entry is not None and entry[1]:
                methods = entry[0]
            if kind is None and methods is None:
                return empty
            return (kind, methods)
        bare = re.fullmatch(r"[A-Za-z_]\w*", value)
        if bare is not None:
            # A chain through another named type
            # settles once that name does; an
            # unknown name is no verdict yet.
            return known.get(value)
        return empty

    kinds: dict[str, tuple | None] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        known = {
            name: kind
            for name, kind in kinds.items()
            if kind is not None
        }
        for name, rhs in declarations:
            found = classify(rhs, known)
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    network = {
        name: kind[0]
        for name, kind in kinds.items()
        if kind is not None and kind[0] is not None
    }
    interface = {
        name: kind[1]
        for name, kind in kinds.items()
        if kind is not None and kind[1] is not None
    }
    return network, interface


def _go_map_key_collection_kinds(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    interface_type_map: dict[str, tuple],
    reconcile: tuple | None = None,
    embedded_type_map: dict | None = None,
) -> tuple[dict[str, frozenset], dict[str, frozenset]]:
    """Map named map types to the sink their key
    holds: type Keys map[*http.Client]string, an
    interface key, a struct embedding the sink
    as its key, an alias or defined chain of
    one. Ranging the named type binds the key —
    under a single name, or as the first of two
    names — exactly as ranging the unnamed map
    literal does. A name declared with
    conflicting types is dropped."""
    declarations = _go_full_type_declarations(text)
    empty = (frozenset(), None)

    def classify(rhs, known):
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            value = value[1:-1].strip()
        outer = re.fullmatch(
            r"map\s*\[([^\]]+)\]\s*(.+)",
            value,
            re.DOTALL,
        )
        if outer is not None:
            key = outer.group(1).strip()
            kinds = set()
            param = _go_param_type_kind(key, alias_kinds)
            if param is not None and not param[1]:
                kinds.add(param[0])
            embedded = _go_embedded_type_kind(
                key, embedded_type_map or {},
                alias_kinds, reconcile,
            )
            if embedded is not None and not embedded[1]:
                kinds.update(embedded[0])
            methods = None
            entry = _go_interface_type_entry(
                key, interface_type_map, reconcile
            )
            if entry is not None and not entry[1]:
                methods = entry[0]
            if not kinds and methods is None:
                return empty
            return (frozenset(kinds), methods)
        bare = re.fullmatch(r"[A-Za-z_]\w*", value)
        if bare is not None:
            # A chain through another named type
            # settles once that name does; an
            # unknown name is no verdict yet.
            return known.get(value)
        return empty

    kinds: dict[str, tuple | None] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        known = {
            name: kind
            for name, kind in kinds.items()
            if kind is not None
        }
        for name, rhs in declarations:
            found = classify(rhs, known)
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    network = {
        name: kind[0]
        for name, kind in kinds.items()
        if kind is not None and kind[0]
    }
    interface = {
        name: kind[1]
        for name, kind in kinds.items()
        if kind is not None and kind[1] is not None
    }
    return network, interface


def _go_unnamed_map_key_kinds(
    type_text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    interface_type_map: dict[str, tuple],
    embedded_type_map: dict | None = None,
    reconcile: tuple | None = None,
) -> tuple[frozenset, frozenset | None] | None:
    """Sink an unnamed map type holds in its key,
    as (network kinds, interface methods):
    map[*http.Client]string, an interface key, or
    a struct embedding the sink as its key. A map
    holding the sink only in its value, another
    package's key and a defined key seed nothing."""
    value = type_text.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    outer = re.fullmatch(
        r"map\s*\[([^\]]+)\]\s*(.+)", value, re.DOTALL
    )
    if outer is None:
        return None
    key = outer.group(1).strip()
    kinds = set()
    param = _go_param_type_kind(key, alias_kinds)
    if param is not None and not param[1]:
        kinds.add(param[0])
    embedded = _go_embedded_type_kind(
        key, embedded_type_map or {}, alias_kinds, reconcile
    )
    if embedded is not None and not embedded[1]:
        kinds.update(embedded[0])
    methods = None
    entry = _go_interface_type_entry(
        key, interface_type_map, reconcile
    )
    if entry is not None and not entry[1]:
        methods = entry[0]
    if not kinds and methods is None:
        return None
    return frozenset(kinds), methods


def _go_unnamed_map_expr_kinds(
    rhs: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    interface_type_map: dict[str, tuple],
    embedded_type_map: dict | None = None,
    reconcile: tuple | None = None,
) -> tuple[frozenset, frozenset | None] | None:
    """Sink an unnamed map expression holds in its
    key: its literal, make or conversion spelling,
    or the bare type a range header leaves behind.
    An element read off the literal is the value,
    not the map, and seeds nothing here."""
    value = rhs.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if ".(" in inner:
            break
        value = inner
    if re.search(r"\}\s*\[[^\]]*\]\s*$", value):
        return None
    made = re.match(r"make\s*\(\s*", value)
    if made is not None:
        parts = _go_split_args(value[made.end():])
        if not parts:
            return None
        return _go_unnamed_map_key_kinds(
            parts[0], alias_kinds, interface_type_map,
            embedded_type_map, reconcile,
        )
    outer = re.match(r"&?\s*map\s*\[([^\]]+)\]\s*(.+)$", value, re.DOTALL)
    if outer is None:
        return None
    return _go_unnamed_map_key_kinds(
        value.lstrip("&").strip(), alias_kinds,
        interface_type_map, embedded_type_map, reconcile,
    )


def _go_helper_call_name(rhs: str) -> str | None:
    """Name a plain or selector helper call
    invokes, or None when the expression is
    no such call."""
    value = rhs.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if ".(" in inner:
            break
        value = inner
    match = re.fullmatch(
        r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)",
        value,
        re.DOTALL,
    )
    return match.group(1) if match is not None else None


def _go_package_var_declarations(
    text: str,
) -> list[tuple[list[str], str, str]]:
    """Package-level var declarations as (names,
    type text, initializer): plain, grouped and
    multi-name spellings at depth zero only."""
    declarations: list[tuple[list[str], str, str]] = []

    def add(declaration: str) -> None:
        match = re.match(
            r"^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
            r"\s+(.+)$",
            declaration.strip(),
            re.DOTALL,
        )
        if match is None:
            return
        type_text, _eq, rhs = match.group(2).partition("=")
        declarations.append((
            [name.strip() for name in match.group(1).split(",")],
            type_text.strip(),
            rhs.strip(),
        ))

    depth = 0
    in_var_block = False
    for raw_line in text.splitlines():
        line = _GO_STRING_LITERAL.sub('""', raw_line)
        line = line.split("//", 1)[0]
        stripped = line.strip()
        if depth == 0:
            for statement in stripped.split(";"):
                statement = statement.strip()
                if in_var_block:
                    if statement == ")":
                        in_var_block = False
                    elif statement.startswith(")"):
                        in_var_block = False
                    else:
                        if statement.endswith(")") and (
                            statement.count(")")
                            > statement.count("(")
                        ):
                            statement = statement[:-1].strip()
                            in_var_block = False
                        add(statement)
                elif re.fullmatch(r"var\s*\(", statement):
                    in_var_block = True
                elif statement.startswith("var ("):
                    rest = statement[5:].strip()
                    if rest.endswith(")") and (
                        rest.count(")") > rest.count("(")
                    ):
                        add(rest[:-1])
                    else:
                        in_var_block = True
                        if rest:
                            add(rest)
                elif statement.startswith("var "):
                    add(statement[4:])
        depth = max(
            0, depth + line.count("{") - line.count("}")
        )
    return declarations


def _go_package_vars_by_classifier(text: str, classify):
    """Package-level vars a classifier accepts, by
    name. A name also declared at package level
    with any other type, or with a conflicting
    entry, is dropped rather than guessed; an
    initializer naming another package var
    settles once that name does. The classifier
    also receives the name's position, so one
    helper call handing back a pair seeds the
    name at the result's own index."""
    declarations = _go_package_var_declarations(text)
    declared = {
        name for names, _type, _rhs in declarations
        for name in names
    }
    found: dict = {}
    dropped: set[str] = set()
    pending = list(declarations)
    for _ in range(len(declarations) + 1):
        if not pending:
            break
        deferred = []
        progressed = False
        for names, type_text, rhs in pending:
            parts = _go_split_args(rhs) if rhs else []
            per_name = (
                len(names) > 1 and not type_text
                and len(parts) == len(names)
            )
            entries = []
            wait = False
            for index, _name in enumerate(names):
                entry_rhs = parts[index] if per_name else rhs
                referenced = (
                    set(re.findall(
                        r"[A-Za-z_]\w*", entry_rhs
                    )) & declared
                ) - set(names)
                if not type_text and any(
                    ref not in found and ref not in dropped
                    for ref in referenced
                ):
                    # A copy, append or element read
                    # naming another package var
                    # settles once that name does,
                    # whichever order they are
                    # declared in.
                    wait = True
                entries.append(
                    classify(
                        type_text, entry_rhs, found,
                        0 if per_name else index,
                    )
                )
            if wait:
                deferred.append((names, type_text, rhs))
                continue
            progressed = True
            for name, entry in zip(names, entries, strict=True):
                if not name or name == "_":
                    continue
                if entry is None or (
                    name in found and found[name] != entry
                ):
                    dropped.add(name)
                    found.pop(name, None)
                elif name not in dropped:
                    found[name] = entry
        pending = deferred
        if not progressed:
            break
    for names, _type_text, _rhs in pending:
        for name in names:
            dropped.add(name)
            found.pop(name, None)
    return found


def _go_package_embedded_collection_vars(
    text: str,
    embedded_type_map: dict,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    reconcile: tuple | None = None,
    helper_embedded=None,
) -> dict[str, frozenset]:
    """Package-level vars holding a collection of
    a struct embedding the sink: typed as the
    named or unnamed collection, or initialized
    from its literal, make, conversion, a helper
    returning one, or another such package var.
    Ranging or indexing the var in a body hands
    back the promoted sink exactly as the local
    spelling does."""

    def classify(type_text, rhs, known, index=0):
        if type_text:
            found = _go_embedded_type_kind(
                type_text, embedded_type_map, alias_kinds,
                reconcile,
            )
            if found is not None and found[1]:
                return found[0]
            return None
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            value = value[1:-1].strip()
        if re.search(r"\}\s*\[[^\]]*\]\s*$", value):
            return None
        bare = value.lstrip("&").strip()
        if re.fullmatch(r"[A-Za-z_]\w*", bare):
            return known.get(bare)
        made = re.match(r"make\s*\(\s*", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                found = _go_embedded_type_kind(
                    parts[0], embedded_type_map, alias_kinds,
                    reconcile,
                )
                if found is not None and found[1]:
                    return found[0]
            return None
        append = re.match(r"append\s*\(\s*", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                return classify("", parts[0], known)
            return None
        anonymous = re.match(
            r"&?\s*((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
            r"\s*\*?\s*)(struct\s*\{)",
            value,
        )
        if anonymous is not None:
            balanced = _go_balanced_braces(
                value, anonymous.end()
            )
            if balanced is not None and value[
                balanced[1]:
            ].lstrip().startswith(("{", "(")):
                found = _go_embedded_type_kind(
                    value[:balanced[1]].lstrip("&").strip(),
                    embedded_type_map, alias_kinds, reconcile,
                )
                if found is not None and found[1]:
                    return found[0]
            return None
        collection = re.match(
            r"&?\s*((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
            r"\s*\*?\s*[A-Za-z_]\w*(?:\[[^\]]*\])?)"
            r"\s*(?:\{|\()",
            value,
        )
        if collection is not None:
            found = _go_embedded_type_kind(
                collection.group(1), embedded_type_map,
                alias_kinds, reconcile,
            )
            if found is not None and found[1]:
                return found[0]
            return None
        named = re.match(
            r"&?\s*([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*(?:\{|\()",
            value,
        )
        if named is not None:
            entry = embedded_type_map.get(named.group(1))
            if entry is not None and entry[1] and not entry[2]:
                return entry[0]
        helper = _go_helper_call_name(value)
        if helper is not None and helper_embedded:
            found = helper_embedded.get(helper)
            if (
                found is not None and found[2]
                and found[1] == index
            ):
                return found[0]
        return None

    return _go_package_vars_by_classifier(text, classify)


def _go_package_unnamed_map_vars(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    interface_type_map: dict[str, tuple],
    embedded_type_map: dict | None = None,
    reconcile: tuple | None = None,
    helper_map_key=None,
    helper_interface_map_key=None,
) -> tuple[dict[str, frozenset], dict[str, frozenset]]:
    """Package-level vars typed or initialized as
    an unnamed map holding the sink in its key,
    or initialized from a helper returning such
    a map named or unnamed, as (network kinds,
    interface methods) by name; ranging the var
    binds that key exactly as ranging the named
    map type does."""

    def classify(type_text, rhs, known, index=0):
        if type_text:
            return _go_unnamed_map_key_kinds(
                type_text, alias_kinds, interface_type_map,
                embedded_type_map, reconcile,
            )
        bare = rhs.strip().lstrip("&").strip()
        if re.fullmatch(r"[A-Za-z_]\w*", bare):
            return known.get(bare)
        entry = _go_unnamed_map_expr_kinds(
            rhs, alias_kinds, interface_type_map,
            embedded_type_map, reconcile,
        )
        if entry is not None:
            return entry
        helper = _go_helper_call_name(rhs)
        if helper is None:
            return None
        kinds = None
        found = (helper_map_key or {}).get(helper)
        if found is not None and found[1] == index:
            kinds = found[0]
        methods = None
        found_i = (helper_interface_map_key or {}).get(
            helper
        )
        if found_i is not None and found_i[1] == index:
            methods = found_i[0]
        if not kinds and methods is None:
            return None
        return frozenset(kinds or ()), methods

    found = _go_package_vars_by_classifier(text, classify)
    network = {
        name: entry[0] for name, entry in found.items()
        if entry[0]
    }
    interface = {
        name: entry[1] for name, entry in found.items()
        if entry[1] is not None
    }
    return network, interface


def _go_plain_collection_type_entry(
    type_text, alias_kinds, interface_type_map, reconcile=None
):
    """Sink a plain collection type holds in its
    element, as (network kinds, interface
    methods): []*http.Client, a named or alias
    collection of one, or a collection of an
    interface carrying the sink signature. A
    nested collection, a map holding the sink
    only in its key, another package's element
    and a defined element seed nothing here."""
    kinds = set()
    param = _go_param_type_kind(type_text, alias_kinds)
    if param is not None and param[1]:
        kinds.add(param[0])
    methods = None
    entry = _go_interface_type_entry(
        type_text, interface_type_map, reconcile
    )
    if entry is not None and entry[1]:
        methods = entry[0]
    if not kinds and methods is None:
        return None
    return frozenset(kinds), methods


def _go_scalar_type_entry(
    type_text,
    alias_kinds,
    interface_type_map,
    embedded_type_map=None,
    reconcile=None,
    *,
    conversion=False,
):
    """Sink a scalar type holds, as (network
    kinds, interface methods): *http.Client or
    its alias, a struct embedding the sink, or
    an interface carrying its signature. A
    collection of one, another package's value
    and a defined scalar seed nothing here; a
    conversion to the plain value itself is
    likewise no seed, matching the local
    spelling, while a conversion to the
    embedding struct or the interface is."""
    kinds = set()
    if not conversion:
        param = _go_param_type_kind(type_text, alias_kinds)
        if param is not None and not param[1]:
            kinds.add(param[0])
    embedded = _go_embedded_type_kind(
        type_text, embedded_type_map or {},
        alias_kinds, reconcile,
    )
    if embedded is not None and not embedded[1]:
        kinds.update(embedded[0])
    methods = None
    entry = _go_interface_type_entry(
        type_text, interface_type_map, reconcile
    )
    if entry is not None and not entry[1]:
        methods = entry[0]
    if not kinds and methods is None:
        return None
    return frozenset(kinds), methods


def _go_package_var_expr_type(value):
    """Type a package initializer spells, as
    (type text, is-conversion): a literal or
    conversion under a named, unnamed
    collection or anonymous struct type. A
    plain call names no type here unless the
    name is such a type, which the caller
    settles."""
    value = value.strip().lstrip("&").strip()
    anonymous = re.match(
        r"((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
        r"\s*\*?\s*)?(struct\s*\{)",
        value,
    )
    if anonymous is not None:
        balanced = _go_balanced_braces(
            value, anonymous.end()
        )
        if balanced is not None:
            rest = value[balanced[1]:].lstrip()
            if rest.startswith(("{", "(")):
                return (
                    value[:balanced[1]].strip(),
                    rest.startswith("("),
                )
        return None
    collection = re.match(
        r"((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
        r"\s*\*?\s*[A-Za-z_]\w*"
        r"(?:\.[A-Za-z_]\w*)?)\s*(\{|\()",
        value,
    )
    if collection is not None:
        return collection.group(1), collection.group(2) == "("
    named = re.match(
        r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)"
        r"(?:\[[^\]]*\])?\s*(\{|\()",
        value,
    )
    if named is not None and named.group(1) not in (
        "make", "new", "append",
    ):
        return named.group(1), named.group(2) == "("
    return None


def _go_scalar_expr_entry(
    rhs,
    known,
    alias_kinds,
    interface_type_map,
    embedded_type_map=None,
    reconcile=None,
    plain_network=None,
    plain_interface=None,
    embedded_collection=None,
):
    """Sink a scalar package initializer hands
    over: its constructor, new, a default
    value, an asserted spelling, a copy of
    another such package var, or an element
    read off a package collection or a
    collection literal."""
    value = rhs.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if ".(" in inner:
            break
        value = inner
    asserted = _go_asserted_type(value)
    if asserted is not None:
        return _go_scalar_type_entry(
            asserted, alias_kinds, interface_type_map,
            embedded_type_map, reconcile,
        )
    bare = value.lstrip("&").strip()
    if bare == "http.DefaultClient":
        return frozenset({"client"}), None
    if bare == "net.DefaultResolver":
        return frozenset({"resolver"}), None
    if re.fullmatch(r"[A-Za-z_]\w*", bare):
        return known.get(bare)
    element = re.fullmatch(
        r"([A-Za-z_]\w*)\s*\[[^\]:]*\]", bare
    )
    if element is not None:
        name = element.group(1)
        kinds = set()
        plain = (plain_network or {}).get(name)
        if plain:
            kinds.update(plain)
        embedded = (embedded_collection or {}).get(name)
        if embedded:
            kinds.update(embedded)
        methods = (plain_interface or {}).get(name)
        if not kinds and methods is None:
            return None
        return frozenset(kinds), methods
    made_new = re.match(r"new\s*\(\s*(.+)\)$", value, re.DOTALL)
    if made_new is not None:
        return _go_scalar_type_entry(
            made_new.group(1), alias_kinds,
            interface_type_map, embedded_type_map,
            reconcile,
        )
    literal_element = re.match(
        r"^(.*\})\s*\[[^\]:]*\]\s*$", value, re.DOTALL
    )
    if literal_element is not None:
        spelled = _go_package_var_expr_type(
            literal_element.group(1)
        )
        if spelled is None:
            return None
        entry = _go_plain_collection_type_entry(
            spelled[0], alias_kinds,
            interface_type_map, reconcile,
        )
        if entry is not None:
            return entry
        embedded = _go_embedded_type_kind(
            spelled[0], embedded_type_map or {},
            alias_kinds, reconcile,
        )
        if embedded is not None and embedded[1]:
            return embedded[0], None
        return None
    spelled = _go_package_var_expr_type(value)
    if spelled is None:
        return None
    return _go_scalar_type_entry(
        spelled[0], alias_kinds, interface_type_map,
        embedded_type_map, reconcile,
        conversion=spelled[1],
    )


def _go_plain_collection_expr_entry(
    rhs, known, alias_kinds, interface_type_map,
    reconcile=None,
):
    """Sink a plain collection package
    initializer holds in its element: its
    literal, make, conversion or asserted
    spelling, a copy or slice of another such
    package var, or an append onto one (or of
    the value itself). An element read off it
    is the scalar, not the collection."""
    value = rhs.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if ".(" in inner:
            break
        value = inner
    asserted = _go_asserted_type(value)
    if asserted is not None:
        return _go_plain_collection_type_entry(
            asserted, alias_kinds, interface_type_map,
            reconcile,
        )
    bare = value.lstrip("&").strip()
    if re.fullmatch(r"[A-Za-z_]\w*", bare):
        return known.get(bare)
    sliced = re.fullmatch(
        r"([A-Za-z_]\w*)\s*\[[^\]]*:[^\]]*\]", bare
    )
    if sliced is not None:
        return known.get(sliced.group(1))
    append = re.match(r"append\s*\(\s*", value)
    if append is not None and value.endswith(")"):
        parts = _go_split_args(value[append.end():])
        if not parts:
            return None
        entry = _go_plain_collection_expr_entry(
            parts[0], known, alias_kinds,
            interface_type_map, reconcile,
        )
        if entry is not None:
            return entry
        for part in parts[1:]:
            scalar = _go_scalar_expr_entry(
                part.rstrip(".").strip(), {},
                alias_kinds, interface_type_map,
                reconcile=reconcile,
            )
            if scalar is not None:
                return scalar
        return None
    made = re.match(r"make\s*\(\s*", value)
    if made is not None:
        parts = _go_split_args(value[made.end():])
        if not parts:
            return None
        return _go_plain_collection_type_entry(
            parts[0], alias_kinds, interface_type_map,
            reconcile,
        )
    if re.search(r"\}\s*\[[^\]:]*\]\s*$", value):
        return None
    slice_literal = re.match(
        r"^(.*\})\s*\[[^\]]*:[^\]]*\]\s*$",
        value, re.DOTALL,
    )
    if slice_literal is not None:
        value = slice_literal.group(1)
    spelled = _go_package_var_expr_type(value)
    if spelled is None:
        return None
    return _go_plain_collection_type_entry(
        spelled[0], alias_kinds, interface_type_map,
        reconcile,
    )


def _go_package_plain_collection_vars(
    text,
    alias_kinds,
    interface_type_map,
    reconcile=None,
    helper_collection=None,
    helper_interface=None,
):
    """Package-level vars holding a plain
    collection of the sink, as (network kinds,
    interface methods) by name: typed as the
    named or unnamed collection, or
    initialized from its literal, make,
    conversion, assertion, append, a helper
    returning one, or another such package
    var. Ranging or indexing the var in a body
    hands back the element exactly as the
    local spelling does."""

    def classify(type_text, rhs, known, index=0):
        if type_text:
            return _go_plain_collection_type_entry(
                type_text, alias_kinds,
                interface_type_map, reconcile,
            )
        entry = _go_plain_collection_expr_entry(
            rhs, known, alias_kinds,
            interface_type_map, reconcile,
        )
        if entry is not None:
            return entry
        helper = _go_helper_call_name(rhs)
        if helper is None:
            return None
        kinds = set()
        found = (helper_collection or {}).get(helper)
        if found is not None and found[1] == index:
            kinds.add(found[0])
        methods = None
        found_i = (helper_interface or {}).get(helper)
        if (
            found_i is not None and found_i[2]
            and found_i[1] == index
        ):
            methods = found_i[0]
        if not kinds and methods is None:
            return None
        return frozenset(kinds), methods

    found = _go_package_vars_by_classifier(text, classify)
    network = {
        name: entry[0] for name, entry in found.items()
        if entry[0]
    }
    interface = {
        name: entry[1] for name, entry in found.items()
        if entry[1] is not None
    }
    return network, interface


def _go_package_scalar_vars(
    text,
    alias_kinds,
    interface_type_map,
    embedded_type_map=None,
    reconcile=None,
    plain_network=None,
    plain_interface=None,
    embedded_collection=None,
    helper_kinds=None,
    helper_embedded=None,
    helper_interface=None,
):
    """Package-level vars holding the sink
    itself, as (network kinds, interface
    methods) by name: typed as the plain
    value, its alias, a struct embedding it
    or an interface carrying its signature,
    or initialized from its constructor, new,
    a default value, an assertion, a helper
    returning it, another such package var,
    or an element of a package collection.
    Using the var in a body reaches the sink
    exactly as the local spelling does."""

    def classify(type_text, rhs, known, index=0):
        if type_text:
            return _go_scalar_type_entry(
                type_text, alias_kinds,
                interface_type_map, embedded_type_map,
                reconcile,
            )
        entry = _go_scalar_expr_entry(
            rhs, known, alias_kinds,
            interface_type_map, embedded_type_map,
            reconcile, plain_network, plain_interface,
            embedded_collection,
        )
        if entry is not None:
            return entry
        helper = _go_helper_call_name(rhs)
        if helper is None:
            return None
        kinds = set()
        found = (helper_kinds or {}).get(helper)
        if found is not None and found[1] == index:
            kinds.add(found[0])
        found_e = (helper_embedded or {}).get(helper)
        if (
            found_e is not None and not found_e[2]
            and found_e[1] == index
        ):
            kinds.update(found_e[0])
        methods = None
        found_i = (helper_interface or {}).get(helper)
        if (
            found_i is not None and not found_i[2]
            and found_i[1] == index
        ):
            methods = found_i[0]
        if not kinds and methods is None:
            return None
        return frozenset(kinds), methods

    found = _go_package_vars_by_classifier(text, classify)
    network = {
        name: entry[0] for name, entry in found.items()
        if entry[0]
    }
    interface = {
        name: entry[1] for name, entry in found.items()
        if entry[1] is not None
    }
    return network, interface


def _go_helper_nested_kinds(
    text: str,
    network_map: dict[str, str],
    interface_map: dict[str, frozenset],
    unnamed=None,
) -> tuple[dict[str, tuple[str, int]], dict[str, tuple[frozenset, int]]]:
    """Helpers returning a named nested
    collection, by result index; a name
    declared with conflicting results is
    dropped rather than guessed. An unnamed
    classifier, when given, reads a result
    type spelled out in full — an unnamed
    map type — exactly as the named type
    naming it is read."""
    network: dict[str, tuple[str, int] | None] = {}
    interface: dict[str, tuple[frozenset, int] | None] = {}
    for match in re.finditer(
        r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
        r"\s*(?:\[[^\]]*\])?\s*\(",
        text,
    ):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        rest = text[balanced[1]:balanced[1] + 300]
        brace = _go_body_brace_index(rest)
        signature = rest[:brace] if brace >= 0 else rest
        if "func" in signature:
            continue
        signature = signature.strip()
        slots = []
        if signature.startswith("(") and signature.endswith(")"):
            position = 0
            for names, type_text in _go_typed_list_raw_slots(
                signature[1:-1]
            ):
                slots.append((type_text.strip(), position))
                position += max(len(names), 1)
        elif signature:
            slots.append((signature, 0))
        name = match.group(1)
        for type_text, position in slots:
            entry = (
                unnamed(type_text)
                if unnamed is not None
                and type_text not in network_map
                and type_text not in interface_map
                else None
            )
            net_value = network_map.get(type_text)
            if net_value is None and entry is not None:
                net_value = entry[0] or None
            if net_value is not None:
                found = (net_value, position)
                if name in network and network[name] != found:
                    network[name] = None
                else:
                    network[name] = found
            iface_value = interface_map.get(type_text)
            if iface_value is None and entry is not None:
                iface_value = entry[1]
            if iface_value is not None:
                found_i = (iface_value, position)
                if (
                    name in interface
                    and interface[name] != found_i
                ):
                    interface[name] = None
                else:
                    interface[name] = found_i
    return (
        {
            name: kind
            for name, kind in network.items()
            if kind is not None
        },
        {
            name: kind
            for name, kind in interface.items()
            if kind is not None
        },
    )


def _go_struct_field_nested_kinds(
    text: str,
    network_map: dict[str, str],
    interface_map: dict[str, frozenset],
    unnamed=None,
) -> tuple[dict[str, str], dict[str, frozenset]]:
    """Struct field names declared with a named
    nested collection type, on any receiver; a
    field name declared with conflicting types
    is dropped rather than guessed. An unnamed
    classifier, when given, reads a field type
    spelled out in full exactly as the named
    type naming it is read."""
    network: dict[str, str | None] = {}
    interface: dict[str, frozenset | None] = {}
    for match in re.finditer(r"\bstruct\s*\{", text):
        depth = 1
        index = match.end()
        while index < len(text) and depth:
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
            index += 1
        body = text[match.end():index - 1]
        for declaration in re.split(r"[;\n]", body):
            field_match = re.match(
                r"\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+(.+)$",
                declaration.strip(),
            )
            if field_match is None:
                continue
            type_text = field_match.group(2).split("`")[0].strip()
            entry = (
                unnamed(type_text)
                if unnamed is not None
                and type_text not in network_map
                and type_text not in interface_map
                else None
            )
            net_value = network_map.get(type_text)
            if net_value is None and entry is not None:
                net_value = entry[0] or None
            iface_value = interface_map.get(type_text)
            if iface_value is None and entry is not None:
                iface_value = entry[1]
            for name in field_match.group(1).split(","):
                name = name.strip()
                if net_value is not None:
                    kind = net_value
                    if name in network and network[name] != kind:
                        network[name] = None
                    else:
                        network[name] = kind
                if iface_value is not None:
                    methods = iface_value
                    if (
                        name in interface
                        and interface[name] != methods
                    ):
                        interface[name] = None
                    else:
                        interface[name] = methods
    return (
        {
            name: kind
            for name, kind in network.items()
            if kind is not None
        },
        {
            name: kind
            for name, kind in interface.items()
            if kind is not None
        },
    )


def _go_signature_nested_kinds(
    params: str,
    rest: str,
    network_map: dict[str, str],
    interface_map: dict[str, frozenset],
    unnamed=None,
) -> tuple[list[tuple[str, str]], list[tuple[str, frozenset]], str]:
    """Named nested collections a signature
    binds: typed parameters and named results
    alike. An unnamed classifier, when given,
    reads a type spelled out in full exactly
    as the named type naming it is read."""
    network: list[tuple[str, str]] = []
    interface: list[tuple[str, frozenset]] = []

    def collect(inner: str) -> None:
        for names, type_text in _go_typed_list_raw_slots(inner):
            type_text = type_text.strip()
            entry = (
                unnamed(type_text)
                if unnamed is not None
                and type_text not in network_map
                and type_text not in interface_map
                else None
            )
            net_value = network_map.get(type_text)
            if net_value is None and entry is not None:
                net_value = entry[0] or None
            if net_value is not None:
                network.extend(
                    (name, net_value)
                    for name in names if name != "_"
                )
            iface_value = interface_map.get(type_text)
            if iface_value is None and entry is not None:
                iface_value = entry[1]
            if iface_value is not None:
                interface.extend(
                    (name, iface_value)
                    for name in names if name != "_"
                )

    collect(params)
    rest = rest.lstrip()
    if rest.startswith("("):
        balanced = _go_balanced_parens(rest, 1)
        if balanced is not None:
            collect(balanced[0])
            rest = rest[balanced[1]:].lstrip()
    return network, interface, rest


def _go_param_nested_kinds(
    line: str,
    network_map: dict[str, str],
    interface_map: dict[str, frozenset],
    unnamed=None,
) -> tuple[list[tuple[str, str]], list[tuple[str, frozenset]]]:
    match = re.match(
        r"\s*func\s+(?:\(([^)]*)\)\s*)?"
        r"(?:[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)?)?\(",
        line,
    )
    if match is None:
        return [], []
    balanced = _go_balanced_parens(line, match.end())
    if balanced is None:
        return [], []
    network, interface, _rest = _go_signature_nested_kinds(
        balanced[0], line[balanced[1]:],
        network_map, interface_map, unnamed,
    )
    receiver = match.group(1)
    if receiver:
        recv_net, recv_iface, _r = _go_signature_nested_kinds(
            receiver, "", network_map, interface_map, unnamed
        )
        network.extend(recv_net)
        interface.extend(recv_iface)
    return network, interface


def _go_closure_nested_kinds(
    line: str,
    network_map: dict[str, str],
    interface_map: dict[str, frozenset],
    unnamed=None,
) -> tuple[list[tuple[str, str]], list[tuple[str, frozenset]]]:
    network: list[tuple[str, str]] = []
    interface: list[tuple[str, frozenset]] = []
    for match in re.finditer(r"(?<![\w.])func\s*\(", line):
        prefix = line[:match.start()].rstrip()
        if prefix and not (
            prefix.endswith((
                ":=", "=", "(", ",", "{", ";", ":", "[",
                "<-",
            ))
            or re.search(r"\b(?:return|go|defer)$", prefix)
        ):
            continue
        balanced = _go_balanced_parens(line, match.end())
        if balanced is None:
            continue
        seeds_net, seeds_iface, rest = (
            _go_signature_nested_kinds(
                balanced[0], line[balanced[1]:],
                network_map, interface_map, unnamed,
            )
        )
        if rest and not rest.startswith("{"):
            result = re.match(
                r"(?:\*|\[\]|map\[[^\]]+\])\s*"
                r"[A-Za-z_][\w.]*\s*(?=\{)",
                rest,
            )
            if result is not None:
                rest = rest[result.end():].lstrip()
        if rest.startswith("{"):
            network.extend(seeds_net)
            interface.extend(seeds_iface)
    return network, interface


def _go_package_nested_vars(
    text: str,
    network_map: dict[str, str],
    interface_map: dict[str, frozenset],
    helper_network=None,
    helper_interface=None,
) -> tuple[dict[str, str], dict[str, frozenset]]:
    """Package-level vars typed as a named
    nested collection, or initialized from a
    helper returning one; a name also declared
    at package level with any other type is
    dropped rather than guessed."""
    network: dict[str, str] = {}
    interface: dict[str, frozenset] = {}
    dropped: set[str] = set()

    def add(declaration: str) -> None:
        match = re.match(
            r"^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
            r"\s+(.+)$",
            declaration.strip(),
            re.DOTALL,
        )
        if match is None:
            return
        type_text, _eq, rhs = match.group(2).partition("=")
        type_text = type_text.strip()
        rhs = rhs.strip()
        names = [
            name.strip()
            for name in match.group(1).split(",")
        ]
        parts = _go_split_args(rhs) if rhs else []
        per_name = len(names) > 1 and len(parts) == len(names)
        for position, name in enumerate(names):
            if not name or name == "_":
                continue
            net_value = network_map.get(type_text)
            iface_value = interface_map.get(type_text)
            if (
                net_value is None and iface_value is None
                and not type_text and rhs
            ):
                helper = _go_helper_call_name(
                    parts[position] if per_name else rhs
                )
                index = 0 if per_name else position
                if helper is not None:
                    found = (helper_network or {}).get(
                        helper
                    )
                    if (
                        found is not None
                        and found[1] == index
                    ):
                        net_value = found[0]
                    found_i = (helper_interface or {}).get(
                        helper
                    )
                    if (
                        found_i is not None
                        and found_i[1] == index
                    ):
                        iface_value = found_i[0]
            if net_value is not None or (
                iface_value is not None
            ):
                if name in dropped:
                    continue
                if net_value is not None:
                    if (
                        name in network
                        and network[name] != net_value
                    ):
                        dropped.add(name)
                        network.pop(name, None)
                        interface.pop(name, None)
                    else:
                        network[name] = net_value
                if iface_value is not None:
                    if (
                        name in interface
                        and interface[name] != iface_value
                    ):
                        dropped.add(name)
                        network.pop(name, None)
                        interface.pop(name, None)
                    else:
                        interface[name] = iface_value
            elif name in network or name in interface:
                dropped.add(name)
                network.pop(name, None)
                interface.pop(name, None)

    depth = 0
    in_var_block = False
    for raw_line in text.splitlines():
        line = _GO_STRING_LITERAL.sub('""', raw_line)
        line = line.split("//", 1)[0]
        stripped = line.strip()
        if depth == 0:
            for statement in stripped.split(";"):
                statement = statement.strip()
                if in_var_block:
                    if statement == ")":
                        in_var_block = False
                    elif statement.startswith(")"):
                        in_var_block = False
                    else:
                        if statement.endswith(")") and (
                            statement.count(")")
                            > statement.count("(")
                        ):
                            statement = statement[:-1].strip()
                            in_var_block = False
                        add(statement)
                elif re.fullmatch(r"var\s*\(", statement):
                    in_var_block = True
                elif statement.startswith("var ("):
                    rest = statement[5:].strip()
                    if rest.endswith(")") and (
                        rest.count(")") > rest.count("(")
                    ):
                        add(rest[:-1])
                    else:
                        in_var_block = True
                        if rest:
                            add(rest)
                elif statement.startswith("var "):
                    add(statement[4:])
        depth = max(
            0, depth + line.count("{") - line.count("}")
        )
    return network, interface


# An embedded field promotes the embedded value's
# methods to the outer struct: type S struct {
# *http.Client } makes s.Get fetch and s.Client.Get
# the explicit spelling of the same sink, and the
# dialer and resolver twins dial and resolve the
# same way. The maps below remember which struct
# types embed which network value (directly, through
# an alias, or through another embedded struct), so
# a value of that struct type seeds like the value
# itself. A defined type based on the value has no
# promoted methods, an own method shadows the
# promoted one, and embedding the same value twice
# makes the promoted method ambiguous — each stays
# clean rather than guessed.
_GO_EMBEDDED_METHOD_KINDS = {
    "Get": "client",
    "Post": "client",
    "Head": "client",
    "PostForm": "client",
    "Dial": "dialer",
    "DialContext": "dialer",
    "LookupHost": "resolver",
    "LookupIPAddr": "resolver",
    "LookupAddr": "resolver",
    "LookupCNAME": "resolver",
    "LookupMX": "resolver",
    "LookupNS": "resolver",
    "LookupTXT": "resolver",
    "LookupSRV": "resolver",
    "LookupPort": "resolver",
}


def _go_balanced_braces(
    text: str, start: int,
) -> tuple[str, int] | None:
    """The text inside the brace opened just before
    start, and the index just past its closing
    brace."""
    depth = 1
    index = start
    while index < len(text) and depth:
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
        index += 1
    if depth:
        return None
    return text[start:index - 1], index


def _go_struct_bodies(
    text: str,
) -> list[tuple[str | None, str]]:
    """Every struct body in the file with the type
    name it declares, if any: a direct type
    declaration, a grouped declaration, or an
    anonymous struct type (name None)."""
    bodies: list[tuple[str | None, str]] = []
    named_starts: dict[int, str] = {}
    for match in re.finditer(
        r"\btype\s+([A-Za-z_]\w*)\s*"
        r"(?:\[[^\]]*(?:\s|~|\|)[^\]]*\])?\s*=?\s*struct\s*\{",
        text,
    ):
        named_starts[match.end()] = match.group(1)
    for match in re.finditer(r"\btype\s*\(", text):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        inner_start = match.end()
        for grouped in re.finditer(
            r"(?:^|[;\n])\s*([A-Za-z_]\w*)\s*"
            r"(?:\[[^\]]*(?:\s|~|\|)[^\]]*\])?\s*=?\s*struct\s*\{",
            balanced[0],
        ):
            named_starts[inner_start + grouped.end()] = (
                grouped.group(1)
            )
    for match in re.finditer(r"\bstruct\s*\{", text):
        balanced = _go_balanced_braces(text, match.end())
        if balanced is None:
            continue
        bodies.append(
            (named_starts.get(match.end()), balanced[0])
        )
    return bodies


def _go_top_level_declarations(body: str) -> list[str]:
    """A struct body's own field declarations.

    A nested brace block (an anonymous struct or
    interface field's body) stays with the field
    that declares it — split only on a semicolon
    or newline at the outer level — so the field's
    type can be read whole while the nested fields
    are never read as the outer struct's own.
    Struct tags and line comments are dropped, so
    a brace inside either cannot unbalance the
    split."""
    declarations = []
    current: list[str] = []
    depth = 0
    index = 0
    while index < len(body):
        char = body[index]
        if char == "`":
            closing = body.find("`", index + 1)
            index = len(body) if closing < 0 else closing + 1
            current.append(" ")
            continue
        if body.startswith("//", index):
            closing = body.find("\n", index)
            index = len(body) if closing < 0 else closing
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
        if depth == 0 and char in ";\n":
            declaration = "".join(current).strip()
            declaration = declaration.rstrip(",").strip()
            if declaration:
                declarations.append(declaration)
            current = []
        else:
            current.append(char)
        index += 1
    declaration = "".join(current).strip().rstrip(",").strip()
    if declaration:
        declarations.append(declaration)
    return declarations


def _go_embedded_declaration(
    declaration: str,
) -> tuple[bool, str] | None:
    """Whether a struct declaration is an embedded
    field — a bare type name with no field name —
    and its pointer flag and type name. A named
    field, a collection and a qualified type from
    another package embed nothing here."""
    match = re.fullmatch(
        r"(\*?)\s*"
        r"(http\.Client|net\.Dialer|net\.Resolver"
        r"|[A-Za-z_]\w*)",
        declaration,
    )
    if match is None:
        return None
    return bool(match.group(1)), match.group(2)


def _go_embedded_type_maps(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    interface_type_map: dict | None = None,
) -> tuple[
    dict[str, tuple[frozenset[str], bool, bool]],
    dict[str, frozenset[str]],
    dict[str, frozenset[str]],
]:
    """Maps for embedded network values.

    The first maps a named type to the network
    kinds a value of that type promotes, whether
    the type is a collection of such values, and
    whether it is already a pointer: struct types
    embedding the value, aliases of those structs,
    and aliases of collections of them. The second
    maps a field name to the kinds it holds where
    the field is an embedded value or a named field
    of an embedding struct type; the third is the
    collection twin. A field name declared with
    conflicting types is dropped rather than
    guessed, exactly as a plain field name is.
    """
    bodies = _go_struct_bodies(text)
    # Embedded declarations per named struct type.
    embedded: dict[str, list[tuple[bool, str]]] = {}
    conflicted: set[str] = set()
    for name, body in bodies:
        if name is None:
            continue
        declarations = [
            found
            for declaration in _go_top_level_declarations(body)
            if (found := _go_embedded_declaration(declaration))
            is not None
        ]
        if name in embedded and embedded[name] != declarations:
            conflicted.add(name)
        else:
            embedded[name] = declarations
    for name in conflicted:
        embedded.pop(name, None)
    # An own method shadows the promoted method of
    # its family, so that kind seeds nothing.
    shadowed: dict[str, set[str]] = {}
    for match in re.finditer(
        r"\bfunc\s*\(\s*(?:[A-Za-z_]\w*\s+)?\*?\s*"
        r"([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*\)\s*"
        r"([A-Za-z_]\w*)\s*\(",
        text,
    ):
        kind = _GO_EMBEDDED_METHOD_KINDS.get(match.group(2))
        if kind is not None:
            shadowed.setdefault(match.group(1), set()).add(kind)

    def direct_kinds(
        declarations: list[tuple[bool, str]],
        known: dict[str, tuple[frozenset[str], bool, bool]],
    ) -> frozenset[str]:
        counts: dict[str, int] = {}
        for pointer, type_name in declarations:
            kinds: frozenset[str] = frozenset()
            if type_name in _GO_NETWORK_TYPES:
                kinds = frozenset({_GO_NETWORK_TYPES[type_name]})
            elif type_name in alias_kinds:
                kind, is_collection, is_pointer = (
                    alias_kinds[type_name]
                )
                if not is_collection and not (
                    pointer and is_pointer
                ):
                    kinds = frozenset({kind})
            elif type_name in known:
                found, is_collection, is_pointer = known[type_name]
                if not is_collection and not (
                    pointer and is_pointer
                ):
                    kinds = found
            for kind in kinds:
                counts[kind] = counts.get(kind, 0) + 1
        return frozenset(
            kind for kind, count in counts.items() if count == 1
        )

    # Alias declarations naming a struct type, a
    # pointer to one, a collection of one, or an
    # anonymous struct embedding the value, and
    # defined declarations naming a collection of
    # one — type Clients []S holds exactly those
    # elements, so ranging or indexing it hands
    # back the promoted sink exactly as the alias
    # spelling does, while a defined scalar keeps
    # its own methods and seeds nothing. A name
    # declared with conflicting types is dropped
    # rather than guessed.
    alias_declarations: list[tuple[str, str, bool]] = [
        (
            match.group(1), match.group(3),
            bool(match.group(2)),
        )
        for match in re.finditer(
            r"\btype\s+([A-Za-z_]\w*)\s*(=)?\s*([^\n;]+)",
            text,
        )
    ]
    for match in re.finditer(r"\btype\s*\(", text):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        for declaration in re.split(r"[;\n]", balanced[0]):
            grouped = re.match(
                r"\s*([A-Za-z_]\w*)\s*(=)?\s*(.+)$",
                declaration,
            )
            if grouped is not None:
                alias_declarations.append((
                    grouped.group(1), grouped.group(3),
                    bool(grouped.group(2)),
                ))
    declared_rhs: dict[str, set[str]] = {}
    for decl_name, decl_rhs, _is_alias in alias_declarations:
        declared_rhs.setdefault(decl_name, set()).add(
            " ".join(decl_rhs.split())
        )
    conflicted_names = {
        decl_name
        for decl_name, rhs_set in declared_rhs.items()
        if len(rhs_set) > 1
    }

    type_map: dict[str, tuple[frozenset[str], bool, bool]] = {}
    for _ in range(len(embedded) + len(alias_declarations) + 2):
        changed = False
        for name, declarations in embedded.items():
            kinds = direct_kinds(declarations, type_map) - (
                shadowed.get(name, set())
            )
            if not kinds:
                continue
            entry = (frozenset(kinds), False, False)
            if type_map.get(name) != entry:
                type_map[name] = entry
                changed = True
        for name, rhs, is_alias in alias_declarations:
            if name in embedded or name in conflicted_names:
                continue
            found = _go_embedded_type_kind(
                rhs, type_map, alias_kinds
            )
            if found is None:
                continue
            if not is_alias and not found[1]:
                continue
            kinds, is_collection = found
            pointer = rhs.strip().startswith("*")
            entry = (kinds, is_collection, pointer)
            if name in type_map and type_map[name] != entry:
                continue
            if type_map.get(name) != entry:
                type_map[name] = entry
                changed = True
        if not changed:
            break

    # A method promoted from both an embedded
    # network value and an embedded interface at
    # the same depth is ambiguous and seeds
    # nothing; reconcile both maps before the
    # field-name maps below read either.
    if interface_type_map is not None:
        _go_apply_ambiguous_promotions(
            text, alias_kinds, type_map,
            interface_type_map,
        )

    # Field-name maps, with every declaration of the
    # name read so a conflicting declaration drops it.
    scalar_declarations: dict[str, list[frozenset[str] | None]] = {}
    collection_declarations: dict[
        str, list[frozenset[str] | None]
    ] = {}
    for _name, body in bodies:
        for declaration in _go_top_level_declarations(body):
            embedded_decl = _go_embedded_declaration(declaration)
            if embedded_decl is not None:
                pointer, type_name = embedded_decl
                field = type_name.rsplit(".", 1)[-1]
                kinds = direct_kinds(
                    [(pointer, type_name)], type_map
                )
                scalar_declarations.setdefault(field, []).append(
                    kinds or None
                )
                continue
            field_match = re.match(
                r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+(.+)$",
                declaration,
                re.DOTALL,
            )
            if field_match is None:
                continue
            type_text = field_match.group(2).strip()
            found = _go_embedded_type_kind(
                type_text, type_map, alias_kinds,
                (
                    text, alias_kinds, type_map,
                    interface_type_map,
                ) if interface_type_map is not None
                else None,
            )
            if found is not None:
                kinds, is_collection = found
                target = (
                    collection_declarations
                    if is_collection
                    else scalar_declarations
                )
                for field in field_match.group(1).split(","):
                    target.setdefault(field.strip(), []).append(
                        kinds
                    )
                continue
            plain = _go_param_type_kind(type_text, alias_kinds)
            target = (
                collection_declarations
                if plain is not None and plain[1]
                else scalar_declarations
            )
            for field in field_match.group(1).split(","):
                target.setdefault(field.strip(), []).append(
                    frozenset({plain[0]})
                    if plain is not None
                    else None
                )

    def settle(
        declarations: dict[str, list[frozenset[str] | None]],
    ) -> dict[str, frozenset[str]]:
        settled: dict[str, frozenset[str]] = {}
        for field, entries in declarations.items():
            first = entries[0]
            if first and all(entry == first for entry in entries):
                settled[field] = first
        return settled

    return (
        type_map,
        settle(scalar_declarations),
        settle(collection_declarations),
    )


def _go_embedded_type_kind(
    typ: str,
    type_map: dict[str, tuple[frozenset[str], bool, bool]],
    alias_kinds: dict[str, tuple[str, bool, bool]] | None = None,
    reconcile: tuple | None = None,
) -> tuple[frozenset[str], bool] | None:
    """The network kinds a type promotes through an
    embedded field, and whether the type holds a
    collection of such values: an embedding struct
    type or its alias, a pointer, collection,
    variadic or generic spelling of one, or an
    anonymous struct embedding the value. The plain
    network types themselves return None — the
    plain classification already owns them."""
    alias_kinds = alias_kinds or {}
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    variadic = value.startswith("...")
    if variadic:
        value = value[3:].strip()
    anonymous = re.fullmatch(
        r"((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*)?"
        r"(\*?)\s*struct\s*\{(.*)\}",
        value,
        re.DOTALL,
    )
    if anonymous is not None:
        if variadic and anonymous.group(1):
            return None
        counts: dict[str, int] = {}
        for declaration in _go_top_level_declarations(
            anonymous.group(3)
        ):
            embedded_decl = _go_embedded_declaration(declaration)
            if embedded_decl is None:
                continue
            pointer, type_name = embedded_decl
            kinds: frozenset[str] = frozenset()
            if type_name in _GO_NETWORK_TYPES:
                kinds = frozenset({_GO_NETWORK_TYPES[type_name]})
            elif type_name in alias_kinds:
                kind, is_collection, is_pointer = (
                    alias_kinds[type_name]
                )
                if not is_collection and not (
                    pointer and is_pointer
                ):
                    kinds = frozenset({kind})
            elif type_name in type_map:
                found, is_collection, is_pointer = (
                    type_map[type_name]
                )
                if not is_collection and not (
                    pointer and is_pointer
                ):
                    kinds = found
            for kind in kinds:
                counts[kind] = counts.get(kind, 0) + 1
        kinds = frozenset(
            kind for kind, count in counts.items() if count == 1
        )
        if reconcile is not None and kinds:
            # An anonymous struct embedding both a
            # network value and an interface carrying
            # the same method promotes it ambiguously,
            # exactly as a named struct does: the
            # whole kind no longer seeds, and the
            # kind's remaining methods are remembered
            # by method through the interface entry.
            ambiguous, _remaining = (
                _go_anonymous_struct_ambiguity(
                    anonymous.group(3), reconcile
                )
            )
            kinds = frozenset(
                kind for kind in kinds
                if kind not in {
                    item[0] for item in ambiguous
                }
            )
        if not kinds:
            return None
        return kinds, bool(anonymous.group(1)) or variadic
    collection = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*"
        r"(\*?)\s*([A-Za-z_]\w*)(?:\[[^\]]*\])?",
        value,
    )
    if collection is not None:
        if variadic:
            return None
        entry = type_map.get(collection.group(2))
        if entry is None or entry[1]:
            return None
        if collection.group(1) and entry[2]:
            return None
        return entry[0], True
    scalar = re.fullmatch(
        r"(\*?)\s*([A-Za-z_]\w*)(?:\[[^\]]*\])?", value
    )
    if scalar is None:
        return None
    entry = type_map.get(scalar.group(2))
    if entry is None:
        return None
    kinds, is_collection, is_pointer = entry
    if is_collection:
        if scalar.group(1) or variadic:
            return None
        return kinds, True
    if scalar.group(1) and is_pointer:
        return None
    return kinds, variadic


def _go_typed_list_raw_slots(
    inner: str,
) -> list[tuple[list[str], str]]:
    """Slots of a parameter or result list with each
    slot's type text kept, in order. Grouped names
    share one slot's type; a bare name left without
    a typed partner is an unnamed result of that
    type."""
    slots: list[tuple[list[str], str]] = []
    pending: list[str] = []

    def flush_pending() -> None:
        for name in pending:
            slots.append(([], name))
        pending.clear()

    for part in _go_split_args(inner):
        part = part.strip()
        if not part:
            continue
        if re.fullmatch(r"[A-Za-z_]\w*", part):
            pending.append(part)
            continue
        typed = re.match(
            r"^([A-Za-z_]\w*)\s+(.+)$", part, re.DOTALL
        )
        if typed is not None and typed.group(1) not in (
            "chan", "func", "interface", "map", "struct",
        ):
            slots.append(
                ([*pending, typed.group(1)], typed.group(2))
            )
            pending = []
            continue
        flush_pending()
        slots.append(([], part))
    flush_pending()
    return slots


def _go_helper_embedded_kinds(
    text: str,
    type_map: dict[str, tuple[frozenset[str], bool, bool]],
    alias_kinds: dict[str, tuple[str, bool, bool]],
    reconcile: tuple | None = None,
) -> dict[str, tuple[frozenset[str], int, bool]]:
    """Map helper names to the embedding struct value
    they return: a helper declared to return a
    struct type embedding the client, dialer or
    resolver (or a collection of one, or the pair
    spelling) hands back the promoted sink. A name
    declared with conflicting results is dropped."""
    kinds: dict[str, tuple[frozenset[str], int, bool] | None] = {}
    for match in re.finditer(
        r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
        r"\s*(?:\[[^\]]*\])?\s*\(",
        text,
    ):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        rest = text[balanced[1]:balanced[1] + 300]
        brace = _go_body_brace_index(rest)
        signature = rest[:brace] if brace >= 0 else rest
        if "func" in signature:
            continue
        signature = signature.strip()
        found: tuple[frozenset[str], int, bool] | None = None
        if signature.startswith("(") and signature.endswith(")"):
            position = 0
            for names, type_text in _go_typed_list_raw_slots(
                signature[1:-1]
            ):
                entry = _go_embedded_type_kind(
                    type_text, type_map, alias_kinds,
                    reconcile,
                )
                if entry is not None:
                    found = (entry[0], position, entry[1])
                    break
                position += max(len(names), 1)
        else:
            entry = _go_embedded_type_kind(
                signature, type_map, alias_kinds,
                reconcile,
            )
            if entry is not None:
                found = (entry[0], 0, entry[1])
        if found is None:
            continue
        name = match.group(1)
        if name in kinds and kinds[name] != found:
            kinds[name] = None
        else:
            kinds[name] = found
    return {
        name: kind for name, kind in kinds.items() if kind is not None
    }



def _go_signature_network_kinds(
    params: str,
    rest: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    type_map: (
        dict[str, tuple[frozenset[str], bool, bool]] | None
    ) = None,
    reconcile: tuple | None = None,
) -> tuple[list[tuple[str, str, bool]], str]:
    """Network values a signature binds in its body:
    typed parameters and named results alike, and a
    parameter or result whose struct type embeds the
    value, whose promoted methods are the same sink.
    The text after the signature is returned so a
    closure caller can require its body brace."""
    type_map = type_map or {}
    found: list[tuple[str, str, bool]] = []

    def collect(inner: str) -> None:
        for names, type_text in _go_typed_list_raw_slots(inner):
            kind = _go_param_type_kind(type_text, alias_kinds)
            if kind is not None:
                found.extend(
                    (name, kind[0], kind[1])
                    for name in names if name != "_"
                )
                continue
            embedded = _go_embedded_type_kind(
                type_text, type_map, alias_kinds, reconcile
            )
            if embedded is not None:
                found.extend(
                    (name, embedded_kind, embedded[1])
                    for name in names if name != "_"
                    for embedded_kind in embedded[0]
                )

    collect(params)
    rest = rest.lstrip()
    if rest.startswith("("):
        balanced = _go_balanced_parens(rest, 1)
        if balanced is not None:
            collect(balanced[0])
            rest = rest[balanced[1]:].lstrip()
    return found, rest


def _go_param_network_kinds(
    line: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    type_map: (
        dict[str, tuple[frozenset[str], bool, bool]] | None
    ) = None,
    reconcile: tuple | None = None,
) -> list[tuple[str, str, bool]]:
    """Network values a func declaration binds.

    A parameter declared cl *http.Client (or the
    dialer, resolver, collection, variadic and
    alias twins, grouped names included) is that
    value for the whole body without an assignment
    to remember, so it is seeded where the func
    reset clears the locals; a named result —
    func h(r) (cl *http.Client) — is the same
    value under its result name. A receiver whose
    struct type embeds the value holds the promoted
    sink the same way; an unnamed result names no
    variable, and a parameter whose type is a
    func taking a client holds no client itself."""
    match = re.match(
        r"\s*func\s+(?:\(([^)]*)\)\s*)?"
        r"(?:[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)?)?\(",
        line,
    )
    if match is None:
        return []
    balanced = _go_balanced_parens(line, match.end())
    if balanced is None:
        return []
    found, _rest = _go_signature_network_kinds(
        balanced[0], line[balanced[1]:], alias_kinds,
        type_map, reconcile,
    )
    receiver = match.group(1)
    if receiver:
        receiver_found, _receiver_rest = (
            _go_signature_network_kinds(
                receiver, "", alias_kinds, type_map,
                reconcile,
            )
        )
        found.extend(receiver_found)
    return found


def _go_closure_network_kinds(
    line: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    type_map: (
        dict[str, tuple[frozenset[str], bool, bool]] | None
    ) = None,
    reconcile: tuple | None = None,
) -> list[tuple[str, str, bool]]:
    """Network values a closure literal binds.

    A func literal handed a client, dialer or
    resolver — f := func(cl *http.Client) {
    cl.Get(v) }, the immediate call, the argument,
    return, go and defer spellings, collections,
    variadic and alias twins and a named result
    included — holds that value in its body while
    capturing the enclosing request data, so its
    parameters seed like a declaration's. A func
    type with no body — a parameter, field or
    alias typed func(cl *http.Client) — binds
    nothing and seeds nothing."""
    found: list[tuple[str, str, bool]] = []
    for match in re.finditer(r"(?<![\w.])func\s*\(", line):
        prefix = line[:match.start()].rstrip()
        if prefix and not (
            prefix.endswith((
                ":=", "=", "(", ",", "{", ";", ":", "[",
                "<-",
            ))
            or re.search(
                r"\b(?:return|go|defer)$", prefix
            )
        ):
            continue
        balanced = _go_balanced_parens(line, match.end())
        if balanced is None:
            continue
        seeds, rest = _go_signature_network_kinds(
            balanced[0], line[balanced[1]:], alias_kinds,
            type_map, reconcile,
        )
        if rest and not rest.startswith("{"):
            # A single unnamed result type may ride
            # before the body brace, exactly as the
            # channel and interface spellings already
            # allow; it binds no name, so the
            # parameters still seed inside.
            result = re.match(
                r"(?:\*|\[\]|map\[[^\]]+\])\s*"
                r"[A-Za-z_][\w.]*\s*(?=\{)",
                rest,
            )
            if result is not None:
                rest = rest[result.end():].lstrip()
        if rest.startswith("{"):
            found.extend(seeds)
    return found


def _go_closure_bound_names(
    line: str,
) -> list[tuple[list[str], int]]:
    """Names a closure literal binds, with its
    body brace index: parameters and named results
    alike, whatever their type, so a parameter of
    another package's type or a plain string still
    shadows the outer name inside the body. A func
    type with no body binds nothing."""
    found: list[tuple[list[str], int]] = []
    for match in re.finditer(r"(?<![\w.])func\s*\(", line):
        prefix = line[:match.start()].rstrip()
        if prefix and not (
            prefix.endswith((
                ":=", "=", "(", ",", "{", ";", ":", "[",
                "<-",
            ))
            or re.search(
                r"\b(?:return|go|defer)$", prefix
            )
        ):
            continue
        balanced = _go_balanced_parens(line, match.end())
        if balanced is None:
            continue
        names: list[str] = []
        for slot_names, _type in _go_typed_list_raw_slots(
            balanced[0]
        ):
            names.extend(
                name for name in slot_names if name != "_"
            )
        rest = line[balanced[1]:]
        stripped = rest.lstrip()
        if stripped.startswith("("):
            results = _go_balanced_parens(stripped, 1)
            if results is not None:
                for slot_names, _type in (
                    _go_typed_list_raw_slots(results[0])
                ):
                    names.extend(
                        name for name in slot_names
                        if name != "_"
                    )
        brace = _go_body_brace_index(rest)
        if brace < 0:
            continue
        # The brace must belong to this signature,
        # not a later block: only a result type may
        # ride between the parameters and it.
        between = rest[:brace].strip()
        if between and not (
            between.startswith("(")
            or re.fullmatch(
                r"(?:\*|\[\s*\d*\s*\]|map\[[^\]]+\]"
                r"|chan\s+(?:<-|\*|[\w.]+)|<-\s*chan\s+"
                r"(?:\*|[\w.]+)|[A-Za-z_][\w.]*)"
                r"(?:\s*\*?\s*[A-Za-z_][\w.]*)?",
                between,
            )
            or re.match(
                r"(?:struct|interface)\s*\{.*\}\s*$",
                between, re.DOTALL,
            )
            or re.match(
                r"func\s*\(.*\)\s*(?:\(.*\))?\s*$",
                between, re.DOTALL,
            )
        ):
            continue
        found.append((names, balanced[1] + brace))
    return found


def _go_is_closure_literal_start(line: str) -> bool:
    """Whether a line opens with a func literal
    rather than a declaration: func(params) {
    or func(params) (results) {, with no name
    or receiver between func and its body. Such
    a line captures the enclosing locals, so it
    must not reset them like a declaration."""
    match = re.match(r"\s*func\s*\(", line)
    if match is None:
        return False
    balanced = _go_balanced_parens(line, match.end())
    if balanced is None:
        return False
    rest = line[balanced[1]:].lstrip()
    if rest.startswith("("):
        results = _go_balanced_parens(rest, 1)
        if results is None:
            return False
        rest = rest[results[1]:].lstrip()
    elif rest and not rest.startswith("{"):
        # A single unnamed result type may ride
        # before the brace; a name there is a
        # method declaration's name instead.
        result = re.match(
            r"(?:\*|\[\]|map\[[^\]]+\])\s*"
            r"[A-Za-z_][\w.]*\s*(?=\{)",
            rest,
        )
        if result is None:
            return False
        rest = rest[result.end():].lstrip()
    return rest.startswith("{")


def _go_asserted_type(rhs: str) -> str | None:
    """The type a type assertion names, if the
    right-hand side is one: x.(*http.Client),
    m["k"].(S) or get().([]*net.Dialer) hands
    back exactly the asserted type, whatever the
    asserted value held. A type switch names no
    single type here and returns None."""
    value = rhs.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        # (x.(*http.Client)) wraps the assertion;
        # x.(*http.Client) itself must not unwrap.
        if ".(" not in inner:
            break
        value = inner
    match = re.fullmatch(r".+\.\(\s*(.+)\)", value, re.DOTALL)
    if match is None:
        return None
    asserted = match.group(1).strip()
    if asserted == "type":
        return None
    return asserted


# A channel hands back exactly its element type:
# receiving from a chan *http.Client (or the
# dialer, resolver, collection, alias, embedded
# struct and anonymous struct twins) is holding
# that value, and ranging the channel binds it
# the same way. A send-only channel receives
# nothing, and a channel of another package's
# value or of a defined type hands back no sink
# here. The pair returned is (scalar kinds,
# collection kinds) of the element; a channel
# whose element names no network value returns
# two empty sets, and a type that is no channel
# at all returns None.
def _go_channel_element_kinds(
    typ: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] | None = None,
    reconcile: tuple | None = None,
) -> tuple[frozenset[str], frozenset[str]] | None:
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    named = (channel_type_map or {}).get(value)
    if named is not None:
        return named
    if re.match(r"chan\s*<-", value):
        return frozenset(), frozenset()
    match = re.fullmatch(
        r"(?:<-\s*)?chan\s+(.+)", value, re.DOTALL
    )
    if match is None:
        return None
    element = match.group(1).strip()
    scalar: set[str] = set()
    collection: set[str] = set()
    plain = _go_param_type_kind(element, alias_kinds)
    if plain is not None:
        target = collection if plain[1] else scalar
        target.add(plain[0])
    embedded = _go_embedded_type_kind(
        element, embedded_type_map, alias_kinds, reconcile
    )
    if embedded is not None:
        target = collection if embedded[1] else scalar
        target.update(embedded[0])
    return frozenset(scalar), frozenset(collection)


def _go_channel_type_map(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    reconcile: tuple | None = None,
) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """Map channel type names to their element kinds.

    An alias or a defined type naming a channel —
    type Ch = chan *http.Client, type Ch chan
    *net.Dialer, or a name for another such type,
    in a grouped declaration included — receives
    exactly its element, so a value of that type
    is a channel of the value. A name declared
    with conflicting types is dropped.
    """
    declarations = _go_full_type_declarations(text)
    kinds: dict[
        str, tuple[frozenset[str], frozenset[str]] | None
    ] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        known = {
            name: kind
            for name, kind in kinds.items() if kind is not None
        }
        for name, rhs in declarations:
            found = _go_channel_element_kinds(
                rhs, alias_kinds, embedded_type_map, known,
                reconcile,
            )
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


# A collection of channels hands a channel back
# per element: receiving from chs[0] or m["a"]
# where the collection holds chan *http.Client
# (or the dialer, resolver, collection, alias,
# embedded struct and anonymous struct twins)
# holds that value, and ranging the collection
# binds the channel the same way. A send-only
# element channel receives nothing, and a
# collection of another package's channel or of
# a defined element type hands back no sink
# here. The pair returned matches the channel
# pair; a type that is no collection of channels
# at all returns None.
def _go_channel_collection_element_kinds(
    typ: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] | None = None,
    collection_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] | None = None,
    reconcile: tuple | None = None,
) -> tuple[frozenset[str], frozenset[str]] | None:
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    named = (collection_type_map or {}).get(value)
    if named is not None:
        return named
    if value.startswith("..."):
        # A variadic channel parameter holds a
        # slice of channels inside the function.
        return _go_channel_element_kinds(
            value[3:].strip(),
            alias_kinds,
            embedded_type_map,
            channel_type_map,
            reconcile,
        )
    match = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
        r"\s*(.+)",
        value,
        re.DOTALL,
    )
    if match is None:
        return None
    return _go_channel_element_kinds(
        match.group(1).strip(),
        alias_kinds,
        embedded_type_map,
        channel_type_map,
        reconcile,
    )


def _go_channel_collection_type_map(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ],
    reconcile: tuple | None = None,
) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """Map collection-of-channels type names to
    their element kinds: type Chs []chan
    *http.Client, an alias of one, or a name for
    another such type, in a grouped declaration
    included. A name declared with conflicting
    types is dropped."""
    declarations = _go_full_type_declarations(text)
    kinds: dict[
        str, tuple[frozenset[str], frozenset[str]] | None
    ] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        known = {
            name: kind
            for name, kind in kinds.items() if kind is not None
        }
        for name, rhs in declarations:
            found = _go_channel_collection_element_kinds(
                rhs,
                alias_kinds,
                embedded_type_map,
                channel_type_map,
                known,
                reconcile,
            )
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


def _go_channel_field_name_kinds(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ],
    parse=None,
    named_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] | None = None,
) -> dict[str, tuple[frozenset[str], frozenset[str]]]:
    """Map struct field names to their channel kinds.

    A field declared ch chan *http.Client (or a
    channel type name, grouped names and an
    embedded channel type included) receives the
    value on any receiver of the struct. A field
    name declared with conflicting types is
    dropped rather than guessed.
    """
    declarations: dict[
        str,
        list[tuple[frozenset[str], frozenset[str]] | None],
    ] = {}
    for _name, body in _go_struct_bodies(text):
        for declaration in _go_top_level_declarations(body):
            embedded_decl = _go_embedded_declaration(
                declaration
            )
            if embedded_decl is not None:
                _pointer, type_name = embedded_decl
                embedded_map = (
                    channel_type_map
                    if named_map is None else named_map
                )
                if type_name in embedded_map:
                    declarations.setdefault(
                        type_name, []
                    ).append(embedded_map[type_name])
                continue
            field_match = re.match(
                r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+(.+)$",
                declaration,
                re.DOTALL,
            )
            if field_match is None:
                continue
            found = (parse or _go_channel_element_kinds)(
                field_match.group(2).strip(),
                alias_kinds,
                embedded_type_map,
                channel_type_map,
            )
            for field in field_match.group(1).split(","):
                declarations.setdefault(
                    field.strip(), []
                ).append(found)
    settled: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] = {}
    for field, entries in declarations.items():
        first = entries[0]
        if first is not None and all(
            entry == first for entry in entries
        ):
            settled[field] = first
    return settled


def _go_helper_channel_kinds(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ],
    parse=None,
) -> dict[
    str, tuple[frozenset[str], frozenset[str], int]
]:
    """Map helper names to the channel they return.

    A helper declared to return a channel of the
    client, dialer or resolver (the pair spelling
    and a named result included) hands back that
    channel, so receiving from its result holds
    the value. A name declared with conflicting
    results is dropped.
    """
    kinds: dict[
        str,
        tuple[frozenset[str], frozenset[str], int] | None,
    ] = {}
    for match in re.finditer(
        r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
        r"\s*(?:\[[^\]]*\])?\s*\(",
        text,
    ):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        rest = text[balanced[1]:balanced[1] + 300]
        brace = _go_body_brace_index(rest)
        signature = rest[:brace] if brace >= 0 else rest
        if "func" in signature and not re.match(
            r"\s*(?:\(\s*(?:[A-Za-z_]\w*\s+)?)?"
            r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])?\s*"
            r"(?:<-\s*)?chan\b",
            signature,
        ):
            continue
        signature = signature.strip()
        found = None
        if signature.startswith("(") and signature.endswith(
            ")"
        ):
            position = 0
            for names, type_text in _go_typed_list_raw_slots(
                signature[1:-1]
            ):
                entry = (parse or _go_channel_element_kinds)(
                    type_text,
                    alias_kinds,
                    embedded_type_map,
                    channel_type_map,
                )
                if entry is not None:
                    found = (entry[0], entry[1], position)
                    break
                position += max(len(names), 1)
        else:
            entry = (parse or _go_channel_element_kinds)(
                signature,
                alias_kinds,
                embedded_type_map,
                channel_type_map,
            )
            if entry is not None:
                found = (entry[0], entry[1], 0)
        if found is None:
            continue
        name = match.group(1)
        if name in kinds and kinds[name] != found:
            kinds[name] = None
        else:
            kinds[name] = found
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


def _go_signature_channel_kinds(
    params: str,
    rest: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ],
    parse=None,
) -> list[
    tuple[str, frozenset[str], frozenset[str]]
]:
    """Channels a signature binds in its body: typed
    parameters and named results alike."""
    found: list[
        tuple[str, frozenset[str], frozenset[str]]
    ] = []

    def collect(inner: str) -> None:
        for names, type_text in _go_typed_list_raw_slots(
            inner
        ):
            entry = (parse or _go_channel_element_kinds)(
                type_text,
                alias_kinds,
                embedded_type_map,
                channel_type_map,
            )
            if entry is not None:
                found.extend(
                    (name, entry[0], entry[1])
                    for name in names if name != "_"
                )

    collect(params)
    rest = rest.lstrip()
    if rest.startswith("("):
        balanced = _go_balanced_parens(rest, 1)
        if balanced is not None:
            collect(balanced[0])
    return found


def _go_param_channel_kinds(
    line: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ],
    parse=None,
) -> list[tuple[str, frozenset[str], frozenset[str]]]:
    """Channels a func declaration binds: a parameter
    or named result typed as a channel of the value
    receives it for the whole body."""
    match = re.match(
        r"\s*func\s+(?:\(([^)]*)\)\s*)?"
        r"(?:[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)?)?\(",
        line,
    )
    if match is None:
        return []
    balanced = _go_balanced_parens(line, match.end())
    if balanced is None:
        return []
    return _go_signature_channel_kinds(
        balanced[0],
        line[balanced[1]:],
        alias_kinds,
        embedded_type_map,
        channel_type_map,
        parse,
    )


def _go_closure_channel_kinds(
    line: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    channel_type_map: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ],
    parse=None,
) -> list[tuple[str, frozenset[str], frozenset[str]]]:
    """Channels a closure literal binds, mirroring the
    network-value closure seeding: a func type with
    no body binds nothing."""
    found: list[
        tuple[str, frozenset[str], frozenset[str]]
    ] = []
    for match in re.finditer(r"(?<![\w.])func\s*\(", line):
        prefix = line[:match.start()].rstrip()
        if prefix and not (
            prefix.endswith((
                ":=", "=", "(", ",", "{", ";", ":", "[",
                "<-",
            ))
            or re.search(r"\b(?:return|go|defer)$", prefix)
        ):
            continue
        balanced = _go_balanced_parens(line, match.end())
        if balanced is None:
            continue
        rest = line[balanced[1]:].lstrip()
        results_rest = rest
        if rest.startswith("("):
            results = _go_balanced_parens(rest, 1)
            if results is not None:
                results_rest = rest[results[1]:].lstrip()
        elif rest and not rest.startswith("{"):
            result = re.match(
                r"(?:\*|\[\]|map\[[^\]]+\]"
                r"|(?:<-\s*)?chan\s+\*?)"
                r"\s*[A-Za-z_][\w.]*\s*(?=\{)",
                rest,
            )
            if result is not None:
                results_rest = rest[result.end():].lstrip()
        if not results_rest.startswith("{"):
            continue
        found.extend(
            _go_signature_channel_kinds(
                balanced[0],
                line[balanced[1]:],
                alias_kinds,
                embedded_type_map,
                channel_type_map,
                parse,
            )
        )
    return found


# An interface whose method set carries the exact
# signature of a client, dialer or resolver method
# is that sink under an interface name: a Getter
# interface declaring Get(string) (*http.Response,
# error) fetches whatever URL it is handed, and
# embedding that interface in a struct or another
# interface promotes the same method. Only the
# exact signature counts — a Get returning another
# type, an embedded interface from another package
# whose methods are not in the file, a method of
# another family and an own method shadowing the
# promoted one name no sink here.
_GO_INTERFACE_METHOD_SIGNATURES = {
    "Get": (
        "client", ("string",), ("*http.Response", "error"),
    ),
    "Head": (
        "client", ("string",), ("*http.Response", "error"),
    ),
    "Post": (
        "client",
        ("string", "string", "io.Reader"),
        ("*http.Response", "error"),
    ),
    "PostForm": (
        "client",
        ("string", "url.Values"),
        ("*http.Response", "error"),
    ),
    "Dial": (
        "dialer",
        ("string", "string"),
        ("net.Conn", "error"),
    ),
    "DialContext": (
        "dialer",
        ("context.Context", "string", "string"),
        ("net.Conn", "error"),
    ),
    "LookupHost": (
        "resolver",
        ("context.Context", "string"),
        ("[]string", "error"),
    ),
    "LookupIPAddr": (
        "resolver",
        ("context.Context", "string"),
        ("[]net.IPAddr", "error"),
    ),
    "LookupAddr": (
        "resolver",
        ("context.Context", "string"),
        ("[]string", "error"),
    ),
    "LookupCNAME": (
        "resolver",
        ("context.Context", "string"),
        ("string", "error"),
    ),
    "LookupMX": (
        "resolver",
        ("context.Context", "string"),
        ("[]*net.MX", "error"),
    ),
    "LookupNS": (
        "resolver",
        ("context.Context", "string"),
        ("[]*net.NS", "error"),
    ),
    "LookupTXT": (
        "resolver",
        ("context.Context", "string"),
        ("[]string", "error"),
    ),
    "LookupSRV": (
        "resolver",
        ("context.Context", "string", "string", "string"),
        ("string", "[]*net.SRV", "error"),
    ),
    "LookupPort": (
        "resolver",
        ("context.Context", "string", "string"),
        ("int", "error"),
    ),
}


def _go_type_list_types(inner: str) -> tuple[str, ...]:
    """The types of a parameter or result list, in
    order, grouped names expanded: (a, b string)
    names two strings, and a named result keeps
    only its type."""
    types: list[str] = []
    for names, type_text in _go_typed_list_raw_slots(inner):
        compact = re.sub(r"\s+", "", type_text)
        types.extend([compact] * max(len(names), 1))
    return tuple(types)


def _go_interface_body_methods(
    body: str,
    known: dict[str, tuple],
) -> frozenset[tuple[str, str]]:
    """Sink methods an interface body declares or
    embeds: a method whose signature matches the
    client, dialer or resolver method exactly, or
    an embedded interface name carrying one. A
    direct declaration shadows an embedded method
    of the same name, exact or not."""
    direct: set[tuple[str, str]] = set()
    declared: set[str] = set()
    embedded: set[tuple[str, str]] = set()
    for declaration in _go_top_level_declarations(body):
        method = re.match(
            r"([A-Za-z_]\w*)\s*\(", declaration
        )
        if method is not None:
            name = method.group(1)
            declared.add(name)
            signature = _GO_INTERFACE_METHOD_SIGNATURES.get(
                name
            )
            if signature is None:
                continue
            balanced = _go_balanced_parens(
                declaration, method.end()
            )
            if balanced is None:
                continue
            if _go_type_list_types(balanced[0]) != (
                signature[1]
            ):
                continue
            rest = declaration[balanced[1]:].strip()
            if rest.startswith("(") and rest.endswith(")"):
                results = _go_type_list_types(rest[1:-1])
            elif rest:
                results = (re.sub(r"\s+", "", rest),)
            else:
                results = ()
            if results == signature[2]:
                direct.add((signature[0], name))
            continue
        embedded_name = re.fullmatch(
            r"([A-Za-z_]\w*)(?:\[[^\]]*\])?", declaration
        )
        if embedded_name is not None:
            entry = known.get(embedded_name.group(1))
            if (
                entry is not None
                and not entry[1]
                and not entry[2]
                and not entry[3]
            ):
                embedded.update(entry[0])
    return frozenset(
        direct
        | {
            item for item in embedded
            if item[1] not in declared
        }
    )


def _go_full_type_declarations(
    text: str,
) -> list[tuple[str, str]]:
    """Type declarations with a multi-line interface
    or struct right-hand side kept whole, grouped
    declarations included."""
    declarations: list[tuple[str, str]] = []

    def split_top_level(body: str) -> list[str]:
        parts: list[str] = []
        current: list[str] = []
        depth = 0
        for char in body:
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth = max(0, depth - 1)
            if depth == 0 and char in ";\n":
                part = "".join(current).strip()
                if part:
                    parts.append(part)
                current = []
            else:
                current.append(char)
        part = "".join(current).strip()
        if part:
            parts.append(part)
        return parts

    def add(declaration: str) -> None:
        match = re.match(
            r"([A-Za-z_]\w*)\s*"
            r"(?:\[[^\]]*(?:\s|~|\|)[^\]]*\])?\s*=?\s*(.+)$",
            declaration.strip(),
            re.DOTALL,
        )
        if match is not None:
            declarations.append(
                (match.group(1), match.group(2).strip())
            )

    index = 0
    for match in re.finditer(r"\btype\s+", text):
        if match.start() < index:
            continue
        rest = text[match.end():]
        if rest.startswith("("):
            balanced = _go_balanced_parens(text, match.end() + 1)
            if balanced is None:
                continue
            for declaration in split_top_level(balanced[0]):
                add(declaration)
            index = balanced[1]
            continue
        # One declaration: its right-hand side runs
        # to the end of the line, or through the
        # balanced body of an interface or struct.
        line_end = text.find("\n", match.end())
        if line_end < 0:
            line_end = len(text)
        declaration = text[match.end():line_end]
        body = re.search(
            r"\b(?:interface|struct)\s*\{", declaration
        )
        if body is not None:
            balanced = _go_balanced_braces(
                text, match.end() + body.end()
            )
            if balanced is not None:
                declaration = text[
                    match.end():balanced[1]
                ]
                index = balanced[1]
                # A struct or interface spelled
                # inside a map key — type Keys
                # map[struct{*http.Client}]string
                # — continues past its closing
                # brace, so keep the rest of that
                # line or the map type is lost.
                closing_end = text.find(
                    "\n", balanced[1]
                )
                if closing_end < 0:
                    closing_end = len(text)
                remainder = text[
                    balanced[1]:closing_end
                ]
                if remainder.lstrip().startswith("]"):
                    declaration += remainder.split(
                        ";", 1
                    )[0].rstrip()
                    index = closing_end
        add(declaration)
    return declarations


def _go_interface_type_entry(
    typ: str,
    known: dict[str, tuple],
    reconcile: tuple | None = None,
) -> tuple | None:
    """The interface-method entry a type names, as
    (methods, collection, pointer, struct-like): an
    interface type, a struct type embedding one, an
    alias or defined type of either, a collection
    or variadic of one, or the anonymous interface
    and struct spellings. A pointer to an interface
    and a collection of pointers to one name no
    value here."""
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith(("interface", "struct")):
            break
        value = inner
    variadic = value.startswith("...")
    if variadic:
        value = value[3:].strip()
    collection = re.match(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)$",
        value,
        re.DOTALL,
    )
    if collection is not None:
        if variadic:
            return None
        element = _go_interface_type_entry(
            collection.group(1), known, reconcile
        )
        if element is None or element[1]:
            return None
        if element[2] and not element[3]:
            return None
        return (element[0], True, False, element[3])
    pointer = value.startswith("*")
    if pointer:
        value = value[1:].strip()
    anonymous_interface = re.fullmatch(
        r"interface\s*\{(.*)\}", value, re.DOTALL
    )
    if anonymous_interface is not None:
        if pointer:
            return None
        methods = _go_interface_body_methods(
            anonymous_interface.group(1), known
        )
        if not methods:
            return None
        return (methods, variadic, False, False)
    anonymous_struct = re.fullmatch(
        r"struct\s*\{(.*)\}", value, re.DOTALL
    )
    if anonymous_struct is not None:
        methods = _go_struct_body_interface_methods(
            anonymous_struct.group(1), known
        )
        if reconcile is not None:
            # The ambiguous method leaves the entry
            # and the suppressed kind's remaining
            # methods join it, mirroring the named
            # struct reconciliation.
            ambiguous, remaining = (
                _go_anonymous_struct_ambiguity(
                    anonymous_struct.group(1), reconcile
                )
            )
            if ambiguous:
                suppressed = {item[0] for item in ambiguous}
                methods = frozenset(
                    item for item in methods
                    if item not in ambiguous
                ) | frozenset(
                    item for item in remaining
                    if item[0] in suppressed
                )
        if not methods:
            return None
        return (methods, variadic, pointer, True)
    named = re.fullmatch(
        r"([A-Za-z_]\w*)(?:\[[^\]]*\])?", value
    )
    if named is None:
        return None
    entry = known.get(named.group(1))
    if entry is None:
        return None
    methods, is_collection, is_pointer, struct_like = entry
    if is_collection:
        if pointer or variadic:
            return None
        return entry
    if pointer and (is_pointer or not struct_like):
        return None
    return (
        methods,
        variadic,
        is_pointer or pointer,
        struct_like,
    )


def _go_struct_body_interface_methods(
    body: str,
    known: dict[str, tuple],
) -> frozenset[tuple[str, str]]:
    """Sink methods a struct body promotes through
    an embedded interface (or a struct embedding
    one). Embedding two sources of the same method
    makes the selector ambiguous, so that method
    seeds nothing."""
    counts: dict[tuple[str, str], int] = {}
    for declaration in _go_top_level_declarations(body):
        embedded = _go_embedded_declaration(declaration)
        if embedded is None:
            continue
        pointer, type_name = embedded
        if "." in type_name:
            continue
        entry = known.get(type_name)
        if entry is None or entry[1]:
            continue
        if pointer and (entry[2] or not entry[3]):
            continue
        for item in entry[0]:
            counts[item] = counts.get(item, 0) + 1
    return frozenset(
        item for item, count in counts.items() if count == 1
    )


def _go_interface_type_map(text: str) -> dict[str, tuple]:
    """Map type names to their interface-method
    entry: interface types declaring or embedding
    an exact sink signature, struct types embedding
    such an interface, and aliases, defined types
    and collections of either. An own method
    shadows the promoted method of the same name.
    A name declared with conflicting types is
    dropped rather than guessed."""
    declarations = _go_full_type_declarations(text)
    shadowed: dict[str, set[str]] = {}
    for match in re.finditer(
        r"\bfunc\s*\(\s*(?:[A-Za-z_]\w*\s+)?\*?\s*"
        r"([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*\)\s*"
        r"([A-Za-z_]\w*)\s*\(",
        text,
    ):
        if match.group(2) in _GO_INTERFACE_METHOD_SIGNATURES:
            shadowed.setdefault(match.group(1), set()).add(
                match.group(2)
            )
    kinds: dict[str, tuple | None] = {}
    for _ in range(len(declarations) + 2):
        changed = False
        known = {
            name: entry
            for name, entry in kinds.items()
            if entry is not None
        }
        for name, rhs in declarations:
            if name in kinds and kinds[name] is None:
                continue
            entry = _go_interface_type_entry(rhs, known)
            if entry is None:
                continue
            methods = frozenset(
                item for item in entry[0]
                if item[1] not in shadowed.get(name, set())
            )
            if not methods:
                continue
            entry = (methods, entry[1], entry[2], entry[3])
            if name in kinds and kinds[name] != entry:
                kinds[name] = None
                changed = True
            elif name not in kinds:
                kinds[name] = entry
                changed = True
        if not changed:
            break
    return {
        name: entry
        for name, entry in kinds.items() if entry is not None
    }


# A struct embedding both a network value and an
# interface carrying the same method promotes
# that method from two sources at the same depth,
# so the selector is ambiguous and names no sink:
# type S struct { *http.Client; Getter } cannot
# call s.Get, while s.Post still reaches the
# client and s.Client.Get / s.Getter.Get stay the
# explicit spellings. The same holds through an
# embedded struct on either side at equal depth;
# a shallower source wins outright. The maps
# above remember the two sides separately, so
# the adjustment below reconciles them: an
# ambiguous method leaves both maps, and the
# network kind's remaining methods move into the
# interface-method map, where they are remembered
# by method exactly as an interface's are.
def _go_kind_methods(kind: str) -> frozenset:
    return frozenset(
        (method_kind, method)
        for method, method_kind
        in _GO_EMBEDDED_METHOD_KINDS.items()
        if method_kind == kind
    )


def _go_promoted_method_sources(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict,
    interface_type_map: dict,
) -> dict[str, dict[tuple[str, str], list[int]]]:
    """For each named type, the depths at which
    each sink method is promoted to it. An
    embedded network value or interface promotes
    at depth one, an embedded struct one deeper
    than its own promotions, and an alias or
    defined type keeps its underlying depths. An
    own method shadows the promoted one."""
    declarations: dict[str, list[str]] = {}
    for name, rhs in _go_full_type_declarations(text):
        declarations.setdefault(name, []).append(rhs)
    shadowed: dict[str, set[str]] = {}
    for match in re.finditer(
        r"\bfunc\s*\(\s*(?:[A-Za-z_]\w*\s+)?\*?\s*"
        r"([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*\)\s*"
        r"([A-Za-z_]\w*)\s*\(",
        text,
    ):
        if match.group(2) in _GO_EMBEDDED_METHOD_KINDS:
            shadowed.setdefault(match.group(1), set()).add(
                match.group(2)
            )
    memo: dict[str, dict[tuple[str, str], list[int]]] = {}

    def add(
        sources: dict[tuple[str, str], list[int]],
        methods,
        depth: int,
    ) -> None:
        for item in methods:
            sources.setdefault(item, []).append(depth)

    def struct_body_sources(
        body: str, visiting: frozenset,
    ) -> dict[tuple[str, str], list[int]]:
        sources: dict[tuple[str, str], list[int]] = {}
        for declaration in _go_top_level_declarations(body):
            embedded = _go_embedded_declaration(declaration)
            if embedded is None:
                continue
            pointer, type_name = embedded
            if type_name in _GO_NETWORK_TYPES:
                add(
                    sources,
                    _go_kind_methods(
                        _GO_NETWORK_TYPES[type_name]
                    ),
                    1,
                )
                continue
            alias = alias_kinds.get(type_name)
            if alias is not None:
                if not alias[1] and not (
                    pointer and alias[2]
                ):
                    add(sources, _go_kind_methods(alias[0]), 1)
                continue
            entry = interface_type_map.get(type_name)
            if (
                entry is not None
                and not entry[1]
                and not entry[3]
            ):
                if not pointer:
                    add(sources, entry[0], 1)
                continue
            embedded_entry = embedded_type_map.get(type_name)
            if embedded_entry is not None and (
                embedded_entry[1]
                or (pointer and embedded_entry[2])
            ):
                continue
            if entry is not None and (
                entry[1] or (pointer and entry[2])
            ):
                continue
            if (
                embedded_entry is None and entry is None
            ):
                continue
            for item, depths in name_sources(
                type_name, visiting
            ).items():
                for depth in depths:
                    add(sources, [item], depth + 1)
        return sources

    def rhs_sources(
        rhs: str, visiting: frozenset, owner: str,
    ) -> dict[tuple[str, str], list[int]]:
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if inner.startswith(("interface", "struct")):
                break
            value = inner
        alias = alias_kinds.get(owner)
        if alias is not None and not alias[1]:
            sources: dict[tuple[str, str], list[int]] = {}
            add(sources, _go_kind_methods(alias[0]), 0)
            return sources
        struct_match = re.fullmatch(
            r"struct\s*\{(.*)\}", value, re.DOTALL
        )
        if struct_match is not None:
            return struct_body_sources(
                struct_match.group(1), visiting
            )
        interface_match = re.fullmatch(
            r"interface\s*\{(.*)\}", value, re.DOTALL
        )
        if interface_match is not None:
            sources = {}
            add(
                sources,
                _go_interface_body_methods(
                    interface_match.group(1),
                    interface_type_map,
                ),
                0,
            )
            return sources
        collection = re.match(
            r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)$",
            value,
            re.DOTALL,
        )
        if collection is not None:
            return rhs_sources(
                collection.group(1), visiting, owner
            )
        named = re.fullmatch(
            r"\*?\s*([A-Za-z_]\w*)(?:\[[^\]]*\])?", value
        )
        if named is None:
            return {}
        type_name = named.group(1)
        entry = interface_type_map.get(type_name)
        if (
            entry is not None
            and not entry[1]
            and not entry[3]
        ):
            sources = {}
            add(sources, entry[0], 0)
            return sources
        if (
            type_name in embedded_type_map
            or entry is not None
        ):
            return {
                item: list(depths)
                for item, depths in name_sources(
                    type_name, visiting
                ).items()
            }
        return {}

    def name_sources(
        name: str, visiting: frozenset,
    ) -> dict[tuple[str, str], list[int]]:
        if name in memo:
            return memo[name]
        if name in visiting:
            return {}
        rhs_list = declarations.get(name, [])
        if not rhs_list or len(set(rhs_list)) != 1:
            memo[name] = {}
            return {}
        sources = rhs_sources(
            rhs_list[0], visiting | {name}, name
        )
        for item in list(sources):
            if item[1] in shadowed.get(name, set()):
                del sources[item]
        memo[name] = sources
        return sources

    return {
        name: name_sources(name, frozenset())
        for name in declarations
    }


def _go_apply_ambiguous_promotions(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict,
    interface_type_map: dict,
) -> None:
    """Reconcile the embedded-value and interface
    maps where a type promotes one method from
    two sources at the same depth, in place."""
    all_sources = _go_promoted_method_sources(
        text, alias_kinds, embedded_type_map,
        interface_type_map,
    )
    for name, sources in all_sources.items():
        ambiguous = frozenset(
            item
            for item, depths in sources.items()
            if depths.count(min(depths)) > 1
        )
        if not ambiguous:
            continue
        remaining = frozenset(
            item
            for item, depths in sources.items()
            if depths.count(min(depths)) == 1
        )
        embedded_entry = embedded_type_map.get(name)
        removed_kinds: set[str] = set()
        if embedded_entry is not None:
            removed_kinds = {
                kind
                for kind, _method in ambiguous
                if kind in embedded_entry[0]
            }
            if removed_kinds:
                kinds = frozenset(
                    kind
                    for kind in embedded_entry[0]
                    if kind not in removed_kinds
                )
                if kinds:
                    embedded_type_map[name] = (
                        kinds,
                        embedded_entry[1],
                        embedded_entry[2],
                    )
                else:
                    embedded_type_map.pop(name, None)
        interface_entry = interface_type_map.get(name)
        methods = frozenset(
            item
            for item in (
                interface_entry[0]
                if interface_entry is not None
                else frozenset()
            )
            if item not in ambiguous
        ) | frozenset(
            item
            for item in remaining
            if item[0] in removed_kinds
            or (
                interface_entry is not None
                and interface_entry[3]
            )
        )
        if not methods:
            interface_type_map.pop(name, None)
        elif interface_entry is not None:
            interface_type_map[name] = (
                methods,
                interface_entry[1],
                interface_entry[2],
                interface_entry[3],
            )
        elif embedded_entry is not None:
            interface_type_map[name] = (
                methods,
                embedded_entry[1],
                embedded_entry[2],
                True,
            )


def _go_struct_body_promoted_sources(
    body: str,
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict,
    interface_type_map: dict,
) -> dict[tuple[str, str], list[int]]:
    """Depths at which each sink method is
    promoted to an anonymous struct body."""
    sources: dict[tuple[str, str], list[int]] = {}
    named = _go_promoted_method_sources(
        text, alias_kinds, embedded_type_map,
        interface_type_map,
    )
    for declaration in _go_top_level_declarations(body):
        embedded = _go_embedded_declaration(declaration)
        if embedded is None:
            continue
        pointer, type_name = embedded
        if type_name in _GO_NETWORK_TYPES:
            methods = _go_kind_methods(
                _GO_NETWORK_TYPES[type_name]
            )
            for item in methods:
                sources.setdefault(item, []).append(1)
            continue
        alias = alias_kinds.get(type_name)
        if alias is not None:
            if not alias[1] and not (pointer and alias[2]):
                for item in _go_kind_methods(alias[0]):
                    sources.setdefault(item, []).append(1)
            continue
        entry = interface_type_map.get(type_name)
        if (
            entry is not None
            and not entry[1]
            and not entry[3]
        ):
            if not pointer:
                for item in entry[0]:
                    sources.setdefault(item, []).append(1)
            continue
        for item, depths in named.get(type_name, {}).items():
            for depth in depths:
                sources.setdefault(item, []).append(depth + 1)
    return sources


def _go_struct_body_ambiguous_methods(
    body: str,
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict,
    interface_type_map: dict,
) -> frozenset:
    """Ambiguous promoted methods of an anonymous
    struct body, by the same depth rule."""
    sources = _go_struct_body_promoted_sources(
        body, text, alias_kinds, embedded_type_map,
        interface_type_map,
    )
    return frozenset(
        item
        for item, depths in sources.items()
        if depths.count(min(depths)) > 1
    )


def _go_anonymous_struct_ambiguity(
    body: str,
    reconcile: tuple,
) -> tuple[frozenset, frozenset]:
    """Ambiguous and remaining promoted methods of
    an anonymous struct body. The reconcile tuple
    is (text, alias kinds, embedded type map,
    interface type map) of the file being read.
    Fewer than two embedded declarations cannot
    promote one method from two sources at the
    same depth here — a single embedded struct
    was already reconciled under its own name."""
    embedded_count = sum(
        1
        for declaration in _go_top_level_declarations(body)
        if _go_embedded_declaration(declaration) is not None
    )
    if embedded_count < 2:
        return frozenset(), frozenset()
    sources = _go_struct_body_promoted_sources(
        body, reconcile[0], reconcile[1],
        reconcile[2], reconcile[3],
    )
    ambiguous = frozenset(
        item
        for item, depths in sources.items()
        if depths.count(min(depths)) > 1
    )
    remaining = frozenset(
        item
        for item, depths in sources.items()
        if depths.count(min(depths)) == 1
    )
    return ambiguous, remaining


def _go_interface_field_name_methods(
    text: str,
    type_map: dict[str, tuple],
    reconcile: tuple | None = None,
) -> tuple[
    dict[str, frozenset[tuple[str, str]]],
    dict[str, frozenset[tuple[str, str]]],
]:
    """Map struct field names to the interface
    methods they hold, scalar and collection: a
    field declared with an interface type, a struct
    embedding one, or the embedded field itself.
    A field name declared with conflicting types is
    dropped rather than guessed."""
    scalar: dict[str, list] = {}
    collection: dict[str, list] = {}
    for _name, body in _go_struct_bodies(text):
        for declaration in _go_top_level_declarations(body):
            embedded = _go_embedded_declaration(declaration)
            if embedded is not None:
                pointer, type_name = embedded
                if "." in type_name:
                    continue
                entry = type_map.get(type_name)
                found = None
                if entry is not None and not entry[1] and not (
                    pointer and (entry[2] or not entry[3])
                ):
                    found = entry[0]
                scalar.setdefault(type_name, []).append(found)
                continue
            field_match = re.match(
                r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+(.+)$",
                declaration,
                re.DOTALL,
            )
            if field_match is None:
                continue
            type_text = field_match.group(2).split("`")[0]
            entry = _go_interface_type_entry(
                type_text.strip(), type_map, reconcile
            )
            target = (
                collection
                if entry is not None and entry[1]
                else scalar
            )
            for field in field_match.group(1).split(","):
                target.setdefault(field.strip(), []).append(
                    entry[0] if entry is not None else None
                )

    def settle(declarations):
        settled = {}
        for field, entries in declarations.items():
            first = entries[0]
            if first and all(
                entry == first for entry in entries
            ):
                settled[field] = first
        return settled

    return settle(scalar), settle(collection)


def _go_helper_interface_methods(
    text: str,
    type_map: dict[str, tuple],
    reconcile: tuple | None = None,
) -> dict[str, tuple[frozenset, int, bool]]:
    """Map helper names to the interface value they
    return, its result index and whether it is a
    collection. A name declared with conflicting
    results is dropped rather than guessed."""
    kinds: dict[str, tuple | None] = {}
    for match in re.finditer(
        r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)"
        r"\s*(?:\[[^\]]*\])?\s*\(",
        text,
    ):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        rest = text[balanced[1]:balanced[1] + 300]
        brace = _go_body_brace_index(rest)
        signature = rest[:brace] if brace >= 0 else rest
        if "func" in signature:
            continue
        signature = signature.strip()
        found = None
        if signature.startswith("(") and signature.endswith(")"):
            position = 0
            for names, type_text in _go_typed_list_raw_slots(
                signature[1:-1]
            ):
                entry = _go_interface_type_entry(
                    type_text, type_map, reconcile
                )
                if entry is not None:
                    found = (entry[0], position, entry[1])
                    break
                position += max(len(names), 1)
        else:
            entry = _go_interface_type_entry(
                signature, type_map, reconcile
            )
            if entry is not None:
                found = (entry[0], 0, entry[1])
        if found is None:
            continue
        name = match.group(1)
        if name in kinds and kinds[name] != found:
            kinds[name] = None
        else:
            kinds[name] = found
    return {
        name: entry
        for name, entry in kinds.items() if entry is not None
    }


def _go_signature_interface_methods(
    params: str,
    rest: str,
    type_map: dict[str, tuple],
    reconcile: tuple | None = None,
) -> list[tuple[str, frozenset, bool]]:
    """Interface values a signature binds in its
    body: typed parameters and named results."""
    found: list[tuple[str, frozenset, bool]] = []

    def collect(inner: str) -> None:
        for names, type_text in _go_typed_list_raw_slots(
            inner
        ):
            entry = _go_interface_type_entry(
                type_text, type_map, reconcile
            )
            if entry is not None:
                found.extend(
                    (name, entry[0], entry[1])
                    for name in names if name != "_"
                )

    collect(params)
    rest = rest.lstrip()
    if rest.startswith("("):
        balanced = _go_balanced_parens(rest, 1)
        if balanced is not None:
            collect(balanced[0])
    return found


def _go_param_interface_methods(
    line: str,
    type_map: dict[str, tuple],
    reconcile: tuple | None = None,
) -> list[tuple[str, frozenset, bool]]:
    """Interface values a func declaration binds,
    receiver included."""
    match = re.match(
        r"\s*func\s+(?:\(([^)]*)\)\s*)?"
        r"(?:[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)?)?\(",
        line,
    )
    if match is None:
        return []
    balanced = _go_balanced_parens(line, match.end())
    if balanced is None:
        return []
    found = _go_signature_interface_methods(
        balanced[0], line[balanced[1]:], type_map,
        reconcile,
    )
    if match.group(1):
        found.extend(
            _go_signature_interface_methods(
                match.group(1), "", type_map, reconcile
            )
        )
    return found


def _go_closure_interface_methods(
    line: str,
    type_map: dict[str, tuple],
    reconcile: tuple | None = None,
) -> list[tuple[str, frozenset, bool]]:
    """Interface values a closure literal binds,
    mirroring the network-value closure seeding."""
    found: list[tuple[str, frozenset, bool]] = []
    for match in re.finditer(r"(?<![\w.])func\s*\(", line):
        prefix = line[:match.start()].rstrip()
        if prefix and not (
            prefix.endswith((
                ":=", "=", "(", ",", "{", ";", ":", "[",
                "<-",
            ))
            or re.search(r"\b(?:return|go|defer)$", prefix)
        ):
            continue
        balanced = _go_balanced_parens(line, match.end())
        if balanced is None:
            continue
        seeds = _go_signature_interface_methods(
            balanced[0], line[balanced[1]:], type_map,
            reconcile,
        )
        rest = line[balanced[1]:].lstrip()
        if rest.startswith("("):
            results = _go_balanced_parens(rest, 1)
            if results is not None:
                rest = rest[results[1]:].lstrip()
        elif rest and not rest.startswith("{"):
            result = re.match(
                r"(?:\*|\[\]|map\[[^\]]+\])\s*"
                r"[A-Za-z_][\w.]*\s*(?=\{)",
                rest,
            )
            if result is not None:
                rest = rest[result.end():].lstrip()
        if rest.startswith("{"):
            found.extend(seeds)
    return found


def _go_method_value_type_entry(
    type_text: str,
    known: dict[str, tuple[str, str, bool]] | None = None,
) -> tuple[str, str, bool] | None:
    """The sink a func type names, if any, as
    (kind, method, is-collection): a type whose
    parameter and result types match a client,
    dialer or resolver method exactly — func(string)
    (*http.Response, error) is the fetch itself,
    func(string, string) (net.Conn, error) the dial
    — held directly or by element of a collection
    or variadic, or named by an alias or defined
    type of one. A signature that does not match
    exactly names no sink here. Methods sharing a
    signature share the target argument too, so
    the first match decides."""
    value = type_text.strip()
    collection = False
    if value.startswith("..."):
        collection = True
        value = value[3:].strip()
    coll_match = re.match(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)$",
        value, re.DOTALL,
    )
    if coll_match is not None:
        collection = True
        value = coll_match.group(1).strip()
    if known and re.fullmatch(r"[A-Za-z_]\w*", value):
        entry = known.get(value)
        if entry is None or (collection and entry[2]):
            # A collection of a collection type
            # holds collections, not method
            # values, exactly as [][]func does.
            return None
        return entry[0], entry[1], collection or entry[2]
    func_match = re.match(r"func\s*\(", value)
    if func_match is None:
        return None
    balanced = _go_balanced_parens(value, func_match.end())
    if balanced is None:
        return None
    params = _go_type_list_types(balanced[0])
    rest = value[balanced[1]:].strip()
    if rest.startswith("(") and rest.endswith(")"):
        results = _go_type_list_types(rest[1:-1])
    elif rest:
        results = (re.sub(r"\s+", "", rest),)
    else:
        results = ()
    for method, signature in (
        _GO_INTERFACE_METHOD_SIGNATURES.items()
    ):
        if params == signature[1] and results == signature[2]:
            return signature[0], method, collection
    return None


def _go_method_value_type_map(
    text: str,
) -> dict[str, tuple[str, str, bool]]:
    """Map type names to their method-value entry:
    aliases and defined types of an exact sink
    signature, of a collection of one, and of
    each other. A name declared anywhere with a
    type that does not resolve to the same entry
    is dropped rather than guessed, so a local
    shadow of the name seeds nothing."""
    declarations = _go_full_type_declarations(text)
    kinds: dict[str, tuple[str, str, bool]] = {}
    for _ in range(len(declarations) + 2):
        changed = False
        for name, rhs in declarations:
            entry = _go_method_value_type_entry(rhs, kinds)
            if entry is not None and kinds.get(name) != entry:
                kinds[name] = entry
                changed = True
        if not changed:
            break
    return {
        name: entry
        for name, entry in kinds.items()
        if all(
            _go_method_value_type_entry(rhs, kinds) == entry
            for decl_name, rhs in declarations
            if decl_name == name
        )
    }


def _go_package_method_values(
    text: str,
    known: dict[str, tuple[str, str, bool]],
) -> dict[str, tuple[str, str, bool]]:
    """Method values package-level vars bind: a
    var typed as the exact signature of a client,
    dialer or resolver method (or an alias or
    collection of one), grouped spellings
    included, holds that fetch or dial in every
    func body, so it seeds where the func reset
    clears the locals. A name also declared at
    package level with any other type is dropped
    rather than guessed."""
    found: dict[str, tuple[str, str, bool]] = {}
    dropped: set[str] = set()

    def add(declaration: str) -> None:
        match = re.match(
            r"^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
            r"\s+(.+)$",
            declaration.strip(),
            re.DOTALL,
        )
        if match is None:
            return
        type_text = match.group(2).partition("=")[0].strip()
        entry = (
            _go_method_value_type_entry(type_text, known)
            if type_text else None
        )
        for name in match.group(1).split(","):
            name = name.strip()
            if not name or name == "_":
                continue
            if entry is None or (
                name in found and found[name] != entry
            ):
                dropped.add(name)
                found.pop(name, None)
            elif name not in dropped:
                found[name] = entry

    depth = 0
    in_var_block = False
    for raw_line in text.splitlines():
        line = _GO_STRING_LITERAL.sub('""', raw_line)
        line = line.split("//", 1)[0]
        stripped = line.strip()
        if depth == 0:
            for statement in stripped.split(";"):
                statement = statement.strip()
                if in_var_block:
                    if statement == ")":
                        in_var_block = False
                    elif statement.startswith(")"):
                        in_var_block = False
                    else:
                        if statement.endswith(")") and (
                            statement.count(")")
                            > statement.count("(")
                        ):
                            statement = statement[:-1].strip()
                            in_var_block = False
                        add(statement)
                elif re.fullmatch(r"var\s*\(", statement):
                    in_var_block = True
                elif statement.startswith("var ("):
                    rest = statement[5:].strip()
                    if rest.endswith(")") and (
                        rest.count(")") > rest.count("(")
                    ):
                        add(rest[:-1])
                    else:
                        in_var_block = True
                        if rest:
                            add(rest)
                elif statement.startswith("var "):
                    add(statement[4:])
        depth = max(
            0, depth + line.count("{") - line.count("}")
        )
    return found


def _go_signature_method_values(
    params: str,
    rest: str,
    known: dict[str, tuple[str, str, bool]] | None = None,
) -> list[tuple[str, str, str, bool]]:
    """Method values a signature binds in its body:
    func-typed parameters and named results whose
    type matches a sink method exactly."""
    found: list[tuple[str, str, str, bool]] = []

    def collect(inner: str) -> None:
        for names, type_text in _go_typed_list_raw_slots(
            inner
        ):
            entry = _go_method_value_type_entry(
                type_text, known
            )
            if entry is not None:
                found.extend(
                    (name, entry[0], entry[1], entry[2])
                    for name in names if name != "_"
                )

    collect(params)
    rest = rest.lstrip()
    if rest.startswith("("):
        balanced = _go_balanced_parens(rest, 1)
        if balanced is not None:
            collect(balanced[0])
    return found


def _go_closure_method_values(
    line: str,
    known: dict[str, tuple[str, str, bool]] | None = None,
) -> list[tuple[str, str, str, bool]]:
    """Method values a closure literal binds,
    mirroring the interface closure seeding: a
    parameter typed as the exact sink signature
    holds that fetch or dial in its body while
    capturing the enclosing request data. A func
    type with no body binds nothing."""
    found: list[tuple[str, str, str, bool]] = []
    for match in re.finditer(r"(?<![\w.])func\s*\(", line):
        prefix = line[:match.start()].rstrip()
        if prefix and not (
            prefix.endswith((
                ":=", "=", "(", ",", "{", ";", ":", "[",
                "<-",
            ))
            or re.search(r"\b(?:return|go|defer)$", prefix)
        ):
            continue
        balanced = _go_balanced_parens(line, match.end())
        if balanced is None:
            continue
        seeds = _go_signature_method_values(
            balanced[0], line[balanced[1]:], known,
        )
        rest = line[balanced[1]:].lstrip()
        if rest.startswith("("):
            results = _go_balanced_parens(rest, 1)
            if results is not None:
                rest = rest[results[1]:].lstrip()
        elif rest and not rest.startswith("{"):
            result = re.match(
                r"(?:\*|\[\]|map\[[^\]]+\])\s*"
                r"[A-Za-z_][\w.]*\s*(?=\{)",
                rest,
            )
            if result is not None:
                rest = rest[result.end():].lstrip()
        if rest.startswith("{"):
            found.extend(seeds)
    return found


def _go_param_method_values(
    line: str,
    known: dict[str, tuple[str, str, bool]] | None = None,
) -> list[tuple[str, str, str, bool]]:
    """Method values a func declaration binds:
    a parameter or named result typed as the
    exact signature of a client, dialer or
    resolver method holds that fetch or dial
    for the whole body, exactly as the closure
    spelling does, so it seeds where the func
    reset clears the locals."""
    match = re.match(
        r"\s*func\s+(?:\(([^)]*)\)\s*)?"
        r"(?:[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)?)?\(",
        line,
    )
    if match is None:
        return []
    balanced = _go_balanced_parens(line, match.end())
    if balanced is None:
        return []
    return _go_signature_method_values(
        balanced[0], line[balanced[1]:], known,
    )


def _go_method_value_field_name_kinds(
    text: str,
    known: dict[str, tuple[str, str, bool]],
) -> tuple[
    dict[str, tuple[str, str, bool]],
    dict[str, tuple[str, str, bool]],
]:
    """Map struct field names to the method value
    they hold, scalar and collection: a field
    declared with the exact signature of a client,
    dialer or resolver method (or an alias or
    collection of one, grouped names and an
    embedded alias included) is that fetch or dial
    on any receiver of the struct. A field name
    declared with conflicting types is dropped
    rather than guessed."""
    declarations: dict[str, list] = {}
    for _name, body in _go_struct_bodies(text):
        for declaration in _go_top_level_declarations(body):
            embedded = _go_embedded_declaration(declaration)
            if embedded is not None:
                _pointer, type_name = embedded
                if "." in type_name:
                    continue
                entry = known.get(type_name)
                found = None
                if entry is not None and not entry[2]:
                    found = (False, (entry[0], entry[1], False))
                declarations.setdefault(type_name, []).append(
                    found
                )
                continue
            field_match = re.match(
                r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+(.+)$",
                declaration,
                re.DOTALL,
            )
            if field_match is None:
                continue
            type_text = field_match.group(2).split("`")[0]
            entry = _go_method_value_type_entry(
                type_text.strip(), known
            )
            found = None
            if entry is not None:
                found = (
                    entry[2],
                    (entry[0], entry[1], False),
                )
            for field in field_match.group(1).split(","):
                declarations.setdefault(
                    field.strip(), []
                ).append(found)
    scalar: dict[str, tuple[str, str, bool]] = {}
    collection: dict[str, tuple[str, str, bool]] = {}
    for field, entries in declarations.items():
        first = entries[0]
        if first is not None and all(
            entry == first for entry in entries
        ):
            target = collection if first[0] else scalar
            target[field] = first[1]
    return scalar, collection


# A channel of a method value hands that fetch or
# dial back on receive: receiving from a
# chan func(string) (*http.Response, error) (or
# the dialer, resolver, alias, defined type and
# collection twins) holds exactly that method
# value, and ranging the channel binds it the
# same way. A send-only channel receives nothing,
# and a channel of a signature that does not
# match hands back no sink here. The pair
# returned is (scalar entry, collection entry)
# of the element, each (kind, method, False) or
# None; a channel whose element names no method
# value returns two Nones, and a type that is no
# channel at all returns None.
def _go_channel_method_value(
    typ: str,
    known: dict[str, tuple[str, str, bool]],
    channel_type_map: dict | None = None,
) -> tuple | None:
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith("func"):
            break
        value = inner
    named = (channel_type_map or {}).get(value)
    if named is not None:
        return named
    if re.match(r"chan\s*<-", value):
        return None, None
    match = re.fullmatch(
        r"(?:<-\s*)?chan\s+(.+)", value, re.DOTALL
    )
    if match is None:
        return None
    entry = _go_method_value_type_entry(
        match.group(1).strip(), known
    )
    if entry is None:
        return None, None
    found = (entry[0], entry[1], False)
    if entry[2]:
        return None, found
    return found, None


def _go_channel_method_value_type_map(
    text: str,
    known: dict[str, tuple[str, str, bool]],
) -> dict[str, tuple]:
    """Map channel type names to the method value
    they receive: type Ch chan Getter, an alias
    of one, or a name for another such type, in a
    grouped declaration included. A name declared
    with conflicting types is dropped rather than
    guessed."""
    declarations = _go_full_type_declarations(text)
    kinds: dict[str, tuple | None] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        settled = {
            name: kind
            for name, kind in kinds.items() if kind is not None
        }
        for name, rhs in declarations:
            found = _go_channel_method_value(
                rhs, known, settled
            )
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


# A collection of channels of a method value
# hands the channel back per element, so
# receiving from chs[0] holds the method value;
# the pair returned matches the channel pair,
# and a type that is no collection of channels
# returns None.
def _go_channel_collection_method_value(
    typ: str,
    known: dict[str, tuple[str, str, bool]],
    channel_type_map: dict | None = None,
    collection_type_map: dict | None = None,
) -> tuple | None:
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith("func"):
            break
        value = inner
    named = (collection_type_map or {}).get(value)
    if named is not None:
        return named
    if value.startswith("..."):
        return _go_channel_method_value(
            value[3:].strip(), known, channel_type_map
        )
    match = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)",
        value,
        re.DOTALL,
    )
    if match is None:
        return None
    return _go_channel_method_value(
        match.group(1).strip(), known, channel_type_map
    )


def _go_channel_collection_method_value_type_map(
    text: str,
    known: dict[str, tuple[str, str, bool]],
    channel_type_map: dict,
) -> dict[str, tuple]:
    """Map collection-of-channels type names to
    the method value an element channel receives.
    A name declared with conflicting types is
    dropped rather than guessed."""
    declarations = _go_full_type_declarations(text)
    kinds: dict[str, tuple | None] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        settled = {
            name: kind
            for name, kind in kinds.items() if kind is not None
        }
        for name, rhs in declarations:
            found = _go_channel_collection_method_value(
                rhs, known, channel_type_map, settled
            )
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


# A channel of a channel hands the inner
# channel back on receive: receiving from a
# chan chan func(string) (*http.Response,
# error) holds a channel of that fetch, so
# receiving again holds the fetch itself.
# A send-only outer channel receives
# nothing, a send-only inner channel
# receives nothing either, and a channel
# whose element is no channel at all is no
# channel-of-channel here. The pair
# returned matches the inner channel pair.
def _go_outer_channel_type_map(text, empty, parse):
    """Map channel-of-channel type names to
    the pair their inner channel receives:
    type Outer chan chan Getter, an alias
    of one, or a name for another such
    type. A name declared with conflicting
    types is dropped rather than guessed."""
    declarations = _go_full_type_declarations(text)
    kinds: dict[str, tuple | None] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        settled = {
            name: kind
            for name, kind in kinds.items()
            if kind is not None
        }
        for name, rhs in declarations:
            found = parse(rhs, settled)
            if found is None and re.match(
                r"(?:<-\s*)?chan\b"
                r"|(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
                r"\s*(?:<-\s*)?chan\b"
                r"|\.\.\.(?:<-\s*)?chan\b",
                rhs.strip(),
            ):
                # A channel type that is no
                # channel of a channel still
                # conflicts with a settled outer
                # entry of the same name, so it
                # settles as the empty pair
                # instead of being skipped.
                found = empty
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


def _go_channel_channel_inner(typ, outer_type_map):
    """Inner channel type a channel-of-channel
    type spells, its empty pair for a
    send-only outer channel, a settled
    named entry, or None when the type is
    no channel of a channel."""
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith(("func", "interface", "struct")):
            break
        value = inner
    named = (outer_type_map or {}).get(value)
    if named is not None:
        return named
    if re.match(r"chan<-", value):
        return "send-only"
    match = re.fullmatch(
        r"(?:<-\s*)?chan\s+(.+)", value, re.DOTALL
    )
    if match is None:
        return None
    return match.group(1).strip()


def _go_channel_channel_method_value(
    typ, known, channel_type_map=None,
    outer_type_map=None,
):
    inner = _go_channel_channel_inner(typ, outer_type_map)
    if inner is None or isinstance(inner, tuple):
        return inner
    if inner == "send-only":
        return None, None
    return _go_channel_method_value(
        inner, known, channel_type_map
    )


def _go_channel_channel_collection_method_value(
    typ, known, channel_type_map=None,
    outer_type_map=None, collection_type_map=None,
):
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith("func"):
            break
        value = inner
    named = (collection_type_map or {}).get(value)
    if named is not None:
        return named
    if value.startswith("..."):
        return _go_channel_channel_method_value(
            value[3:].strip(), known,
            channel_type_map, outer_type_map,
        )
    match = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)",
        value, re.DOTALL,
    )
    if match is None:
        return None
    return _go_channel_channel_method_value(
        match.group(1).strip(), known,
        channel_type_map, outer_type_map,
    )


# A channel of a channel of a channel, and a
# channel of a collection of channels, hand
# the inner channel (or collection) back on
# receive, so the outer name carries exactly
# the pair that inner value receives; a
# send-only outer channel receives nothing
# and a channel whose element is neither is
# no deep channel here. A collection of such
# outer channels hands one back per element.
def _go_deep_channel_type(
    typ, deep_type_map, empty, parse_inner
):
    inner = _go_channel_channel_inner(typ, deep_type_map)
    if inner is None or isinstance(inner, tuple):
        return inner
    if inner == "send-only":
        return empty
    return parse_inner(inner)


def _go_deep_channel_collection_type(
    typ, collection_type_map, parse_element
):
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith(("func", "interface", "struct")):
            break
        value = inner
    named = (collection_type_map or {}).get(value)
    if named is not None:
        return named
    if value.startswith("..."):
        return parse_element(value[3:].strip())
    match = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)",
        value, re.DOTALL,
    )
    if match is None:
        return None
    return parse_element(match.group(1).strip())


def _go_package_method_value_channels(
    text: str,
    known: dict[str, tuple[str, str, bool]],
    channel_type_map: dict,
    collection_type_map: dict,
    outer_type_map: dict | None = None,
    outer_collection_type_map: dict | None = None,
    deep_type_maps: tuple = (),
) -> dict[str, tuple[int, tuple]]:
    """Channels package-level vars bind: a var
    typed as a channel (or collection of channels)
    of a method value receives that fetch or dial
    in every func body, so it seeds where the func
    reset clears the locals. A name also declared
    at package level with any other type is
    dropped rather than guessed."""
    found: dict[str, tuple[bool, tuple]] = {}
    dropped: set[str] = set()

    def add(declaration: str) -> None:
        match = re.match(
            r"^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
            r"\s+(.+)$",
            declaration.strip(),
            re.DOTALL,
        )
        if match is None:
            return
        type_text = match.group(2).partition("=")[0].strip()
        entry = None
        if type_text:
            # Level 0 is a channel of the method
            # value, 1 a collection of such
            # channels, 2 a channel of such a
            # channel, 3 a collection of those,
            # 4 a channel of a channel of a
            # channel, 5 a collection of those,
            # 6 a channel of a collection of
            # channels, 7 a collection of
            # those, 8 a channel of a channel
            # of a channel of a channel and 9
            # a collection of those; an empty
            # pair names no
            # sink, so the next level is read
            # instead of settling for it.
            for level, candidate in (
                (0, _go_channel_method_value(
                    type_text, known, channel_type_map
                )),
                (1, _go_channel_collection_method_value(
                    type_text, known, channel_type_map,
                    collection_type_map,
                )),
                (2, _go_channel_channel_method_value(
                    type_text, known, channel_type_map,
                    outer_type_map,
                )),
                (
                    3,
                    _go_channel_channel_collection_method_value(
                        type_text, known, channel_type_map,
                        outer_type_map,
                        outer_collection_type_map,
                    ),
                ),
                (4, _go_deep_channel_type(
                    type_text,
                    deep_type_maps[0] if deep_type_maps else None,
                    (None, None),
                    lambda inner: (
                        _go_channel_channel_method_value(
                            inner, known, channel_type_map,
                            outer_type_map,
                        )
                    ),
                )),
                (5, _go_deep_channel_collection_type(
                    type_text,
                    deep_type_maps[1] if len(deep_type_maps) > 1
                    else None,
                    lambda elem: _go_deep_channel_type(
                        elem,
                        deep_type_maps[0] if deep_type_maps
                        else None,
                        (None, None),
                        lambda inner: (
                            _go_channel_channel_method_value(
                                inner, known, channel_type_map,
                                outer_type_map,
                            )
                        ),
                    ),
                )),
                (6, _go_deep_channel_type(
                    type_text,
                    deep_type_maps[2] if len(deep_type_maps) > 2
                    else None,
                    (None, None),
                    lambda inner: (
                        _go_channel_collection_method_value(
                            inner, known, channel_type_map,
                            collection_type_map,
                        )
                    ),
                )),
                (7, _go_deep_channel_collection_type(
                    type_text,
                    deep_type_maps[3] if len(deep_type_maps) > 3
                    else None,
                    lambda elem: _go_deep_channel_type(
                        elem,
                        deep_type_maps[2]
                        if len(deep_type_maps) > 2 else None,
                        (None, None),
                        lambda inner: (
                            _go_channel_collection_method_value(
                                inner, known, channel_type_map,
                                collection_type_map,
                            )
                        ),
                    ),
                )),                (8, _go_deep_channel_type(
                    type_text,
                    deep_type_maps[4] if len(deep_type_maps) > 4
                    else None,
                    (None, None),
                    lambda inner: _go_deep_channel_type(
                        inner,
                        deep_type_maps[0] if deep_type_maps
                        else None,
                        (None, None),
                        lambda inner2: (
                            _go_channel_channel_method_value(
                                inner2, known,
                                channel_type_map,
                                outer_type_map,
                            )
                        ),
                    ),
                )),
                (9, _go_deep_channel_collection_type(
                    type_text,
                    deep_type_maps[5] if len(deep_type_maps) > 5
                    else None,
                    lambda elem: _go_deep_channel_type(
                        elem,
                        deep_type_maps[4]
                        if len(deep_type_maps) > 4 else None,
                        (None, None),
                        lambda inner: _go_deep_channel_type(
                            inner,
                            deep_type_maps[0]
                            if deep_type_maps else None,
                            (None, None),
                            lambda inner2: (
                                _go_channel_channel_method_value(
                                    inner2, known,
                                    channel_type_map,
                                    outer_type_map,
                                )
                            ),
                        ),
                    ),
                )),
            ):
                if candidate is not None and (
                    candidate[0] is not None
                    or candidate[1] is not None
                ):
                    entry = (level, candidate)
                    break
        for name in match.group(1).split(","):
            name = name.strip()
            if not name or name == "_":
                continue
            if entry is None or (
                name in found and found[name] != entry
            ):
                dropped.add(name)
                found.pop(name, None)
            elif name not in dropped:
                found[name] = entry

    depth = 0
    in_var_block = False
    for raw_line in text.splitlines():
        line = _GO_STRING_LITERAL.sub('""', raw_line)
        line = line.split("//", 1)[0]
        stripped = line.strip()
        if depth == 0:
            for statement in stripped.split(";"):
                statement = statement.strip()
                if in_var_block:
                    if statement == ")":
                        in_var_block = False
                    elif statement.startswith(")"):
                        in_var_block = False
                    else:
                        if statement.endswith(")") and (
                            statement.count(")")
                            > statement.count("(")
                        ):
                            statement = statement[:-1].strip()
                            in_var_block = False
                        add(statement)
                elif re.fullmatch(r"var\s*\(", statement):
                    in_var_block = True
                elif statement.startswith("var ("):
                    rest = statement[5:].strip()
                    if rest.endswith(")") and (
                        rest.count(")") > rest.count("(")
                    ):
                        add(rest[:-1])
                    else:
                        in_var_block = True
                        if rest:
                            add(rest)
                elif statement.startswith("var "):
                    add(statement[4:])
        depth = max(
            0, depth + line.count("{") - line.count("}")
        )
    return found


def _go_func_bound_names(line: str) -> set[str]:
    """Names a func declaration binds in its body:
    its parameters and named results, which shadow
    a package-level name of the same spelling for
    the whole body whatever their type."""
    match = re.match(
        r"\s*func\s+(?:\(([^)]*)\)\s*)?"
        r"(?:[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)?)?\(",
        line,
    )
    if match is None:
        return set()
    balanced = _go_balanced_parens(line, match.end())
    if balanced is None:
        return set()
    names: set[str] = set()
    inners = [balanced[0]]
    rest = line[balanced[1]:].lstrip()
    if rest.startswith("("):
        results = _go_balanced_parens(rest, 1)
        if results is not None:
            inners.append(results[0])
    for inner in inners:
        for slot_names, _type in (
            _go_typed_list_raw_slots(inner)
        ):
            names.update(
                name for name in slot_names if name != "_"
            )
    return names


# A channel of an interface value hands that
# interface back on receive: receiving from a
# chan Getter (or the dialer, resolver, embedded
# struct, anonymous interface, alias, defined
# type and collection twins) holds exactly the
# methods the interface declares, and ranging
# the channel binds them the same way. A
# send-only channel receives nothing, and a
# channel of another package's interface or of
# a signature that does not match hands back
# no sink here. The pair returned is (scalar
# methods, collection methods) of the element;
# a channel whose element names no interface
# sink returns two empty sets, and a type that
# is no channel at all returns None.
def _go_channel_interface_methods(
    typ: str,
    type_map: dict[str, tuple],
    channel_type_map: dict[
        str, tuple[frozenset, frozenset]
    ] | None = None,
    reconcile: tuple | None = None,
) -> tuple[frozenset, frozenset] | None:
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith(("interface", "struct")):
            break
        value = inner
    named = (channel_type_map or {}).get(value)
    if named is not None:
        return named
    if re.match(r"chan\s*<-", value):
        return frozenset(), frozenset()
    match = re.fullmatch(
        r"(?:<-\s*)?chan\s+(.+)", value, re.DOTALL
    )
    if match is None:
        return None
    entry = _go_interface_type_entry(
        match.group(1).strip(), type_map, reconcile
    )
    if entry is None:
        return frozenset(), frozenset()
    if entry[1]:
        return frozenset(), entry[0]
    return entry[0], frozenset()


def _go_channel_interface_type_map(
    text: str,
    type_map: dict[str, tuple],
    reconcile: tuple | None = None,
) -> dict[str, tuple[frozenset, frozenset]]:
    """Map channel type names to the interface
    methods they receive: type Ch chan Getter,
    an alias of one, or a name for another such
    type, in a grouped declaration included. A
    name declared with conflicting types is
    dropped rather than guessed."""
    declarations = _go_full_type_declarations(text)
    kinds: dict[
        str, tuple[frozenset, frozenset] | None
    ] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        known = {
            name: kind
            for name, kind in kinds.items() if kind is not None
        }
        for name, rhs in declarations:
            found = _go_channel_interface_methods(
                rhs, type_map, known, reconcile
            )
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


# A collection of channels of an interface
# value hands the channel back per element, so
# receiving from chs[0] holds the interface
# methods; the pair returned matches the
# channel pair, and a type that is no
# collection of channels returns None.
def _go_channel_collection_interface_methods(
    typ: str,
    type_map: dict[str, tuple],
    channel_type_map: dict[
        str, tuple[frozenset, frozenset]
    ] | None = None,
    collection_type_map: dict[
        str, tuple[frozenset, frozenset]
    ] | None = None,
    reconcile: tuple | None = None,
) -> tuple[frozenset, frozenset] | None:
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith(("interface", "struct")):
            break
        value = inner
    named = (collection_type_map or {}).get(value)
    if named is not None:
        return named
    if value.startswith("..."):
        return _go_channel_interface_methods(
            value[3:].strip(), type_map, channel_type_map,
            reconcile,
        )
    match = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)",
        value,
        re.DOTALL,
    )
    if match is None:
        return None
    return _go_channel_interface_methods(
        match.group(1).strip(), type_map,
        channel_type_map, reconcile,
    )


def _go_channel_collection_interface_type_map(
    text: str,
    type_map: dict[str, tuple],
    channel_type_map: dict[
        str, tuple[frozenset, frozenset]
    ],
    reconcile: tuple | None = None,
) -> dict[str, tuple[frozenset, frozenset]]:
    """Map collection-of-channels type names to
    the interface methods an element channel
    receives. A name declared with conflicting
    types is dropped rather than guessed."""
    declarations = _go_full_type_declarations(text)
    kinds: dict[
        str, tuple[frozenset, frozenset] | None
    ] = {}
    for _ in range(len(declarations) + 1):
        changed = False
        known = {
            name: kind
            for name, kind in kinds.items() if kind is not None
        }
        for name, rhs in declarations:
            found = (
                _go_channel_collection_interface_methods(
                    rhs, type_map, channel_type_map, known,
                    reconcile,
                )
            )
            if found is None:
                continue
            if name in kinds and kinds[name] != found:
                if kinds[name] is not None:
                    kinds[name] = None
                    changed = True
            elif name not in kinds:
                kinds[name] = found
                changed = True
        if not changed:
            break
    return {
        name: kind for name, kind in kinds.items()
        if kind is not None
    }


def _go_channel_channel_element_kinds(
    typ, alias_kinds, embedded_type_map,
    channel_type_map=None, reconcile=None,
    outer_type_map=None,
):
    inner = _go_channel_channel_inner(typ, outer_type_map)
    if inner is None or isinstance(inner, tuple):
        return inner
    if inner == "send-only":
        return frozenset(), frozenset()
    return _go_channel_element_kinds(
        inner, alias_kinds, embedded_type_map,
        channel_type_map, reconcile,
    )


def _go_channel_channel_collection_element_kinds(
    typ, alias_kinds, embedded_type_map,
    channel_type_map=None, reconcile=None,
    outer_type_map=None, collection_type_map=None,
):
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    named = (collection_type_map or {}).get(value)
    if named is not None:
        return named
    if value.startswith("..."):
        return _go_channel_channel_element_kinds(
            value[3:].strip(), alias_kinds,
            embedded_type_map, channel_type_map,
            reconcile, outer_type_map,
        )
    match = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)",
        value, re.DOTALL,
    )
    if match is None:
        return None
    return _go_channel_channel_element_kinds(
        match.group(1).strip(), alias_kinds,
        embedded_type_map, channel_type_map,
        reconcile, outer_type_map,
    )


def _go_channel_channel_interface_methods(
    typ, type_map, channel_type_map=None,
    reconcile=None, outer_type_map=None,
):
    inner = _go_channel_channel_inner(typ, outer_type_map)
    if inner is None or isinstance(inner, tuple):
        return inner
    if inner == "send-only":
        return frozenset(), frozenset()
    return _go_channel_interface_methods(
        inner, type_map, channel_type_map, reconcile
    )


def _go_channel_channel_collection_interface_methods(
    typ, type_map, channel_type_map=None,
    reconcile=None, outer_type_map=None,
    collection_type_map=None,
):
    value = typ.strip().rstrip(",").strip()
    while value.startswith("(") and value.endswith(")"):
        inner = value[1:-1].strip()
        if inner.startswith(("interface", "struct")):
            break
        value = inner
    named = (collection_type_map or {}).get(value)
    if named is not None:
        return named
    if value.startswith("..."):
        return _go_channel_channel_interface_methods(
            value[3:].strip(), type_map,
            channel_type_map, reconcile, outer_type_map,
        )
    match = re.fullmatch(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*(.+)",
        value, re.DOTALL,
    )
    if match is None:
        return None
    return _go_channel_channel_interface_methods(
        match.group(1).strip(), type_map,
        channel_type_map, reconcile, outer_type_map,
    )


# A helper returning a collection of method
# values hands the sink back by element:
# func getFns(cl *http.Client) []func(string)
# (*http.Response, error) { return
# []func(string) (*http.Response, error){cl.Get} }
# makes getFns(cl)[0] the fetch itself, and a
# local collection, append, element assignment,
# map, named type, pair result and named result
# twin it. The helper's own parameters and
# locals decide the element: another package's
# value, a defined type, a method of another
# family and a clean reassignment before the
# return name no sink here. A name declared
# with conflicting results is dropped.
def _go_helper_method_value_collection_kinds(
    text: str,
    alias_kinds: dict[str, tuple[str, bool, bool]],
    embedded_type_map: dict[
        str, tuple[frozenset[str], bool, bool]
    ],
    interface_type_map: dict[str, tuple],
    collection_type_names: set[str],
    helper_kinds: dict[str, tuple[str, int]],
    field_name_kinds: dict[str, str],
    field_name_collection_kinds: dict[str, str],
    interface_field_name_methods: dict[str, frozenset],
    interface_field_name_collection_methods: dict[
        str, frozenset
    ],
) -> dict[str, tuple[tuple[str, str, bool], int]]:
    declarations = []
    for match in re.finditer(
        r"\bfunc\s+(?:\(([^)]*)\)\s*)?"
        r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(",
        text,
    ):
        balanced = _go_balanced_parens(text, match.end())
        if balanced is None:
            continue
        rest = text[balanced[1]:balanced[1] + 800]
        body = None
        signature = ""
        for brace in re.finditer(r"\{", rest):
            candidate = rest[:brace.start()].strip()
            if candidate.endswith(("interface", "struct")):
                continue
            if candidate.count("{") != candidate.count("}"):
                continue
            found_body = _go_balanced_braces(
                rest, brace.end()
            )
            if found_body is None:
                continue
            signature = candidate
            body = found_body[0]
            break
        if body is None:
            continue
        declarations.append((
            match.group(2),
            match.group(1) or "",
            balanced[0],
            signature,
            body,
        ))

    def scan(known):
        kinds: dict[
            str, tuple[tuple[str, str, bool], int] | None
        ] = {}
        def scan_one(name, receiver, params, signature, body):
            scalar_kinds: dict[str, set[str]] = {}
            collection_kinds: dict[str, set[str]] = {}
            interface_methods: dict[str, frozenset] = {}
            interface_collection: dict[str, frozenset] = {}
            named_results: list[str] = []

            def seed(inner, *, results=False):
                position = 0
                for names, type_text in (
                    _go_typed_list_raw_slots(inner)
                ):
                    plain = _go_param_type_kind(
                        type_text, alias_kinds
                    )
                    embedded = _go_embedded_type_kind(
                        type_text,
                        embedded_type_map,
                        alias_kinds,
                    )
                    entry = _go_interface_type_entry(
                        type_text, interface_type_map
                    )
                    for var in names:
                        if var == "_":
                            continue
                        if results:
                            while len(named_results) <= (
                                position
                            ):
                                named_results.append("")
                            named_results[position] = var
                            position += 1
                        if plain is not None:
                            target = (
                                collection_kinds
                                if plain[1]
                                else scalar_kinds
                            )
                            target.setdefault(
                                var, set()
                            ).add(plain[0])
                        if embedded is not None:
                            target = (
                                collection_kinds
                                if embedded[1]
                                else scalar_kinds
                            )
                            target.setdefault(
                                var, set()
                            ).update(embedded[0])
                        if entry is not None:
                            target = (
                                interface_collection
                                if entry[1]
                                else interface_methods
                            )
                            target[var] = entry[0]
                    if results and not names:
                        position += 1

            if receiver:
                seed(receiver)
            seed(params)
            if signature.startswith("(") and (
                signature.endswith(")")
            ):
                seed(signature[1:-1], results=True)
            method_values: dict[
                str, tuple[str, str, bool]
            ] = {}
            method_collections: dict[
                str, tuple[str, str, bool]
            ] = {}

            def classify_value(rhs):
                value = rhs.strip().rstrip(",").strip()
                while value.startswith("(") and (
                    value.endswith(")")
                ):
                    inner = value[1:-1].strip()
                    if re.search(
                        r"\.(?:Get|Post|Head|PostForm"
                        r"|DialContext|Dial|LookupHost"
                        r"|LookupIPAddr|LookupAddr"
                        r"|LookupCNAME|LookupMX|LookupNS"
                        r"|LookupTXT|LookupSRV"
                        r"|LookupPort)$",
                        inner,
                    ):
                        value = inner
                    else:
                        break
                if value in method_values:
                    return method_values[value]
                element = re.fullmatch(
                    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
                    r"\s*" + _GO_INDEX,
                    value,
                )
                if element is not None and (
                    ":" not in value
                ):
                    base = element.group(1)
                    if base in method_collections:
                        return method_collections[base]
                    return None
                helper_element = re.fullmatch(
                    r"(?:[A-Za-z_]\w*\.)?"
                    r"([A-Za-z_]\w*)\s*\(.*\)\s*"
                    + _GO_INDEX,
                    value,
                    re.DOTALL,
                )
                if helper_element is not None:
                    found = known.get(
                        helper_element.group(1)
                    )
                    if found is not None and (
                        found[1] == 0
                    ):
                        return found[0]
                    return None
                match = re.fullmatch(
                    r"(.+)\.(Get|Post|Head|PostForm"
                    r"|DialContext|Dial|LookupHost"
                    r"|LookupIPAddr|LookupAddr"
                    r"|LookupCNAME|LookupMX|LookupNS"
                    r"|LookupTXT|LookupSRV|LookupPort)",
                    value,
                    re.DOTALL,
                )
                if match is None:
                    return None
                recv = match.group(1).strip()
                method = match.group(2)
                needed = _GO_EMBEDDED_METHOD_KINDS[method]
                type_recv = recv
                while type_recv.startswith("(") and (
                    type_recv.endswith(")")
                ):
                    type_recv = type_recv[1:-1].strip()
                type_recv = type_recv.lstrip("*").strip()
                type_kinds: set[str] = set()
                if type_recv in _GO_NETWORK_TYPES:
                    type_kinds.add(
                        _GO_NETWORK_TYPES[type_recv]
                    )
                elif re.fullmatch(
                    r"[A-Za-z_]\w*", type_recv
                ) and type_recv not in scalar_kinds:
                    alias = alias_kinds.get(type_recv)
                    if alias is not None and not alias[1]:
                        type_kinds.add(alias[0])
                    entry = embedded_type_map.get(
                        type_recv
                    )
                    if entry is not None and not entry[1]:
                        type_kinds.update(entry[0])
                    iface = interface_type_map.get(
                        type_recv
                    )
                    if iface is not None and not iface[1]:
                        if (needed, method) in iface[0]:
                            return needed, method, True
                if needed in type_kinds:
                    return needed, method, True
                kinds = set(scalar_kinds.get(recv, ()))
                bare = recv.lstrip("&").strip()
                if bare == "http.DefaultClient":
                    kinds.add("client")
                if bare == "net.DefaultResolver":
                    kinds.add("resolver")
                ctor = re.match(
                    r"&?\s*(http\.Client|net\.Dialer"
                    r"|net\.Resolver)\s*\{",
                    recv,
                ) or re.match(
                    r"new\s*\(\s*(http\.Client"
                    r"|net\.Dialer|net\.Resolver)\s*\)$",
                    recv,
                )
                if ctor is not None:
                    kinds.add(
                        _GO_NETWORK_TYPES[ctor.group(1)]
                    )
                literal = re.match(
                    r"&?\s*([A-Za-z_]\w*)\s*\{", recv
                )
                if literal is not None:
                    entry = embedded_type_map.get(
                        literal.group(1)
                    )
                    if entry is not None and not entry[1]:
                        kinds.update(entry[0])
                    iface = interface_type_map.get(
                        literal.group(1)
                    )
                    if iface is not None and not iface[1]:
                        if (needed, method) in iface[0]:
                            return needed, method, False
                asserted = _go_asserted_type(recv)
                if asserted is not None:
                    plain = _go_param_type_kind(
                        asserted, alias_kinds
                    )
                    if plain is not None and not plain[1]:
                        kinds.add(plain[0])
                    embedded = _go_embedded_type_kind(
                        asserted,
                        embedded_type_map,
                        alias_kinds,
                    )
                    if embedded is not None and (
                        not embedded[1]
                    ):
                        kinds.update(embedded[0])
                    iface = _go_interface_type_entry(
                        asserted, interface_type_map
                    )
                    if iface is not None and not iface[1]:
                        if (needed, method) in iface[0]:
                            return needed, method, False
                element = re.fullmatch(
                    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
                    r"\s*" + _GO_INDEX,
                    recv,
                )
                if element is not None:
                    base = element.group(1)
                    kinds.update(
                        collection_kinds.get(base, ())
                    )
                    if "." in base:
                        last = base.rsplit(".", 1)[1]
                        found = (
                            field_name_collection_kinds.get(
                                last
                            )
                        )
                        if found is not None:
                            kinds.add(found)
                        methods = (
                            interface_field_name_collection_methods.get(
                                last
                            )
                        )
                        if methods is not None and (
                            (needed, method) in methods
                        ):
                            return needed, method, False
                    methods = interface_collection.get(base)
                    if methods is not None and (
                        (needed, method) in methods
                    ):
                        return needed, method, False
                if re.fullmatch(
                    r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+",
                    recv,
                ):
                    last = recv.rsplit(".", 1)[1]
                    found = field_name_kinds.get(last)
                    if found is not None:
                        kinds.add(found)
                    methods = (
                        interface_field_name_methods.get(
                            last
                        )
                    )
                    if methods is not None and (
                        (needed, method) in methods
                    ):
                        return needed, method, False
                helper = re.fullmatch(
                    r"(?:[A-Za-z_]\w*\.)?"
                    r"([A-Za-z_]\w*)\s*\(.*\)",
                    recv,
                    re.DOTALL,
                )
                if helper is not None:
                    found = helper_kinds.get(
                        helper.group(1)
                    )
                    if found is not None and (
                        found[1] == 0
                    ):
                        kinds.add(found[0])
                if needed in kinds:
                    return needed, method, False
                methods = interface_methods.get(recv)
                if methods is not None and (
                    (needed, method) in methods
                ):
                    return needed, method, False
                return None

            def classify_collection(rhs):
                value = rhs.strip().rstrip(",").strip()
                while value.startswith("(") and (
                    value.endswith(")")
                ):
                    inner = value[1:-1].strip()
                    if ".(" not in inner:
                        value = inner
                    else:
                        break
                if value in method_collections:
                    return method_collections[value]
                sliced = re.fullmatch(
                    r"(.+)\[[^\]]*:[^\]]*\]",
                    value,
                    re.DOTALL,
                )
                if sliced is not None:
                    return classify_collection(
                        sliced.group(1)
                    )
                append = re.match(r"append\s*\(", value)
                if append is not None and (
                    value.endswith(")")
                ):
                    parts = _go_split_args(
                        value[append.end():]
                    )
                    if parts:
                        found = classify_collection(
                            parts[0].rstrip(".").strip()
                        )
                        if found is not None:
                            return found
                        for part in parts[1:]:
                            found = classify_value(
                                part.rstrip(".").strip()
                            )
                            if found is not None:
                                return found
                    return None
                helper = re.fullmatch(
                    r"(?:[A-Za-z_]\w*\.)?"
                    r"([A-Za-z_]\w*)\s*\(.*\)",
                    value,
                    re.DOTALL,
                )
                if helper is not None:
                    found = known.get(helper.group(1))
                    if found is not None and (
                        found[1] == 0
                    ):
                        return found[0]
                    if helper.group(1) in (
                        collection_type_names
                    ):
                        inner = value[
                            value.find("(") + 1:-1
                        ]
                        return classify_collection(inner)
                literal = re.match(
                    r"&?\s*(?:(?:\[\s*\d*\s*\]"
                    r"|map\s*\[[^\]]+\])\s*func\s*\(.*\)"
                    r"(?:\s*\([^)]*\)"
                    r"|\s*[A-Za-z_][\w.\[\]*]*)?"
                    r"|([A-Za-z_]\w*))\s*\{",
                    value,
                    re.DOTALL,
                )
                if literal is None:
                    return None
                if literal.group(1) is not None and (
                    literal.group(1)
                    not in collection_type_names
                ):
                    return None
                opening = literal.end() - 1
                balanced = _go_balanced_braces(
                    value, opening + 1
                )
                inner = (
                    balanced[0]
                    if balanced is not None
                    else value[opening + 1:]
                )
                entries = []
                for part in _go_split_args(inner):
                    part = part.strip()
                    if not part:
                        continue
                    keyed = re.match(
                        r"(?:\"[^\"]*\"|`[^`]*`|\d+"
                        r"|[A-Za-z_]\w*)\s*:\s*(.+)$",
                        part,
                        re.DOTALL,
                    )
                    element = (
                        keyed.group(1).strip()
                        if keyed is not None else part
                    )
                    found = classify_value(element)
                    if found is not None:
                        entries.append(found)
                if not entries:
                    return None
                first = entries[0]
                if any(
                    entry != first for entry in entries[1:]
                ):
                    return None
                return first

            def classify_receiver(rhs):
                value = rhs.strip().rstrip(",").strip()
                bare = value.lstrip("&").strip()
                if bare in scalar_kinds:
                    return set(scalar_kinds[bare])
                if bare == "http.DefaultClient":
                    return {"client"}
                if bare == "net.DefaultResolver":
                    return {"resolver"}
                ctor = re.match(
                    r"&?\s*(http\.Client|net\.Dialer"
                    r"|net\.Resolver)\s*\{",
                    value,
                ) or re.match(
                    r"new\s*\(\s*(http\.Client"
                    r"|net\.Dialer|net\.Resolver)\s*\)$",
                    value,
                )
                if ctor is not None:
                    return {
                        _GO_NETWORK_TYPES[ctor.group(1)]
                    }
                literal = re.match(
                    r"&?\s*([A-Za-z_]\w*)\s*\{", value
                )
                if literal is not None:
                    entry = embedded_type_map.get(
                        literal.group(1)
                    )
                    if entry is not None and not entry[1]:
                        return set(entry[0])
                    return set()
                asserted = _go_asserted_type(value)
                if asserted is not None:
                    plain = _go_param_type_kind(
                        asserted, alias_kinds
                    )
                    if plain is not None and not plain[1]:
                        return {plain[0]}
                    embedded = _go_embedded_type_kind(
                        asserted,
                        embedded_type_map,
                        alias_kinds,
                    )
                    if embedded is not None and (
                        not embedded[1]
                    ):
                        return set(embedded[0])
                    return set()
                element = re.fullmatch(
                    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
                    r"\s*" + _GO_INDEX,
                    value,
                )
                if element is not None and (
                    ":" not in value
                ):
                    return set(
                        collection_kinds.get(
                            element.group(1), ()
                        )
                    )
                helper = re.fullmatch(
                    r"(?:[A-Za-z_]\w*\.)?"
                    r"([A-Za-z_]\w*)\s*\(.*\)",
                    value,
                    re.DOTALL,
                )
                if helper is not None:
                    found = helper_kinds.get(
                        helper.group(1)
                    )
                    if found is not None and (
                        found[1] == 0
                    ):
                        return {found[0]}
                return set()

            # Returns inside a nested func literal
            # belong to the literal, not the helper.
            nested_spans = []
            for literal in re.finditer(
                r"\bfunc\s*\(", body
            ):
                brace = body.find("{", literal.end())
                if brace < 0:
                    continue
                found_body = _go_balanced_braces(
                    body, brace + 1
                )
                if found_body is not None:
                    nested_spans.append(
                        (brace, found_body[1])
                    )

            def nested(position):
                return any(
                    start < position < end
                    for start, end in nested_spans
                )

            events = []
            for event in re.finditer(
                r"(?<![\w.])(?:var\s+)?"
                r"([A-Za-z_]\w*)\s*"
                r"(?:\[\s*[^\]]*\]\s*)?"
                r":?=(?!=)\s*",
                body,
            ):
                if nested(event.start()):
                    continue
                # The right-hand side runs to the
                # statement end at depth zero.
                depth = 0
                index = event.end()
                while index < len(body):
                    char = body[index]
                    if char in "([{":
                        depth += 1
                    elif char in ")]}":
                        if depth == 0:
                            break
                        depth -= 1
                    elif char in ";\n" and depth == 0:
                        break
                    index += 1
                events.append((
                    event.start(),
                    "assign",
                    event.group(1),
                    body[event.end():index],
                    "[" in body[
                        event.start():event.end()
                    ],
                ))
            for event in re.finditer(
                r"(?<![\w.])var\s+"
                r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+([^\n;=]+?)(?:\s*=|\s*(?:\n|;|$))",
                body,
            ):
                if nested(event.start()):
                    continue
                events.append((
                    event.start(),
                    "declare",
                    event.group(1),
                    event.group(2),
                    False,
                ))
            for event in re.finditer(
                r"(?<![\w.])return\b\s*", body
            ):
                if nested(event.start()):
                    continue
                depth = 0
                index = event.end()
                while index < len(body):
                    char = body[index]
                    if char in "([{":
                        depth += 1
                    elif char in ")]}":
                        if depth == 0:
                            break
                        depth -= 1
                    elif char in ";\n" and depth == 0:
                        break
                    index += 1
                events.append((
                    event.start(),
                    "return",
                    "",
                    body[event.end():index],
                    False,
                ))
            found_result = None
            conflict = False
            for _pos, kind, var, rhs, element in sorted(
                events
            ):
                if kind == "declare":
                    plain = _go_param_type_kind(
                        rhs, alias_kinds
                    )
                    embedded = _go_embedded_type_kind(
                        rhs,
                        embedded_type_map,
                        alias_kinds,
                    )
                    entry = _go_interface_type_entry(
                        rhs, interface_type_map
                    )
                    for decl_name in var.split(","):
                        decl_name = decl_name.strip()
                        scalar_kinds.pop(decl_name, None)
                        collection_kinds.pop(
                            decl_name, None
                        )
                        interface_methods.pop(
                            decl_name, None
                        )
                        interface_collection.pop(
                            decl_name, None
                        )
                        if plain is not None:
                            target = (
                                collection_kinds
                                if plain[1]
                                else scalar_kinds
                            )
                            target[decl_name] = {plain[0]}
                        if embedded is not None:
                            target = (
                                collection_kinds
                                if embedded[1]
                                else scalar_kinds
                            )
                            target.setdefault(
                                decl_name, set()
                            ).update(embedded[0])
                        if entry is not None:
                            target = (
                                interface_collection
                                if entry[1]
                                else interface_methods
                            )
                            target[decl_name] = entry[0]
                    continue
                if kind == "assign":
                    if element:
                        stored = classify_value(rhs)
                        if stored is not None:
                            method_collections[var] = stored
                        continue
                    value_entry = classify_value(rhs)
                    if value_entry is not None:
                        method_values[var] = value_entry
                    else:
                        method_values.pop(var, None)
                    collection_entry = classify_collection(
                        rhs
                    )
                    if collection_entry is not None:
                        method_collections[var] = (
                            collection_entry
                        )
                    else:
                        method_collections.pop(var, None)
                    kinds_found = classify_receiver(rhs)
                    if kinds_found:
                        scalar_kinds[var] = kinds_found
                    else:
                        scalar_kinds.pop(var, None)
                    bare = rhs.strip().lstrip("&").strip()
                    if bare in interface_methods:
                        interface_methods[var] = (
                            interface_methods[bare]
                        )
                    elif bare in interface_collection:
                        interface_collection[var] = (
                            interface_collection[bare]
                        )
                    else:
                        interface_methods.pop(var, None)
                        interface_collection.pop(var, None)
                    continue
                # A return hands each result to its
                # own position; a bare return hands
                # the named results back.
                parts = [
                    part.strip()
                    for part in _go_split_args(rhs)
                    if part.strip()
                ]
                if not parts:
                    for index, result_name in enumerate(
                        named_results
                    ):
                        entry = method_collections.get(
                            result_name
                        )
                        if entry is None:
                            continue
                        candidate = (entry, index)
                        if found_result is None:
                            found_result = candidate
                        elif found_result != candidate:
                            conflict = True
                    continue
                for index, part in enumerate(parts):
                    entry = classify_collection(part)
                    if entry is None:
                        continue
                    candidate = (entry, index)
                    if found_result is None:
                        found_result = candidate
                    elif found_result != candidate:
                        conflict = True
            if conflict:
                return None
            return found_result

        for declaration in declarations:
            found_result = scan_one(*declaration)
            if found_result is None:
                continue
            name = declaration[0]
            if name in kinds and kinds[name] != (
                found_result
            ):
                kinds[name] = None
            else:
                kinds[name] = found_result
        return {
            name: kind
            for name, kind in kinds.items()
            if kind is not None
        }

    known: dict[str, tuple[tuple[str, str, bool], int]] = {}
    for _ in range(len(declarations) + 1):
        found = scan(known)
        if found == known:
            break
        known = found
    return known


def _go_method_value_collection_type_names(
    text: str,
) -> set[str]:
    """Type names declared as a collection of func
    values, aliases of one included, so a literal
    under the name holds method values by element."""
    declarations = _go_full_type_declarations(text)
    names: set[str] = set()
    for _ in range(len(declarations) + 1):
        changed = False
        for name, rhs in declarations:
            if name in names:
                continue
            value = rhs.strip()
            if re.match(
                r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*func\s*\(",
                value,
            ) or value in names:
                names.add(name)
                changed = True
        if not changed:
            break
    return names


def _go_network_value_kind(
    rhs: str,
    var_sets: dict[str, set[str]],
    field_sets: dict[str, set[str]],
    field_name_kinds: dict[str, str],
    helper_kinds: dict[str, tuple[str, int]],
    collection_var_sets: dict[str, set[str]] | None = None,
    collection_field_sets: dict[str, set[str]] | None = None,
    field_name_collection_kinds: dict[str, str] | None = None,
    helper_collection_kinds: (
        dict[str, tuple[str, int]] | None
    ) = None,
    alias_kinds: dict[str, tuple[str, bool, bool]] | None = None,
) -> str | None:
    """The network kind a right-hand side hands over, if any:
    a constructor, new, a default value, an alias of a
    remembered variable or field, an element of a
    remembered collection, or a helper call whose
    declared result is the value. A constructor or
    new under an alias of the value is that value
    under another name."""
    alias_kinds = alias_kinds or {}
    asserted = _go_asserted_type(rhs)
    if asserted is not None:
        found = _go_param_type_kind(asserted, alias_kinds)
        if found is not None and not found[1]:
            return found[0]
        return None
    value = rhs.strip().rstrip(",").strip()
    if value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    constructor = re.match(
        r"&?\s*(http\.Client|net\.Dialer|net\.Resolver)\s*\{",
        value,
    ) or re.match(
        r"new\s*\(\s*(http\.Client|net\.Dialer|net\.Resolver)\s*\)$",
        value,
    )
    if constructor is not None:
        return _GO_NETWORK_TYPES[constructor.group(1)]
    alias_ctor = re.match(
        r"&?\s*([A-Za-z_]\w*)\s*\{", value
    ) or re.match(
        r"new\s*\(\s*([A-Za-z_]\w*)\s*\)$", value
    )
    if alias_ctor is not None:
        alias = alias_kinds.get(alias_ctor.group(1))
        if alias is not None and not alias[1] and not alias[2]:
            return alias[0]
    bare = value.lstrip("&").strip()
    if bare == "http.DefaultClient":
        return "client"
    if bare == "net.DefaultResolver":
        return "resolver"
    for kind, names in var_sets.items():
        if bare in names:
            return kind
    for kind, paths in field_sets.items():
        if bare in paths:
            return kind
    if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", bare):
        return field_name_kinds.get(bare.rsplit(".", 1)[1])
    # An element of a remembered collection — an
    # inline literal element, clients[0], m["a"],
    # s.clients[0] or a helper-returned collection's
    # element — is the value itself.
    inline_element = re.match(
        r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*"
        r"(\*?)\s*(http\.Client|net\.Dialer"
        r"|net\.Resolver|[A-Za-z_]\w*)\s*\{",
        value,
    )
    if inline_element is not None and value.endswith("]"):
        element_name = inline_element.group(2)
        if element_name in _GO_NETWORK_TYPES:
            return _GO_NETWORK_TYPES[element_name]
        alias = alias_kinds.get(element_name)
        if (
            alias is not None and not alias[1]
            and not (inline_element.group(1) and alias[2])
        ):
            return alias[0]
    alias_element = re.match(
        r"([A-Za-z_]\w*)\s*\{", value
    )
    if alias_element is not None and value.endswith("]"):
        alias = alias_kinds.get(alias_element.group(1))
        if alias is not None and alias[1]:
            return alias[0]
    element = re.fullmatch(
        r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*"
        + _GO_INDEX,
        value,
    )
    if element is not None and ":" not in value:
        base = element.group(1)
        for kind, names in (collection_var_sets or {}).items():
            if base in names:
                return kind
        for kind, paths in (collection_field_sets or {}).items():
            if base in paths:
                return kind
        if "." in base:
            return (field_name_collection_kinds or {}).get(
                base.rsplit(".", 1)[1]
            )
        return None
    helper_element = re.fullmatch(
        r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)\s*"
        + _GO_INDEX,
        value,
        re.DOTALL,
    )
    if helper_element is not None:
        found = (helper_collection_kinds or {}).get(
            helper_element.group(1)
        )
        if found is not None and found[1] == 0:
            return found[0]
        return None
    helper = re.fullmatch(
        r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)",
        value,
        re.DOTALL,
    )
    if helper is not None:
        found = helper_kinds.get(helper.group(1))
        if found is not None and found[1] == 0:
            return found[0]
    return None


def _go_network_collection_kind(
    rhs: str,
    collection_var_sets: dict[str, set[str]],
    collection_field_sets: dict[str, set[str]],
    field_name_collection_kinds: dict[str, str],
    helper_collection_kinds: dict[str, tuple[str, int]],
    value_kind,
    alias_kinds: dict[str, tuple[str, bool, bool]] | None = None,
) -> str | None:
    """The element kind of a collection a right-hand
    side hands over, if any: a slice, array or map
    literal or make of the value, an alias of a
    remembered collection, a helper call whose
    declared result is the collection, an append
    onto one (or of the value itself), or a slice
    expression over one. A literal or make under
    an alias of the collection, or of a collection
    of an alias element, is the same collection."""
    alias_kinds = alias_kinds or {}
    asserted = _go_asserted_type(rhs)
    if asserted is not None:
        found = _go_param_type_kind(asserted, alias_kinds)
        if found is not None and found[1]:
            return found[0]
        return None
    value = rhs.strip().rstrip(",").strip()
    if value.startswith("(") and value.endswith(")"):
        value = value[1:-1].strip()
    literal = re.match(
        r"&?\s*(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
        r"\s*(\*?)\s*(http\.Client|net\.Dialer"
        r"|net\.Resolver|[A-Za-z_]\w*)\b",
        value,
    ) or re.match(
        r"make\s*\(\s*(?:\[\s*\]|map\s*\[[^\]]+\])"
        r"\s*(\*?)\s*(http\.Client|net\.Dialer"
        r"|net\.Resolver|[A-Za-z_]\w*)\b",
        value,
    )
    if literal is not None:
        element_name = literal.group(2)
        if element_name in _GO_NETWORK_TYPES:
            return _GO_NETWORK_TYPES[element_name]
        alias = alias_kinds.get(element_name)
        if (
            alias is not None and not alias[1]
            and not (literal.group(1) and alias[2])
        ):
            return alias[0]
    alias_literal = re.match(
        r"&?\s*([A-Za-z_]\w*)\s*\{", value
    ) or re.match(
        r"make\s*\(\s*([A-Za-z_]\w*)\b", value
    ) or re.match(
        # A conversion to a named collection —
        # Clients(cls) — holds the same elements.
        r"([A-Za-z_]\w*)\s*\(", value
    )
    if alias_literal is not None:
        alias = alias_kinds.get(alias_literal.group(1))
        if alias is not None and alias[1]:
            return alias[0]
    bare = value.lstrip("&").strip()
    for kind, names in collection_var_sets.items():
        if bare in names:
            return kind
    for kind, paths in collection_field_sets.items():
        if bare in paths:
            return kind
    if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", bare):
        return field_name_collection_kinds.get(
            bare.rsplit(".", 1)[1]
        )
    sliced = re.fullmatch(
        r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*"
        r"\[[^\]]*:[^\]]*\]",
        value,
    )
    if sliced is not None:
        base = sliced.group(1)
        for kind, names in collection_var_sets.items():
            if base in names:
                return kind
        for kind, paths in collection_field_sets.items():
            if base in paths:
                return kind
        if "." in base:
            return field_name_collection_kinds.get(
                base.rsplit(".", 1)[1]
            )
        return None
    append = re.match(r"append\s*\(", value)
    if append is not None and value.endswith(")"):
        parts = _go_split_args(value[append.end():])
        if parts:
            kind = _go_network_collection_kind(
                parts[0], collection_var_sets,
                collection_field_sets,
                field_name_collection_kinds,
                helper_collection_kinds, value_kind,
                alias_kinds,
            )
            if kind is not None:
                return kind
            for part in parts[1:]:
                kind = value_kind(part.rstrip(".").strip())
                if kind is not None:
                    return kind
        return None
    helper = re.fullmatch(
        r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)",
        value,
        re.DOTALL,
    )
    if helper is not None:
        found = helper_collection_kinds.get(helper.group(1))
        if found is not None and found[1] == 0:
            return found[0]
    return None


def _go_tainted_sink_findings(text: str, *, source: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    tainted: set[str] = set()
    url_tainted: set[str] = set()
    decoder_vars: set[str] = set()
    reader_vars: set[str] = set()
    template_vars: set[str] = set()
    zip_vars: set[str] = set()
    cache_target_vars: set[str] = set()
    fast_client_vars: set[str] = set()
    fast_request_vars: set[str] = set()
    resty_client_vars: set[str] = set()
    resty_request_vars: set[str] = set()
    http_client_vars: set[str] = set()
    dialer_vars: set[str] = set()
    resolver_vars: set[str] = set()
    # Field paths (s.fetch) and helper results are
    # file-level memory: a constructor assigns the
    # field in one function and a method fetches
    # through it in another, so unlike the local
    # variables above they do not reset at a func
    # boundary. A clean field reassignment drops
    # the path; a typed struct field name is kept
    # by its declaration.
    http_client_fields: set[str] = set()
    dialer_fields: set[str] = set()
    resolver_fields: set[str] = set()
    http_client_collection_vars: set[str] = set()
    dialer_collection_vars: set[str] = set()
    resolver_collection_vars: set[str] = set()
    http_client_collection_fields: set[str] = set()
    dialer_collection_fields: set[str] = set()
    resolver_collection_fields: set[str] = set()
    var_sets = {
        "client": http_client_vars,
        "dialer": dialer_vars,
        "resolver": resolver_vars,
    }
    field_sets = {
        "client": http_client_fields,
        "dialer": dialer_fields,
        "resolver": resolver_fields,
    }
    collection_var_sets = {
        "client": http_client_collection_vars,
        "dialer": dialer_collection_vars,
        "resolver": resolver_collection_vars,
    }
    collection_field_sets = {
        "client": http_client_collection_fields,
        "dialer": dialer_collection_fields,
        "resolver": resolver_collection_fields,
    }
    # A named nested collection holds a
    # collection of the sink, so ranging it
    # binds that inner collection; the
    # variable and field memory sits one
    # level out from the collection sets.
    nested_collection_var_sets = {
        "client": set(),
        "dialer": set(),
        "resolver": set(),
    }
    nested_collection_field_sets = {
        "client": set(),
        "dialer": set(),
        "resolver": set(),
    }
    interface_nested_collection_vars: dict[str, frozenset] = {}
    interface_nested_collection_fields: dict[str, frozenset] = {}
    # A named map type holds its sink in the
    # key, so ranging it binds that key under a
    # single name or as the first of two; the
    # variable and field memory sits beside the
    # nested sets.
    map_key_var_sets = {
        "client": set(),
        "dialer": set(),
        "resolver": set(),
    }
    map_key_field_sets = {
        "client": set(),
        "dialer": set(),
        "resolver": set(),
    }
    interface_map_key_vars: dict[str, frozenset] = {}
    interface_map_key_fields: dict[str, frozenset] = {}
    alias_kinds = _go_network_alias_kinds(text)
    helper_kinds = _go_helper_return_kinds(text, alias_kinds)
    helper_collection_kinds = _go_helper_return_kinds(
        text, alias_kinds, collection=True
    )
    field_name_kinds = _go_struct_field_kinds(text, alias_kinds)
    field_name_collection_kinds = _go_struct_field_kinds(
        text, alias_kinds, collection=True
    )
    # An interface carrying an exact sink signature
    # (or a struct embedding one) is that sink under
    # its method name only, so its memory is kept by
    # method beside the value sets above. It is
    # read first so a method promoted from both an
    # embedded value and an embedded interface at
    # the same depth can be reconciled as ambiguous
    # while the embedded maps are built.
    interface_type_map = _go_interface_type_map(text)
    # Embedded fields promote the embedded value's
    # methods: a struct embedding the client, dialer
    # or resolver (or a struct that does) is that
    # sink under its own type, and the explicit
    # embedded field name is the same value.
    (
        embedded_type_map,
        embedded_field_name_kinds,
        embedded_field_name_collection_kinds,
    ) = _go_embedded_type_maps(
        text, alias_kinds, interface_type_map
    )
    # An anonymous struct embedding both a network
    # value and an interface carrying the same
    # method promotes it ambiguously wherever the
    # type is spelled — parameter, field, channel
    # element, helper result — so those spellings
    # reconcile against both maps exactly as a
    # named struct was reconciled while the maps
    # were built.
    reconcile = (
        text, alias_kinds, embedded_type_map,
        interface_type_map,
    )
    (
        nested_collection_type_map,
        interface_nested_collection_type_map,
    ) = _go_nested_collection_kinds(
        text, alias_kinds, interface_type_map, reconcile
    )
    (
        helper_nested_kinds,
        helper_interface_nested_kinds,
    ) = _go_helper_nested_kinds(
        text,
        nested_collection_type_map,
        interface_nested_collection_type_map,
    )
    (
        field_name_nested_kinds,
        interface_field_name_nested_methods,
    ) = _go_struct_field_nested_kinds(
        text,
        nested_collection_type_map,
        interface_nested_collection_type_map,
    )
    (
        package_nested_vars,
        package_interface_nested_vars,
    ) = _go_package_nested_vars(
        text,
        nested_collection_type_map,
        interface_nested_collection_type_map,
        helper_nested_kinds,
        helper_interface_nested_kinds,
    )
    helper_embedded_kinds = _go_helper_embedded_kinds(
        text, embedded_type_map, alias_kinds, reconcile
    )
    (
        map_key_type_map,
        interface_map_key_type_map,
    ) = _go_map_key_collection_kinds(
        text, alias_kinds, interface_type_map, reconcile,
        embedded_type_map,
    )
    def unnamed_map_key(type_text):
        return _go_unnamed_map_key_kinds(
            type_text, alias_kinds, interface_type_map,
            embedded_type_map, reconcile,
        )

    (
        helper_map_key_kinds,
        helper_interface_map_key_kinds,
    ) = _go_helper_nested_kinds(
        text, map_key_type_map, interface_map_key_type_map,
        unnamed_map_key,
    )
    (
        field_name_map_key_kinds,
        interface_field_name_map_key_methods,
    ) = _go_struct_field_nested_kinds(
        text, map_key_type_map, interface_map_key_type_map,
        unnamed_map_key,
    )
    (
        package_map_key_vars,
        package_interface_map_key_vars,
    ) = _go_package_nested_vars(
        text, map_key_type_map, interface_map_key_type_map
    )
    helper_interface_methods = _go_helper_interface_methods(
        text, interface_type_map, reconcile
    )
    package_embedded_collection_vars = (
        _go_package_embedded_collection_vars(
            text, embedded_type_map, alias_kinds, reconcile,
            helper_embedded_kinds,
        )
    )
    (
        package_unnamed_map_vars,
        package_interface_unnamed_map_vars,
    ) = _go_package_unnamed_map_vars(
        text, alias_kinds, interface_type_map,
        embedded_type_map, reconcile,
        helper_map_key_kinds,
        helper_interface_map_key_kinds,
    )
    (
        package_plain_collection_vars,
        package_interface_plain_collection_vars,
    ) = _go_package_plain_collection_vars(
        text, alias_kinds, interface_type_map, reconcile,
        helper_collection_kinds, helper_interface_methods,
    )
    (
        package_scalar_vars,
        package_interface_scalar_vars,
    ) = _go_package_scalar_vars(
        text, alias_kinds, interface_type_map,
        embedded_type_map, reconcile,
        package_plain_collection_vars,
        package_interface_plain_collection_vars,
        package_embedded_collection_vars,
        helper_kinds, helper_embedded_kinds,
        helper_interface_methods,
    )

    def parse_channel(typ, alias, embedded, chan_map):
        return _go_channel_element_kinds(
            typ, alias, embedded, chan_map, reconcile
        )
    # A channel of the value hands the value back
    # on receive, and a method value taken from
    # the value is the sink under a plain name:
    # both memories below remember which names
    # hold which, exactly as the variable sets
    # remember the value itself. Channel and
    # method-value fields are file-level memory
    # like the other fields; the variables reset
    # at a func boundary.
    channel_type_map = _go_channel_type_map(
        text, alias_kinds, embedded_type_map, reconcile
    )
    channel_field_name_kinds = _go_channel_field_name_kinds(
        text, alias_kinds, embedded_type_map,
        channel_type_map, parse_channel,
    )
    helper_channel_kinds = _go_helper_channel_kinds(
        text, alias_kinds, embedded_type_map,
        channel_type_map, parse_channel,
    )
    # A collection of channels is remembered the
    # same way, one level out: its element is a
    # channel of the value, so receiving from an
    # element holds the value.
    channel_collection_type_map = (
        _go_channel_collection_type_map(
            text, alias_kinds, embedded_type_map,
            channel_type_map, reconcile,
        )
    )

    def parse_channel_collection(typ, alias, embedded, chan_map):
        return _go_channel_collection_element_kinds(
            typ, alias, embedded, chan_map,
            channel_collection_type_map, reconcile,
        )

    channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_channel_collection,
            channel_collection_type_map,
        )
    )
    helper_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_channel_collection,
        )
    )
    (
        interface_field_name_methods,
        interface_field_name_collection_methods,
    ) = _go_interface_field_name_methods(
        text, interface_type_map, reconcile
    )
    # A channel of an interface value is remembered
    # the same way, one level out: receiving from
    # it holds exactly the methods the interface
    # declares, and a collection of such channels
    # hands the channel back per element.
    interface_channel_type_map = (
        _go_channel_interface_type_map(
            text, interface_type_map, reconcile
        )
    )

    def parse_interface_channel(
        typ, _alias, _embedded, _chan_map
    ):
        return _go_channel_interface_methods(
            typ, interface_type_map,
            interface_channel_type_map, reconcile,
        )

    interface_channel_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_channel,
            interface_channel_type_map,
        )
    )
    helper_interface_channel_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_channel,
        )
    )
    interface_channel_collection_type_map = (
        _go_channel_collection_interface_type_map(
            text, interface_type_map,
            interface_channel_type_map, reconcile,
        )
    )

    def parse_interface_channel_collection(
        typ, _alias, _embedded, _chan_map
    ):
        return _go_channel_collection_interface_methods(
            typ, interface_type_map,
            interface_channel_type_map,
            interface_channel_collection_type_map,
            reconcile,
        )

    interface_channel_collection_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_interface_channel_collection,
            interface_channel_collection_type_map,
        )
    )
    helper_interface_channel_collection_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_interface_channel_collection,
        )
    )
    method_value_collection_type_names = (
        _go_method_value_collection_type_names(text)
    )
    method_value_type_map = _go_method_value_type_map(text)
    package_method_values = _go_package_method_values(
        text, method_value_type_map
    )
    # A struct field declared with the exact sink
    # signature holds that fetch or dial on any
    # receiver, and a channel of a method value
    # hands it back on receive, so both seed the
    # same field-name and channel memory the
    # interface spellings seed.
    (
        declared_method_value_field_names,
        declared_method_value_collection_field_names,
    ) = _go_method_value_field_name_kinds(
        text, method_value_type_map
    )
    method_value_channel_type_map = (
        _go_channel_method_value_type_map(
            text, method_value_type_map
        )
    )

    def parse_method_value_channel(
        typ, _alias, _embedded, _chan_map
    ):
        return _go_channel_method_value(
            typ,
            method_value_type_map,
            method_value_channel_type_map,
        )

    method_value_channel_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_channel,
            method_value_channel_type_map,
        )
    )
    helper_method_value_channel_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_channel,
        )
    )
    method_value_channel_collection_type_map = (
        _go_channel_collection_method_value_type_map(
            text,
            method_value_type_map,
            method_value_channel_type_map,
        )
    )

    def parse_method_value_channel_collection(
        typ, _alias, _embedded, _chan_map
    ):
        return _go_channel_collection_method_value(
            typ,
            method_value_type_map,
            method_value_channel_type_map,
            method_value_channel_collection_type_map,
        )

    method_value_channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_method_value_channel_collection,
            method_value_channel_collection_type_map,
        )
    )
    helper_method_value_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_method_value_channel_collection,
        )
    )
    # A channel of a channel is remembered
    # one level further out: receiving from
    # it holds the inner channel, so the
    # outer name carries exactly the pair
    # the inner channel receives, for the
    # network value, interface and method
    # value spellings alike, and a
    # collection of such outer channels
    # hands one back per element.
    channel_channel_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: (
            _go_channel_channel_element_kinds(
                rhs, alias_kinds, embedded_type_map,
                channel_type_map, reconcile, settled,
            )
        ),
    )
    channel_channel_collection_type_map = (
        _go_outer_channel_type_map(
            text, (frozenset(), frozenset()),
            lambda rhs, settled: (
                _go_channel_channel_collection_element_kinds(
                    rhs, alias_kinds, embedded_type_map,
                    channel_type_map, reconcile,
                    channel_channel_type_map, settled,
                )
            ),
        )
    )

    def parse_channel_channel(typ, _a, _e, _c):
        return _go_channel_channel_element_kinds(
            typ, alias_kinds, embedded_type_map,
            channel_type_map, reconcile,
            channel_channel_type_map,
        )

    def parse_channel_channel_collection(typ, _a, _e, _c):
        return _go_channel_channel_collection_element_kinds(
            typ, alias_kinds, embedded_type_map,
            channel_type_map, reconcile,
            channel_channel_type_map,
            channel_channel_collection_type_map,
        )

    channel_channel_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_channel_channel,
            channel_channel_type_map,
        )
    )
    helper_channel_channel_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_channel_channel,
        )
    )
    channel_channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_channel_channel_collection,
            channel_channel_collection_type_map,
        )
    )
    helper_channel_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_channel_channel_collection,
        )
    )
    interface_channel_channel_type_map = (
        _go_outer_channel_type_map(
            text, (frozenset(), frozenset()),
            lambda rhs, settled: (
                _go_channel_channel_interface_methods(
                    rhs, interface_type_map,
                    interface_channel_type_map, reconcile,
                    settled,
                )
            ),
        )
    )
    interface_channel_channel_collection_type_map = (
        _go_outer_channel_type_map(
            text, (frozenset(), frozenset()),
            lambda rhs, settled: (
                _go_channel_channel_collection_interface_methods(
                    rhs, interface_type_map,
                    interface_channel_type_map, reconcile,
                    interface_channel_channel_type_map,
                    settled,
                )
            ),
        )
    )

    def parse_interface_channel_channel(typ, _a, _e, _c):
        return _go_channel_channel_interface_methods(
            typ, interface_type_map,
            interface_channel_type_map, reconcile,
            interface_channel_channel_type_map,
        )

    def parse_interface_channel_channel_collection(
        typ, _a, _e, _c
    ):
        return (
            _go_channel_channel_collection_interface_methods(
                typ, interface_type_map,
                interface_channel_type_map, reconcile,
                interface_channel_channel_type_map,
                interface_channel_channel_collection_type_map,
            )
        )

    interface_channel_channel_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_interface_channel_channel,
            interface_channel_channel_type_map,
        )
    )
    helper_interface_channel_channel_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_interface_channel_channel,
        )
    )
    interface_channel_channel_collection_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_interface_channel_channel_collection,
            interface_channel_channel_collection_type_map,
        )
    )
    helper_interface_channel_channel_collection_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_interface_channel_channel_collection,
        )
    )
    method_value_channel_channel_type_map = (
        _go_outer_channel_type_map(
            text, (None, None),
            lambda rhs, settled: (
                _go_channel_channel_method_value(
                    rhs, method_value_type_map,
                    method_value_channel_type_map, settled,
                )
            ),
        )
    )
    method_value_channel_channel_collection_type_map = (
        _go_outer_channel_type_map(
            text, (None, None),
            lambda rhs, settled: (
                _go_channel_channel_collection_method_value(
                    rhs, method_value_type_map,
                    method_value_channel_type_map,
                    method_value_channel_channel_type_map,
                    settled,
                )
            ),
        )
    )

    def parse_method_value_channel_channel(typ, _a, _e, _c):
        return _go_channel_channel_method_value(
            typ, method_value_type_map,
            method_value_channel_type_map,
            method_value_channel_channel_type_map,
        )

    def parse_method_value_channel_channel_collection(
        typ, _a, _e, _c
    ):
        return _go_channel_channel_collection_method_value(
            typ, method_value_type_map,
            method_value_channel_type_map,
            method_value_channel_channel_type_map,
            method_value_channel_channel_collection_type_map,
        )

    method_value_channel_channel_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_method_value_channel_channel,
            method_value_channel_channel_type_map,
        )
    )
    helper_method_value_channel_channel_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_method_value_channel_channel,
        )
    )
    method_value_channel_channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_method_value_channel_channel_collection,
            method_value_channel_channel_collection_type_map,
        )
    )
    helper_method_value_channel_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map,
            parse_method_value_channel_channel_collection,
        )
    )
    # One level further out again: a channel
    # of a channel of a channel and a channel
    # of a collection of channels are
    # remembered the same way, for the network
    # value, interface and method value
    # spellings alike, with a collection of
    # such outer channels handing one back
    # per element.
    triple_channel_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (frozenset(), frozenset()),
            lambda inner: _go_channel_channel_element_kinds(
                inner, alias_kinds, embedded_type_map,
                channel_type_map, reconcile,
                channel_channel_type_map,
            ),
        ),
    )
    chan_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (frozenset(), frozenset()),
            lambda inner: _go_channel_collection_element_kinds(
                inner, alias_kinds, embedded_type_map,
                channel_type_map,
                channel_collection_type_map, reconcile,
            ),
        ),
    )
    def parse_triple_channel(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, triple_channel_type_map, (frozenset(), frozenset()),
            lambda inner: _go_channel_channel_element_kinds(
                inner, alias_kinds, embedded_type_map,
                channel_type_map, reconcile,
                channel_channel_type_map,
            ),
        )

    def parse_chan_collection(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, chan_collection_type_map, (frozenset(), frozenset()),
            lambda inner: _go_channel_collection_element_kinds(
                inner, alias_kinds, embedded_type_map,
                channel_type_map,
                channel_collection_type_map, reconcile,
            ),
        )

    def parse_triple_channel_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, triple_channel_collection_type_map,
            lambda elem: parse_triple_channel(
                elem, None, None, None
            ),
        )

    def parse_chan_collection_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, chan_collection_collection_type_map,
            lambda elem: parse_chan_collection(
                elem, None, None, None
            ),
        )

    triple_channel_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_triple_channel(
                    elem, None, None, None
                ),
            )
        ),
    )
    chan_collection_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_chan_collection(
                    elem, None, None, None
                ),
            )
        ),
    )
    triple_channel_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_triple_channel,
            triple_channel_type_map,
        )
    )
    helper_triple_channel_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_triple_channel,
        )
    )
    triple_channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_triple_channel_collection,
            triple_channel_collection_type_map,
        )
    )
    helper_triple_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_triple_channel_collection,
        )
    )
    chan_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_chan_collection,
            chan_collection_type_map,
        )
    )
    helper_chan_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_chan_collection,
        )
    )
    chan_collection_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_chan_collection_collection,
            chan_collection_collection_type_map,
        )
    )
    helper_chan_collection_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_chan_collection_collection,
        )
    )
    interface_triple_channel_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (frozenset(), frozenset()),
            lambda inner: _go_channel_channel_interface_methods(
                inner, interface_type_map,
                interface_channel_type_map, reconcile,
                interface_channel_channel_type_map,
            ),
        ),
    )
    interface_chan_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (frozenset(), frozenset()),
            lambda inner: _go_channel_collection_interface_methods(
                inner, interface_type_map,
                interface_channel_type_map,
                interface_channel_collection_type_map,
                reconcile,
            ),
        ),
    )
    def parse_interface_triple_channel(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, interface_triple_channel_type_map, (frozenset(), frozenset()),
            lambda inner: _go_channel_channel_interface_methods(
                inner, interface_type_map,
                interface_channel_type_map, reconcile,
                interface_channel_channel_type_map,
            ),
        )

    def parse_interface_chan_collection(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, interface_chan_collection_type_map, (frozenset(), frozenset()),
            lambda inner: _go_channel_collection_interface_methods(
                inner, interface_type_map,
                interface_channel_type_map,
                interface_channel_collection_type_map,
                reconcile,
            ),
        )

    def parse_interface_triple_channel_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, interface_triple_channel_collection_type_map,
            lambda elem: parse_interface_triple_channel(
                elem, None, None, None
            ),
        )

    def parse_interface_chan_collection_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, interface_chan_collection_collection_type_map,
            lambda elem: parse_interface_chan_collection(
                elem, None, None, None
            ),
        )

    interface_triple_channel_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_interface_triple_channel(
                    elem, None, None, None
                ),
            )
        ),
    )
    interface_chan_collection_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_interface_chan_collection(
                    elem, None, None, None
                ),
            )
        ),
    )
    interface_triple_channel_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_triple_channel,
            interface_triple_channel_type_map,
        )
    )
    helper_interface_triple_channel_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_triple_channel,
        )
    )
    interface_triple_channel_collection_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_triple_channel_collection,
            interface_triple_channel_collection_type_map,
        )
    )
    helper_interface_triple_channel_collection_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_triple_channel_collection,
        )
    )
    interface_chan_collection_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_chan_collection,
            interface_chan_collection_type_map,
        )
    )
    helper_interface_chan_collection_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_chan_collection,
        )
    )
    interface_chan_collection_collection_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_chan_collection_collection,
            interface_chan_collection_collection_type_map,
        )
    )
    helper_interface_chan_collection_collection_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_chan_collection_collection,
        )
    )
    method_value_triple_channel_type_map = _go_outer_channel_type_map(
        text, (None, None),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (None, None),
            lambda inner: _go_channel_channel_method_value(
                inner, method_value_type_map,
                method_value_channel_type_map,
                method_value_channel_channel_type_map,
            ),
        ),
    )
    method_value_chan_collection_type_map = _go_outer_channel_type_map(
        text, (None, None),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (None, None),
            lambda inner: _go_channel_collection_method_value(
                inner, method_value_type_map,
                method_value_channel_type_map,
                method_value_channel_collection_type_map,
            ),
        ),
    )
    def parse_method_value_triple_channel(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, method_value_triple_channel_type_map, (None, None),
            lambda inner: _go_channel_channel_method_value(
                inner, method_value_type_map,
                method_value_channel_type_map,
                method_value_channel_channel_type_map,
            ),
        )

    def parse_method_value_chan_collection(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, method_value_chan_collection_type_map, (None, None),
            lambda inner: _go_channel_collection_method_value(
                inner, method_value_type_map,
                method_value_channel_type_map,
                method_value_channel_collection_type_map,
            ),
        )

    def parse_method_value_triple_channel_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, method_value_triple_channel_collection_type_map,
            lambda elem: parse_method_value_triple_channel(
                elem, None, None, None
            ),
        )

    def parse_method_value_chan_collection_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, method_value_chan_collection_collection_type_map,
            lambda elem: parse_method_value_chan_collection(
                elem, None, None, None
            ),
        )

    method_value_triple_channel_collection_type_map = _go_outer_channel_type_map(
        text, (None, None),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_method_value_triple_channel(
                    elem, None, None, None
                ),
            )
        ),
    )
    method_value_chan_collection_collection_type_map = _go_outer_channel_type_map(
        text, (None, None),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_method_value_chan_collection(
                    elem, None, None, None
                ),
            )
        ),
    )
    method_value_triple_channel_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_triple_channel,
            method_value_triple_channel_type_map,
        )
    )
    helper_method_value_triple_channel_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_triple_channel,
        )
    )
    method_value_triple_channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_triple_channel_collection,
            method_value_triple_channel_collection_type_map,
        )
    )
    helper_method_value_triple_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_triple_channel_collection,
        )
    )
    method_value_chan_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_chan_collection,
            method_value_chan_collection_type_map,
        )
    )
    helper_method_value_chan_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_chan_collection,
        )
    )
    method_value_chan_collection_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_chan_collection_collection,
            method_value_chan_collection_collection_type_map,
        )
    )
    helper_method_value_chan_collection_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_chan_collection_collection,
        )
    )
    # One level further out again: a channel
    # of a channel of a channel of a channel
    # hands a triple channel back on receive,
    # so the outer name carries exactly the
    # pair that triple channel receives, for
    # the network value, interface and method
    # value spellings alike, with a collection
    # of such outer channels handing one back
    # per element.
    quad_channel_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (frozenset(), frozenset()),
            lambda inner: parse_triple_channel(
                inner, None, None, None
            ),
        ),
    )
    def parse_quad_channel(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, quad_channel_type_map, (frozenset(), frozenset()),
            lambda inner: parse_triple_channel(
                inner, None, None, None
            ),
        )

    def parse_quad_channel_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, quad_channel_collection_type_map,
            lambda elem: parse_quad_channel(
                elem, None, None, None
            ),
        )

    quad_channel_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_quad_channel(
                    elem, None, None, None
                ),
            )
        ),
    )
    quad_channel_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_quad_channel,
            quad_channel_type_map,
        )
    )
    helper_quad_channel_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_quad_channel,
        )
    )
    quad_channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_quad_channel_collection,
            quad_channel_collection_type_map,
        )
    )
    helper_quad_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_quad_channel_collection,
        )
    )
    interface_quad_channel_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (frozenset(), frozenset()),
            lambda inner: parse_interface_triple_channel(
                inner, None, None, None
            ),
        ),
    )
    def parse_interface_quad_channel(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, interface_quad_channel_type_map, (frozenset(), frozenset()),
            lambda inner: parse_interface_triple_channel(
                inner, None, None, None
            ),
        )

    def parse_interface_quad_channel_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, interface_quad_channel_collection_type_map,
            lambda elem: parse_interface_quad_channel(
                elem, None, None, None
            ),
        )

    interface_quad_channel_collection_type_map = _go_outer_channel_type_map(
        text, (frozenset(), frozenset()),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_interface_quad_channel(
                    elem, None, None, None
                ),
            )
        ),
    )
    interface_quad_channel_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_quad_channel,
            interface_quad_channel_type_map,
        )
    )
    helper_interface_quad_channel_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_quad_channel,
        )
    )
    interface_quad_channel_collection_field_name_methods = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_quad_channel_collection,
            interface_quad_channel_collection_type_map,
        )
    )
    helper_interface_quad_channel_collection_methods = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_interface_quad_channel_collection,
        )
    )
    method_value_quad_channel_type_map = _go_outer_channel_type_map(
        text, (None, None),
        lambda rhs, settled: _go_deep_channel_type(
            rhs, settled, (None, None),
            lambda inner: parse_method_value_triple_channel(
                inner, None, None, None
            ),
        ),
    )
    def parse_method_value_quad_channel(typ, _a, _e, _c):
        return _go_deep_channel_type(
            typ, method_value_quad_channel_type_map, (None, None),
            lambda inner: parse_method_value_triple_channel(
                inner, None, None, None
            ),
        )

    def parse_method_value_quad_channel_collection(typ, _a, _e, _c):
        return _go_deep_channel_collection_type(
            typ, method_value_quad_channel_collection_type_map,
            lambda elem: parse_method_value_quad_channel(
                elem, None, None, None
            ),
        )

    method_value_quad_channel_collection_type_map = _go_outer_channel_type_map(
        text, (None, None),
        lambda rhs, settled: (
            _go_deep_channel_collection_type(
                rhs, settled,
                lambda elem: parse_method_value_quad_channel(
                    elem, None, None, None
                ),
            )
        ),
    )
    method_value_quad_channel_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_quad_channel,
            method_value_quad_channel_type_map,
        )
    )
    helper_method_value_quad_channel_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_quad_channel,
        )
    )
    method_value_quad_channel_collection_field_name_kinds = (
        _go_channel_field_name_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_quad_channel_collection,
            method_value_quad_channel_collection_type_map,
        )
    )
    helper_method_value_quad_channel_collection_kinds = (
        _go_helper_channel_kinds(
            text, alias_kinds, embedded_type_map,
            channel_type_map, parse_method_value_quad_channel_collection,
        )
    )
    package_method_value_channels = (
        _go_package_method_value_channels(
            text,
            method_value_type_map,
            method_value_channel_type_map,
            method_value_channel_collection_type_map,
            method_value_channel_channel_type_map,
            method_value_channel_channel_collection_type_map,
            (
                method_value_triple_channel_type_map,
                method_value_triple_channel_collection_type_map,
                method_value_chan_collection_type_map,
                method_value_chan_collection_collection_type_map,
                method_value_quad_channel_type_map,
                method_value_quad_channel_collection_type_map,
            ),
        )
    )
    # A helper returning a collection of method
    # values hands the sink back by element, so
    # its result is remembered like a held
    # collection.
    helper_method_value_collection_kinds = (
        _go_helper_method_value_collection_kinds(
            text,
            alias_kinds,
            embedded_type_map,
            interface_type_map,
            method_value_collection_type_names,
            helper_kinds,
            field_name_kinds,
            field_name_collection_kinds,
            interface_field_name_methods,
            interface_field_name_collection_methods,
        )
    )
    interface_vars: dict[str, frozenset] = {}
    interface_collection_vars: dict[str, frozenset] = {}
    interface_fields: dict[str, frozenset] = {}
    interface_collection_fields: dict[str, frozenset] = {}
    channel_var_kinds: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] = {}
    channel_field_kinds: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] = {}
    channel_collection_var_kinds: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] = {}
    channel_collection_field_kinds: dict[
        str, tuple[frozenset[str], frozenset[str]]
    ] = {}
    interface_channel_var_methods: dict[
        str, tuple[frozenset, frozenset]
    ] = {}
    interface_channel_field_methods: dict[
        str, tuple[frozenset, frozenset]
    ] = {}
    interface_channel_collection_var_methods: dict[
        str, tuple[frozenset, frozenset]
    ] = {}
    interface_channel_collection_field_methods: dict[
        str, tuple[frozenset, frozenset]
    ] = {}
    method_value_channel_var_kinds: dict[str, tuple] = {}
    method_value_channel_field_kinds: dict[str, tuple] = {}
    method_value_channel_collection_var_kinds: dict[
        str, tuple
    ] = {}
    method_value_channel_collection_field_kinds: dict[
        str, tuple
    ] = {}
    channel_channel_var_kinds: dict[str, tuple] = {}
    channel_channel_field_kinds: dict[str, tuple] = {}
    channel_channel_collection_var_kinds: dict[
        str, tuple
    ] = {}
    channel_channel_collection_field_kinds: dict[
        str, tuple
    ] = {}
    interface_channel_channel_var_methods: dict[
        str, tuple
    ] = {}
    interface_channel_channel_field_methods: dict[
        str, tuple
    ] = {}
    interface_channel_channel_collection_var_methods: dict[
        str, tuple
    ] = {}
    interface_channel_channel_collection_field_methods: dict[
        str, tuple
    ] = {}
    method_value_channel_channel_var_kinds: dict[
        str, tuple
    ] = {}
    method_value_channel_channel_field_kinds: dict[
        str, tuple
    ] = {}
    method_value_channel_channel_collection_var_kinds: dict[
        str, tuple
    ] = {}
    method_value_channel_channel_collection_field_kinds: dict[
        str, tuple
    ] = {}
    triple_channel_var_kinds: dict[str, tuple] = {}
    triple_channel_field_kinds: dict[str, tuple] = {}
    triple_channel_collection_var_kinds: dict[str, tuple] = {}
    triple_channel_collection_field_kinds: dict[str, tuple] = {}
    chan_collection_var_kinds: dict[str, tuple] = {}
    chan_collection_field_kinds: dict[str, tuple] = {}
    chan_collection_collection_var_kinds: dict[str, tuple] = {}
    chan_collection_collection_field_kinds: dict[str, tuple] = {}
    interface_triple_channel_var_methods: dict[str, tuple] = {}
    interface_triple_channel_field_methods: dict[str, tuple] = {}
    interface_triple_channel_collection_var_methods: dict[str, tuple] = {}
    interface_triple_channel_collection_field_methods: dict[str, tuple] = {}
    interface_chan_collection_var_methods: dict[str, tuple] = {}
    interface_chan_collection_field_methods: dict[str, tuple] = {}
    interface_chan_collection_collection_var_methods: dict[str, tuple] = {}
    interface_chan_collection_collection_field_methods: dict[str, tuple] = {}
    method_value_triple_channel_var_kinds: dict[str, tuple] = {}
    method_value_triple_channel_field_kinds: dict[str, tuple] = {}
    method_value_triple_channel_collection_var_kinds: dict[str, tuple] = {}
    method_value_triple_channel_collection_field_kinds: dict[str, tuple] = {}
    method_value_chan_collection_var_kinds: dict[str, tuple] = {}
    method_value_chan_collection_field_kinds: dict[str, tuple] = {}
    method_value_chan_collection_collection_var_kinds: dict[str, tuple] = {}
    method_value_chan_collection_collection_field_kinds: dict[str, tuple] = {}
    quad_channel_var_kinds: dict[str, tuple] = {}
    quad_channel_field_kinds: dict[str, tuple] = {}
    quad_channel_collection_var_kinds: dict[str, tuple] = {}
    quad_channel_collection_field_kinds: dict[str, tuple] = {}
    interface_quad_channel_var_methods: dict[str, tuple] = {}
    interface_quad_channel_field_methods: dict[str, tuple] = {}
    interface_quad_channel_collection_var_methods: dict[str, tuple] = {}
    interface_quad_channel_collection_field_methods: dict[str, tuple] = {}
    method_value_quad_channel_var_kinds: dict[str, tuple] = {}
    method_value_quad_channel_field_kinds: dict[str, tuple] = {}
    method_value_quad_channel_collection_var_kinds: dict[str, tuple] = {}
    method_value_quad_channel_collection_field_kinds: dict[str, tuple] = {}
    # Switches and selects being walked: each
    # entry is [bound name or None, body brace
    # depth, entered, snapshot of the shadowed
    # name, clause bindings]. A clause binds its
    # receive names and the names it declares for
    # that clause only, so their shadowed memory
    # is restored at the next clause and when
    # the switch or select closes.
    type_switch_stack: list[list] = []
    # If/for/switch init receives being walked:
    # each entry is [body brace depth, entered,
    # snapshots of the shadowed names]. An init
    # statement binds its receive names for that
    # statement only — the else branch included —
    # so their shadowed memory is restored when
    # the statement closes, exactly as a select
    # case's is at its clause boundary.
    init_scope_stack: list[list] = []
    brace_depth = 0
    prev_brace_delta = 0
    method_value_vars: dict[str, tuple[str, str, bool]] = {}
    method_value_fields: dict[
        str, tuple[str, str, bool]
    ] = {}
    # A collection of method values holds the sink
    # by element, and a returned literal's method
    # value field is remembered by field name, with
    # a clean reassignment of one path overriding
    # the name memory for that path alone.
    method_value_collection_vars: dict[
        str, tuple[str, str, bool]
    ] = {}
    method_value_collection_fields: dict[
        str, tuple[str, str, bool]
    ] = {}
    method_value_field_names: dict[
        str, tuple[str, str, bool]
    ] = dict(declared_method_value_field_names)
    method_value_collection_field_names: dict[
        str, tuple[str, str, bool]
    ] = dict(
        declared_method_value_collection_field_names
    )
    method_value_clean_paths: set[str] = set()
    method_value_collection_clean_paths: set[str] = set()
    # Unclosed composite literals being walked:
    # (field-path prefix, or None for a returned
    # literal whose fields are remembered by name,
    # or "" for a nested value whose own fields
    # are not struct fields of the outer value).
    pending_literals: list[str | None] = []
    in_var_block = False

    def snapshot_name(name):
        return (
            {
                kind_name: name in names
                for kind_name, names in var_sets.items()
            },
            {
                kind_name: name in names
                for kind_name, names in (
                    collection_var_sets.items()
                )
            },
            channel_var_kinds.get(name),
            channel_collection_var_kinds.get(name),
            method_value_vars.get(name),
            method_value_collection_vars.get(name),
            interface_vars.get(name),
            interface_collection_vars.get(name),
            interface_channel_var_methods.get(name),
            interface_channel_collection_var_methods.get(
                name
            ),
            name in tainted,
            name in url_tainted,
            method_value_channel_var_kinds.get(name),
            method_value_channel_collection_var_kinds.get(
                name
            ),
            channel_channel_var_kinds.get(name),
            channel_channel_collection_var_kinds.get(name),
            interface_channel_channel_var_methods.get(name),
            interface_channel_channel_collection_var_methods.get(
                name
            ),
            method_value_channel_channel_var_kinds.get(name),
            method_value_channel_channel_collection_var_kinds.get(
                name
            ),
            triple_channel_var_kinds.get(name),
            triple_channel_collection_var_kinds.get(name),
            chan_collection_var_kinds.get(name),
            chan_collection_collection_var_kinds.get(name),
            interface_triple_channel_var_methods.get(name),
            interface_triple_channel_collection_var_methods.get(name),
            interface_chan_collection_var_methods.get(name),
            interface_chan_collection_collection_var_methods.get(name),
            method_value_triple_channel_var_kinds.get(name),
            method_value_triple_channel_collection_var_kinds.get(name),
            method_value_chan_collection_var_kinds.get(name),
            method_value_chan_collection_collection_var_kinds.get(name),
            quad_channel_var_kinds.get(name),
            quad_channel_collection_var_kinds.get(name),
            interface_quad_channel_var_methods.get(name),
            interface_quad_channel_collection_var_methods.get(name),
            method_value_quad_channel_var_kinds.get(name),
            method_value_quad_channel_collection_var_kinds.get(name),
            next(
                (
                    kind_name
                    for kind_name, names in (
                        nested_collection_var_sets.items()
                    )
                    if name in names
                ),
                None,
            ),
            interface_nested_collection_vars.get(name),
            frozenset(
                kind_name
                for kind_name, names in (
                    map_key_var_sets.items()
                )
                if name in names
            ),
            interface_map_key_vars.get(name),
        )

    def clear_name(name):
        for names in var_sets.values():
            names.discard(name)
        for names in collection_var_sets.values():
            names.discard(name)
        for names in nested_collection_var_sets.values():
            names.discard(name)
        interface_nested_collection_vars.pop(name, None)
        for names in map_key_var_sets.values():
            names.discard(name)
        interface_map_key_vars.pop(name, None)
        channel_var_kinds.pop(name, None)
        channel_collection_var_kinds.pop(name, None)
        method_value_vars.pop(name, None)
        method_value_collection_vars.pop(name, None)
        interface_vars.pop(name, None)
        interface_collection_vars.pop(name, None)
        interface_channel_var_methods.pop(name, None)
        interface_channel_collection_var_methods.pop(
            name, None
        )
        method_value_channel_var_kinds.pop(name, None)
        method_value_channel_collection_var_kinds.pop(
            name, None
        )
        channel_channel_var_kinds.pop(name, None)
        channel_channel_collection_var_kinds.pop(name, None)
        interface_channel_channel_var_methods.pop(name, None)
        interface_channel_channel_collection_var_methods.pop(
            name, None
        )
        method_value_channel_channel_var_kinds.pop(name, None)
        method_value_channel_channel_collection_var_kinds.pop(
            name, None
        )
        triple_channel_var_kinds.pop(name, None)
        quad_channel_var_kinds.pop(name, None)
        triple_channel_collection_var_kinds.pop(name, None)
        quad_channel_collection_var_kinds.pop(name, None)
        chan_collection_var_kinds.pop(name, None)
        chan_collection_collection_var_kinds.pop(name, None)
        interface_triple_channel_var_methods.pop(name, None)
        interface_quad_channel_var_methods.pop(name, None)
        interface_triple_channel_collection_var_methods.pop(name, None)
        interface_quad_channel_collection_var_methods.pop(name, None)
        interface_chan_collection_var_methods.pop(name, None)
        interface_chan_collection_collection_var_methods.pop(name, None)
        method_value_triple_channel_var_kinds.pop(name, None)
        method_value_quad_channel_var_kinds.pop(name, None)
        method_value_triple_channel_collection_var_kinds.pop(name, None)
        method_value_quad_channel_collection_var_kinds.pop(name, None)
        method_value_chan_collection_var_kinds.pop(name, None)
        method_value_chan_collection_collection_var_kinds.pop(name, None)

    def restore_name(name, snap):
        for kind_name, names in var_sets.items():
            if snap[0].get(kind_name):
                names.add(name)
            else:
                names.discard(name)
        for kind_name, names in (
            collection_var_sets.items()
        ):
            if snap[1].get(kind_name):
                names.add(name)
            else:
                names.discard(name)
        for store, value in (
            (channel_var_kinds, snap[2]),
            (channel_collection_var_kinds, snap[3]),
            (method_value_vars, snap[4]),
            (method_value_collection_vars, snap[5]),
            (interface_vars, snap[6]),
            (interface_collection_vars, snap[7]),
            (interface_channel_var_methods, snap[8]),
            (
                interface_channel_collection_var_methods,
                snap[9],
            ),
            (method_value_channel_var_kinds, snap[12]),
            (
                method_value_channel_collection_var_kinds,
                snap[13],
            ),
            (channel_channel_var_kinds, snap[14]),
            (channel_channel_collection_var_kinds, snap[15]),
            (
                interface_channel_channel_var_methods,
                snap[16],
            ),
            (
                interface_channel_channel_collection_var_methods,
                snap[17],
            ),
            (
                method_value_channel_channel_var_kinds,
                snap[18],
            ),
            (
                method_value_channel_channel_collection_var_kinds,
                snap[19],
            ),
            (triple_channel_var_kinds, snap[20]),
            (triple_channel_collection_var_kinds, snap[21]),
            (chan_collection_var_kinds, snap[22]),
            (chan_collection_collection_var_kinds, snap[23]),
            (interface_triple_channel_var_methods, snap[24]),
            (interface_triple_channel_collection_var_methods, snap[25]),
            (interface_chan_collection_var_methods, snap[26]),
            (interface_chan_collection_collection_var_methods, snap[27]),
            (method_value_triple_channel_var_kinds, snap[28]),
            (method_value_triple_channel_collection_var_kinds, snap[29]),
            (method_value_chan_collection_var_kinds, snap[30]),
            (method_value_chan_collection_collection_var_kinds, snap[31]),
            (quad_channel_var_kinds, snap[32]),
            (quad_channel_collection_var_kinds, snap[33]),
            (interface_quad_channel_var_methods, snap[34]),
            (interface_quad_channel_collection_var_methods, snap[35]),
            (method_value_quad_channel_var_kinds, snap[36]),
            (method_value_quad_channel_collection_var_kinds, snap[37]),
        ):
            if value is not None:
                store[name] = value
            else:
                store.pop(name, None)
        for kind_name, names in (
            nested_collection_var_sets.items()
        ):
            if snap[38] == kind_name:
                names.add(name)
            else:
                names.discard(name)
        if snap[39] is not None:
            interface_nested_collection_vars[name] = snap[39]
        else:
            interface_nested_collection_vars.pop(name, None)
        for kind_name, names in map_key_var_sets.items():
            if kind_name in snap[40]:
                names.add(name)
            else:
                names.discard(name)
        if snap[41] is not None:
            interface_map_key_vars[name] = snap[41]
        else:
            interface_map_key_vars.pop(name, None)
        # Request-data memory scopes with the name
        # too: a tainted name declared inside a
        # block, range or init statement is that
        # block's value, so the outer name's taint
        # (or lack of it) comes back when the
        # scope closes instead of leaking past it.
        if snap[10]:
            tainted.add(name)
        else:
            tainted.discard(name)
        if snap[11]:
            url_tainted.add(name)
        else:
            url_tainted.discard(name)

    def seed_taint_names(names, rhs):
        """Seed request-data memory for a declaration
        the plain assignment walk never reaches — a
        brace, case or init binding — exactly as
        the plain assignment of the same right-hand
        side does: the first name takes the
        right-hand side's taint and the rest stay
        clean, so a shadowing clean value reads
        clean inside its scope."""
        taint, url_taint = _go_rhs_taint(
            rhs, tainted, url_tainted,
            reader_vars, extra_read,
        )
        for index, name in enumerate(names):
            if not name or name == "_":
                continue
            if index == 0 and taint:
                tainted.add(name)
            else:
                tainted.discard(name)
            if index == 0 and url_taint:
                url_tainted.add(name)
            else:
                url_tainted.discard(name)

    def channel_collection_expr_kinds(
        expr: str,
    ) -> tuple[frozenset[str], frozenset[str]] | None:
        """Element kinds of a collection-of-channels
        expression, if it is one: a remembered
        variable or field, a typed field, a literal
        or make of the collection type, an asserted
        collection, a helper returning one, an
        append onto one or of a channel, a slice
        of one, or a conversion to a collection
        type name."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        received = _receive_channel_expr(value)
        if received is not None:
            return chan_collection_expr_kinds(received)
        if value in channel_collection_var_kinds:
            return channel_collection_var_kinds[value]
        if value in channel_collection_field_kinds:
            return channel_collection_field_kinds[value]
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return channel_collection_field_name_kinds.get(
                value.rsplit(".", 1)[1]
            )
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return _go_channel_collection_element_kinds(
                    parts[0],
                    alias_kinds,
                    embedded_type_map,
                    channel_type_map,
                    channel_collection_type_map,
                    reconcile,
                )
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
                return _go_channel_collection_element_kinds(
                asserted,
                alias_kinds,
                embedded_type_map,
                channel_type_map,
                channel_collection_type_map,
                reconcile,
            )
        literal = re.match(
            r"&?\s*((?:\[\s*\d*\s*\]"
            r"|map\s*\[[^\]]+\])\s*"
            r"(?:(?:<-\s*)?chan\s+"
            r"(?:\[\s*\d*\s*\]\s*)?\*?\s*"
            r"(?:[A-Za-z_][\w.]*"
            r"|struct\s*\{(?:[^{}]|\{[^{}]*\})*\})"
            r"|[A-Za-z_]\w*))\s*\{",
            value,
        ) or re.match(
            r"&?\s*([A-Za-z_]\w*)\s*\{", value
        )
        if literal is not None:
            found = _go_channel_collection_element_kinds(
                literal.group(1),
                alias_kinds,
                embedded_type_map,
                channel_type_map,
                channel_collection_type_map,
                reconcile,
            )
            if found is not None:
                return found
        append = re.match(r"append\s*\(", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                found = channel_collection_expr_kinds(
                    parts[0].rstrip(".").strip()
                )
                if found is not None:
                    return found
                for part in parts[1:]:
                    channel = channel_expr_kinds(
                        part.rstrip(".").strip()
                    )
                    if channel is not None:
                        return channel
            return None
        sliced = re.fullmatch(
            r"(.+)\[[^\]]*:[^\]]*\]", value, re.DOTALL
        )
        if sliced is not None:
            return channel_collection_expr_kinds(
                sliced.group(1)
            )
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in channel_collection_type_map:
                return channel_collection_type_map[name]
            found = helper_channel_collection_kinds.get(name)
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def channel_expr_kinds(
        expr: str,
    ) -> tuple[frozenset[str], frozenset[str]] | None:
        """Element kinds of a channel expression, if
        it is one: a remembered channel variable or
        field, a typed channel field, a make of a
        channel type, a helper returning a channel,
        an asserted channel, or a conversion to a
        channel type name."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        received = _receive_channel_expr(value)
        if received is not None:
            return channel_channel_expr_kinds(received)
        if value in channel_var_kinds:
            return channel_var_kinds[value]
        if value in channel_field_kinds:
            return channel_field_kinds[value]
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return channel_field_name_kinds.get(
                value.rsplit(".", 1)[1]
            )
        element = re.fullmatch(
            r"(.+)\[([^\]]*)\]", value, re.DOTALL
        )
        if element is not None and ":" not in element.group(2):
            # An element of a collection of channels
            # — chs[0], m["a"], t.chs[0], a helper
            # result's element — is the channel
            # itself; a slice of the collection is
            # still the collection, not a channel.
            found = channel_collection_expr_kinds(
                element.group(1)
            )
            if found is not None:
                return found
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return _go_channel_element_kinds(
                    parts[0],
                    alias_kinds,
                    embedded_type_map,
                    channel_type_map,
                    reconcile,
                )
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
                return _go_channel_element_kinds(
                asserted,
                alias_kinds,
                embedded_type_map,
                channel_type_map,
                reconcile,
            )
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in channel_type_map:
                return channel_type_map[name]
            found = helper_channel_kinds.get(name)
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def interface_channel_collection_expr_methods(
        expr: str,
    ) -> tuple[frozenset, frozenset] | None:
        """Interface methods an element channel of
        a collection-of-channels expression
        receives, if it is one."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        received = _receive_channel_expr(value)
        if received is not None:
            return interface_chan_collection_expr_methods(received)
        if value in interface_channel_collection_var_methods:
            return interface_channel_collection_var_methods[
                value
            ]
        if value in (
            interface_channel_collection_field_methods
        ):
            return (
                interface_channel_collection_field_methods[
                    value
                ]
            )
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return (
                interface_channel_collection_field_name_methods.get(
                    value.rsplit(".", 1)[1]
                )
            )
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return (
                    _go_channel_collection_interface_methods(
                        parts[0],
                        interface_type_map,
                        interface_channel_type_map,
                        interface_channel_collection_type_map,
                        reconcile,
                    )
                )
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
                return _go_channel_collection_interface_methods(
                asserted,
                interface_type_map,
                interface_channel_type_map,
                interface_channel_collection_type_map,
                reconcile,
            )
        literal = re.match(
            r"&?\s*((?:\[\s*\d*\s*\]"
            r"|map\s*\[[^\]]+\])\s*"
            r"(?:(?:<-\s*)?chan\s+"
            r"(?:\[\s*\d*\s*\]\s*)?\*?\s*"
            r"(?:[A-Za-z_][\w.]*"
            r"|interface\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"|struct\s*\{(?:[^{}]|\{[^{}]*\})*\})"
            r"|[A-Za-z_]\w*))\s*\{",
            value,
        ) or re.match(
            r"&?\s*([A-Za-z_]\w*)\s*\{", value
        )
        if literal is not None:
            found = (
                    _go_channel_collection_interface_methods(
                    literal.group(1),
                    interface_type_map,
                    interface_channel_type_map,
                    interface_channel_collection_type_map,
                    reconcile,
                )
            )
            if found is not None:
                return found
        append = re.match(r"append\s*\(", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                found = (
                    interface_channel_collection_expr_methods(
                        parts[0].rstrip(".").strip()
                    )
                )
                if found is not None:
                    return found
                for part in parts[1:]:
                    channel = interface_channel_expr_methods(
                        part.rstrip(".").strip()
                    )
                    if channel is not None:
                        return channel
            return None
        sliced = re.fullmatch(
            r"(.+)\[[^\]]*:[^\]]*\]", value, re.DOTALL
        )
        if sliced is not None:
            return interface_channel_collection_expr_methods(
                sliced.group(1)
            )
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in interface_channel_collection_type_map:
                return interface_channel_collection_type_map[
                    name
                ]
            found = (
                helper_interface_channel_collection_methods.get(
                    name
                )
            )
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def interface_channel_expr_methods(
        expr: str,
    ) -> tuple[frozenset, frozenset] | None:
        """Interface methods a channel expression
        receives, if it is one: a remembered
        channel variable or field, a typed channel
        field, a make of a channel type, a helper
        returning a channel, an asserted channel,
        an element of a collection of channels, or
        a conversion to a channel type name."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        received = _receive_channel_expr(value)
        if received is not None:
            return interface_channel_channel_expr_methods(received)
        if value in interface_channel_var_methods:
            return interface_channel_var_methods[value]
        if value in interface_channel_field_methods:
            return interface_channel_field_methods[value]
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return interface_channel_field_name_methods.get(
                value.rsplit(".", 1)[1]
            )
        element = re.fullmatch(
            r"(.+)\[([^\]]*)\]", value, re.DOTALL
        )
        if element is not None and ":" not in element.group(2):
            found = (
                interface_channel_collection_expr_methods(
                    element.group(1)
                )
            )
            if found is not None:
                return found
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return _go_channel_interface_methods(
                    parts[0],
                    interface_type_map,
                    interface_channel_type_map,
                    reconcile,
            )
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
                return _go_channel_interface_methods(
                asserted,
                interface_type_map,
                interface_channel_type_map,
                reconcile,
            )
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in interface_channel_type_map:
                return interface_channel_type_map[name]
            found = helper_interface_channel_methods.get(name)
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def method_value_channel_collection_expr(
        expr: str,
    ) -> tuple | None:
        """Method value an element channel of a
        collection-of-channels expression receives,
        if it is one: a remembered variable or
        field, a typed field, a literal or make of
        the collection type, an asserted collection,
        a helper returning one, an append onto one
        or of a channel, a slice of one, or a
        conversion to a collection type name."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        received = _receive_channel_expr(value)
        if received is not None:
            return method_value_chan_collection_expr(received)
        if value in method_value_channel_collection_var_kinds:
            return method_value_channel_collection_var_kinds[
                value
            ]
        if value in (
            method_value_channel_collection_field_kinds
        ):
            return (
                method_value_channel_collection_field_kinds[
                    value
                ]
            )
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return (
                method_value_channel_collection_field_name_kinds.get(
                    value.rsplit(".", 1)[1]
                )
            )
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return _go_channel_collection_method_value(
                    parts[0],
                    method_value_type_map,
                    method_value_channel_type_map,
                    method_value_channel_collection_type_map,
                )
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
            return _go_channel_collection_method_value(
                asserted,
                method_value_type_map,
                method_value_channel_type_map,
                method_value_channel_collection_type_map,
            )
        append = re.match(r"append\s*\(", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                found = method_value_channel_collection_expr(
                    parts[0].rstrip(".").strip()
                )
                if found is not None:
                    return found
                for part in parts[1:]:
                    channel = method_value_channel_expr(
                        part.rstrip(".").strip()
                    )
                    if channel is not None:
                        return channel
            return None
        sliced = re.fullmatch(
            r"(.+)\[[^\]]*:[^\]]*\]", value, re.DOTALL
        )
        if sliced is not None:
            return method_value_channel_collection_expr(
                sliced.group(1)
            )
        literal = re.match(r"&?\s*(.+?)\s*\{", value, re.DOTALL)
        if literal is not None:
            found = _go_channel_collection_method_value(
                literal.group(1),
                method_value_type_map,
                method_value_channel_type_map,
                method_value_channel_collection_type_map,
            )
            if found is not None:
                return found
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in method_value_channel_collection_type_map:
                return (
                    method_value_channel_collection_type_map[
                        name
                    ]
                )
            found = (
                helper_method_value_channel_collection_kinds.get(
                    name
                )
            )
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def method_value_channel_expr(
        expr: str,
    ) -> tuple | None:
        """Method value a channel expression
        receives, if it is one: a remembered channel
        variable or field, a typed channel field, a
        make of a channel type, a helper returning a
        channel, an asserted channel, an element of
        a collection of channels, or a conversion
        to a channel type name."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        received = _receive_channel_expr(value)
        if received is not None:
            return method_value_channel_channel_expr(received)
        if value in method_value_channel_var_kinds:
            return method_value_channel_var_kinds[value]
        if value in method_value_channel_field_kinds:
            return method_value_channel_field_kinds[value]
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return method_value_channel_field_name_kinds.get(
                value.rsplit(".", 1)[1]
            )
        element = re.fullmatch(
            r"(.+)\[([^\]]*)\]", value, re.DOTALL
        )
        if element is not None and ":" not in element.group(2):
            found = method_value_channel_collection_expr(
                element.group(1)
            )
            if found is not None:
                return found
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return _go_channel_method_value(
                    parts[0],
                    method_value_type_map,
                    method_value_channel_type_map,
                )
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
            return _go_channel_method_value(
                asserted,
                method_value_type_map,
                method_value_channel_type_map,
            )
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in method_value_channel_type_map:
                return method_value_channel_type_map[name]
            found = helper_method_value_channel_kinds.get(name)
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def _receive_channel_expr(value: str) -> str | None:
        """Channel expression a receive spells,
        or None when the value is no receive:
        <-outer and (<-outer) both receive
        from outer, so the value they hand
        over is classified by what outer's
        inner channel receives."""
        text = value.strip()
        while text.startswith("(") and text.endswith(")"):
            inner = text[1:-1].strip()
            if inner.startswith("<-"):
                text = inner
            else:
                break
        if text.startswith("<-"):
            return text[2:].strip()
        return None

    def _outer_channel_expr(
        expr, var_store, field_store, field_name_map,
        collection_fn, parse_type, type_map, helper_map,
    ):
        """Pair the inner channel of a
        channel-of-channel expression
        receives, if it is one: a remembered
        variable or field, a typed field, an
        element of a collection of outer
        channels, a make or assertion of the
        outer type, a helper returning one,
        or a conversion to an outer type
        name."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        if value in var_store:
            return var_store[value]
        if value in field_store:
            return field_store[value]
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return field_name_map.get(
                value.rsplit(".", 1)[1]
            )
        element = re.fullmatch(
            r"(.+)\[([^\]]*)\]", value, re.DOTALL
        )
        if element is not None and ":" not in element.group(2):
            found = collection_fn(element.group(1))
            if found is not None:
                return found
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return parse_type(parts[0])
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
            return parse_type(asserted)
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value, re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in type_map:
                return type_map[name]
            found = helper_map.get(name)
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def _outer_channel_collection_expr(
        expr, var_store, field_store, field_name_map,
        outer_fn, parse_type, type_map, helper_map,
    ):
        """Pair an element outer channel of a
        collection-of-outer-channels
        expression receives, if it is one."""
        value = expr.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        if value in var_store:
            return var_store[value]
        if value in field_store:
            return field_store[value]
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            return field_name_map.get(
                value.rsplit(".", 1)[1]
            )
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                return parse_type(parts[0])
            return None
        asserted = _go_asserted_type(value)
        if asserted is not None:
            return parse_type(asserted)
        append = re.match(r"append\s*\(", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                found = _outer_channel_collection_expr(
                    parts[0].rstrip(".").strip(),
                    var_store, field_store,
                    field_name_map, outer_fn,
                    parse_type, type_map, helper_map,
                )
                if found is not None:
                    return found
                for part in parts[1:]:
                    channel = outer_fn(
                        part.rstrip(".").strip()
                    )
                    if channel is not None:
                        return channel
            return None
        sliced = re.fullmatch(
            r"(.+)\[[^\]]*:[^\]]*\]", value, re.DOTALL
        )
        if sliced is not None:
            return _outer_channel_collection_expr(
                sliced.group(1), var_store, field_store,
                field_name_map, outer_fn, parse_type,
                type_map, helper_map,
            )
        literal = re.match(
            r"&?\s*(.+?)\s*\{", value, re.DOTALL
        )
        if literal is not None:
            found = parse_type(literal.group(1))
            if found is not None:
                return found
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value, re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            if name in type_map:
                return type_map[name]
            found = helper_map.get(name)
            if found is not None and found[2] == 0:
                return found[0], found[1]
        return None

    def channel_channel_expr_kinds(expr):
        received = _receive_channel_expr(expr)
        if received is not None:
            return triple_channel_expr_kinds(received)
        return _outer_channel_expr(
            expr, channel_channel_var_kinds,
            channel_channel_field_kinds,
            channel_channel_field_name_kinds,
            channel_channel_collection_expr_kinds,
            lambda typ: parse_channel_channel(
                typ, None, None, None
            ),
            channel_channel_type_map,
            helper_channel_channel_kinds,
        )

    def channel_channel_collection_expr_kinds(expr):
        return _outer_channel_collection_expr(
            expr, channel_channel_collection_var_kinds,
            channel_channel_collection_field_kinds,
            channel_channel_collection_field_name_kinds,
            channel_channel_expr_kinds,
            lambda typ: parse_channel_channel_collection(
                typ, None, None, None
            ),
            channel_channel_collection_type_map,
            helper_channel_channel_collection_kinds,
        )

    def interface_channel_channel_expr_methods(expr):
        received = _receive_channel_expr(expr)
        if received is not None:
            return interface_triple_channel_expr_methods(received)
        return _outer_channel_expr(
            expr, interface_channel_channel_var_methods,
            interface_channel_channel_field_methods,
            interface_channel_channel_field_name_methods,
            interface_channel_channel_collection_expr_methods,
            lambda typ: parse_interface_channel_channel(
                typ, None, None, None
            ),
            interface_channel_channel_type_map,
            helper_interface_channel_channel_methods,
        )

    def interface_channel_channel_collection_expr_methods(
        expr
    ):
        return _outer_channel_collection_expr(
            expr,
            interface_channel_channel_collection_var_methods,
            interface_channel_channel_collection_field_methods,
            interface_channel_channel_collection_field_name_methods,
            interface_channel_channel_expr_methods,
            lambda typ: (
                parse_interface_channel_channel_collection(
                    typ, None, None, None
                )
            ),
            interface_channel_channel_collection_type_map,
            helper_interface_channel_channel_collection_methods,
        )

    def method_value_channel_channel_expr(expr):
        received = _receive_channel_expr(expr)
        if received is not None:
            return method_value_triple_channel_expr(received)
        return _outer_channel_expr(
            expr, method_value_channel_channel_var_kinds,
            method_value_channel_channel_field_kinds,
            method_value_channel_channel_field_name_kinds,
            method_value_channel_channel_collection_expr,
            lambda typ: parse_method_value_channel_channel(
                typ, None, None, None
            ),
            method_value_channel_channel_type_map,
            helper_method_value_channel_channel_kinds,
        )

    def method_value_channel_channel_collection_expr(expr):
        return _outer_channel_collection_expr(
            expr,
            method_value_channel_channel_collection_var_kinds,
            method_value_channel_channel_collection_field_kinds,
            method_value_channel_channel_collection_field_name_kinds,
            method_value_channel_channel_expr,
            lambda typ: (
                parse_method_value_channel_channel_collection(
                    typ, None, None, None
                )
            ),
            method_value_channel_channel_collection_type_map,
            helper_method_value_channel_channel_collection_kinds,
        )

    def triple_channel_expr_kinds(expr):
        received = _receive_channel_expr(expr)
        if received is not None:
            return quad_channel_expr_kinds(received)
        return _outer_channel_expr(
            expr, triple_channel_var_kinds,
            triple_channel_field_kinds,
            triple_channel_field_name_kinds,
            triple_channel_collection_expr_kinds,
            lambda typ: parse_triple_channel(
                typ, None, None, None
            ),
            triple_channel_type_map,
            helper_triple_channel_kinds,
        )

    def triple_channel_collection_expr_kinds(expr):
        return _outer_channel_collection_expr(
            expr, triple_channel_collection_var_kinds,
            triple_channel_collection_field_kinds,
            triple_channel_collection_field_name_kinds,
            triple_channel_expr_kinds,
            lambda typ: parse_triple_channel_collection(
                typ, None, None, None
            ),
            triple_channel_collection_type_map,
            helper_triple_channel_collection_kinds,
        )

    def chan_collection_expr_kinds(expr):
        return _outer_channel_expr(
            expr, chan_collection_var_kinds,
            chan_collection_field_kinds,
            chan_collection_field_name_kinds,
            chan_collection_collection_expr_kinds,
            lambda typ: parse_chan_collection(
                typ, None, None, None
            ),
            chan_collection_type_map,
            helper_chan_collection_kinds,
        )

    def chan_collection_collection_expr_kinds(expr):
        return _outer_channel_collection_expr(
            expr, chan_collection_collection_var_kinds,
            chan_collection_collection_field_kinds,
            chan_collection_collection_field_name_kinds,
            chan_collection_expr_kinds,
            lambda typ: parse_chan_collection_collection(
                typ, None, None, None
            ),
            chan_collection_collection_type_map,
            helper_chan_collection_collection_kinds,
        )

    def interface_triple_channel_expr_methods(expr):
        received = _receive_channel_expr(expr)
        if received is not None:
            return interface_quad_channel_expr_methods(received)
        return _outer_channel_expr(
            expr, interface_triple_channel_var_methods,
            interface_triple_channel_field_methods,
            interface_triple_channel_field_name_methods,
            interface_triple_channel_collection_expr_methods,
            lambda typ: parse_interface_triple_channel(
                typ, None, None, None
            ),
            interface_triple_channel_type_map,
            helper_interface_triple_channel_methods,
        )

    def interface_triple_channel_collection_expr_methods(expr):
        return _outer_channel_collection_expr(
            expr, interface_triple_channel_collection_var_methods,
            interface_triple_channel_collection_field_methods,
            interface_triple_channel_collection_field_name_methods,
            interface_triple_channel_expr_methods,
            lambda typ: parse_interface_triple_channel_collection(
                typ, None, None, None
            ),
            interface_triple_channel_collection_type_map,
            helper_interface_triple_channel_collection_methods,
        )

    def interface_chan_collection_expr_methods(expr):
        return _outer_channel_expr(
            expr, interface_chan_collection_var_methods,
            interface_chan_collection_field_methods,
            interface_chan_collection_field_name_methods,
            interface_chan_collection_collection_expr_methods,
            lambda typ: parse_interface_chan_collection(
                typ, None, None, None
            ),
            interface_chan_collection_type_map,
            helper_interface_chan_collection_methods,
        )

    def interface_chan_collection_collection_expr_methods(expr):
        return _outer_channel_collection_expr(
            expr, interface_chan_collection_collection_var_methods,
            interface_chan_collection_collection_field_methods,
            interface_chan_collection_collection_field_name_methods,
            interface_chan_collection_expr_methods,
            lambda typ: parse_interface_chan_collection_collection(
                typ, None, None, None
            ),
            interface_chan_collection_collection_type_map,
            helper_interface_chan_collection_collection_methods,
        )

    def method_value_triple_channel_expr(expr):
        received = _receive_channel_expr(expr)
        if received is not None:
            return method_value_quad_channel_expr(received)
        return _outer_channel_expr(
            expr, method_value_triple_channel_var_kinds,
            method_value_triple_channel_field_kinds,
            method_value_triple_channel_field_name_kinds,
            method_value_triple_channel_collection_expr,
            lambda typ: parse_method_value_triple_channel(
                typ, None, None, None
            ),
            method_value_triple_channel_type_map,
            helper_method_value_triple_channel_kinds,
        )

    def method_value_triple_channel_collection_expr(expr):
        return _outer_channel_collection_expr(
            expr, method_value_triple_channel_collection_var_kinds,
            method_value_triple_channel_collection_field_kinds,
            method_value_triple_channel_collection_field_name_kinds,
            method_value_triple_channel_expr,
            lambda typ: parse_method_value_triple_channel_collection(
                typ, None, None, None
            ),
            method_value_triple_channel_collection_type_map,
            helper_method_value_triple_channel_collection_kinds,
        )

    def method_value_chan_collection_expr(expr):
        return _outer_channel_expr(
            expr, method_value_chan_collection_var_kinds,
            method_value_chan_collection_field_kinds,
            method_value_chan_collection_field_name_kinds,
            method_value_chan_collection_collection_expr,
            lambda typ: parse_method_value_chan_collection(
                typ, None, None, None
            ),
            method_value_chan_collection_type_map,
            helper_method_value_chan_collection_kinds,
        )

    def method_value_chan_collection_collection_expr(expr):
        return _outer_channel_collection_expr(
            expr, method_value_chan_collection_collection_var_kinds,
            method_value_chan_collection_collection_field_kinds,
            method_value_chan_collection_collection_field_name_kinds,
            method_value_chan_collection_expr,
            lambda typ: parse_method_value_chan_collection_collection(
                typ, None, None, None
            ),
            method_value_chan_collection_collection_type_map,
            helper_method_value_chan_collection_collection_kinds,
        )

    def quad_channel_expr_kinds(expr):
        return _outer_channel_expr(
            expr, quad_channel_var_kinds,
            quad_channel_field_kinds,
            quad_channel_field_name_kinds,
            quad_channel_collection_expr_kinds,
            lambda typ: parse_quad_channel(
                typ, None, None, None
            ),
            quad_channel_type_map,
            helper_quad_channel_kinds,
        )

    def quad_channel_collection_expr_kinds(expr):
        return _outer_channel_collection_expr(
            expr, quad_channel_collection_var_kinds,
            quad_channel_collection_field_kinds,
            quad_channel_collection_field_name_kinds,
            quad_channel_expr_kinds,
            lambda typ: parse_quad_channel_collection(
                typ, None, None, None
            ),
            quad_channel_collection_type_map,
            helper_quad_channel_collection_kinds,
        )

    def interface_quad_channel_expr_methods(expr):
        return _outer_channel_expr(
            expr, interface_quad_channel_var_methods,
            interface_quad_channel_field_methods,
            interface_quad_channel_field_name_methods,
            interface_quad_channel_collection_expr_methods,
            lambda typ: parse_interface_quad_channel(
                typ, None, None, None
            ),
            interface_quad_channel_type_map,
            helper_interface_quad_channel_methods,
        )

    def interface_quad_channel_collection_expr_methods(expr):
        return _outer_channel_collection_expr(
            expr, interface_quad_channel_collection_var_methods,
            interface_quad_channel_collection_field_methods,
            interface_quad_channel_collection_field_name_methods,
            interface_quad_channel_expr_methods,
            lambda typ: parse_interface_quad_channel_collection(
                typ, None, None, None
            ),
            interface_quad_channel_collection_type_map,
            helper_interface_quad_channel_collection_methods,
        )

    def method_value_quad_channel_expr(expr):
        return _outer_channel_expr(
            expr, method_value_quad_channel_var_kinds,
            method_value_quad_channel_field_kinds,
            method_value_quad_channel_field_name_kinds,
            method_value_quad_channel_collection_expr,
            lambda typ: parse_method_value_quad_channel(
                typ, None, None, None
            ),
            method_value_quad_channel_type_map,
            helper_method_value_quad_channel_kinds,
        )

    def method_value_quad_channel_collection_expr(expr):
        return _outer_channel_collection_expr(
            expr, method_value_quad_channel_collection_var_kinds,
            method_value_quad_channel_collection_field_kinds,
            method_value_quad_channel_collection_field_name_kinds,
            method_value_quad_channel_expr,
            lambda typ: parse_method_value_quad_channel_collection(
                typ, None, None, None
            ),
            method_value_quad_channel_collection_type_map,
            helper_method_value_quad_channel_collection_kinds,
        )

    def receive_method_value(
        rhs: str,
    ) -> tuple | None:
        """Method value a channel receive hands
        over, as (scalar entry, collection entry),
        or None when the right-hand side is no
        receive."""
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if inner.startswith("<-"):
                value = inner
            else:
                break
        if not value.startswith("<-"):
            return None
        found = method_value_channel_expr(value[2:])
        if found is None:
            return None, None
        return found

    def receive_interface_methods(
        rhs: str,
    ) -> tuple[frozenset, frozenset] | None:
        """Interface methods a channel receive
        hands over, as (scalar methods, collection
        methods), or None when the right-hand side
        is no receive."""
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if inner.startswith("<-"):
                value = inner
            else:
                break
        if not value.startswith("<-"):
            return None
        found = interface_channel_expr_methods(value[2:])
        if found is None:
            return frozenset(), frozenset()
        return found

    def receive_kinds(
        rhs: str,
    ) -> tuple[set[str], set[str]] | None:
        """Network kinds a channel receive hands over,
        as (scalar kinds, collection kinds), or None
        when the right-hand side is no receive."""
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if inner.startswith("<-"):
                value = inner
            else:
                break
        if not value.startswith("<-"):
            return None
        found = channel_expr_kinds(value[2:])
        if found is None:
            return set(), set()
        return set(found[0]), set(found[1])

    def value_kind(rhs: str) -> str | None:
        received = receive_kinds(rhs)
        if received is not None:
            scalar = sorted(received[0])
            return scalar[0] if scalar else None
        return _go_network_value_kind(
            rhs, var_sets, field_sets,
            field_name_kinds, helper_kinds,
            collection_var_sets, collection_field_sets,
            field_name_collection_kinds,
            helper_collection_kinds, alias_kinds,
        )

    def collection_kind(rhs: str) -> str | None:
        received = receive_kinds(rhs)
        if received is not None:
            collection = sorted(received[1])
            return collection[0] if collection else None
        return _go_network_collection_kind(
            rhs, collection_var_sets, collection_field_sets,
            field_name_collection_kinds,
            helper_collection_kinds, value_kind, alias_kinds,
        )

    def nested_collection_expr(rhs: str):
        """Sink a named nested collection
        expression holds one level in, as
        (network kind, interface methods), or
        None when the expression is no named
        nested collection: its literal, make or
        conversion, a remembered variable or
        field, a typed field, an asserted
        spelling, or a helper returning one."""
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" in inner:
                break
            value = inner
        asserted = _go_asserted_type(value)
        if asserted is not None:
            asserted = asserted.strip()
            kind = nested_collection_type_map.get(asserted)
            methods = (
                interface_nested_collection_type_map.get(
                    asserted
                )
            )
            if kind is not None or methods is not None:
                return kind, methods
            return None
        kind = None
        methods = None
        for kind_name, names in (
            nested_collection_var_sets.items()
        ):
            if value in names:
                kind = kind_name
        for kind_name, paths in (
            nested_collection_field_sets.items()
        ):
            if value in paths:
                kind = kind_name
        if value in interface_nested_collection_vars:
            methods = interface_nested_collection_vars[value]
        if value in interface_nested_collection_fields:
            methods = interface_nested_collection_fields[value]
        if kind is not None or methods is not None:
            return kind, methods
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            field = value.rsplit(".", 1)[1]
            kind = field_name_nested_kinds.get(field)
            methods = (
                interface_field_name_nested_methods.get(field)
            )
            if kind is not None or methods is not None:
                return kind, methods
            return None
        named = re.match(
            r"&?\s*([A-Za-z_]\w*)\s*\{", value
        ) or re.match(
            r"make\s*\(\s*([A-Za-z_]\w*)\b", value
        ) or re.match(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(",
            value,
        )
        if named is not None:
            type_name = named.group(1)
            kind = nested_collection_type_map.get(type_name)
            methods = (
                interface_nested_collection_type_map.get(
                    type_name
                )
            )
            if kind is not None or methods is not None:
                return kind, methods
            found = helper_nested_kinds.get(type_name)
            if found is not None and found[1] == 0:
                kind = found[0]
            found_i = helper_interface_nested_kinds.get(
                type_name
            )
            if found_i is not None and found_i[1] == 0:
                methods = found_i[0]
            if kind is not None or methods is not None:
                return kind, methods
        return None

    def map_key_collection_expr(rhs: str):
        """Sink a map-key collection expression
        holds in its key, as (network kinds,
        interface methods), or None when the
        expression is no such collection: a
        named or unnamed map literal, make or
        conversion, a remembered variable or
        field, a typed field, an asserted named
        or unnamed spelling, or a helper
        returning a named or unnamed one.
        Assigning the unnamed spelling to a
        variable remembers it exactly as the
        named spelling does, so ranging the
        variable binds the same key."""
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" in inner:
                break
            value = inner
        asserted = _go_asserted_type(value)
        if asserted is not None:
            asserted = asserted.strip()
            kinds = map_key_type_map.get(asserted)
            methods = interface_map_key_type_map.get(
                asserted
            )
            if kinds or methods is not None:
                return kinds or None, methods
            unnamed = _go_unnamed_map_key_kinds(
                asserted, alias_kinds,
                interface_type_map, embedded_type_map,
                reconcile,
            )
            if unnamed is not None:
                return unnamed[0] or None, unnamed[1]
            return None
        kinds = set()
        methods = None
        for kind_name, names in map_key_var_sets.items():
            if value in names:
                kinds.add(kind_name)
        for kind_name, paths in map_key_field_sets.items():
            if value in paths:
                kinds.add(kind_name)
        if value in interface_map_key_vars:
            methods = interface_map_key_vars[value]
        if value in interface_map_key_fields:
            methods = interface_map_key_fields[value]
        if kinds or methods is not None:
            return frozenset(kinds) or None, methods
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ):
            field = value.rsplit(".", 1)[1]
            kinds = field_name_map_key_kinds.get(field)
            methods = (
                interface_field_name_map_key_methods.get(
                    field
                )
            )
            if kinds or methods is not None:
                return kinds or None, methods
            return None
        unnamed = _go_unnamed_map_expr_kinds(
            value, alias_kinds, interface_type_map,
            embedded_type_map, reconcile,
        )
        if unnamed is not None:
            return unnamed[0] or None, unnamed[1]
        named = re.match(
            r"&?\s*([A-Za-z_]\w*)\s*\{", value
        ) or re.match(
            r"make\s*\(\s*([A-Za-z_]\w*)\b", value
        ) or re.match(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(",
            value,
        )
        if named is not None:
            type_name = named.group(1)
            kinds = map_key_type_map.get(type_name)
            methods = interface_map_key_type_map.get(
                type_name
            )
            if kinds or methods is not None:
                return kinds or None, methods
            found = helper_map_key_kinds.get(type_name)
            if found is not None and found[1] == 0:
                kinds = found[0]
            found_i = helper_interface_map_key_kinds.get(
                type_name
            )
            if found_i is not None and found_i[1] == 0:
                methods = found_i[0]
            if kinds or methods is not None:
                return kinds or None, methods
        return None

    def embedded_rhs_kinds(
        rhs: str,
    ) -> tuple[set[str], set[str]]:
        """Network kinds an embedded-field value hands
        over, as (scalar kinds, collection kinds): a
        literal, conversion or new of an embedding
        struct type, a collection literal or make of
        one, a remembered variable, field or element,
        a helper returning one, or a channel receive
        handing one back."""
        received = receive_kinds(rhs)
        if received is not None:
            return received
        scalar: set[str] = set()
        collection: set[str] = set()
        asserted = _go_asserted_type(rhs)
        if asserted is not None:
            found = _go_embedded_type_kind(
                asserted, embedded_type_map, alias_kinds,
                reconcile,
            )
            if found is not None:
                target = collection if found[1] else scalar
                target.update(found[0])
            return scalar, collection
        value = rhs.strip().rstrip(",").strip()
        if value.startswith("(") and value.endswith(")"):
            value = value[1:-1].strip()
        # An anonymous struct literal is read before
        # the named-literal branch, whose name pattern
        # would otherwise swallow the struct keyword
        # itself and seed nothing.
        anonymous = re.match(
            r"&?\s*((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
            r"\s*\*?\s*)?(struct\s*\{)",
            value,
        )
        if anonymous is not None:
            balanced = _go_balanced_braces(
                value, anonymous.end()
            )
            if balanced is not None and value[
                balanced[1]:
            ].lstrip().startswith("{"):
                found = _go_embedded_type_kind(
                    value[anonymous.start(2):balanced[1]],
                    embedded_type_map, alias_kinds,
                    reconcile,
                )
                if found is not None:
                    if anonymous.group(1):
                        if value.endswith("]") and re.search(
                            r"\}\s*" + _GO_INDEX + r"$", value
                        ):
                            scalar.update(found[0])
                        else:
                            collection.update(found[0])
                    else:
                        scalar.update(found[0])
            return scalar, collection
        literal = re.match(
            r"&?\s*([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*\{",
            value,
        )
        if literal is not None:
            entry = embedded_type_map.get(literal.group(1))
            if entry is not None and not entry[2]:
                if entry[1]:
                    collection.update(entry[0])
                else:
                    scalar.update(entry[0])
            return scalar, collection
        collection_literal = re.match(
            r"&?\s*((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
            r"\s*\*?\s*[A-Za-z_]\w*(?:\[[^\]]*\])?)\s*\{",
            value,
        )
        if collection_literal is not None:
            found = _go_embedded_type_kind(
                collection_literal.group(1),
                embedded_type_map, alias_kinds, reconcile,
            )
            if found is not None:
                if value.endswith("]") and re.search(
                    r"\}\s*" + _GO_INDEX + r"$", value
                ):
                    scalar.update(found[0])
                else:
                    collection.update(found[0])
            return scalar, collection
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                found = _go_embedded_type_kind(
                    parts[0], embedded_type_map, alias_kinds,
                    reconcile,
                )
                if found is not None:
                    target = collection if found[1] else scalar
                    target.update(found[0])
            return scalar, collection
        new_value = re.fullmatch(
            r"new\s*\(\s*([A-Za-z_]\w*)"
            r"(?:\[[^\]]*\])?\s*\)",
            value,
        )
        if new_value is not None:
            entry = embedded_type_map.get(new_value.group(1))
            if entry is not None and not entry[1] and not entry[2]:
                scalar.update(entry[0])
            return scalar, collection
        append = re.match(r"append\s*\(", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                _scalar, found_collection = embedded_rhs_kinds(
                    parts[0]
                )
                collection.update(found_collection)
            return scalar, collection
        bare = value.lstrip("&").strip()
        for kind, names in var_sets.items():
            if bare in names:
                scalar.add(kind)
        for kind, paths in field_sets.items():
            if bare in paths:
                scalar.add(kind)
        for kind, names in collection_var_sets.items():
            if bare in names:
                collection.add(kind)
        for kind, paths in collection_field_sets.items():
            if bare in paths:
                collection.add(kind)
        if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", bare):
            last = bare.rsplit(".", 1)[1]
            scalar.update(
                embedded_field_name_kinds.get(last, ())
            )
            collection.update(
                embedded_field_name_collection_kinds.get(
                    last, ()
                )
            )
            return scalar, collection
        element = re.fullmatch(
            r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*"
            + _GO_INDEX,
            value,
        )
        if element is not None:
            base = element.group(1)
            sliced = ":" in value[value.rfind("["):]
            for kind, names in collection_var_sets.items():
                if base in names:
                    (collection if sliced else scalar).add(kind)
            for kind, paths in collection_field_sets.items():
                if base in paths:
                    (collection if sliced else scalar).add(kind)
            if "." in base:
                found = (
                    embedded_field_name_collection_kinds.get(
                        base.rsplit(".", 1)[1], ()
                    )
                )
                (collection if sliced else scalar).update(found)
            return scalar, collection
        helper_element = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)\s*"
            + _GO_INDEX,
            value,
            re.DOTALL,
        )
        if helper_element is not None:
            found = helper_embedded_kinds.get(
                helper_element.group(1)
            )
            if found is not None and found[1] == 0 and found[2]:
                scalar.update(found[0])
            return scalar, collection
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            entry = embedded_type_map.get(name)
            if entry is not None:
                # A conversion to the embedding type.
                target = collection if entry[1] else scalar
                target.update(entry[0])
                return scalar, collection
            found = helper_embedded_kinds.get(name)
            if found is not None and found[1] == 0:
                target = collection if found[2] else scalar
                target.update(found[0])
        return scalar, collection

    def seed_embedded_var(
        name: str,
        rhs: str,
        kinds: tuple[set[str], set[str]] | None = None,
    ) -> None:
        scalar, collection = kinds or embedded_rhs_kinds(rhs)
        for kind in scalar:
            var_sets[kind].add(name)
        for kind in collection:
            collection_var_sets[kind].add(name)

    def seed_embedded_field(
        path: str,
        rhs: str,
        kinds: tuple[set[str], set[str]] | None = None,
    ) -> None:
        scalar, collection = kinds or embedded_rhs_kinds(rhs)
        for kind in scalar:
            field_sets[kind].add(path)
        for kind in collection:
            collection_field_sets[kind].add(path)

    def embedded_field_known(
        path: str, kind: str, *, collection: bool = False,
    ) -> bool:
        field_map = (
            embedded_field_name_collection_kinds
            if collection
            else embedded_field_name_kinds
        )
        return kind in field_map.get(path.rsplit(".", 1)[1], ())

    def embedded_helper_known(
        name: str, kind: str, *, collection: bool = False,
    ) -> bool:
        found = helper_embedded_kinds.get(name)
        return bool(
            found is not None
            and kind in found[0]
            and found[1] == 0
            and found[2] == collection
        )

    def method_value_kind(
        rhs: str,
    ) -> tuple[str, str, bool] | None:
        """The sink a method value names, if any, as
        (kind, method, receiver-is-an-argument): a
        method taken from a remembered client,
        dialer or resolver — cl.Get, s.fetch.Dial,
        clients[0].LookupHost, a helper result, a
        default value, a literal, an asserted or
        channel-received value, or an embedded
        struct's promoted method — an alias of a
        remembered method value, or a method
        expression on the type itself —
        (*http.Client).Get — whose call hands the
        receiver as its first argument. Another
        package's value, a defined type and a
        method of another family name no sink."""
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if re.search(
                r"\.(?:Get|Post|Head|PostForm|DialContext"
                r"|Dial|LookupHost|LookupIPAddr|LookupAddr"
                r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
                r"|LookupSRV|LookupPort)$",
                inner,
            ):
                value = inner
            else:
                break
        received = receive_method_value(value)
        if received is not None:
            return received[0]
        if value in method_value_vars:
            return method_value_vars[value]
        if value in method_value_fields:
            return method_value_fields[value]
        helper_element = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)\s*" + _GO_INDEX,
            value,
            re.DOTALL,
        )
        if helper_element is not None:
            found = helper_method_value_collection_kinds.get(
                helper_element.group(1)
            )
            if found is not None and found[1] == 0:
                return found[0]
            return None
        element = re.fullmatch(
            r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*"
            + _GO_INDEX,
            value,
        )
        if element is not None and ":" not in value:
            base = element.group(1)
            if base in method_value_collection_vars:
                return method_value_collection_vars[base]
            if base in method_value_collection_fields:
                return method_value_collection_fields[base]
            if "." in base and (
                base not in method_value_collection_clean_paths
            ):
                return method_value_collection_field_names.get(
                    base.rsplit(".", 1)[1]
                )
            return None
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ) and value not in method_value_clean_paths:
            found = method_value_field_names.get(
                value.rsplit(".", 1)[1]
            )
            if found is not None:
                return found
        match = re.fullmatch(
            r"(.+)\.(Get|Post|Head|PostForm|DialContext"
            r"|Dial|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)",
            value,
            re.DOTALL,
        )
        if match is None:
            return None
        receiver, method = match.group(1).strip(), match.group(2)
        needed = _GO_EMBEDDED_METHOD_KINDS[method]
        # A method expression names the type, not a
        # value: (*http.Client).Get, http.Client.Get,
        # an alias or embedding struct type name.
        type_receiver = receiver
        while (
            type_receiver.startswith("(")
            and type_receiver.endswith(")")
        ):
            type_receiver = type_receiver[1:-1].strip()
        type_receiver = type_receiver.lstrip("*").strip()
        generic = re.fullmatch(
            r"([A-Za-z_]\w*)(?:\[[^\]]*\])?", type_receiver
        )
        type_kinds: set[str] = set()
        if type_receiver in _GO_NETWORK_TYPES:
            type_kinds.add(_GO_NETWORK_TYPES[type_receiver])
        elif generic is not None and not any(
            generic.group(1) in names
            for names in var_sets.values()
        ):
            alias = alias_kinds.get(generic.group(1))
            if alias is not None and not alias[1]:
                type_kinds.add(alias[0])
            entry = embedded_type_map.get(generic.group(1))
            if entry is not None and not entry[1]:
                type_kinds.update(entry[0])
        if needed in type_kinds:
            return needed, method, True
        kinds: set[str] = set()
        plain = value_kind(receiver)
        if plain is not None:
            kinds.add(plain)
        kinds.update(embedded_rhs_kinds(receiver)[0])
        if needed in kinds:
            return needed, method, False
        interface = interface_rhs_methods(receiver)
        if (
            interface is not None
            and not interface[1]
            and (needed, method) in interface[0]
        ):
            return needed, method, False
        return None

    def interface_rhs_methods(
        rhs: str,
    ) -> tuple[frozenset, bool] | None:
        """Interface sink methods a right-hand side
        hands over, and whether it is a collection:
        a remembered variable, field or element, a
        typed field, a helper result, an asserted
        or converted value, a literal of a struct
        embedding the interface, a collection
        literal or make, an append or a slice. A
        plain client, dialer or resolver value hands
        over every method of its kind, so assigning
        it to an interface name keeps the methods
        that name declares."""
        received = receive_interface_methods(rhs)
        if received is not None:
            if received[0]:
                return received[0], False
            if received[1]:
                return received[1], True
            return None
        asserted = _go_asserted_type(rhs)
        if asserted is not None:
            entry = _go_interface_type_entry(
                asserted, interface_type_map, reconcile
            )
            if entry is not None:
                return entry[0], entry[1]
            return None
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        bare = value.lstrip("&").strip()
        if bare in interface_vars:
            return interface_vars[bare], False
        if bare in interface_collection_vars:
            return interface_collection_vars[bare], True
        if bare in interface_fields:
            return interface_fields[bare], False
        if bare in interface_collection_fields:
            return interface_collection_fields[bare], True
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", bare
        ):
            last = bare.rsplit(".", 1)[1]
            if last in interface_field_name_methods:
                return interface_field_name_methods[last], False
            if last in interface_field_name_collection_methods:
                return (
                    interface_field_name_collection_methods[last],
                    True,
                )
        element = re.fullmatch(
            r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*"
            + _GO_INDEX,
            value,
        )
        if element is not None:
            base = element.group(1)
            sliced = ":" in value[value.rfind("["):]
            methods = interface_collection_vars.get(base)
            if methods is None:
                methods = interface_collection_fields.get(base)
            if methods is None and "." in base:
                methods = (
                    interface_field_name_collection_methods.get(
                        base.rsplit(".", 1)[1]
                    )
                )
            if methods is not None:
                return methods, sliced
            return None
        literal = re.match(
            r"&?\s*((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
            r"\s*\*?\s*(?:[A-Za-z_]\w*"
            r"|interface\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"|struct\s*\{(?:[^{}]|\{[^{}]*\})*\})"
            r"|interface\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"|struct\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"|[A-Za-z_]\w*)\s*\{",
            value,
        )
        if literal is not None:
            entry = _go_interface_type_entry(
                literal.group(1), interface_type_map,
                reconcile,
            )
            if entry is not None:
                if value.endswith("]") and re.search(
                    r"\}\s*" + _GO_INDEX + r"$", value
                ):
                    return entry[0], False
                return entry[0], entry[1]
            # A literal of another type is no
            # interface value, whatever it holds.
            if not value.startswith(("append", "make")):
                plain = value_kind(rhs)
                if plain is None:
                    return None
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                entry = _go_interface_type_entry(
                    parts[0], interface_type_map, reconcile
                )
                if entry is not None:
                    return entry[0], entry[1]
            return None
        append = re.match(r"append\s*\(", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                base = interface_rhs_methods(
                    parts[0].rstrip(".").strip()
                )
                if base is not None and base[1]:
                    return base
                for part in parts[1:]:
                    found = interface_rhs_methods(
                        part.rstrip(".").strip()
                    )
                    if found is not None and not found[1]:
                        return found[0], True
            return None
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)"
            r"(\s*" + _GO_INDEX + r")?",
            value,
            re.DOTALL,
        )
        if helper is not None:
            name = helper.group(1)
            entry = interface_type_map.get(name)
            if entry is not None and not helper.group(2):
                # A conversion to the interface or
                # embedding struct type.
                return entry[0], entry[1]
            found = helper_interface_methods.get(name)
            if found is not None and found[1] == 0:
                if helper.group(2):
                    return (
                        (found[0], False) if found[2] else None
                    )
                return found[0], found[2]
        plain = value_kind(rhs)
        if plain is not None:
            return frozenset(
                (kind, method)
                for method, kind in (
                    _GO_EMBEDDED_METHOD_KINDS.items()
                )
                if kind == plain
            ), False
        coll_plain = collection_kind(rhs)
        if coll_plain is not None:
            return frozenset(
                (kind, method)
                for method, kind in (
                    _GO_EMBEDDED_METHOD_KINDS.items()
                )
                if kind == coll_plain
            ), True
        embedded_scalar, embedded_coll = embedded_rhs_kinds(
            rhs
        )
        if embedded_scalar or embedded_coll:
            kinds = embedded_scalar or embedded_coll
            return frozenset(
                (kind, method)
                for method, kind in (
                    _GO_EMBEDDED_METHOD_KINDS.items()
                )
                if kind in kinds
            ), bool(embedded_coll and not embedded_scalar)
        return None

    def method_value_collection_kind(
        rhs: str,
    ) -> tuple[str, str, bool] | None:
        """The sink a collection of method values
        holds by element, if any: a slice, array or
        map literal of method values (under a func
        collection type name included), an alias of
        a remembered collection or field, an append
        onto one or of a method value, or a slice
        of one. Elements naming different sinks
        with different target positions seed
        nothing rather than a guess."""
        value = rhs.strip().rstrip(",").strip()
        while value.startswith("(") and value.endswith(")"):
            inner = value[1:-1].strip()
            if ".(" not in inner and "<-" not in inner:
                value = inner
            else:
                break
        received = receive_method_value(value)
        if received is not None:
            return received[1]
        if value in method_value_collection_vars:
            return method_value_collection_vars[value]
        if value in method_value_collection_fields:
            return method_value_collection_fields[value]
        if re.fullmatch(
            r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", value
        ) and value not in (
            method_value_collection_clean_paths
        ):
            found = method_value_collection_field_names.get(
                value.rsplit(".", 1)[1]
            )
            if found is not None:
                return found
        sliced = re.fullmatch(
            r"(.+)\[[^\]]*:[^\]]*\]", value, re.DOTALL
        )
        if sliced is not None:
            return method_value_collection_kind(
                sliced.group(1)
            )
        append = re.match(r"append\s*\(", value)
        if append is not None and value.endswith(")"):
            parts = _go_split_args(value[append.end():])
            if parts:
                found = method_value_collection_kind(
                    parts[0].rstrip(".").strip()
                )
                if found is not None:
                    return found
                for part in parts[1:]:
                    found = method_value_kind(
                        part.rstrip(".").strip()
                    )
                    if found is not None:
                        return found
            return None
        made = re.match(r"make\s*\(", value)
        if made is not None:
            parts = _go_split_args(value[made.end():])
            if parts:
                entry = _go_method_value_type_entry(
                    parts[0].strip(),
                    method_value_type_map,
                )
                if entry is not None and entry[2]:
                    return entry[0], entry[1], False
            return None
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)",
            value,
            re.DOTALL,
        )
        if helper is not None:
            found = helper_method_value_collection_kinds.get(
                helper.group(1)
            )
            if found is not None and found[1] == 0:
                return found[0]
            return None
        literal = re.match(
            r"&?\s*(?:(?:\[\s*\d*\s*\]"
            r"|map\s*\[[^\]]+\])\s*func\s*\(.*\)"
            r"(?:\s*\([^)]*\)|\s*[A-Za-z_][\w.\[\]*]*)?"
            r"|(?:\[\s*\d*\s*\]"
            r"|map\s*\[[^\]]+\])\s*[A-Za-z_]\w*"
            r"|([A-Za-z_]\w*))\s*\{",
            value,
            re.DOTALL,
        )
        if literal is None:
            return None
        # The literal body opens at the brace the
        # type spelling ends with.
        opening = literal.end() - 1
        balanced = _go_balanced_braces(value, opening + 1)
        body = (
            balanced[0] if balanced is not None
            else value[opening + 1:]
        )
        entries = []
        spelled = False
        for part in _go_split_args(body):
            part = part.strip()
            if not part:
                continue
            keyed = re.match(
                r"(?:\"[^\"]*\"|`[^`]*`|\d+"
                r"|[A-Za-z_]\w*)\s*:\s*(.+)$",
                part,
                re.DOTALL,
            )
            element = (
                keyed.group(1).strip()
                if keyed is not None else part
            )
            if element != "nil":
                spelled = True
            found = method_value_kind(element)
            if found is not None:
                entries.append(found)
        if not spelled:
            # No entry spells a value, so the
            # declared element type decides: an
            # empty or nil-filled literal of the
            # exact signature (or an alias of
            # it, or a named collection of it)
            # holds that fetch or dial per
            # element, exactly as a declared
            # collection variable does. A
            # spelled entry keeps its own
            # provenance below instead.
            declared = _go_method_value_type_entry(
                value[:opening].strip().lstrip("&"),
                method_value_type_map,
            )
            if declared is not None and declared[2]:
                return declared[0], declared[1], False
            return None
        if literal.group(1) is not None and (
            literal.group(1)
            not in method_value_collection_type_names
        ):
            return None
        if not entries:
            return None
        first = entries[0]
        for entry in entries[1:]:
            if entry != first:
                return None
        return first

    def remember_interface_field(
        prefix: str | None,
        field: str,
        rhs: str,
    ) -> None:
        found = interface_rhs_methods(rhs)
        if prefix is None:
            if found is None:
                return
            target = (
                interface_field_name_collection_methods
                if found[1]
                else interface_field_name_methods
            )
            if target.get(field, found[0]) != found[0]:
                target.pop(field, None)
            else:
                target[field] = found[0]
            return
        path = f"{prefix}.{field}"
        if found is not None and not found[1]:
            methods = found[0]
            declared = interface_field_name_methods.get(field)
            if declared is not None:
                methods = methods & declared
            if methods:
                interface_fields[path] = methods
            else:
                interface_fields.pop(path, None)
        else:
            interface_fields.pop(path, None)
        if found is not None and found[1]:
            methods = found[0]
            declared = (
                interface_field_name_collection_methods.get(
                    field
                )
            )
            if declared is not None:
                methods = methods & declared
            if methods:
                interface_collection_fields[path] = methods
            else:
                interface_collection_fields.pop(path, None)
        else:
            interface_collection_fields.pop(path, None)

    def remember_method_value_field(
        prefix: str | None,
        field: str,
        rhs: str,
    ) -> None:
        found = method_value_kind(rhs)
        found_coll = method_value_collection_kind(rhs)
        if prefix is None:
            if found is not None:
                if method_value_field_names.get(
                    field, found
                ) != found:
                    method_value_field_names.pop(field, None)
                else:
                    method_value_field_names[field] = found
            if found_coll is not None:
                if method_value_collection_field_names.get(
                    field, found_coll
                ) != found_coll:
                    method_value_collection_field_names.pop(
                        field, None
                    )
                else:
                    method_value_collection_field_names[field] = (
                        found_coll
                    )
            return
        path = f"{prefix}.{field}"
        if found is not None:
            method_value_fields[path] = found
            method_value_clean_paths.discard(path)
        else:
            method_value_fields.pop(path, None)
            method_value_clean_paths.add(path)
        if found_coll is not None:
            method_value_collection_fields[path] = found_coll
            method_value_collection_clean_paths.discard(path)
        else:
            method_value_collection_fields.pop(path, None)
            method_value_collection_clean_paths.add(path)

    def remember_field(prefix: str | None, field: str,
                       rhs: str) -> None:
        kind = value_kind(rhs)
        coll_kind = collection_kind(rhs)
        if prefix is None:
            # A returned constructor literal: the
            # receiver is whoever the caller holds,
            # so the field name carries the memory.
            if kind is not None:
                if field_name_kinds.get(field, kind) != kind:
                    field_name_kinds.pop(field, None)
                else:
                    field_name_kinds[field] = kind
            if coll_kind is not None:
                if field_name_collection_kinds.get(
                    field, coll_kind
                ) != coll_kind:
                    field_name_collection_kinds.pop(field, None)
                else:
                    field_name_collection_kinds[field] = coll_kind
            scalar, collection = embedded_rhs_kinds(rhs)
            if scalar:
                existing = embedded_field_name_kinds.get(field)
                if existing is None or existing == frozenset(
                    scalar
                ):
                    embedded_field_name_kinds[field] = frozenset(
                        scalar
                    )
                else:
                    embedded_field_name_kinds.pop(field, None)
            if collection:
                existing = (
                    embedded_field_name_collection_kinds.get(field)
                )
                if existing is None or existing == frozenset(
                    collection
                ):
                    embedded_field_name_collection_kinds[field] = (
                        frozenset(collection)
                    )
                else:
                    embedded_field_name_collection_kinds.pop(
                        field, None
                    )
            channel_collection = (
                channel_collection_expr_kinds(rhs)
            )
            if channel_collection is not None:
                if channel_collection_field_name_kinds.get(
                    field, channel_collection
                ) != channel_collection:
                    channel_collection_field_name_kinds.pop(
                        field, None
                    )
                else:
                    channel_collection_field_name_kinds[field] = (
                        channel_collection
                    )
            interface_channel = (
                interface_channel_expr_methods(rhs)
            )
            if interface_channel is not None:
                if interface_channel_field_name_methods.get(
                    field, interface_channel
                ) != interface_channel:
                    interface_channel_field_name_methods.pop(
                        field, None
                    )
                else:
                    interface_channel_field_name_methods[
                        field
                    ] = interface_channel
            interface_channel_collection = (
                interface_channel_collection_expr_methods(rhs)
            )
            if interface_channel_collection is not None:
                if (
                    interface_channel_collection_field_name_methods.get(
                        field, interface_channel_collection
                    )
                    != interface_channel_collection
                ):
                    interface_channel_collection_field_name_methods.pop(
                        field, None
                    )
                else:
                    interface_channel_collection_field_name_methods[
                        field
                    ] = interface_channel_collection
            mv_channel = method_value_channel_expr(rhs)
            if mv_channel is not None:
                if method_value_channel_field_name_kinds.get(
                    field, mv_channel
                ) != mv_channel:
                    method_value_channel_field_name_kinds.pop(
                        field, None
                    )
                else:
                    method_value_channel_field_name_kinds[
                        field
                    ] = mv_channel
            mv_channel_collection = (
                method_value_channel_collection_expr(rhs)
            )
            if mv_channel_collection is not None:
                if (
                    method_value_channel_collection_field_name_kinds.get(
                        field, mv_channel_collection
                    )
                    != mv_channel_collection
                ):
                    method_value_channel_collection_field_name_kinds.pop(
                        field, None
                    )
                else:
                    method_value_channel_collection_field_name_kinds[
                        field
                    ] = mv_channel_collection
            for outer_found, outer_map in (
                (
                    channel_channel_expr_kinds(rhs),
                    channel_channel_field_name_kinds,
                ),
                (
                    channel_channel_collection_expr_kinds(rhs),
                    channel_channel_collection_field_name_kinds,
                ),
                (
                    interface_channel_channel_expr_methods(rhs),
                    interface_channel_channel_field_name_methods,
                ),
                (
                    interface_channel_channel_collection_expr_methods(
                        rhs
                    ),
                    interface_channel_channel_collection_field_name_methods,
                ),
                (
                    method_value_channel_channel_expr(rhs),
                    method_value_channel_channel_field_name_kinds,
                ),
                (
                    method_value_channel_channel_collection_expr(
                        rhs
                    ),
                    method_value_channel_channel_collection_field_name_kinds,
                ),
            ):
                if outer_found is not None:
                    if outer_map.get(
                        field, outer_found
                    ) != outer_found:
                        outer_map.pop(field, None)
                    else:
                        outer_map[field] = outer_found
            remember_interface_field(None, field, rhs)
            remember_method_value_field(None, field, rhs)
            return
        path = f"{prefix}.{field}"
        for name, paths in field_sets.items():
            if name == kind:
                paths.add(path)
            else:
                paths.discard(path)
        for name, paths in collection_field_sets.items():
            if name == coll_kind:
                paths.add(path)
            else:
                paths.discard(path)
        seed_embedded_field(path, rhs)
        channel = channel_expr_kinds(rhs)
        if channel is not None:
            channel_field_kinds[path] = channel
        else:
            channel_field_kinds.pop(path, None)
        channel_collection = channel_collection_expr_kinds(rhs)
        if channel_collection is not None:
            channel_collection_field_kinds[path] = (
                channel_collection
            )
        else:
            channel_collection_field_kinds.pop(path, None)
        interface_channel = interface_channel_expr_methods(rhs)
        if interface_channel is not None:
            interface_channel_field_methods[path] = (
                interface_channel
            )
        else:
            interface_channel_field_methods.pop(path, None)
        interface_channel_collection = (
            interface_channel_collection_expr_methods(rhs)
        )
        if interface_channel_collection is not None:
            interface_channel_collection_field_methods[path] = (
                interface_channel_collection
            )
        else:
            interface_channel_collection_field_methods.pop(
                path, None
            )
        mv_channel = method_value_channel_expr(rhs)
        if mv_channel is not None:
            method_value_channel_field_kinds[path] = mv_channel
        else:
            method_value_channel_field_kinds.pop(path, None)
        mv_channel_collection = (
            method_value_channel_collection_expr(rhs)
        )
        if mv_channel_collection is not None:
            method_value_channel_collection_field_kinds[
                path
            ] = mv_channel_collection
        else:
            method_value_channel_collection_field_kinds.pop(
                path, None
            )
        for outer_found, outer_store in (
            (
                channel_channel_expr_kinds(rhs),
                channel_channel_field_kinds,
            ),
            (
                channel_channel_collection_expr_kinds(rhs),
                channel_channel_collection_field_kinds,
            ),
            (
                interface_channel_channel_expr_methods(rhs),
                interface_channel_channel_field_methods,
            ),
            (
                interface_channel_channel_collection_expr_methods(
                    rhs
                ),
                interface_channel_channel_collection_field_methods,
            ),
            (
                method_value_channel_channel_expr(rhs),
                method_value_channel_channel_field_kinds,
            ),
            (
                method_value_channel_channel_collection_expr(rhs),
                method_value_channel_channel_collection_field_kinds,
            ),
            (
                triple_channel_expr_kinds(rhs),
                triple_channel_field_kinds,
            ),
            (
                quad_channel_expr_kinds(rhs),
                quad_channel_field_kinds,
            ),
            (
                triple_channel_collection_expr_kinds(rhs),
                triple_channel_collection_field_kinds,
            ),
            (
                quad_channel_collection_expr_kinds(rhs),
                quad_channel_collection_field_kinds,
            ),
            (
                chan_collection_expr_kinds(rhs),
                chan_collection_field_kinds,
            ),
            (
                chan_collection_collection_expr_kinds(rhs),
                chan_collection_collection_field_kinds,
            ),
            (
                interface_triple_channel_expr_methods(rhs),
                interface_triple_channel_field_methods,
            ),
            (
                interface_quad_channel_expr_methods(rhs),
                interface_quad_channel_field_methods,
            ),
            (
                interface_triple_channel_collection_expr_methods(rhs),
                interface_triple_channel_collection_field_methods,
            ),
            (
                interface_quad_channel_collection_expr_methods(rhs),
                interface_quad_channel_collection_field_methods,
            ),
            (
                interface_chan_collection_expr_methods(rhs),
                interface_chan_collection_field_methods,
            ),
            (
                interface_chan_collection_collection_expr_methods(rhs),
                interface_chan_collection_collection_field_methods,
            ),
            (
                method_value_triple_channel_expr(rhs),
                method_value_triple_channel_field_kinds,
            ),
            (
                method_value_quad_channel_expr(rhs),
                method_value_quad_channel_field_kinds,
            ),
            (
                method_value_triple_channel_collection_expr(rhs),
                method_value_triple_channel_collection_field_kinds,
            ),
            (
                method_value_quad_channel_collection_expr(rhs),
                method_value_quad_channel_collection_field_kinds,
            ),
            (
                method_value_chan_collection_expr(rhs),
                method_value_chan_collection_field_kinds,
            ),
            (
                method_value_chan_collection_collection_expr(rhs),
                method_value_chan_collection_collection_field_kinds,
            ),
        ):
            if outer_found is not None:
                outer_store[path] = outer_found
            else:
                outer_store.pop(path, None)
        remember_interface_field(prefix, field, rhs)
        remember_method_value_field(prefix, field, rhs)
        if kind is None and coll_kind is None and (
            _GO_COMPOSITE_LITERAL.match(rhs.strip())
        ):
            remember_literal(path, rhs)

    def remember_literal(prefix: str | None, rhs: str) -> None:
        opening = rhs.find("{")
        if opening < 0:
            return
        depth = 0
        closing = -1
        for index in range(opening, len(rhs)):
            if rhs[index] == "{":
                depth += 1
            elif rhs[index] == "}":
                depth -= 1
                if depth == 0:
                    closing = index
                    break
        body = rhs[opening + 1:closing if closing >= 0 else len(rhs)]
        for part in _go_split_args(body):
            field_match = _GO_LITERAL_FIELD.match(part.strip())
            if field_match is not None:
                remember_field(
                    prefix, field_match.group(1),
                    field_match.group(2),
                )
        if closing < 0:
            # The literal continues on later lines;
            # each unclosed brace gets a stack entry
            # so its closing line pops the right one.
            # A nested literal opened as the last
            # field carries its field path; any other
            # extra brace is a value's own fields.
            pending_literals.append(prefix)
            nested = re.search(
                r"([A-Za-z_]\w*)\s*:\s*&?"
                r"(?:[A-Za-z_]\w*\.)?[A-Za-z_]\w*\s*\{\s*$",
                body,
            )
            for _ in range(depth - 1):
                if nested is not None and prefix:
                    pending_literals.append(
                        f"{prefix}.{nested.group(1)}"
                    )
                    nested = None
                elif nested is not None:
                    pending_literals.append(None)
                    nested = None
                else:
                    pending_literals.append("")
    def seed_network_names(names, rhs):
        """Seed the network memory an assignment of
        rhs to names hands over, clearing whatever
        those names held before: a literal, helper
        result (at its declared index in a pair),
        alias, element, asserted, embedded,
        channel, collection, interface or method
        value spelling seeds exactly as the plain
        assignment of the same right-hand side
        does, and another package's value seeds
        nothing, so a shadowing name stays clean."""
        parts = _go_split_args(rhs)
        if len(parts) == len(names) and len(names) > 1:
            for name, part in zip(names, parts, strict=True):
                seed_network_names([name], part)
            return
        declared = {
            name: (
                interface_vars.get(name),
                interface_collection_vars.get(name),
            )
            for name in names
        }
        # Classify before clearing: the right-hand
        # side may name the outer value the binding
        # shadows — if cl := cl; ... — and clearing
        # first would lose what it hands over.
        kind = value_kind(rhs)
        coll_kind = collection_kind(rhs)
        nested_expr = nested_collection_expr(rhs)
        map_key_expr = map_key_collection_expr(rhs)
        embedded_kinds = embedded_rhs_kinds(rhs)
        store_values = (
            (channel_var_kinds, channel_expr_kinds(rhs)),
            (
                channel_collection_var_kinds,
                channel_collection_expr_kinds(rhs),
            ),
            (
                interface_channel_var_methods,
                interface_channel_expr_methods(rhs),
            ),
            (
                interface_channel_collection_var_methods,
                interface_channel_collection_expr_methods(rhs),
            ),
            (method_value_vars, method_value_kind(rhs)),
            (
                method_value_collection_vars,
                method_value_collection_kind(rhs),
            ),
            (
                method_value_channel_var_kinds,
                method_value_channel_expr(rhs),
            ),
            (
                method_value_channel_collection_var_kinds,
                method_value_channel_collection_expr(rhs),
            ),
            (
                channel_channel_var_kinds,
                channel_channel_expr_kinds(rhs),
            ),
            (
                channel_channel_collection_var_kinds,
                channel_channel_collection_expr_kinds(rhs),
            ),
            (
                interface_channel_channel_var_methods,
                interface_channel_channel_expr_methods(rhs),
            ),
            (
                interface_channel_channel_collection_var_methods,
                interface_channel_channel_collection_expr_methods(
                    rhs
                ),
            ),
            (
                method_value_channel_channel_var_kinds,
                method_value_channel_channel_expr(rhs),
            ),
            (
                method_value_channel_channel_collection_var_kinds,
                method_value_channel_channel_collection_expr(
                    rhs
                ),
            ),
            (
                triple_channel_var_kinds,
                triple_channel_expr_kinds(rhs),
            ),
            (
                quad_channel_var_kinds,
                quad_channel_expr_kinds(rhs),
            ),
            (
                triple_channel_collection_var_kinds,
                triple_channel_collection_expr_kinds(rhs),
            ),
            (
                quad_channel_collection_var_kinds,
                quad_channel_collection_expr_kinds(rhs),
            ),
            (
                chan_collection_var_kinds,
                chan_collection_expr_kinds(rhs),
            ),
            (
                chan_collection_collection_var_kinds,
                chan_collection_collection_expr_kinds(rhs),
            ),
            (
                interface_triple_channel_var_methods,
                interface_triple_channel_expr_methods(rhs),
            ),
            (
                interface_quad_channel_var_methods,
                interface_quad_channel_expr_methods(rhs),
            ),
            (
                interface_triple_channel_collection_var_methods,
                interface_triple_channel_collection_expr_methods(rhs),
            ),
            (
                interface_quad_channel_collection_var_methods,
                interface_quad_channel_collection_expr_methods(rhs),
            ),
            (
                interface_chan_collection_var_methods,
                interface_chan_collection_expr_methods(rhs),
            ),
            (
                interface_chan_collection_collection_var_methods,
                interface_chan_collection_collection_expr_methods(rhs),
            ),
            (
                method_value_triple_channel_var_kinds,
                method_value_triple_channel_expr(rhs),
            ),
            (
                method_value_quad_channel_var_kinds,
                method_value_quad_channel_expr(rhs),
            ),
            (
                method_value_triple_channel_collection_var_kinds,
                method_value_triple_channel_collection_expr(rhs),
            ),
            (
                method_value_quad_channel_collection_var_kinds,
                method_value_quad_channel_collection_expr(rhs),
            ),
            (
                method_value_chan_collection_var_kinds,
                method_value_chan_collection_expr(rhs),
            ),
            (
                method_value_chan_collection_collection_var_kinds,
                method_value_chan_collection_collection_expr(rhs),
            ),
        )
        interface = interface_rhs_methods(rhs)
        for name in names:
            if name != "_":
                clear_name(name)
        if not names or names[0] == "_":
            first = None
        else:
            first = names[0]
        if first is not None:
            if kind is not None:
                var_sets[kind].add(first)
            if coll_kind is not None:
                collection_var_sets[coll_kind].add(first)
            if nested_expr is not None:
                if nested_expr[0] is not None:
                    nested_collection_var_sets[
                        nested_expr[0]
                    ].add(first)
                if nested_expr[1] is not None:
                    interface_nested_collection_vars[first] = (
                        nested_expr[1]
                    )
            if map_key_expr is not None:
                for map_kind in map_key_expr[0] or ():
                    map_key_var_sets[map_kind].add(first)
                if map_key_expr[1] is not None:
                    interface_map_key_vars[first] = (
                        map_key_expr[1]
                    )
            seed_embedded_var(first, rhs, embedded_kinds)
            for store, found in store_values:
                if found is not None:
                    store[first] = found
            if interface is not None:
                methods = interface[0]
                held = declared[first][1 if interface[1] else 0]
                if held is not None:
                    methods = methods & held
                if methods:
                    store = (
                        interface_collection_vars
                        if interface[1] else interface_vars
                    )
                    store[first] = methods
            if kind is None and coll_kind is None and (
                _GO_COMPOSITE_LITERAL.match(rhs.strip())
            ):
                remember_literal(first, rhs)
        if len(names) < 2:
            return
        helper = re.fullmatch(
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(.*\)",
            rhs.strip(),
            re.DOTALL,
        )
        if helper is None:
            return
        helper_name = helper.group(1)
        for found, store in (
            (helper_kinds.get(helper_name), var_sets),
            (
                helper_collection_kinds.get(helper_name),
                collection_var_sets,
            ),
        ):
            if found is not None and found[1] < len(names):
                if names[found[1]] != "_":
                    store[found[0]].add(names[found[1]])
        found_embedded = helper_embedded_kinds.get(helper_name)
        if (
            found_embedded is not None
            and found_embedded[1] < len(names)
            and names[found_embedded[1]] != "_"
        ):
            seeded = (
                collection_var_sets
                if found_embedded[2] else var_sets
            )
            for embedded_kind in found_embedded[0]:
                seeded[embedded_kind].add(
                    names[found_embedded[1]]
                )
        for found, store in (
            (
                helper_channel_kinds.get(helper_name),
                channel_var_kinds,
            ),
            (
                helper_channel_collection_kinds.get(helper_name),
                channel_collection_var_kinds,
            ),
            (
                helper_interface_channel_methods.get(helper_name),
                interface_channel_var_methods,
            ),
            (
                helper_interface_channel_collection_methods.get(
                    helper_name
                ),
                interface_channel_collection_var_methods,
            ),
            (
                helper_method_value_channel_kinds.get(
                    helper_name
                ),
                method_value_channel_var_kinds,
            ),
            (
                helper_method_value_channel_collection_kinds.get(
                    helper_name
                ),
                method_value_channel_collection_var_kinds,
            ),
            (
                helper_channel_channel_kinds.get(helper_name),
                channel_channel_var_kinds,
            ),
            (
                helper_channel_channel_collection_kinds.get(
                    helper_name
                ),
                channel_channel_collection_var_kinds,
            ),
            (
                helper_interface_channel_channel_methods.get(
                    helper_name
                ),
                interface_channel_channel_var_methods,
            ),
            (
                helper_interface_channel_channel_collection_methods.get(
                    helper_name
                ),
                interface_channel_channel_collection_var_methods,
            ),
            (
                helper_method_value_channel_channel_kinds.get(
                    helper_name
                ),
                method_value_channel_channel_var_kinds,
            ),
            (
                helper_method_value_channel_channel_collection_kinds.get(
                    helper_name
                ),
                method_value_channel_channel_collection_var_kinds,
            ),
            (
                helper_triple_channel_kinds.get(
                    helper_name
                ),
                triple_channel_var_kinds,
            ),
            (
                helper_quad_channel_kinds.get(
                    helper_name
                ),
                quad_channel_var_kinds,
            ),
            (
                helper_triple_channel_collection_kinds.get(
                    helper_name
                ),
                triple_channel_collection_var_kinds,
            ),
            (
                helper_quad_channel_collection_kinds.get(
                    helper_name
                ),
                quad_channel_collection_var_kinds,
            ),
            (
                helper_chan_collection_kinds.get(
                    helper_name
                ),
                chan_collection_var_kinds,
            ),
            (
                helper_chan_collection_collection_kinds.get(
                    helper_name
                ),
                chan_collection_collection_var_kinds,
            ),
            (
                helper_interface_triple_channel_methods.get(
                    helper_name
                ),
                interface_triple_channel_var_methods,
            ),
            (
                helper_interface_quad_channel_methods.get(
                    helper_name
                ),
                interface_quad_channel_var_methods,
            ),
            (
                helper_interface_triple_channel_collection_methods.get(
                    helper_name
                ),
                interface_triple_channel_collection_var_methods,
            ),
            (
                helper_interface_quad_channel_collection_methods.get(
                    helper_name
                ),
                interface_quad_channel_collection_var_methods,
            ),
            (
                helper_interface_chan_collection_methods.get(
                    helper_name
                ),
                interface_chan_collection_var_methods,
            ),
            (
                helper_interface_chan_collection_collection_methods.get(
                    helper_name
                ),
                interface_chan_collection_collection_var_methods,
            ),
            (
                helper_method_value_triple_channel_kinds.get(
                    helper_name
                ),
                method_value_triple_channel_var_kinds,
            ),
            (
                helper_method_value_quad_channel_kinds.get(
                    helper_name
                ),
                method_value_quad_channel_var_kinds,
            ),
            (
                helper_method_value_triple_channel_collection_kinds.get(
                    helper_name
                ),
                method_value_triple_channel_collection_var_kinds,
            ),
            (
                helper_method_value_quad_channel_collection_kinds.get(
                    helper_name
                ),
                method_value_quad_channel_collection_var_kinds,
            ),
            (
                helper_method_value_chan_collection_kinds.get(
                    helper_name
                ),
                method_value_chan_collection_var_kinds,
            ),
            (
                helper_method_value_chan_collection_collection_kinds.get(
                    helper_name
                ),
                method_value_chan_collection_collection_var_kinds,
            ),
        ):
            if (
                found is not None
                and found[2] < len(names)
                and names[found[2]] != "_"
            ):
                store[names[found[2]]] = (found[0], found[1])
        helper_interface = helper_interface_methods.get(
            helper_name
        )
        if (
            helper_interface is not None
            and helper_interface[1] < len(names)
            and names[helper_interface[1]] != "_"
        ):
            store = (
                interface_collection_vars
                if helper_interface[2] else interface_vars
            )
            store[names[helper_interface[1]]] = (
                helper_interface[0]
            )
        found_nested = helper_nested_kinds.get(helper_name)
        if (
            found_nested is not None
            and found_nested[1] < len(names)
            and names[found_nested[1]] != "_"
        ):
            nested_collection_var_sets[found_nested[0]].add(
                names[found_nested[1]]
            )
        found_nested_i = helper_interface_nested_kinds.get(
            helper_name
        )
        if (
            found_nested_i is not None
            and found_nested_i[1] < len(names)
            and names[found_nested_i[1]] != "_"
        ):
            interface_nested_collection_vars[
                names[found_nested_i[1]]
            ] = found_nested_i[0]
        found_map_key = helper_map_key_kinds.get(helper_name)
        if (
            found_map_key is not None
            and found_map_key[1] < len(names)
            and names[found_map_key[1]] != "_"
        ):
            for map_kind in found_map_key[0]:
                map_key_var_sets[map_kind].add(
                    names[found_map_key[1]]
                )
        found_map_key_i = (
            helper_interface_map_key_kinds.get(helper_name)
        )
        if (
            found_map_key_i is not None
            and found_map_key_i[1] < len(names)
            and names[found_map_key_i[1]] != "_"
        ):
            interface_map_key_vars[
                names[found_map_key_i[1]]
            ] = found_map_key_i[0]
        found_mv = helper_method_value_collection_kinds.get(
            helper_name
        )
        if (
            found_mv is not None
            and found_mv[1] < len(names)
            and names[found_mv[1]] != "_"
        ):
            method_value_collection_vars[
                names[found_mv[1]]
            ] = found_mv[0]

    # Unclosed multi-line cache options literals:
    # (variable name or None for an inline client
    # literal, brace depth, in a slice-valued
    # target field, slice field assignment).
    pending_cache_opts: list[list] = []
    # c.Get is a header read only under the import
    # gate described at _GO_FIBER_HEADER_GET.
    extra_read = (
        _GO_FIBER_HEADER_GET
        if _GO_FIBER_IMPORT.search(text)
        and not _GO_CONTEXT_STORE_IMPORT.search(text)
        else None
    )
    # The pass walks statements, not lines: a line can
    # hold an assignment and its sink separated by a
    # semicolon, and the sink must see the taint the
    # assignment on the same line just recorded. The
    # func-decl reset reads the statement too, so a
    # body riding on the func line is walked as its
    # own statement after the reset instead of being
    # skipped with the declaration.
    # A chained call split across lines —
    # resty.New(). / R(). / Get(v), or the leading
    # -dot spelling — is one statement, so lines
    # ending in a chain dot or starting with one
    # are joined before the walk; otherwise each
    # fragment audited clean on its own. A trailing
    # comment after the dot (or before a leading
    # dot, or on its own line between fragments)
    # does not end the chain either: comments are
    # stripped for the join decision and from the
    # joined text, so they cannot swallow the
    # continuation. Call arguments split across
    # lines join the same way — a line ending in
    # an open parenthesis or an argument comma
    # (inside parentheses, so composite-literal
    # field commas keep their own lines for the
    # pending-literal walk) continues on the next
    # line, so Get( / v) and SetHeader("X", / "a")
    # are one call. A block comment spanning lines
    # between fragments joins the same way, with
    # its state carried across lines (a raw string
    # spanning lines keeps its markers literal), so
    # the fragments around it are one chain and a
    # sink written inside the comment flags nothing.
    # An assignment or concatenation split after its
    # operator — u := / v, u := "https://" + / v —
    # is one statement too, so lines ending in an
    # assignment operator or a lone `+` join as well.
    # A cache target field split after its colon —
    # Addr: / v — joins the same way, so the field
    # and its value are read together; a non-target
    # field such as Password: keeps its own line.
    # An anonymous struct type split across lines —
    # var s struct { / *http.Client / } — is one
    # declaration too: while its brace is unclosed
    # the following lines join it (newline kept, so
    # its field declarations stay separate), or the
    # variable it declares seeds nothing. A named
    # type declaration keeps its own lines; its
    # fields are read from the file text instead.
    logical: list[tuple[int, str]] = []
    in_block = False
    in_raw = False
    for line_no, raw_line in enumerate(text.split("\n"), start=1):
        code, in_block, in_raw = _go_strip_comments(
            raw_line, in_block, in_raw
        )
        stripped = _GO_STRING_LITERAL.sub('""', code).strip()
        prev_code = logical[-1][1] if logical else ""
        prev_stripped = _GO_STRING_LITERAL.sub(
            '""', prev_code
        ).rstrip()
        anon_open = False
        for struct_match in re.finditer(
            r"\bstruct\s*\{", prev_stripped
        ):
            rest = prev_stripped[struct_match.end():]
            depth = 1
            for char in rest:
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        break
            if depth == 0:
                continue
            prefix = prev_stripped[:struct_match.start()]
            if re.search(
                r"\btype\s+[A-Za-z_]\w*"
                r"(?:\[[^\]]*\])?\s*=?\s*$",
                prefix,
            ):
                continue
            if re.search(
                r"(?:\bvar\s+(?:\(\s*)?)?[A-Za-z_]\w*"
                r"(?:\s*,\s*[A-Za-z_]\w*)*"
                r"\s+(?:\.\.\.)?"
                r"(?:\[\s*\d*\s*\]\s*|map\s*\[[^\]]+\]\s*)?"
                r"\*?\s*$"
                r"|(?:[:=]=?|\(|,|\[|\breturn\s+)\s*&?\s*"
                r"(?:\[\s*\d*\s*\]\s*\*?\s*"
                r"|map\s*\[[^\]]+\]\s*\*?\s*)?$",
                prefix,
            ):
                anon_open = True
                break
        if logical and (
            anon_open
            or
            (
                re.search(r"[A-Za-z_)\]]\.$", prev_stripped)
                and not prev_stripped.endswith("..")
            )
            or re.match(r"\.[A-Za-z_]", stripped)
            or prev_stripped.endswith("(")
            or (
                prev_stripped.endswith(",")
                and prev_stripped.count("(")
                > prev_stripped.count(")")
            )
            or re.search(
                r"(?::=|\+=|(?<![=!<>+\-*/%&|^])=(?!=)"
                r"|(?<![+])\+(?![+]))$",
                prev_stripped,
            )
            or re.search(
                r"\b(?:Addr|Addrs|SentinelAddrs|MasterName)"
                r"\s*:$",
                prev_stripped,
            )
        ):
            logical[-1] = (
                logical[-1][0],
                prev_code.rstrip()
                + ("\n" if anon_open else "")
                + code.strip(),
            )
        else:
            logical.append((line_no, code))
    expanded: list[tuple[int, str]] = []
    for line_no, raw_line in logical:
        for statement in _go_statements(raw_line):
            if not statement.strip():
                continue
            # A select case receiving and acting in
            # one statement — case cl := <-ch:
            # get := cl.Get — splits at the case
            # colon, so the received value seeds
            # before the trailing statement is read
            # exactly as on its own line.
            case_split = re.match(
                r"^(\s*(?:(?:[A-Za-z_]\w*\s*:\s*)?"
                r"(?:\}?\s*(?:for|else)\s*\{|if[^{}]*\{"
                r"|(?:go\s+|defer\s+)?func\s*\([^)]*\)"
                r"[^{}]*\{)?\s*select\s*\{\s*)?"
                r"case\s+[A-Za-z_]\w*"
                r"(?:\s*,\s*[A-Za-z_]\w*)?\s*:?=\s*"
                r"<-\s*\(?\s*[A-Za-z_][\w.]*"
                r"(?:\([^()]*\)|\[[^\]]*\])*\s*\)?"
                r"\s*:)(?=\s*[A-Za-z_}])\s*(.+)$",
                statement,
            )
            if case_split is not None and (
                case_split.group(2).strip() not in ("}", "")
            ):
                parts = [
                    case_split.group(1),
                    case_split.group(2),
                ]
            else:
                parts = [statement]
            for part in parts:
                for header_part in _go_range_header_split(part):
                    for split_part in _go_range_body_split(
                        header_part
                    ):
                        expanded.append((line_no, split_part))
    for line_no, line in expanded:
        brace_depth += prev_brace_delta
        brace_text_top = _GO_STRING_LITERAL.sub('""', line)
        prev_brace_delta = (
            brace_text_top.count("{")
            - brace_text_top.count("}")
        )
        if _GO_FUNC_DECL.match(
            line
        ) and not _go_is_closure_literal_start(line):
            tainted = set()
            url_tainted = set()
            decoder_vars = set()
            reader_vars = set()
            template_vars = set()
            zip_vars = set()
            cache_target_vars = set()
            fast_client_vars = set()
            fast_request_vars = set()
            resty_client_vars = set()
            resty_request_vars = set()
            http_client_vars = set()
            dialer_vars = set()
            resolver_vars = set()
            var_sets = {
                "client": http_client_vars,
                "dialer": dialer_vars,
                "resolver": resolver_vars,
            }
            http_client_collection_vars = set()
            dialer_collection_vars = set()
            resolver_collection_vars = set()
            collection_var_sets = {
                "client": http_client_collection_vars,
                "dialer": dialer_collection_vars,
                "resolver": resolver_collection_vars,
            }
            pending_cache_opts = []
            pending_literals = []
            in_var_block = False
            channel_var_kinds = {}
            channel_collection_var_kinds = {}
            interface_channel_var_methods = {}
            interface_channel_collection_var_methods = {}
            method_value_channel_var_kinds = {}
            method_value_channel_collection_var_kinds = {}
            channel_channel_var_kinds = {}
            channel_channel_collection_var_kinds = {}
            interface_channel_channel_var_methods = {}
            interface_channel_channel_collection_var_methods = {}
            method_value_channel_channel_var_kinds = {}
            method_value_channel_channel_collection_var_kinds = {}
            triple_channel_var_kinds = {}
            quad_channel_var_kinds = {}
            triple_channel_collection_var_kinds = {}
            quad_channel_collection_var_kinds = {}
            chan_collection_var_kinds = {}
            chan_collection_collection_var_kinds = {}
            interface_triple_channel_var_methods = {}
            interface_quad_channel_var_methods = {}
            interface_triple_channel_collection_var_methods = {}
            interface_quad_channel_collection_var_methods = {}
            interface_chan_collection_var_methods = {}
            interface_chan_collection_collection_var_methods = {}
            method_value_triple_channel_var_kinds = {}
            method_value_quad_channel_var_kinds = {}
            method_value_triple_channel_collection_var_kinds = {}
            method_value_quad_channel_collection_var_kinds = {}
            method_value_chan_collection_var_kinds = {}
            method_value_chan_collection_collection_var_kinds = {}
            method_value_vars = {}
            method_value_collection_vars = {}
            interface_vars = {}
            interface_collection_vars = {}
            for names in nested_collection_var_sets.values():
                names.clear()
            interface_nested_collection_vars = {}
            for names in map_key_var_sets.values():
                names.clear()
            interface_map_key_vars = {}
            type_switch_stack = []
            init_scope_stack = []
            # A parameter typed as the network value
            # (or a collection, variadic or alias of
            # it) holds the sink for the whole body,
            # so it seeds the reset locals from the
            # declaration itself; a parameter typed
            # as a channel of the value receives it.
            for param_name, param_kind, param_coll in (
                _go_param_network_kinds(
                    line, alias_kinds, embedded_type_map,
                    reconcile,
                )
                + _go_closure_network_kinds(
                    line, alias_kinds, embedded_type_map,
                    reconcile,
                )
            ):
                seeded = (
                    collection_var_sets
                    if param_coll else var_sets
                )
                seeded[param_kind].add(param_name)
            param_nested, param_nested_iface = (
                _go_param_nested_kinds(
                    line,
                    nested_collection_type_map,
                    interface_nested_collection_type_map,
                )
            )
            for param_name, param_kind in param_nested:
                nested_collection_var_sets[param_kind].add(
                    param_name
                )
            for param_name, param_methods in param_nested_iface:
                interface_nested_collection_vars[
                    param_name
                ] = param_methods
            param_map_key, param_map_key_iface = (
                _go_param_nested_kinds(
                    line,
                    map_key_type_map,
                    interface_map_key_type_map,
                    unnamed_map_key,
                )
            )
            for param_name, param_kinds in param_map_key:
                for param_kind in param_kinds:
                    map_key_var_sets[param_kind].add(
                        param_name
                    )
            for param_name, param_methods in (
                param_map_key_iface
            ):
                interface_map_key_vars[param_name] = (
                    param_methods
                )
            for param_name, scalar, collection in (
                _go_param_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map, parse_channel,
                )
                + _go_closure_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map, parse_channel,
                )
            ):
                channel_var_kinds[param_name] = (
                    scalar, collection
                )
            for param_name, scalar, collection in (
                _go_param_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_channel_collection,
                )
                + _go_closure_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_channel_collection,
                )
            ):
                channel_collection_var_kinds[param_name] = (
                    scalar, collection
                )
            for param_name, scalar, collection in (
                _go_param_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_interface_channel,
                )
                + _go_closure_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_interface_channel,
                )
            ):
                interface_channel_var_methods[param_name] = (
                    scalar, collection
                )
            for param_name, scalar, collection in (
                _go_param_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_interface_channel_collection,
                )
                + _go_closure_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_interface_channel_collection,
                )
            ):
                interface_channel_collection_var_methods[
                    param_name
                ] = (scalar, collection)
            for param_name, scalar, collection in (
                _go_param_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_method_value_channel,
                )
                + _go_closure_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_method_value_channel,
                )
            ):
                method_value_channel_var_kinds[param_name] = (
                    scalar, collection
                )
            for param_name, scalar, collection in (
                _go_param_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_method_value_channel_collection,
                )
                + _go_closure_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map,
                    parse_method_value_channel_collection,
                )
            ):
                method_value_channel_collection_var_kinds[
                    param_name
                ] = (scalar, collection)
            for outer_parse, outer_store in (
                (
                    parse_channel_channel,
                    channel_channel_var_kinds,
                ),
                (
                    parse_channel_channel_collection,
                    channel_channel_collection_var_kinds,
                ),
                (
                    parse_interface_channel_channel,
                    interface_channel_channel_var_methods,
                ),
                (
                    parse_interface_channel_channel_collection,
                    interface_channel_channel_collection_var_methods,
                ),
                (
                    parse_method_value_channel_channel,
                    method_value_channel_channel_var_kinds,
                ),
                (
                    parse_method_value_channel_channel_collection,
                    method_value_channel_channel_collection_var_kinds,
                ),
                (
                    parse_triple_channel,
                    triple_channel_var_kinds,
                ),
                (
                    parse_quad_channel,
                    quad_channel_var_kinds,
                ),
                (
                    parse_triple_channel_collection,
                    triple_channel_collection_var_kinds,
                ),
                (
                    parse_quad_channel_collection,
                    quad_channel_collection_var_kinds,
                ),
                (
                    parse_chan_collection,
                    chan_collection_var_kinds,
                ),
                (
                    parse_chan_collection_collection,
                    chan_collection_collection_var_kinds,
                ),
                (
                    parse_interface_triple_channel,
                    interface_triple_channel_var_methods,
                ),
                (
                    parse_interface_quad_channel,
                    interface_quad_channel_var_methods,
                ),
                (
                    parse_interface_triple_channel_collection,
                    interface_triple_channel_collection_var_methods,
                ),
                (
                    parse_interface_quad_channel_collection,
                    interface_quad_channel_collection_var_methods,
                ),
                (
                    parse_interface_chan_collection,
                    interface_chan_collection_var_methods,
                ),
                (
                    parse_interface_chan_collection_collection,
                    interface_chan_collection_collection_var_methods,
                ),
                (
                    parse_method_value_triple_channel,
                    method_value_triple_channel_var_kinds,
                ),
                (
                    parse_method_value_quad_channel,
                    method_value_quad_channel_var_kinds,
                ),
                (
                    parse_method_value_triple_channel_collection,
                    method_value_triple_channel_collection_var_kinds,
                ),
                (
                    parse_method_value_quad_channel_collection,
                    method_value_quad_channel_collection_var_kinds,
                ),
                (
                    parse_method_value_chan_collection,
                    method_value_chan_collection_var_kinds,
                ),
                (
                    parse_method_value_chan_collection_collection,
                    method_value_chan_collection_collection_var_kinds,
                ),
            ):
                for param_name, scalar, collection in (
                    _go_param_channel_kinds(
                        line, alias_kinds,
                        embedded_type_map,
                        channel_type_map, outer_parse,
                    )
                    + _go_closure_channel_kinds(
                        line, alias_kinds,
                        embedded_type_map,
                        channel_type_map, outer_parse,
                    )
                ):
                    outer_store[param_name] = (
                        scalar, collection
                    )
            for param_name, methods, param_coll in (
                _go_param_interface_methods(
                    line, interface_type_map, reconcile
                )
                + _go_closure_interface_methods(
                    line, interface_type_map, reconcile
                )
            ):
                seeded_methods = (
                    interface_collection_vars
                    if param_coll else interface_vars
                )
                seeded_methods[param_name] = methods
            # A package-level var typed as the
            # exact signature holds that fetch or
            # dial in every body, so it reseeds
            # after the reset; a parameter or
            # named result of the same name
            # shadows it, and the parameter
            # seeding below re-adds the name only
            # when its own type is the sink.
            bound_names = _go_func_bound_names(line)
            for pkg_name, pkg_kind in (
                package_nested_vars.items()
            ):
                if pkg_name not in bound_names:
                    nested_collection_var_sets[pkg_kind].add(
                        pkg_name
                    )
            for pkg_name, pkg_methods in (
                package_interface_nested_vars.items()
            ):
                if pkg_name not in bound_names:
                    interface_nested_collection_vars[
                        pkg_name
                    ] = pkg_methods
            for pkg_name, pkg_kinds in (
                package_map_key_vars.items()
            ):
                if pkg_name not in bound_names:
                    for pkg_kind in pkg_kinds:
                        map_key_var_sets[pkg_kind].add(
                            pkg_name
                        )
            for pkg_name, pkg_methods in (
                package_interface_map_key_vars.items()
            ):
                if pkg_name not in bound_names:
                    interface_map_key_vars[pkg_name] = (
                        pkg_methods
                    )
            for pkg_name, pkg_kinds in (
                package_embedded_collection_vars.items()
            ):
                if pkg_name not in bound_names:
                    for pkg_kind in pkg_kinds:
                        collection_var_sets[pkg_kind].add(
                            pkg_name
                        )
            for pkg_name, pkg_kinds in (
                package_unnamed_map_vars.items()
            ):
                if pkg_name not in bound_names:
                    for pkg_kind in pkg_kinds:
                        map_key_var_sets[pkg_kind].add(
                            pkg_name
                        )
            for pkg_name, pkg_methods in (
                package_interface_unnamed_map_vars.items()
            ):
                if pkg_name not in bound_names:
                    interface_map_key_vars[pkg_name] = (
                        pkg_methods
                    )
            for pkg_name, pkg_kinds in (
                package_plain_collection_vars.items()
            ):
                if pkg_name not in bound_names:
                    for pkg_kind in pkg_kinds:
                        collection_var_sets[pkg_kind].add(
                            pkg_name
                        )
            for pkg_name, pkg_methods in (
                package_interface_plain_collection_vars
                .items()
            ):
                if pkg_name not in bound_names:
                    interface_collection_vars[pkg_name] = (
                        pkg_methods
                    )
            for pkg_name, pkg_kinds in (
                package_scalar_vars.items()
            ):
                if pkg_name not in bound_names:
                    for pkg_kind in pkg_kinds:
                        var_sets[pkg_kind].add(pkg_name)
            for pkg_name, pkg_methods in (
                package_interface_scalar_vars.items()
            ):
                if pkg_name not in bound_names:
                    interface_vars[pkg_name] = pkg_methods
            for pkg_name, pkg_channel in (
                package_method_value_channels.items()
            ):
                if pkg_name in bound_names:
                    continue
                seeded_channels = (
                    method_value_channel_var_kinds,
                    method_value_channel_collection_var_kinds,
                    method_value_channel_channel_var_kinds,
                    method_value_channel_channel_collection_var_kinds,
                    method_value_triple_channel_var_kinds,
                    method_value_triple_channel_collection_var_kinds,
                    method_value_chan_collection_var_kinds,
                    method_value_chan_collection_collection_var_kinds,
                    method_value_quad_channel_var_kinds,
                    method_value_quad_channel_collection_var_kinds,
                )[pkg_channel[0]]
                seeded_channels[pkg_name] = pkg_channel[1]
            for pkg_name, pkg_entry in (
                package_method_values.items()
            ):
                if pkg_name in bound_names:
                    continue
                seeded_values = (
                    method_value_collection_vars
                    if pkg_entry[2] else method_value_vars
                )
                seeded_values[pkg_name] = (
                    pkg_entry[0], pkg_entry[1], False,
                )
            for param_name, kind, method, param_coll in (
                _go_param_method_values(
                    line, method_value_type_map
                )
                + _go_closure_method_values(
                    line, method_value_type_map
                )
            ):
                seeded_values = (
                    method_value_collection_vars
                    if param_coll else method_value_vars
                )
                seeded_values[param_name] = (
                    kind, method, False,
                )
            # A whole function body can ride on the
            # func line — func h(w, r) { x :=
            # r.FormValue("x"); w.Write([]byte(x)) } —
            # and the reset above used to skip the
            # line, so the assignment after the brace
            # never tainted anything and the sink
            # after the semicolon audited clean. The
            # body after the opening brace is walked
            # as its own statement instead; a
            # signature with no brace on the line
            # still resets and moves on, exactly as
            # before, and an empty body after the
            # brace flags nothing. An anonymous
            # struct or interface result type opens
            # its own brace before the body's, so
            # that brace is not the body's.
            brace = _go_body_brace_index(line)
            if brace < 0:
                continue
            line = line[brace + 1:].strip()
            if not line:
                continue
        # An if/for/switch init receive binds its
        # names for that statement only: once the
        # body has been entered and the brace depth
        # drops below it, the shadowed outer memory
        # is restored, so a use after the statement
        # reads the outer name, not the received
        # value. The else branch sits at the body
        # depth, so it keeps the binding. The
        # header fragments before the body brace
        # sit below the body depth too, so the
        # scope counts as entered only once a
        # fragment opens the body brace or the
        # depth reaches the body. A composite
        # literal brace in a for condition —
        # len([]int{1}) > 0 — is not the body
        # brace, so it does not enter the scope.
        # A scope entered in the same statement as
        # an outer declaration — f := func(cl
        # *http.Client) { ... } — sits below that
        # declaration's own entry, whose depth the
        # walk is still inside, so the loop above
        # never reaches it: restore any entered
        # scope the brace depth has already left,
        # wherever it sits in the stack.
        for index in range(
            len(init_scope_stack) - 1, -1, -1
        ):
            entry = init_scope_stack[index]
            if entry[1] and brace_depth < entry[0]:
                init_scope_stack.pop(index)
                for name, snap in entry[2].items():
                    restore_name(name, snap)
        while init_scope_stack:
            top = init_scope_stack[-1]
            if top[1] and brace_depth < top[0]:
                init_scope_stack.pop()
                for name, snap in top[2].items():
                    restore_name(name, snap)
                continue
            if not top[1] and (
                brace_depth >= top[0]
                or re.search(
                    r"(?:^|[\s;)])\{(?:\s|$|[A-Za-z_])",
                    _GO_STRING_LITERAL.sub('""', line),
                )
            ):
                top[1] = True
            break
        # A type switch binds its variable to the
        # case's type: switch cl := x.(type) with
        # case *http.Client makes cl the client in
        # that clause, and the dialer, resolver,
        # collection, alias, embedded struct,
        # channel and channel-collection twins bind
        # the same way. A multi-type case and the
        # default clause keep the switched value's
        # own type, so they bind no sink, and a
        # plain switch or select clause never binds
        # the outer variable. The shadowed name's
        # memory is restored when the switch closes.
        while type_switch_stack:
            top = type_switch_stack[-1]
            if brace_depth >= top[1]:
                top[2] = True
            if top[2] and brace_depth < top[1]:
                type_switch_stack.pop()
                if top[0] is not None and top[3] is not None:
                    restore_name(top[0], top[3])
                if len(top) > 4 and top[4]:
                    for name, snap in top[4].items():
                        restore_name(name, snap)
                continue
            break
        # A clause's own declarations bind for that
        # clause only: the next case or default at
        # the switch or select depth restores
        # whatever those names held before, so a
        # use in a later clause reads the outer
        # memory, not the earlier clause's value,
        # and a shadowed outer name comes back.
        if (
            type_switch_stack
            and len(type_switch_stack[-1]) > 4
            and type_switch_stack[-1][4]
            and brace_depth == type_switch_stack[-1][1]
            and re.match(
                r"\s*(?:case\b|default\s*:)", line
            )
        ):
            for name, snap in (
                type_switch_stack[-1][4].items()
            ):
                restore_name(name, snap)
            type_switch_stack[-1][4] = {}
        # A closure literal binds its parameters
        # and named results the same way while
        # capturing the enclosing locals, so it
        # seeds without a reset — a sink riding on
        # the closure line itself must see it.
        # Its parameters and named results bind for
        # the body only: snapshot and clear whatever
        # the outer names held — a parameter of
        # another package's type, a plain string or
        # a method value shadows just as a client
        # parameter does — seed the body's own
        # values below, and restore the outer
        # memory when the body closes, so a use
        # after the closure reads the outer name
        # again instead of the parameter.
        for bound_names, body_brace in (
            _go_closure_bound_names(line)
        ):
            if not bound_names:
                continue
            prefix = _GO_STRING_LITERAL.sub(
                '""', line[:body_brace + 1]
            )
            init_scope_stack.append([
                brace_depth
                + prefix.count("{") - prefix.count("}"),
                True,
                {
                    name: snapshot_name(name)
                    for name in bound_names
                },
            ])
            for name in bound_names:
                clear_name(name)
                tainted.discard(name)
                url_tainted.discard(name)
        for param_name, param_kind, param_coll in (
            _go_closure_network_kinds(
                    line, alias_kinds, embedded_type_map,
                    reconcile,
                )
        ):
            seeded = (
                collection_var_sets if param_coll else var_sets
            )
            seeded[param_kind].add(param_name)
        closure_nested, closure_nested_iface = (
            _go_closure_nested_kinds(
                line,
                nested_collection_type_map,
                interface_nested_collection_type_map,
            )
        )
        for param_name, param_kind in closure_nested:
            nested_collection_var_sets[param_kind].add(
                param_name
            )
        for param_name, param_methods in closure_nested_iface:
            interface_nested_collection_vars[param_name] = (
                param_methods
            )
        closure_map_key, closure_map_key_iface = (
            _go_closure_nested_kinds(
                line,
                map_key_type_map,
                interface_map_key_type_map,
                unnamed_map_key,
            )
        )
        for param_name, param_kinds in closure_map_key:
            for param_kind in param_kinds:
                map_key_var_sets[param_kind].add(param_name)
        for param_name, param_methods in closure_map_key_iface:
            interface_map_key_vars[param_name] = param_methods
        for param_name, scalar, collection in (
            _go_closure_channel_kinds(
                line, alias_kinds, embedded_type_map,
                channel_type_map, parse_channel,
            )
        ):
            channel_var_kinds[param_name] = (
                scalar, collection
            )
        for param_name, scalar, collection in (
            _go_closure_channel_kinds(
                line, alias_kinds, embedded_type_map,
                channel_type_map,
                parse_channel_collection,
            )
        ):
            channel_collection_var_kinds[param_name] = (
                scalar, collection
            )
        for param_name, scalar, collection in (
            _go_closure_channel_kinds(
                line, alias_kinds, embedded_type_map,
                channel_type_map,
                parse_interface_channel,
            )
        ):
            interface_channel_var_methods[param_name] = (
                scalar, collection
            )
        for param_name, scalar, collection in (
            _go_closure_channel_kinds(
                line, alias_kinds, embedded_type_map,
                channel_type_map,
                parse_interface_channel_collection,
            )
        ):
            interface_channel_collection_var_methods[
                param_name
            ] = (scalar, collection)
        for param_name, scalar, collection in (
            _go_closure_channel_kinds(
                line, alias_kinds, embedded_type_map,
                channel_type_map,
                parse_method_value_channel,
            )
        ):
            method_value_channel_var_kinds[param_name] = (
                scalar, collection
            )
        for param_name, scalar, collection in (
            _go_closure_channel_kinds(
                line, alias_kinds, embedded_type_map,
                channel_type_map,
                parse_method_value_channel_collection,
            )
        ):
            method_value_channel_collection_var_kinds[
                param_name
            ] = (scalar, collection)
        for outer_parse, outer_store in (
            (parse_channel_channel, channel_channel_var_kinds),
            (
                parse_channel_channel_collection,
                channel_channel_collection_var_kinds,
            ),
            (
                parse_interface_channel_channel,
                interface_channel_channel_var_methods,
            ),
            (
                parse_interface_channel_channel_collection,
                interface_channel_channel_collection_var_methods,
            ),
            (
                parse_method_value_channel_channel,
                method_value_channel_channel_var_kinds,
            ),
            (
                parse_method_value_channel_channel_collection,
                method_value_channel_channel_collection_var_kinds,
            ),
            (
                parse_triple_channel,
                triple_channel_var_kinds,
            ),
            (
                parse_quad_channel,
                quad_channel_var_kinds,
            ),
            (
                parse_triple_channel_collection,
                triple_channel_collection_var_kinds,
            ),
            (
                parse_quad_channel_collection,
                quad_channel_collection_var_kinds,
            ),
            (
                parse_chan_collection,
                chan_collection_var_kinds,
            ),
            (
                parse_chan_collection_collection,
                chan_collection_collection_var_kinds,
            ),
            (
                parse_interface_triple_channel,
                interface_triple_channel_var_methods,
            ),
            (
                parse_interface_quad_channel,
                interface_quad_channel_var_methods,
            ),
            (
                parse_interface_triple_channel_collection,
                interface_triple_channel_collection_var_methods,
            ),
            (
                parse_interface_quad_channel_collection,
                interface_quad_channel_collection_var_methods,
            ),
            (
                parse_interface_chan_collection,
                interface_chan_collection_var_methods,
            ),
            (
                parse_interface_chan_collection_collection,
                interface_chan_collection_collection_var_methods,
            ),
            (
                parse_method_value_triple_channel,
                method_value_triple_channel_var_kinds,
            ),
            (
                parse_method_value_quad_channel,
                method_value_quad_channel_var_kinds,
            ),
            (
                parse_method_value_triple_channel_collection,
                method_value_triple_channel_collection_var_kinds,
            ),
            (
                parse_method_value_quad_channel_collection,
                method_value_quad_channel_collection_var_kinds,
            ),
            (
                parse_method_value_chan_collection,
                method_value_chan_collection_var_kinds,
            ),
            (
                parse_method_value_chan_collection_collection,
                method_value_chan_collection_collection_var_kinds,
            ),
        ):
            for param_name, scalar, collection in (
                _go_closure_channel_kinds(
                    line, alias_kinds, embedded_type_map,
                    channel_type_map, outer_parse,
                )
            ):
                outer_store[param_name] = (scalar, collection)
        for param_name, methods, param_coll in (
            _go_closure_interface_methods(
                line, interface_type_map, reconcile
            )
        ):
            seeded_methods = (
                interface_collection_vars
                if param_coll else interface_vars
            )
            seeded_methods[param_name] = methods
        for param_name, kind, method, param_coll in (
            _go_closure_method_values(
                line, method_value_type_map
            )
        ):
            seeded_values = (
                method_value_collection_vars
                if param_coll else method_value_vars
            )
            seeded_values[param_name] = (kind, method, False)
        # A name declared inside a block binds for
        # that block only: a plain block, an if, for
        # or else body, a case clause or a closure
        # body shadows the outer name, and the
        # shadowed memory is restored when the
        # brace depth drops below the block, so a
        # use after the block reads the outer name
        # again instead of the block's value. A
        # range variable binds for the loop body
        # the same way. An assignment to an outer
        # name declares nothing and keeps its
        # memory past the block, exactly as a
        # value handed out of the block does. The
        # snapshot rides the init-scope stack: the
        # declaration's own statement already sits
        # inside its block, so the scope counts as
        # entered at once.
        scope_names = None
        scope_depth = brace_depth
        pending_clause_snapshots = None
        pending_clause_depth = None
        decl_match = None
        var_match = None
        range_decl = re.search(
            r"\bfor\s+([A-Za-z_]\w*"
            r"(?:\s*,\s*[A-Za-z_]\w*)?)\s*:=\s*range\b",
            line,
        )
        if range_decl is not None:
            scope_names = range_decl.group(1)
            prefix = _GO_STRING_LITERAL.sub(
                '""', line[:range_decl.start()]
            )
            scope_depth = (
                brace_depth
                + prefix.count("{") - prefix.count("}")
                + 1
            )
        else:
            decl_match = (
                re.match(
                    r"\s*([A-Za-z_]\w*"
                    r"(?:\s*,\s*[A-Za-z_]\w*)*)\s*:=",
                    line,
                )
                or re.search(
                    r"\{\s*([A-Za-z_]\w*"
                    r"(?:\s*,\s*[A-Za-z_]\w*)*)\s*:=",
                    line,
                )
                or re.search(
                    r"\b(?:case\b[^:]*|default\s*):"
                    r"\s*([A-Za-z_]\w*"
                    r"(?:\s*,\s*[A-Za-z_]\w*)*)\s*:=",
                    line,
                )
            )
            if decl_match is None:
                var_match = re.search(
                    r"(?:^|\{|(?:case\b[^:]*|default\s*):)"
                    r"\s*var\s+(?:\(\s*)?"
                    r"([A-Za-z_]\w*"
                    r"(?:\s*,\s*[A-Za-z_]\w*)*)\b",
                    line,
                )
                if var_match is None and in_var_block:
                    var_match = re.match(
                        r"\s*([A-Za-z_]\w*"
                        r"(?:\s*,\s*[A-Za-z_]\w*)*)\s+\S",
                        line,
                    )
            found_decl = decl_match or var_match
            if found_decl is not None:
                scope_names = found_decl.group(1)
                prefix = _GO_STRING_LITERAL.sub(
                    '""', line[:found_decl.start(1)]
                )
                scope_depth = (
                    brace_depth
                    + prefix.count("{") - prefix.count("}")
                )
        if scope_names is not None:
            snapshots = {
                name.strip(): snapshot_name(name.strip())
                for name in scope_names.split(",")
                if name.strip() and name.strip() != "_"
            }
            # A declaration directly in a case or
            # default clause binds for that clause
            # only, not the whole switch: register
            # its snapshot with the clause so the
            # next clause (or the switch close)
            # restores it, instead of the init-scope
            # stack, which would keep it until the
            # switch closes and leak it into every
            # later clause. A declaration riding the
            # switch opener's own first clause
            # registers with the entry pushed below.
            clause_bindings = None
            if range_decl is None and snapshots:
                if (
                    type_switch_stack
                    and len(type_switch_stack[-1]) > 4
                    and isinstance(
                        type_switch_stack[-1][4], dict
                    )
                    and scope_depth
                    == type_switch_stack[-1][1]
                ):
                    clause_bindings = (
                        type_switch_stack[-1][4]
                    )
                elif re.search(
                    r"\b(?:switch|select)\b.*\{\s*"
                    r"(?:case\b[^:]*|default\s*):",
                    line[:found_decl.start(1)],
                ):
                    pending_clause_snapshots = {}
                    pending_clause_depth = scope_depth
                    clause_bindings = (
                        pending_clause_snapshots
                    )
            if clause_bindings is not None:
                for name, snap in snapshots.items():
                    clause_bindings.setdefault(name, snap)
            elif snapshots:
                init_scope_stack.append([
                    scope_depth, True, snapshots,
                ])
            declared_names = [
                name.strip()
                for name in scope_names.split(",")
            ]
            if range_decl is not None:
                # The range names hold the key and
                # element, not whatever the outer
                # names held: clear them so ranging
                # another package's collection (or a
                # plain map key) stays clean inside,
                # and let the range seeding below
                # re-add a remembered element. The
                # ranged value itself keeps its
                # memory for that seeding to read.
                ranged = re.match(
                    r"\s*([A-Za-z_]\w*)",
                    line[range_decl.end():],
                )
                for name in declared_names:
                    if name and name != "_" and (
                        ranged is None
                        or name != ranged.group(1)
                    ):
                        clear_name(name)
                        tainted.discard(name)
                        url_tainted.discard(name)
            elif decl_match is not None and (
                "{" in line[:decl_match.start(1)]
                or ":" in line[:decl_match.start(1)]
            ):
                # A declaration riding after the
                # block's brace or a case colon —
                # { cl := &http.Client{}; ... } —
                # never reaches the plain assignment
                # walk, so it seeds here exactly as
                # the same declaration on its own
                # line does.
                seed_network_names(
                    declared_names, line[decl_match.end():]
                )
                seed_taint_names(
                    declared_names, line[decl_match.end():]
                )
            elif var_match is not None and (
                "{" in line[:var_match.start(1)]
                or ":" in line[:var_match.start(1)]
            ):
                # The typed spelling after the brace
                # — { var cl *http.Client; ... } —
                # seeds from its type (and its
                # right-hand side, if any) the same
                # way, or the block's own value
                # audits clean inside it.
                rest = line[var_match.end(1):].strip()
                rest = rest.rstrip("}").strip()
                type_text, _eq, decl_rhs = rest.partition("=")
                type_text = type_text.strip()
                if decl_rhs.strip():
                    seed_network_names(
                        declared_names, decl_rhs
                    )
                else:
                    for name in declared_names:
                        if name and name != "_":
                            clear_name(name)
                            tainted.discard(name)
                            url_tainted.discard(name)
                decl_kind = _go_param_type_kind(
                    type_text, alias_kinds
                )
                embedded_decl = _go_embedded_type_kind(
                    type_text, embedded_type_map,
                    alias_kinds, reconcile,
                )
                unnamed_map_decl = _go_unnamed_map_key_kinds(
                    type_text, alias_kinds,
                    interface_type_map, embedded_type_map,
                    reconcile,
                )
                channel_decl = _go_channel_element_kinds(
                    type_text,
                    alias_kinds,
                    embedded_type_map,
                    channel_type_map,
                    reconcile,
                )
                interface_decl = _go_interface_type_entry(
                    type_text, interface_type_map, reconcile
                )
                mv_type_decl = _go_method_value_type_entry(
                    type_text, method_value_type_map
                )
                mv_channel_decl = _go_channel_method_value(
                    type_text,
                    method_value_type_map,
                    method_value_channel_type_map,
                )
                mv_channel_collection_decl = (
                    _go_channel_collection_method_value(
                        type_text,
                        method_value_type_map,
                        method_value_channel_type_map,
                        method_value_channel_collection_type_map,
                    )
                )
                for name in declared_names:
                    if not name or name == "_":
                        continue
                    if mv_type_decl is not None:
                        seeded_values = (
                            method_value_collection_vars
                            if mv_type_decl[2]
                            else method_value_vars
                        )
                        seeded_values.setdefault(
                            name,
                            (
                                mv_type_decl[0],
                                mv_type_decl[1],
                                False,
                            ),
                        )
                    if decl_kind is not None:
                        seeded = (
                            collection_var_sets
                            if decl_kind[1] else var_sets
                        )
                        seeded[decl_kind[0]].add(name)
                    if type_text in nested_collection_type_map:
                        nested_collection_var_sets[
                            nested_collection_type_map[type_text]
                        ].add(name)
                    if (
                        type_text
                        in interface_nested_collection_type_map
                    ):
                        interface_nested_collection_vars[name] = (
                            interface_nested_collection_type_map[
                                type_text
                            ]
                        )
                    for map_kind in map_key_type_map.get(
                        type_text, ()
                    ):
                        map_key_var_sets[map_kind].add(name)
                    if type_text in interface_map_key_type_map:
                        interface_map_key_vars[name] = (
                            interface_map_key_type_map[type_text]
                        )
                    if unnamed_map_decl is not None:
                        for map_kind in unnamed_map_decl[0]:
                            map_key_var_sets[map_kind].add(name)
                        if unnamed_map_decl[1] is not None:
                            interface_map_key_vars[name] = (
                                unnamed_map_decl[1]
                            )
                    if embedded_decl is not None:
                        seeded = (
                            collection_var_sets
                            if embedded_decl[1] else var_sets
                        )
                        for embedded_kind in embedded_decl[0]:
                            seeded[embedded_kind].add(name)
                    if channel_decl is not None:
                        channel_var_kinds[name] = channel_decl
                    if mv_channel_decl is not None:
                        method_value_channel_var_kinds[name] = (
                            mv_channel_decl
                        )
                    if mv_channel_collection_decl is not None:
                        method_value_channel_collection_var_kinds[
                            name
                        ] = mv_channel_collection_decl
                    for outer_parse, outer_store in (
                        (
                            parse_channel_channel,
                            channel_channel_var_kinds,
                        ),
                        (
                            parse_channel_channel_collection,
                            channel_channel_collection_var_kinds,
                        ),
                        (
                            parse_interface_channel_channel,
                            interface_channel_channel_var_methods,
                        ),
                        (
                            parse_interface_channel_channel_collection,
                            interface_channel_channel_collection_var_methods,
                        ),
                        (
                            parse_method_value_channel_channel,
                            method_value_channel_channel_var_kinds,
                        ),
                        (
                            parse_method_value_channel_channel_collection,
                            method_value_channel_channel_collection_var_kinds,
                        ),
                        (
                            parse_triple_channel,
                            triple_channel_var_kinds,
                        ),
                        (
                            parse_quad_channel,
                            quad_channel_var_kinds,
                        ),
                        (
                            parse_triple_channel_collection,
                            triple_channel_collection_var_kinds,
                        ),
                        (
                            parse_quad_channel_collection,
                            quad_channel_collection_var_kinds,
                        ),
                        (
                            parse_chan_collection,
                            chan_collection_var_kinds,
                        ),
                        (
                            parse_chan_collection_collection,
                            chan_collection_collection_var_kinds,
                        ),
                        (
                            parse_interface_triple_channel,
                            interface_triple_channel_var_methods,
                        ),
                        (
                            parse_interface_quad_channel,
                            interface_quad_channel_var_methods,
                        ),
                        (
                            parse_interface_triple_channel_collection,
                            interface_triple_channel_collection_var_methods,
                        ),
                        (
                            parse_interface_quad_channel_collection,
                            interface_quad_channel_collection_var_methods,
                        ),
                        (
                            parse_interface_chan_collection,
                            interface_chan_collection_var_methods,
                        ),
                        (
                            parse_interface_chan_collection_collection,
                            interface_chan_collection_collection_var_methods,
                        ),
                        (
                            parse_method_value_triple_channel,
                            method_value_triple_channel_var_kinds,
                        ),
                        (
                            parse_method_value_quad_channel,
                            method_value_quad_channel_var_kinds,
                        ),
                        (
                            parse_method_value_triple_channel_collection,
                            method_value_triple_channel_collection_var_kinds,
                        ),
                        (
                            parse_method_value_quad_channel_collection,
                            method_value_quad_channel_collection_var_kinds,
                        ),
                        (
                            parse_method_value_chan_collection,
                            method_value_chan_collection_var_kinds,
                        ),
                        (
                            parse_method_value_chan_collection_collection,
                            method_value_chan_collection_collection_var_kinds,
                        ),
                    ):
                        outer_entry = outer_parse(
                            type_text, None, None, None
                        )
                        if outer_entry is not None:
                            outer_store[name] = outer_entry
                    if interface_decl is not None:
                        seeded_methods = (
                            interface_collection_vars
                            if interface_decl[1]
                            else interface_vars
                        )
                        seeded_methods[name] = interface_decl[0]
        # A declaration after a brace can ride in
        # the same statement as an outer one —
        # f := func() { cl := &other.Client{}; ...
        # } — where the anchored match above reads
        # only the outer name, so the inner name
        # snapshots and seeds here as well, or it
        # leaks past the closure and shadows
        # nothing inside it.
        if range_decl is None:
            brace_decl = re.search(
                r"\{\s*([A-Za-z_]\w*"
                r"(?:\s*,\s*[A-Za-z_]\w*)*)\s*:=",
                line,
            )
            if brace_decl is not None and (
                decl_match is None
                or brace_decl.start(1) != decl_match.start(1)
            ):
                brace_names = [
                    name.strip()
                    for name in brace_decl.group(1).split(",")
                ]
                prefix = _GO_STRING_LITERAL.sub(
                    '""', line[:brace_decl.start(1)]
                )
                snapshots = {
                    name: snapshot_name(name)
                    for name in brace_names
                    if name and name != "_"
                }
                if snapshots:
                    init_scope_stack.append([
                        brace_depth
                        + prefix.count("{")
                        - prefix.count("}"),
                        True,
                        snapshots,
                    ])
                seed_network_names(
                    brace_names, line[brace_decl.end():]
                )
                seed_taint_names(
                    brace_names, line[brace_decl.end():]
                )
        switch_line = _GO_STRING_LITERAL.sub('""', line)
        if re.search(
            r"\b(?:switch|select)\b"
            r"|\.\(\s*type\s*\)\s*\{",
            switch_line,
        ):
            # An init statement splits off the switch
            # line — switch _ = x; cl := x.(type) {
            # arrives as the guard fragment alone,
            # which no plain assignment can spell.
            guard = re.search(
                r"(?:\bswitch\s+(?:[^;{]*;\s*)?|^\s*)"
                r"([A-Za-z_]\w*)\s*:=\s*[^;{]*"
                r"\.\(\s*type\s*\)",
                switch_line,
            )
            bound_name = guard.group(1) if guard else None
            snapshot = None
            if bound_name is not None and bound_name != "_":
                snapshot = snapshot_name(bound_name)
                clear_name(bound_name)
                tainted.discard(bound_name)
                url_tainted.discard(bound_name)
            # A nested switch or select opened on
            # the outer case line rides the same
            # statement, so each keyword pushes its
            # own entry at its own depth; collapsing
            # them into the outer entry left the
            # inner clause's declarations registered
            # at the outer depth, leaking them into
            # the inner switch's next clause. The
            # pending clause snapshots register with
            # the entry at the declaration's depth,
            # and a type-switch guard binds the
            # entry whose own header spells it.
            switch_keywords = list(re.finditer(
                r"\b(?:switch|select)\b", switch_line
            ))
            if not switch_keywords:
                type_switch_stack.append([
                    bound_name,
                    brace_depth + 1,
                    "{" in switch_line,
                    snapshot,
                    pending_clause_snapshots
                    if pending_clause_snapshots is not None
                    else {},
                ])
            for index, switch_keyword in enumerate(
                switch_keywords
            ):
                switch_prefix = switch_line[
                    :switch_keyword.start()
                ]
                entry_depth = (
                    brace_depth
                    + switch_prefix.count("{")
                    - switch_prefix.count("}")
                    + 1
                )
                segment_end = (
                    switch_keywords[index + 1].start()
                    if index + 1 < len(switch_keywords)
                    else len(switch_line)
                )
                segment = switch_line[
                    switch_keyword.start():segment_end
                ]
                entry_bound = (
                    bound_name
                    if bound_name is not None
                    and guard is not None
                    and switch_keyword.start()
                    <= guard.start() < segment_end
                    else None
                )
                type_switch_stack.append([
                    entry_bound,
                    entry_depth,
                    "{" in segment,
                    snapshot
                    if entry_bound is not None else None,
                    pending_clause_snapshots
                    if pending_clause_snapshots is not None
                    and pending_clause_depth == entry_depth
                    else {},
                ])
        # Each case or default clause in the
        # statement reseeds the bound name of the
        # switch at its own clause depth, so a
        # nested switch opened on the outer case
        # line neither steals the outer clause's
        # type nor loses its own.
        bound_clauses = []
        for clause_match in re.finditer(
            r"\bcase\s+(.+?)\s*:(?:\s|$)"
            r"|\bdefault\s*:",
            switch_line,
        ):
            clause_prefix = switch_line[
                :clause_match.start()
            ]
            clause_depth = (
                brace_depth
                + clause_prefix.count("{")
                - clause_prefix.count("}")
            )
            clause_entry = next(
                (
                    entry
                    for entry in reversed(
                        type_switch_stack
                    )
                    if entry[0]
                    and entry[1] == clause_depth
                ),
                None,
            )
            if clause_entry is None:
                continue
            content = clause_match.group(1)
            if content is None:
                bound_clauses.append(
                    (clause_entry[0], None, True)
                )
            elif ":=" not in content and "<-" not in content and (
                content.count("{") == content.count("}")
                and content.count("(")
                == content.count(")")
                and content.count("[")
                == content.count("]")
            ):
                bound_clauses.append(
                    (clause_entry[0], content, False)
                )
        if (
            not bound_clauses
            and type_switch_stack
            and type_switch_stack[-1][0]
        ):
            case_types = None
            for case_match in re.finditer(
                r"\bcase\s+(.+?)\s*:(?:\s|$)",
                switch_line,
            ):
                content = case_match.group(1)
                if ":=" in content or "<-" in content:
                    continue
                if (
                    content.count("{") == content.count("}")
                    and content.count("(")
                    == content.count(")")
                    and content.count("[")
                    == content.count("]")
                ):
                    case_types = content
                    break
            is_default = bool(
                re.search(r"\bdefault\s*:", switch_line)
            )
            if case_types is not None or is_default:
                bound_clauses.append((
                    type_switch_stack[-1][0],
                    case_types,
                    is_default,
                ))
        for bound_name, case_types, is_default in (
            bound_clauses
        ):
                if case_types is not None or is_default:
                    scalar: set[str] = set()
                    collection: set[str] = set()
                    channel = None
                    channel_collection = None
                    interface_channel = None
                    interface_channel_collection = None
                    mv_channel = None
                    mv_channel_collection = None
                    mv_entry = None
                    types = (
                        _go_split_args(case_types)
                        if case_types is not None else []
                    )
                    if len(types) == 1:
                        type_text = types[0].strip()
                        plain = _go_param_type_kind(
                            type_text, alias_kinds
                        )
                        if plain is not None:
                            target = (
                                collection if plain[1] else scalar
                            )
                            target.add(plain[0])
                        embedded = _go_embedded_type_kind(
                            type_text, embedded_type_map,
                            alias_kinds, reconcile,
                        )
                        if embedded is not None:
                            target = (
                                collection
                                if embedded[1] else scalar
                            )
                            target.update(embedded[0])
                        channel = _go_channel_element_kinds(
                            type_text,
                            alias_kinds,
                            embedded_type_map,
                            channel_type_map,
                            reconcile,
                        )
                        channel_collection = (
                            _go_channel_collection_element_kinds(
                                type_text,
                                alias_kinds,
                                embedded_type_map,
                                channel_type_map,
                                channel_collection_type_map,
                                reconcile,
                            )
                        )
                        interface_channel = (
                            _go_channel_interface_methods(
                                type_text,
                                interface_type_map,
                                interface_channel_type_map,
                                reconcile,
                            )
                        )
                        interface_channel_collection = (
                            _go_channel_collection_interface_methods(
                                type_text,
                                interface_type_map,
                                interface_channel_type_map,
                                interface_channel_collection_type_map,
                                reconcile,
                            )
                        )
                        mv_channel = _go_channel_method_value(
                            type_text,
                            method_value_type_map,
                            method_value_channel_type_map,
                        )
                        mv_channel_collection = (
                            _go_channel_collection_method_value(
                                type_text,
                                method_value_type_map,
                                method_value_channel_type_map,
                                method_value_channel_collection_type_map,
                            )
                        )
                        mv_entry = _go_method_value_type_entry(
                            type_text, method_value_type_map
                        )
                    for kind_name, names in var_sets.items():
                        if kind_name in scalar:
                            names.add(bound_name)
                        else:
                            names.discard(bound_name)
                    for kind_name, names in (
                        collection_var_sets.items()
                    ):
                        if kind_name in collection:
                            names.add(bound_name)
                        else:
                            names.discard(bound_name)
                    if channel is not None:
                        channel_var_kinds[bound_name] = channel
                    else:
                        channel_var_kinds.pop(bound_name, None)
                    if channel_collection is not None:
                        channel_collection_var_kinds[bound_name] = (
                            channel_collection
                        )
                    else:
                        channel_collection_var_kinds.pop(
                            bound_name, None
                        )
                    if interface_channel is not None:
                        interface_channel_var_methods[
                            bound_name
                        ] = interface_channel
                    else:
                        interface_channel_var_methods.pop(
                            bound_name, None
                        )
                    if interface_channel_collection is not None:
                        interface_channel_collection_var_methods[
                            bound_name
                        ] = interface_channel_collection
                    else:
                        interface_channel_collection_var_methods.pop(
                            bound_name, None
                        )
                    if mv_channel is not None:
                        method_value_channel_var_kinds[
                            bound_name
                        ] = mv_channel
                    else:
                        method_value_channel_var_kinds.pop(
                            bound_name, None
                        )
                    if mv_channel_collection is not None:
                        method_value_channel_collection_var_kinds[
                            bound_name
                        ] = mv_channel_collection
                    else:
                        method_value_channel_collection_var_kinds.pop(
                            bound_name, None
                        )
                    for outer_parse, outer_store in (
                        (
                            parse_channel_channel,
                            channel_channel_var_kinds,
                        ),
                        (
                            parse_channel_channel_collection,
                            channel_channel_collection_var_kinds,
                        ),
                        (
                            parse_interface_channel_channel,
                            interface_channel_channel_var_methods,
                        ),
                        (
                            parse_interface_channel_channel_collection,
                            interface_channel_channel_collection_var_methods,
                        ),
                        (
                            parse_method_value_channel_channel,
                            method_value_channel_channel_var_kinds,
                        ),
                        (
                            parse_method_value_channel_channel_collection,
                            method_value_channel_channel_collection_var_kinds,
                        ),
                        (
                            parse_triple_channel,
                            triple_channel_var_kinds,
                        ),
                        (
                            parse_quad_channel,
                            quad_channel_var_kinds,
                        ),
                        (
                            parse_triple_channel_collection,
                            triple_channel_collection_var_kinds,
                        ),
                        (
                            parse_quad_channel_collection,
                            quad_channel_collection_var_kinds,
                        ),
                        (
                            parse_chan_collection,
                            chan_collection_var_kinds,
                        ),
                        (
                            parse_chan_collection_collection,
                            chan_collection_collection_var_kinds,
                        ),
                        (
                            parse_interface_triple_channel,
                            interface_triple_channel_var_methods,
                        ),
                        (
                            parse_interface_quad_channel,
                            interface_quad_channel_var_methods,
                        ),
                        (
                            parse_interface_triple_channel_collection,
                            interface_triple_channel_collection_var_methods,
                        ),
                        (
                            parse_interface_quad_channel_collection,
                            interface_quad_channel_collection_var_methods,
                        ),
                        (
                            parse_interface_chan_collection,
                            interface_chan_collection_var_methods,
                        ),
                        (
                            parse_interface_chan_collection_collection,
                            interface_chan_collection_collection_var_methods,
                        ),
                        (
                            parse_method_value_triple_channel,
                            method_value_triple_channel_var_kinds,
                        ),
                        (
                            parse_method_value_quad_channel,
                            method_value_quad_channel_var_kinds,
                        ),
                        (
                            parse_method_value_triple_channel_collection,
                            method_value_triple_channel_collection_var_kinds,
                        ),
                        (
                            parse_method_value_quad_channel_collection,
                            method_value_quad_channel_collection_var_kinds,
                        ),
                        (
                            parse_method_value_chan_collection,
                            method_value_chan_collection_var_kinds,
                        ),
                        (
                            parse_method_value_chan_collection_collection,
                            method_value_chan_collection_collection_var_kinds,
                        ),
                    ):
                        outer_entry = (
                            outer_parse(
                                type_text, None, None, None
                            )
                            if len(types) == 1 else None
                        )
                        if outer_entry is not None:
                            outer_store[bound_name] = (
                                outer_entry
                            )
                        else:
                            outer_store.pop(bound_name, None)
                    method_value_vars.pop(bound_name, None)
                    method_value_collection_vars.pop(
                        bound_name, None
                    )
                    if mv_entry is not None:
                        seeded_values = (
                            method_value_collection_vars
                            if mv_entry[2]
                            else method_value_vars
                        )
                        seeded_values[bound_name] = (
                            mv_entry[0], mv_entry[1], False,
                        )
                    interface_entry = None
                    if len(types) == 1:
                        interface_entry = _go_interface_type_entry(
                            types[0].strip(), interface_type_map,
                            reconcile,
                        )
                    if interface_entry is not None:
                        seeded_methods = (
                            interface_collection_vars
                            if interface_entry[1] else interface_vars
                        )
                        seeded_methods[bound_name] = (
                            interface_entry[0]
                        )
                        other_methods = (
                            interface_vars
                            if interface_entry[1]
                            else interface_collection_vars
                        )
                        other_methods.pop(bound_name, None)
                    else:
                        interface_vars.pop(bound_name, None)
                        interface_collection_vars.pop(
                            bound_name, None
                        )
        # Ranging a remembered zip reader's File
        # slice binds each caller-packed entry, so
        # the entry name taints before the sinks
        # below read this statement — a sink riding
        # on the range line itself must see it.
        # The range index is not request data.
        zip_range = _GO_ZIP_RANGE.match(line)
        if zip_range is not None and zip_range.group(3) in zip_vars:
            if zip_range.group(1) != "_":
                tainted.discard(zip_range.group(1))
                url_tainted.discard(zip_range.group(1))
            if zip_range.group(2) != "_":
                tainted.add(zip_range.group(2))
                url_tainted.add(zip_range.group(2))
        # Ranging a remembered collection binds each
        # element, so the element variable is the
        # network value inside the loop; ranging any
        # other collection drops that memory for the
        # name it rebinds.
        collection_range = _GO_COLLECTION_RANGE.match(line)
        if collection_range is not None:
            element_var = collection_range.group(2)
            base = collection_range.group(3)
            range_kind = None
            for kind_name, names in collection_var_sets.items():
                if base in names:
                    range_kind = kind_name
            for kind_name, paths in collection_field_sets.items():
                if base in paths:
                    range_kind = kind_name
            if range_kind is None and "." in base:
                range_kind = field_name_collection_kinds.get(
                    base.rsplit(".", 1)[1]
                )
            embedded_range_kinds = (
                embedded_field_name_collection_kinds.get(
                    base.rsplit(".", 1)[1], ()
                )
                if "." in base else ()
            )
            if element_var != "_":
                method_value_vars.pop(element_var, None)
                method_value_collection_vars.pop(
                    element_var, None
                )
                interface_vars.pop(element_var, None)
                interface_collection_vars.pop(element_var, None)
                channel_var_kinds.pop(element_var, None)
                channel_collection_var_kinds.pop(
                    element_var, None
                )
                interface_channel_var_methods.pop(
                    element_var, None
                )
                interface_channel_collection_var_methods.pop(
                    element_var, None
                )
                for kind_name, names in var_sets.items():
                    if kind_name == range_kind:
                        names.add(element_var)
                    else:
                        names.discard(element_var)
                for embedded_kind in embedded_range_kinds:
                    var_sets[embedded_kind].add(element_var)
                mv_entry = (
                    method_value_collection_vars.get(base)
                    or method_value_collection_fields.get(base)
                )
                if mv_entry is None and "." in base and (
                    base
                    not in method_value_collection_clean_paths
                ):
                    mv_entry = (
                        method_value_collection_field_names.get(
                            base.rsplit(".", 1)[1]
                        )
                    )
                if mv_entry is not None:
                    method_value_vars[element_var] = mv_entry
                mv_channel_entry = (
                    method_value_channel_collection_var_kinds.get(
                        base
                    )
                    or method_value_channel_collection_field_kinds.get(
                        base
                    )
                )
                if mv_channel_entry is None and "." in base:
                    mv_channel_entry = (
                        method_value_channel_collection_field_name_kinds.get(
                            base.rsplit(".", 1)[1]
                        )
                    )
                if mv_channel_entry is not None:
                    method_value_channel_var_kinds[
                        element_var
                    ] = mv_channel_entry
                iface_methods = (
                    interface_collection_vars.get(base)
                    or interface_collection_fields.get(base)
                )
                if iface_methods is None and "." in base:
                    iface_methods = (
                        interface_field_name_collection_methods.get(
                            base.rsplit(".", 1)[1]
                        )
                    )
                if iface_methods is not None:
                    interface_vars[element_var] = iface_methods
                # Ranging a named nested collection
                # binds its inner collection, so
                # ranging the element again binds
                # the sink itself.
                nested_base = nested_collection_expr(base)
                for names in nested_collection_var_sets.values():
                    names.discard(element_var)
                interface_nested_collection_vars.pop(
                    element_var, None
                )
                if nested_base is not None:
                    if nested_base[0] is not None:
                        collection_var_sets[
                            nested_base[0]
                        ].add(element_var)
                    if nested_base[1] is not None:
                        interface_collection_vars[
                            element_var
                        ] = nested_base[1]
                for outer_var, outer_field, outer_name_map, outer_store in (
                    (
                        channel_channel_collection_var_kinds,
                        channel_channel_collection_field_kinds,
                        channel_channel_collection_field_name_kinds,
                        channel_channel_var_kinds,
                    ),
                    (
                        interface_channel_channel_collection_var_methods,
                        interface_channel_channel_collection_field_methods,
                        interface_channel_channel_collection_field_name_methods,
                        interface_channel_channel_var_methods,
                    ),
                    (
                        method_value_channel_channel_collection_var_kinds,
                        method_value_channel_channel_collection_field_kinds,
                        method_value_channel_channel_collection_field_name_kinds,
                        method_value_channel_channel_var_kinds,
                    ),
                    (
                        triple_channel_collection_var_kinds,
                        triple_channel_collection_field_kinds,
                        triple_channel_collection_field_name_kinds,
                        triple_channel_var_kinds,
                    ),
                    (
                        quad_channel_collection_var_kinds,
                        quad_channel_collection_field_kinds,
                        quad_channel_collection_field_name_kinds,
                        quad_channel_var_kinds,
                    ),
                    (
                        chan_collection_collection_var_kinds,
                        chan_collection_collection_field_kinds,
                        chan_collection_collection_field_name_kinds,
                        chan_collection_var_kinds,
                    ),
                    (
                        interface_triple_channel_collection_var_methods,
                        interface_triple_channel_collection_field_methods,
                        interface_triple_channel_collection_field_name_methods,
                        interface_triple_channel_var_methods,
                    ),
                    (
                        interface_quad_channel_collection_var_methods,
                        interface_quad_channel_collection_field_methods,
                        interface_quad_channel_collection_field_name_methods,
                        interface_quad_channel_var_methods,
                    ),
                    (
                        interface_chan_collection_collection_var_methods,
                        interface_chan_collection_collection_field_methods,
                        interface_chan_collection_collection_field_name_methods,
                        interface_chan_collection_var_methods,
                    ),
                    (
                        method_value_triple_channel_collection_var_kinds,
                        method_value_triple_channel_collection_field_kinds,
                        method_value_triple_channel_collection_field_name_kinds,
                        method_value_triple_channel_var_kinds,
                    ),
                    (
                        method_value_quad_channel_collection_var_kinds,
                        method_value_quad_channel_collection_field_kinds,
                        method_value_quad_channel_collection_field_name_kinds,
                        method_value_quad_channel_var_kinds,
                    ),
                    (
                        method_value_chan_collection_collection_var_kinds,
                        method_value_chan_collection_collection_field_kinds,
                        method_value_chan_collection_collection_field_name_kinds,
                        method_value_chan_collection_var_kinds,
                    ),
                ):
                    outer_entry = (
                        outer_var.get(base)
                        or outer_field.get(base)
                    )
                    if outer_entry is None and "." in base:
                        outer_entry = outer_name_map.get(
                            base.rsplit(".", 1)[1]
                        )
                    if outer_entry is not None:
                        outer_store[element_var] = outer_entry
        # Ranging an expression that is no bare
        # remembered name — a literal, make, append,
        # asserted, sliced or helper-returned
        # collection — binds each element exactly
        # as ranging the same collection held in a
        # variable does; it seeded nothing, so the
        # element reached a request-named target
        # clean. The element takes the collection's
        # own classification (network value,
        # embedded struct, interface methods,
        # channel, method value, or a nested
        # collection), another package's or a
        # defined element seeds nothing, and the
        # key or index holds no sink. Ranging
        # request-derived data taints the element
        # (the map key under a single name) for
        # the loop only; the snapshot above
        # restores the outer names at its close.
        expr_range = re.match(
            r"^\s*(?:[A-Za-z_]\w*\s*:\s*)?for\s+([A-Za-z_]\w*)"
            r"(?:\s*,\s*([A-Za-z_]\w*))?"
            r"\s*:?=\s*range\s+(.+)$",
            line,
        )
        if expr_range is not None:
            range_expr = expr_range.group(3).strip()
            body_brace = None
            for brace_match in re.finditer(
                r"[})\]]\s*\{", range_expr
            ):
                body_brace = brace_match
            if body_brace is not None and (
                range_expr[body_brace.end():].strip()
                or range_expr[:body_brace.end() - 1]
                .rstrip().endswith(("}", ")", "]"))
            ):
                range_expr = range_expr[
                    :body_brace.end() - 1
                ].rstrip()
            key_name = expr_range.group(1)
            element_name = expr_range.group(2)
            single_name = element_name is None
            if single_name:
                element_name = key_name
            range_taint, range_url_taint = _go_rhs_taint(
                range_expr, tainted, url_tainted,
                reader_vars, extra_read,
            )
            is_map_expr = bool(re.match(
                r"&?\s*(?:map\s*\[|make\s*\(\s*map\s*\[)",
                range_expr,
            ))
            if key_name != "_" and not single_name:
                tainted.discard(key_name)
                url_tainted.discard(key_name)
            if element_name != "_":
                if single_name and not is_map_expr:
                    # A single name over a slice or
                    # array is its index, and over a
                    # channel its received value,
                    # which the channel walk below
                    # seeds; neither is request data
                    # from the ranged expression.
                    if channel_expr_kinds(
                        range_expr
                    ) is None and (
                        interface_channel_expr_methods(
                            range_expr
                        ) is None
                    ):
                        tainted.discard(element_name)
                        url_tainted.discard(element_name)
                elif range_taint or range_url_taint:
                    if range_taint:
                        tainted.add(element_name)
                    if range_url_taint:
                        url_tainted.add(element_name)
                elif not (
                    zip_range is not None
                    and element_name == zip_range.group(2)
                ):
                    tainted.discard(element_name)
                    url_tainted.discard(element_name)
            if (
                not single_name
                and (
                    collection_range is None
                    # A named collection literal —
                    # range Getters{} — reads as a
                    # bare-name range above, but
                    # its element classification
                    # lives in the literal type; a
                    # trailing body brace alone is
                    # no literal.
                    or "{" in range_expr.rstrip()
                    .removesuffix("{")
                )
                and element_name != "_"
            ):
                kind = collection_kind(range_expr)
                embedded_coll = embedded_rhs_kinds(
                    range_expr
                )[1]
                interface = interface_rhs_methods(
                    range_expr
                )
                channel_coll = (
                    channel_collection_expr_kinds(
                        range_expr
                    )
                )
                iface_channel_coll = (
                    interface_channel_collection_expr_methods(
                        range_expr
                    )
                )
                mv_channel_coll = (
                    method_value_channel_collection_expr(
                        range_expr
                    )
                )
                mv_coll = method_value_collection_kind(
                    range_expr
                )
                nested = re.match(
                    r"&?\s*(?:\[\s*\d*\s*\]"
                    r"|map\s*\[[^\]]+\])\s*"
                    r"(\[\s*\d*\s*\]\s*\*?\s*[\w.]+"
                    r"|map\s*\[[^\]]+\]\s*\*?\s*[\w.]+"
                    r"|[A-Za-z_]\w*)\s*\{",
                    range_expr,
                ) or re.match(
                    r"make\s*\(\s*"
                    r"(?:\[\s*\]|map\s*\[[^\]]+\])\s*"
                    r"(\[\s*\d*\s*\]\s*\*?\s*[\w.]+"
                    r"|map\s*\[[^\]]+\]\s*\*?\s*[\w.]+"
                    r"|[A-Za-z_]\w*)\b",
                    range_expr,
                )
                nested_kind = None
                nested_interface = None
                nested_embedded = None
                if nested is not None:
                    inner = nested.group(1).strip()
                    param = _go_param_type_kind(
                        inner, alias_kinds
                    )
                    if param is not None and param[1]:
                        nested_kind = param[0]
                    entry = _go_interface_type_entry(
                        inner, interface_type_map, reconcile
                    )
                    if entry is not None and entry[1]:
                        nested_interface = entry[0]
                    embedded = _go_embedded_type_kind(
                        inner, embedded_type_map,
                        alias_kinds, reconcile,
                    )
                    if embedded is not None and embedded[1]:
                        nested_embedded = embedded[0]
                named_nested = nested_collection_expr(
                    range_expr
                )
                if named_nested is not None:
                    if named_nested[0] is not None:
                        nested_kind = named_nested[0]
                    if named_nested[1] is not None:
                        nested_interface = named_nested[1]
                clear_name(element_name)
                if kind is not None:
                    var_sets[kind].add(element_name)
                for embedded_kind in embedded_coll:
                    var_sets[embedded_kind].add(
                        element_name
                    )
                if interface is not None and interface[1]:
                    interface_vars[element_name] = (
                        interface[0]
                    )
                if channel_coll is not None:
                    channel_var_kinds[element_name] = (
                        channel_coll
                    )
                if iface_channel_coll is not None:
                    interface_channel_var_methods[
                        element_name
                    ] = iface_channel_coll
                if mv_channel_coll is not None:
                    method_value_channel_var_kinds[
                        element_name
                    ] = mv_channel_coll
                if mv_coll is not None:
                    method_value_vars[element_name] = (
                        mv_coll
                    )
                if nested_kind is not None:
                    collection_var_sets[nested_kind].add(
                        element_name
                    )
                if nested_interface is not None:
                    interface_collection_vars[
                        element_name
                    ] = nested_interface
                if nested_embedded is not None:
                    for embedded_kind in nested_embedded:
                        collection_var_sets[
                            embedded_kind
                        ].add(element_name)
                for outer_classifier, outer_store in (
                    (
                        channel_channel_collection_expr_kinds,
                        channel_channel_var_kinds,
                    ),
                    (
                        interface_channel_channel_collection_expr_methods,
                        interface_channel_channel_var_methods,
                    ),
                    (
                        method_value_channel_channel_collection_expr,
                        method_value_channel_channel_var_kinds,
                    ),
                    (
                        triple_channel_collection_expr_kinds,
                        triple_channel_var_kinds,
                    ),
                    (
                        quad_channel_collection_expr_kinds,
                        quad_channel_var_kinds,
                    ),
                    (
                        chan_collection_collection_expr_kinds,
                        chan_collection_var_kinds,
                    ),
                    (
                        interface_triple_channel_collection_expr_methods,
                        interface_triple_channel_var_methods,
                    ),
                    (
                        interface_quad_channel_collection_expr_methods,
                        interface_quad_channel_var_methods,
                    ),
                    (
                        interface_chan_collection_collection_expr_methods,
                        interface_chan_collection_var_methods,
                    ),
                    (
                        method_value_triple_channel_collection_expr,
                        method_value_triple_channel_var_kinds,
                    ),
                    (
                        method_value_quad_channel_collection_expr,
                        method_value_quad_channel_var_kinds,
                    ),
                    (
                        method_value_chan_collection_collection_expr,
                        method_value_chan_collection_var_kinds,
                    ),
                ):
                    outer_entry = outer_classifier(range_expr)
                    if outer_entry is not None:
                        outer_store[element_name] = outer_entry
            # A map key binds under a single name
            # and as the first of two names, so a
            # network-typed key — or a struct
            # embedding the sink as its key — is
            # the sink inside the loop either way:
            # the unnamed map literal spells the
            # key type out, and a named map type
            # — type Keys map[*http.Client]string
            # — holds exactly that key, so ranging
            # its literal, variable, field or
            # helper result binds the same sink.
            # A single name over a slice or array
            # is its index and seeds nothing here,
            # and the second name keeps whatever
            # the element seeding above bound.
            def seed_range_key(
                name, range_expr=range_expr,
                is_map_expr=is_map_expr,
                var_sets=var_sets,
                interface_vars=interface_vars,
            ):
                if name == "_":
                    return
                key_expr = range_expr.rstrip()
                if key_expr.endswith("{"):
                    candidate = key_expr[:-1].rstrip()
                    if candidate and candidate[-1] not in (
                        "{([,:"
                    ):
                        key_expr = candidate
                named_key = map_key_collection_expr(key_expr)
                if named_key is not None:
                    clear_name(name)
                    for map_kind in named_key[0] or ():
                        var_sets[map_kind].add(name)
                    if named_key[1] is not None:
                        interface_vars[name] = named_key[1]
                elif is_map_expr:
                    key_type = re.match(
                        r"(?:make\s*\(\s*)?&?\s*map\s*"
                        r"\[([^\]]+)\]",
                        range_expr,
                    )
                    if key_type is not None:
                        key_text = key_type.group(1).strip()
                        clear_name(name)
                        param = _go_param_type_kind(
                            key_text, alias_kinds
                        )
                        if param is not None and not param[1]:
                            var_sets[param[0]].add(name)
                        embedded = _go_embedded_type_kind(
                            key_text, embedded_type_map,
                            alias_kinds, reconcile,
                        )
                        if (
                            embedded is not None
                            and not embedded[1]
                        ):
                            for map_kind in embedded[0]:
                                var_sets[map_kind].add(name)
                        entry = _go_interface_type_entry(
                            key_text,
                            interface_type_map, reconcile,
                        )
                        if entry is not None and not entry[1]:
                            interface_vars[name] = entry[0]

            if single_name:
                seed_range_key(element_name)
            elif key_name != element_name:
                seed_range_key(key_name)
        # Ranging a collection of channels binds
        # each channel, so receiving from the range
        # variable holds the value; the index
        # variable holds no channel.
        helper_collection_range = re.match(
            r"^\s*(?:[A-Za-z_]\w*\s*:\s*)?for\s+[A-Za-z_]\w*\s*,\s*"
            r"([A-Za-z_]\w*)\s*:?=\s*range\s+"
            r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
            r"\s*\(.*\)(?:\s*\{.*)?$",
            line,
        )
        if helper_collection_range is not None:
            range_element = helper_collection_range.group(1)
            found_mv = (
                helper_method_value_collection_kinds.get(
                    helper_collection_range.group(2)
                )
            )
            if (
                found_mv is not None
                and found_mv[1] == 0
                and range_element != "_"
            ):
                method_value_vars[range_element] = found_mv[0]
        channel_collection_range = re.match(
            r"^\s*(?:[A-Za-z_]\w*\s*:\s*)?for\s+[A-Za-z_]\w*\s*,\s*"
            r"([A-Za-z_]\w*)\s*:?=\s*range\s+"
            r"(.+?)(?:\s*\{.*)?$",
            line,
        )
        if channel_collection_range is not None:
            range_name = channel_collection_range.group(1)
            found = channel_collection_expr_kinds(
                channel_collection_range.group(2).strip()
            )
            if found is not None and range_name != "_":
                channel_var_kinds[range_name] = found
                method_value_vars.pop(range_name, None)
                for names in var_sets.values():
                    names.discard(range_name)
                for names in collection_var_sets.values():
                    names.discard(range_name)
            interface_found = (
                interface_channel_collection_expr_methods(
                    channel_collection_range.group(2).strip()
                )
            )
            if interface_found is not None and (
                range_name != "_"
            ):
                interface_channel_var_methods[range_name] = (
                    interface_found
                )
                method_value_vars.pop(range_name, None)
            mv_found = method_value_channel_collection_expr(
                channel_collection_range.group(2).strip()
            )
            if mv_found is not None and range_name != "_":
                method_value_channel_var_kinds[range_name] = (
                    mv_found
                )
                method_value_vars.pop(range_name, None)
                method_value_collection_vars.pop(
                    range_name, None
                )
            if range_name != "_":
                for outer_classifier, outer_store in (
                    (
                        channel_channel_collection_expr_kinds,
                        channel_channel_var_kinds,
                    ),
                    (
                        interface_channel_channel_collection_expr_methods,
                        interface_channel_channel_var_methods,
                    ),
                    (
                        method_value_channel_channel_collection_expr,
                        method_value_channel_channel_var_kinds,
                    ),
                    (
                        triple_channel_collection_expr_kinds,
                        triple_channel_var_kinds,
                    ),
                    (
                        quad_channel_collection_expr_kinds,
                        quad_channel_var_kinds,
                    ),
                    (
                        chan_collection_collection_expr_kinds,
                        chan_collection_var_kinds,
                    ),
                    (
                        interface_triple_channel_collection_expr_methods,
                        interface_triple_channel_var_methods,
                    ),
                    (
                        interface_quad_channel_collection_expr_methods,
                        interface_quad_channel_var_methods,
                    ),
                    (
                        interface_chan_collection_collection_expr_methods,
                        interface_chan_collection_var_methods,
                    ),
                    (
                        method_value_triple_channel_collection_expr,
                        method_value_triple_channel_var_kinds,
                    ),
                    (
                        method_value_quad_channel_collection_expr,
                        method_value_quad_channel_var_kinds,
                    ),
                    (
                        method_value_chan_collection_collection_expr,
                        method_value_chan_collection_var_kinds,
                    ),
                ):
                    outer_entry = outer_classifier(
                        channel_collection_range.group(2).strip()
                    )
                    if outer_entry is not None:
                        outer_store[range_name] = outer_entry
        # Ranging a channel binds each received
        # value, so the range variable is the
        # network value inside the loop; ranging a
        # remembered collection with one variable
        # binds only its index, which holds no
        # sink. A select case receiving from the
        # channel, and an if/for/switch init
        # receiving from it, bind the value the
        # same way before the sinks below read the
        # statement.
        channel_range = re.match(
            r"^\s*(?:[A-Za-z_]\w*\s*:\s*)?for\s+([A-Za-z_]\w*)\s*:?=\s*range\s+"
            r"(.+?)(?:\s*\{.*)?$",
            line,
        )
        if channel_range is not None:
            range_name = channel_range.group(1)
            range_expr = channel_range.group(2).strip()
            found = channel_expr_kinds(range_expr)
            interface_found = (
                interface_channel_expr_methods(range_expr)
            )
            if range_name != "_" and (
                interface_found is not None
                and (interface_found[0] or interface_found[1])
            ):
                method_value_vars.pop(range_name, None)
                interface_channel_var_methods.pop(
                    range_name, None
                )
                interface_channel_collection_var_methods.pop(
                    range_name, None
                )
                if interface_found[0]:
                    interface_vars[range_name] = (
                        interface_found[0]
                    )
                    interface_collection_vars.pop(
                        range_name, None
                    )
                else:
                    interface_collection_vars[range_name] = (
                        interface_found[1]
                    )
                    interface_vars.pop(range_name, None)
            if range_name != "_":
                if found is not None:
                    method_value_vars.pop(range_name, None)
                    channel_var_kinds.pop(range_name, None)
                    channel_collection_var_kinds.pop(
                        range_name, None
                    )
                    for kind_name, names in var_sets.items():
                        if kind_name in found[0]:
                            names.add(range_name)
                        else:
                            names.discard(range_name)
                    for kind_name, names in (
                        collection_var_sets.items()
                    ):
                        if kind_name in found[1]:
                            names.add(range_name)
                        else:
                            names.discard(range_name)
                elif any(
                    range_expr in names
                    for names in collection_var_sets.values()
                ) or any(
                    range_expr in paths
                    for paths in collection_field_sets.values()
                ):
                    method_value_vars.pop(range_name, None)
                    channel_var_kinds.pop(range_name, None)
                    channel_collection_var_kinds.pop(
                        range_name, None
                    )
                    for names in var_sets.values():
                        names.discard(range_name)
                    for names in collection_var_sets.values():
                        names.discard(range_name)
            mv_found = method_value_channel_expr(range_expr)
            if mv_found is not None and range_name != "_":
                method_value_channel_var_kinds.pop(
                    range_name, None
                )
                method_value_channel_collection_var_kinds.pop(
                    range_name, None
                )
                if mv_found[0] is not None:
                    method_value_vars[range_name] = mv_found[0]
                else:
                    method_value_vars.pop(range_name, None)
                if mv_found[1] is not None:
                    method_value_collection_vars[range_name] = (
                        mv_found[1]
                    )
                else:
                    method_value_collection_vars.pop(
                        range_name, None
                    )
            if range_name != "_":
                # Ranging a channel of a channel
                # binds the inner channel itself,
                # so receiving from the range name
                # holds what the inner channel
                # receives.
                for outer_classifier, channel_store in (
                    (
                        channel_channel_expr_kinds,
                        channel_var_kinds,
                    ),
                    (
                        interface_channel_channel_expr_methods,
                        interface_channel_var_methods,
                    ),
                    (
                        method_value_channel_channel_expr,
                        method_value_channel_var_kinds,
                    ),
                    (
                        triple_channel_expr_kinds,
                        channel_channel_var_kinds,
                    ),
                    (
                        quad_channel_expr_kinds,
                        triple_channel_var_kinds,
                    ),
                    (
                        chan_collection_expr_kinds,
                        channel_collection_var_kinds,
                    ),
                    (
                        interface_triple_channel_expr_methods,
                        interface_channel_channel_var_methods,
                    ),
                    (
                        interface_quad_channel_expr_methods,
                        interface_triple_channel_var_methods,
                    ),
                    (
                        interface_chan_collection_expr_methods,
                        interface_channel_collection_var_methods,
                    ),
                    (
                        method_value_triple_channel_expr,
                        method_value_channel_channel_var_kinds,
                    ),
                    (
                        method_value_quad_channel_expr,
                        method_value_triple_channel_var_kinds,
                    ),
                    (
                        method_value_chan_collection_expr,
                        method_value_channel_collection_var_kinds,
                    ),
                ):
                    outer_entry = outer_classifier(range_expr)
                    if outer_entry is not None:
                        channel_store[range_name] = outer_entry
        # A one-line select opens and receives in
        # the same statement — select { case cl :=
        # <-ch: cl.Get(v); default: } — under a
        # label, a for/if/else block or a closure
        # the same way, so the case may follow the
        # select opener instead of starting the line.
        case_receive = re.match(
            r"^\s*(?:(?:[A-Za-z_]\w*\s*:\s*)?"
            r"(?:\}?\s*(?:for|else)\s*\{|if[^{}]*\{"
            r"|(?:go\s+|defer\s+)?func\s*\([^)]*\)"
            r"[^{}]*\{)?\s*select\s*\{\s*)?"
            r"case\s+([A-Za-z_]\w*)"
            r"(?:\s*,\s*([A-Za-z_]\w*))?\s*:?=\s*"
            r"(<-.+?)\s*:(?:\s|$|[A-Za-z_}])",
            line,
        )
        init_receive = re.match(
            r"^\s*(?:\}\s*)?(?:else\s+)?"
            r"(?:if|for|switch)\s+([A-Za-z_]\w*)"
            r"(?:\s*,\s*([A-Za-z_]\w*))?\s*:?=\s*"
            r"(<-[^;]+?)(?:;|$)",
            line,
        )
        if init_receive is not None and ":=" in line[
            :line.find("<-", init_receive.start())
        ]:
            # A := init receive shadows the outer
            # names for this statement only; an =
            # receive assigns them and keeps their
            # memory past the statement. An else-if
            # header starts at the outer body depth,
            # which is its own body depth too.
            else_if = re.match(
                r"\s*\}\s*else\s+if\b", line
            )
            init_scope_stack.append([
                brace_depth + (0 if else_if else 1),
                False,
                {
                    name: snapshot_name(name)
                    for name in (
                        init_receive.group(1),
                        init_receive.group(2),
                    )
                    if name and name != "_"
                },
            ])
        # An if/for/switch init binding that is no
        # receive — if cl := &http.Client{}; ...,
        # if cl := mk(); ..., the pair, element,
        # alias, asserted, embedded, channel,
        # collection, interface and method-value
        # spellings — binds the same value inside
        # the statement as the plain assignment
        # does, so it seeds the same memory before
        # the sinks below read the statement; it
        # seeded nothing, and the body reached a
        # request-named target clean. A := binding
        # shadows the outer names for the statement
        # only, restored at its close exactly as an
        # init receive is; an = binding assigns the
        # outer names and keeps their memory past
        # the statement. A receive, a range and a
        # type switch bind through their own paths
        # above and are left to them.
        init_bind = re.match(
            r"^\s*(?:\}\s*)?(?:else\s+)?"
            r"(?:if|for|switch)\s+"
            r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
            r"\s*(:=|=)(?!=)\s*(.+)$",
            line,
        )
        if init_bind is not None:
            init_rhs = init_bind.group(3).strip()
            if (
                not init_rhs.startswith("<-")
                and not re.match(r"range\b", init_rhs)
                and ".(type)" not in init_rhs
            ):
                init_names = [
                    name.strip()
                    for name in init_bind.group(1).split(",")
                ]
                if init_bind.group(2) == ":=":
                    else_if = re.match(
                        r"\s*\}\s*else\s+if\b", line
                    )
                    init_scope_stack.append([
                        brace_depth + (0 if else_if else 1),
                        False,
                        {
                            name: snapshot_name(name)
                            for name in init_names
                            if name and name != "_"
                        },
                    ])
                seed_network_names(init_names, init_rhs)
                seed_taint_names(
                    init_names,
                    _go_statements(init_rhs)[0]
                    if _go_statements(init_rhs) else init_rhs,
                )
        for receive_match in (case_receive, init_receive):
            if receive_match is None:
                continue
            if (
                receive_match is case_receive
                and type_switch_stack
                and len(type_switch_stack[-1]) > 4
                and type_switch_stack[-1][4] is not None
                and ":=" in line[
                    :line.find("<-", receive_match.start())
                ]
            ):
                # A := receive shadows the outer name
                # for this clause; an = receive
                # assigns it and keeps its memory.
                for name in (
                    receive_match.group(1),
                    receive_match.group(2),
                ):
                    if (
                        name and name != "_"
                        and name not in (
                            type_switch_stack[-1][4]
                        )
                    ):
                        type_switch_stack[-1][4][name] = (
                            snapshot_name(name)
                        )
            received = receive_kinds(receive_match.group(3))
            if received is None:
                continue
            mv_received = receive_method_value(
                receive_match.group(3)
            )
            interface_received = receive_interface_methods(
                receive_match.group(3)
            )
            if interface_received is not None:
                # The received value replaces whatever
                # interface memory the name held: an
                # empty receive clears it, so a case
                # shadowing an outer client with
                # another package's value stays clean
                # inside the clause.
                for index, receive_name in enumerate((
                    receive_match.group(1),
                    receive_match.group(2),
                )):
                    if not receive_name or (
                        receive_name == "_"
                    ):
                        continue
                    if index == 0 and interface_received[0]:
                        interface_vars[receive_name] = (
                            interface_received[0]
                        )
                        interface_collection_vars.pop(
                            receive_name, None
                        )
                    elif index == 0 and interface_received[1]:
                        interface_collection_vars[
                            receive_name
                        ] = interface_received[1]
                        interface_vars.pop(receive_name, None)
                    else:
                        interface_vars.pop(receive_name, None)
                        interface_collection_vars.pop(
                            receive_name, None
                        )
            for index, name in enumerate((
                receive_match.group(1),
                receive_match.group(2),
            )):
                if not name or name == "_":
                    continue
                tainted.discard(name)
                url_tainted.discard(name)
                method_value_vars.pop(name, None)
                method_value_collection_vars.pop(name, None)
                if index == 0 and mv_received is not None:
                    if mv_received[0] is not None:
                        method_value_vars[name] = mv_received[0]
                    if mv_received[1] is not None:
                        method_value_collection_vars[name] = (
                            mv_received[1]
                        )
                channel_var_kinds.pop(name, None)
                channel_collection_var_kinds.pop(name, None)
                interface_channel_var_methods.pop(name, None)
                interface_channel_collection_var_methods.pop(
                    name, None
                )
                method_value_channel_var_kinds.pop(name, None)
                method_value_channel_collection_var_kinds.pop(
                    name, None
                )
                channel_channel_var_kinds.pop(name, None)
                channel_channel_collection_var_kinds.pop(
                    name, None
                )
                interface_channel_channel_var_methods.pop(
                    name, None
                )
                interface_channel_channel_collection_var_methods.pop(
                    name, None
                )
                method_value_channel_channel_var_kinds.pop(
                    name, None
                )
                method_value_channel_channel_collection_var_kinds.pop(
                    name, None
                )
                triple_channel_var_kinds.pop(name, None)
                quad_channel_var_kinds.pop(name, None)
                triple_channel_collection_var_kinds.pop(name, None)
                quad_channel_collection_var_kinds.pop(name, None)
                chan_collection_var_kinds.pop(name, None)
                chan_collection_collection_var_kinds.pop(name, None)
                interface_triple_channel_var_methods.pop(name, None)
                interface_quad_channel_var_methods.pop(name, None)
                interface_triple_channel_collection_var_methods.pop(name, None)
                interface_quad_channel_collection_var_methods.pop(name, None)
                interface_chan_collection_var_methods.pop(name, None)
                interface_chan_collection_collection_var_methods.pop(name, None)
                method_value_triple_channel_var_kinds.pop(name, None)
                method_value_quad_channel_var_kinds.pop(name, None)
                method_value_triple_channel_collection_var_kinds.pop(name, None)
                method_value_quad_channel_collection_var_kinds.pop(name, None)
                method_value_chan_collection_var_kinds.pop(name, None)
                method_value_chan_collection_collection_var_kinds.pop(name, None)
                if index == 0:
                    # Receiving from a channel of a
                    # channel binds the inner
                    # channel, exactly as the plain
                    # assignment of the same receive
                    # does.
                    for classifier, store in (
                        (
                            channel_expr_kinds,
                            channel_var_kinds,
                        ),
                        (
                            interface_channel_expr_methods,
                            interface_channel_var_methods,
                        ),
                        (
                            method_value_channel_expr,
                            method_value_channel_var_kinds,
                        ),
                        (
                            channel_channel_expr_kinds,
                            channel_channel_var_kinds,
                        ),
                        (
                            interface_channel_channel_expr_methods,
                            interface_channel_channel_var_methods,
                        ),
                        (
                            method_value_channel_channel_expr,
                            method_value_channel_channel_var_kinds,
                        ),
                        (
                            channel_collection_expr_kinds,
                            channel_collection_var_kinds,
                        ),
                        (
                            interface_channel_collection_expr_methods,
                            interface_channel_collection_var_methods,
                        ),
                        (
                            method_value_channel_collection_expr,
                            method_value_channel_collection_var_kinds,
                        ),
                        (
                            triple_channel_expr_kinds,
                            triple_channel_var_kinds,
                        ),
                        (
                            interface_triple_channel_expr_methods,
                            interface_triple_channel_var_methods,
                        ),
                        (
                            method_value_triple_channel_expr,
                            method_value_triple_channel_var_kinds,
                        ),
                    ):
                        found_entry = classifier(
                            receive_match.group(3)
                        )
                        if found_entry is not None:
                            store[name] = found_entry
                for kind_name, names in var_sets.items():
                    if index == 0 and kind_name in received[0]:
                        names.add(name)
                    else:
                        names.discard(name)
                for kind_name, names in (
                    collection_var_sets.items()
                ):
                    if index == 0 and kind_name in received[1]:
                        names.add(name)
                    else:
                        names.discard(name)
        # A multi-line cache options literal: fields
        # arriving while it is unclosed are read at
        # its top level only, so a nested literal's
        # same-named field stays out. A tainted
        # target field remembers the variable for
        # the client construction, or flags an
        # inline literal on the field line itself.
        brace_text = _GO_STRING_LITERAL.sub('""', line)
        brace_delta = brace_text.count("{") - brace_text.count("}")
        if pending_cache_opts:
            pending_name, pending_depth = pending_cache_opts[-1][:2]
            in_slice = pending_cache_opts[-1][2]
            slice_assign = pending_cache_opts[-1][3]
            target_tainted = (
                pending_depth == 1
                and not slice_assign
                and any(
                    _go_arg_output_tainted(
                        field.group(1), tainted, reader_vars, extra_read
                    )
                    for field in _GO_CACHE_TARGET_FIELD.finditer(line)
                )
            ) or (
                pending_depth == 2
                and in_slice
                and _go_arg_output_tainted(
                    line, tainted, reader_vars, extra_read
                )
            )
            if target_tainted:
                if pending_name is not None:
                    cache_target_vars.add(pending_name)
                elif (
                    "Database connection string from request input",
                    line_no,
                ) not in seen:
                    seen.add(
                        (
                            "Database connection string "
                            "from request input",
                            line_no,
                        )
                    )
                    findings.append(
                        Finding(
                            "source",
                            "Database connection string "
                            "from request input",
                            "high",
                            f"{source}:{line_no}",
                            "Connect only with a fixed driver and "
                            "connection string; never let request "
                            "data name the database server.",
                        )
                    )
            if (
                pending_depth == 1
                and not slice_assign
                and _GO_CACHE_TARGET_SLICE_OPEN.search(line)
                and brace_delta > 0
            ):
                pending_cache_opts[-1][2] = True
            pending_cache_opts[-1][1] = pending_depth + brace_delta
            if pending_cache_opts[-1][1] <= 1:
                pending_cache_opts[-1][2] = False
            if pending_cache_opts[-1][1] <= (1 if slice_assign else 0):
                pending_cache_opts.pop()
        else:
            assign_open = _GO_ASSIGN.match(line)
            inline_open = _GO_CACHE_CLIENT_SINK.search(line)
            literal_open = _GO_CACHE_OPTIONS_LITERAL_ANY.search(line)
            slice_open = bool(
                _GO_CACHE_TARGET_SLICE_OPEN.search(line)
                and brace_delta > 1
            )
            field_assign = _GO_CACHE_TARGET_FIELD_ASSIGN.match(line)
            if (
                assign_open is not None
                and _GO_CACHE_OPTIONS_LITERAL.match(
                    assign_open.group(2).strip()
                )
                and brace_delta > 0
            ):
                pending_cache_opts.append(
                    [assign_open.group(1), brace_delta, slice_open, False]
                )
            elif (
                inline_open is not None
                and literal_open is not None
                and literal_open.start() > inline_open.start()
                and brace_delta > 0
            ):
                pending_cache_opts.append(
                    [None, brace_delta, slice_open, False]
                )
            elif (
                field_assign is not None
                and _GO_CACHE_TARGET_SLICE_OPEN.search(line)
                and brace_delta > 0
            ):
                pending_cache_opts.append(
                    [field_assign.group(1), 1 + brace_delta, True, True]
                )
        for match in _GO_HTTP_SINK_CALL.finditer(line):
            args = _go_split_args(line[match.end():])
            if args and _go_arg_tainted(
                args[0],
                url_tainted,
                url_build_guarded=True,
                reader_vars=reader_vars, extra_read=extra_read,
            ) and (
                "SSRF-prone dynamic URL",
                line_no,
            ) not in seen:
                seen.add(("SSRF-prone dynamic URL", line_no))
                findings.append(
                    Finding(
                        "source",
                        "SSRF-prone dynamic URL",
                        "high",
                        f"{source}:{line_no}",
                        "Build request URLs from validated parts; "
                        "never interpolate untrusted input into the URL.",
                    )
                )
        # A sink reached directly on a type-asserted
        # value — x.(*http.Client).Get(v),
        # x.([]*net.Dialer)[0].Dial(...) — or on an
        # anonymous struct literal embedding the
        # value — (struct { *http.Client }{}).Get(v)
        # — names its receiver type inline, so it is
        # collected here once for both sink families
        # below. The asserted or literal type must
        # be the value (or a struct embedding it)
        # and the method must belong to that kind;
        # another type, a defined type and a method
        # of another family stay clean.
        direct_sink_args: list[tuple[str, str, list[str]]] = []
        for match in re.finditer(
            r"\.\(\s*([^()]+?)\s*\)\s*(\[[^\]]*\])?\s*"
            r"\.(Get|Post|Head|PostForm|DialContext|Dial"
            r"|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            type_text, index, method = match.groups()
            kinds: set[str] = set()
            plain = _go_param_type_kind(type_text, alias_kinds)
            if plain is not None and plain[1] == bool(index):
                kinds.add(plain[0])
            embedded = _go_embedded_type_kind(
                type_text, embedded_type_map, alias_kinds
            )
            if embedded is not None and embedded[1] == bool(
                index
            ):
                kinds.update(embedded[0])
            interface_entry = _go_interface_type_entry(
                type_text, interface_type_map
            )
            if interface_entry is not None and (
                interface_entry[1] == bool(index)
            ):
                kinds.update(
                    kind
                    for kind, name in interface_entry[0]
                    if name == method
                )
            anon_body = re.search(
                r"struct\s*\{(.*)\}\s*$",
                type_text.strip(),
                re.DOTALL,
            )
            if anon_body is not None:
                ambiguous = (
                    _go_struct_body_ambiguous_methods(
                        anon_body.group(1), text,
                        alias_kinds, embedded_type_map,
                        interface_type_map,
                    )
                )
                kinds = {
                    kind for kind in kinds
                    if (kind, method) not in ambiguous
                }
            args = _go_split_args(line[match.end():])
            for kind in kinds:
                if _GO_EMBEDDED_METHOD_KINDS.get(method) == kind:
                    direct_sink_args.append((kind, method, args))
        for match in re.finditer(
            r"\(?\s*&?\s*"
            r"((?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])\s*\*?\s*)?"
            r"(struct\s*\{(?:[^{}]|\{[^{}]*\})*\})"
            r"\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"\s*(\[[^\]]*\])?\s*\)?\s*"
            r"\.(Get|Post|Head|PostForm|DialContext|Dial"
            r"|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            collection_prefix, type_text, index, method = (
                match.groups()
            )
            if bool(collection_prefix) != bool(index):
                continue
            embedded = _go_embedded_type_kind(
                type_text, embedded_type_map, alias_kinds
            )
            interface_entry = _go_interface_type_entry(
                type_text, interface_type_map
            )
            if embedded is None and interface_entry is None:
                continue
            args = _go_split_args(line[match.end():])
            kinds = set(embedded[0]) if embedded else set()
            if interface_entry is not None:
                kinds.update(
                    kind
                    for kind, name in interface_entry[0]
                    if name == method
                )
            anon_body = re.fullmatch(
                r"struct\s*\{(.*)\}", type_text.strip(),
                re.DOTALL,
            )
            if anon_body is not None:
                ambiguous = (
                    _go_struct_body_ambiguous_methods(
                        anon_body.group(1), text,
                        alias_kinds, embedded_type_map,
                        interface_type_map,
                    )
                )
                kinds = {
                    kind for kind in kinds
                    if (kind, method) not in ambiguous
                }
            for kind in kinds:
                if _GO_EMBEDDED_METHOD_KINDS.get(method) == kind:
                    direct_sink_args.append((kind, method, args))
        # A sink reached directly on a channel
        # receive — (<-ch).Get(v), (<-ch)[0].Dial
        # — names its channel inline, so it joins
        # the direct sinks above; the received
        # element (or its element, with an index)
        # must be the value and the method must
        # belong to that kind.
        for match in re.finditer(
            r"\(\s*(<-.+?)\)\s*(\[[^\]]*\])?\s*"
            r"\.(Get|Post|Head|PostForm|DialContext|Dial"
            r"|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            received = receive_kinds(match.group(1))
            if received is None:
                continue
            kinds = (
                received[1] if match.group(2)
                else received[0]
            )
            method = match.group(3)
            args = _go_split_args(line[match.end():])
            for kind in kinds:
                if _GO_EMBEDDED_METHOD_KINDS.get(method) == kind:
                    direct_sink_args.append((kind, method, args))
            interface_received = receive_interface_methods(
                match.group(1)
            )
            if interface_received is not None:
                methods = (
                    interface_received[1]
                    if match.group(2)
                    else interface_received[0]
                )
                needed = _GO_EMBEDDED_METHOD_KINDS[method]
                if (needed, method) in methods:
                    direct_sink_args.append((
                        needed, method, args
                    ))
        # An interface sink — g.Get(v) where g holds
        # an interface carrying the exact signature,
        # a field, element or helper result of one,
        # or a literal of a struct embedding one —
        # is collected with the direct sinks; only
        # the method the interface declares counts.
        for match in re.finditer(
            r"(?<![\w.])([A-Za-z_]\w*"
            r"(?:\.[A-Za-z_]\w*)*)(\[[^\]]*\])?"
            r"\.(Get|Post|Head|PostForm|DialContext|Dial"
            r"|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            receiver, index, method = match.groups()
            needed = _GO_EMBEDDED_METHOD_KINDS[method]
            methods = None
            if index:
                methods = interface_collection_vars.get(
                    receiver
                ) or interface_collection_fields.get(receiver)
                if methods is None and "." in receiver:
                    methods = (
                        interface_field_name_collection_methods.get(
                            receiver.rsplit(".", 1)[1]
                        )
                    )
            elif "." in receiver:
                methods = interface_fields.get(receiver)
                if methods is None:
                    methods = (
                        interface_field_name_methods.get(
                            receiver.rsplit(".", 1)[1]
                        )
                    )
            else:
                methods = interface_vars.get(receiver)
            if methods is not None and (
                needed, method
            ) in methods:
                direct_sink_args.append((
                    needed,
                    method,
                    _go_split_args(line[match.end():]),
                ))
        for match in re.finditer(
            r"(?<![\w.])(?:[A-Za-z_]\w*\.)?"
            r"([A-Za-z_]\w*)\s*\([^()]*\)"
            r"(\[[^\]]*\])?"
            r"\.(Get|Post|Head|PostForm|DialContext|Dial"
            r"|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            name, index, method = match.groups()
            needed = _GO_EMBEDDED_METHOD_KINDS[method]
            found = helper_interface_methods.get(name)
            if (
                found is not None
                and found[1] == 0
                and found[2] == bool(index)
                and (needed, method) in found[0]
            ):
                direct_sink_args.append((
                    needed,
                    method,
                    _go_split_args(line[match.end():]),
                ))
        for match in re.finditer(
            r"\(?\s*&?\s*([A-Za-z_]\w*)"
            r"(?:\[[^\]]*\])?\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"\s*(\[[^\]]*\])?\s*\)?"
            r"\.(Get|Post|Head|PostForm|DialContext|Dial"
            r"|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            name, index, method = match.groups()
            needed = _GO_EMBEDDED_METHOD_KINDS[method]
            entry = interface_type_map.get(name)
            if (
                entry is not None
                and entry[1] == bool(index)
                and (needed, method) in entry[0]
            ):
                direct_sink_args.append((
                    needed,
                    method,
                    _go_split_args(line[match.end():]),
                ))
        # A method value call — get(v) where get was
        # taken from a remembered value, a field
        # holding one, or a method expression on
        # the type — is the sink under a plain
        # name, collected here once for both sink
        # families below. The receiver rides as
        # the first argument only for a method
        # expression, shifting the target index.
        method_value_calls: list[
            tuple[str, str, list[str], bool]
        ] = []
        for match in re.finditer(
            r"\(\s*(<-.+?)\)\s*(\[[^\]]*\])?\s*\(",
            line,
        ):
            mv_received = receive_method_value(match.group(1))
            if mv_received is None:
                continue
            entry = (
                mv_received[1] if match.group(2)
                else mv_received[0]
            )
            if entry is not None:
                method_value_calls.append((
                    entry[0],
                    entry[1],
                    _go_split_args(line[match.end():]),
                    entry[2],
                ))
        for match in re.finditer(
            r"(?<![\w.])([A-Za-z_]\w*)\s*\(", line
        ):
            entry = method_value_vars.get(match.group(1))
            if entry is not None:
                method_value_calls.append((
                    entry[0],
                    entry[1],
                    _go_split_args(line[match.end():]),
                    entry[2],
                ))
        for match in re.finditer(
            r"(?<![\w.])"
            r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)\s*\(",
            line,
        ):
            path = match.group(1)
            entry = method_value_fields.get(path)
            if entry is None and (
                path not in method_value_clean_paths
            ):
                entry = method_value_field_names.get(
                    path.rsplit(".", 1)[1]
                )
            if entry is None:
                receiver, _dot, method = path.rpartition(".")
                needed = _GO_EMBEDDED_METHOD_KINDS.get(method)
                if needed is None:
                    continue
                type_kinds: set[str] = set()
                if receiver in _GO_NETWORK_TYPES:
                    type_kinds.add(
                        _GO_NETWORK_TYPES[receiver]
                    )
                elif re.fullmatch(
                    r"[A-Za-z_]\w*", receiver
                ) and not any(
                    receiver in names
                    for names in var_sets.values()
                ):
                    alias = alias_kinds.get(receiver)
                    if alias is not None and not alias[1]:
                        type_kinds.add(alias[0])
                    embedded_entry = embedded_type_map.get(
                        receiver
                    )
                    if (
                        embedded_entry is not None
                        and not embedded_entry[1]
                    ):
                        type_kinds.update(embedded_entry[0])
                if needed not in type_kinds:
                    continue
                entry = (needed, method, True)
            method_value_calls.append((
                entry[0],
                entry[1],
                _go_split_args(line[match.end():]),
                entry[2],
            ))
        for match in re.finditer(
            r"(?<![\w.])([A-Za-z_]\w*"
            r"(?:\.[A-Za-z_]\w*)*)\[[^\]]*\]\s*\(",
            line,
        ):
            base = match.group(1)
            entry = method_value_collection_vars.get(base)
            if entry is None:
                entry = method_value_collection_fields.get(base)
            if entry is None and "." in base and (
                base not in method_value_collection_clean_paths
            ):
                entry = (
                    method_value_collection_field_names.get(
                        base.rsplit(".", 1)[1]
                    )
                )
            if entry is not None:
                method_value_calls.append((
                    entry[0],
                    entry[1],
                    _go_split_args(line[match.end():]),
                    entry[2],
                ))
        for match in re.finditer(
            r"(?<![\w.])(?:[A-Za-z_]\w*\.)?"
            r"([A-Za-z_]\w*)\s*\([^()]*\)"
            r"\[[^\]]*\]\s*\(",
            line,
        ):
            found = helper_method_value_collection_kinds.get(
                match.group(1)
            )
            if found is not None and found[1] == 0:
                entry = found[0]
                method_value_calls.append((
                    entry[0],
                    entry[1],
                    _go_split_args(line[match.end():]),
                    entry[2],
                ))
        for match in re.finditer(
            r"(?:\[\s*\d*\s*\]|map\s*\[[^\]]+\])"
            r"\s*func\s*\([^)]*\)[^{]*\{([^{}]*)\}"
            r"\s*\[[^\]]*\]\s*\(",
            line,
        ):
            for part in _go_split_args(match.group(1)):
                keyed = re.match(
                    r"(?:\"[^\"]*\"|`[^`]*`|\d+"
                    r"|[A-Za-z_]\w*)\s*:\s*(.+)$",
                    part.strip(),
                    re.DOTALL,
                )
                element = (
                    keyed.group(1).strip()
                    if keyed is not None else part.strip()
                )
                entry = method_value_kind(element)
                if entry is not None:
                    method_value_calls.append((
                        entry[0],
                        entry[1],
                        _go_split_args(line[match.end():]),
                        entry[2],
                    ))
                    break
        for match in re.finditer(
            r"\(\s*\*?\s*"
            r"(http\.Client|net\.Dialer|net\.Resolver"
            r"|[A-Za-z_]\w*(?:\[[^\]]*\])?)\s*\)\s*"
            r"\.(Get|Post|Head|PostForm|DialContext|Dial"
            r"|LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            receiver, method = match.group(1), match.group(2)
            needed = _GO_EMBEDDED_METHOD_KINDS[method]
            type_kinds = set()
            if receiver in _GO_NETWORK_TYPES:
                type_kinds.add(_GO_NETWORK_TYPES[receiver])
            else:
                name = receiver.split("[")[0]
                if not any(
                    name in names for names in var_sets.values()
                ):
                    alias = alias_kinds.get(name)
                    if alias is not None and not alias[1]:
                        type_kinds.add(alias[0])
                    embedded_entry = embedded_type_map.get(name)
                    if (
                        embedded_entry is not None
                        and not embedded_entry[1]
                    ):
                        type_kinds.update(embedded_entry[0])
            if needed in type_kinds:
                method_value_calls.append((
                    needed,
                    method,
                    _go_split_args(line[match.end():]),
                    True,
                ))
        # No url_build_guarded and no call-read
        # stand-down here: no call-site pattern owns
        # an arbitrary receiver, so a concatenated
        # URL or an inline request read handed to a
        # remembered client must flag here or nowhere.
        http_client_args: list[str] = [
            args[0]
            for kind, _method, args in direct_sink_args
            if kind == "client" and args
        ]
        http_client_args.extend(
            args[1 if shift else 0]
            for kind, _method, args, shift
            in method_value_calls
            if kind == "client"
            and len(args) > (1 if shift else 0)
        )
        for match in _GO_HTTP_CLIENT_VAR_SINK.finditer(line):
            if match.group(1) in http_client_vars:
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        for match in _GO_HTTP_CLIENT_INLINE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if args:
                http_client_args.append(args[0])
        for match in (
            _GO_HTTP_CLIENT_ALIAS_INLINE_SINK.finditer(line)
        ):
            if alias_kinds.get(match.group(1)) == (
                "client", False, False
            ):
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        for match in _GO_HTTP_CLIENT_FIELD_SINK.finditer(line):
            path = match.group(1)
            if path in http_client_fields or (
                field_name_kinds.get(path.rsplit(".", 1)[1])
                == "client"
            ) or embedded_field_known(path, "client"):
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        for match in _GO_HTTP_CLIENT_HELPER_SINK.finditer(line):
            if helper_kinds.get(match.group(1)) == (
                "client", 0
            ) or embedded_helper_known(match.group(1), "client"):
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        for match in _GO_HTTP_CLIENT_ELEMENT_SINK.finditer(line):
            if match.group(1) in http_client_collection_vars:
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        for match in (
            _GO_HTTP_CLIENT_FIELD_ELEMENT_SINK.finditer(line)
        ):
            path = match.group(1)
            if path in http_client_collection_fields or (
                field_name_collection_kinds.get(
                    path.rsplit(".", 1)[1]
                ) == "client"
            ) or embedded_field_known(
                path, "client", collection=True
            ):
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        for match in (
            _GO_HTTP_CLIENT_INLINE_ELEMENT_SINK.finditer(line)
        ):
            args = _go_split_args(line[match.end():])
            if args:
                http_client_args.append(args[0])
        for match in (
            _GO_HTTP_CLIENT_HELPER_ELEMENT_SINK.finditer(line)
        ):
            if helper_collection_kinds.get(match.group(1)) == (
                "client", 0
            ) or embedded_helper_known(
                match.group(1), "client", collection=True
            ):
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        for match in re.finditer(
            r"\(?\s*&?\s*([A-Za-z_]\w*)"
            r"(?:\[[^\]]*\])?\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"\s*\)?\s*\.(?:Get|Post|Head|PostForm)\s*\(",
            line,
        ):
            entry = embedded_type_map.get(match.group(1))
            if entry is not None and "client" in entry[0] \
                    and not entry[1]:
                args = _go_split_args(line[match.end():])
                if args:
                    http_client_args.append(args[0])
        if any(
            _go_arg_tainted(
                arg,
                url_tainted,
                reader_vars=reader_vars,
                extra_read=extra_read,
            )
            or _GO_CALL_READ.search(arg)
            for arg in http_client_args
        ) and ("SSRF-prone dynamic URL", line_no) not in seen:
            seen.add(("SSRF-prone dynamic URL", line_no))
            findings.append(
                Finding(
                    "source",
                    "SSRF-prone dynamic URL",
                    "high",
                    f"{source}:{line_no}",
                    "Build request URLs from validated parts; "
                    "never interpolate untrusted input into the URL.",
                )
            )
        for pattern, url_index in (
            (_GO_NEW_REQUEST_CALL, 1),
            (_GO_NEW_REQUEST_CTX_CALL, 2),
        ):
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if (
                    len(args) > url_index
                    and _go_arg_tainted(
                        args[url_index],
                        url_tainted,
                        url_build_guarded=True,
                        reader_vars=reader_vars, extra_read=extra_read,
                    )
                    and ("SSRF-prone dynamic URL", line_no) not in seen
                ):
                    seen.add(("SSRF-prone dynamic URL", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "SSRF-prone dynamic URL",
                            "high",
                            f"{source}:{line_no}",
                            "Build request URLs from validated parts; "
                            "never interpolate untrusted input into the URL.",
                        )
                    )
        # Alternate-client URL sinks, collected as
        # (argument index) hits so each spelling
        # shares the one SSRF finding below.
        alt_url_args: list[str] = []
        for match in _GO_FAST_HTTP_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if len(args) > 1:
                alt_url_args.append(args[1])
        for match in _GO_FAST_CLIENT_SINK.finditer(line):
            if match.group(1) in fast_client_vars:
                args = _go_split_args(line[match.end():])
                if len(args) > 1:
                    alt_url_args.append(args[1])
        for match in _GO_FAST_REQUEST_SINK.finditer(line):
            receiver = match.group(1) or match.group(2)
            if receiver in fast_request_vars:
                args = _go_split_args(line[match.end():])
                if args:
                    alt_url_args.append(args[0])
        for match in _GO_RESTY_CHAIN_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            index = 1 if match.group(1) == "Execute" else 0
            if len(args) > index:
                alt_url_args.append(args[index])
        for match in _GO_RESTY_CLIENT_SINK.finditer(line):
            if match.group(1) in resty_client_vars:
                args = _go_split_args(line[match.end():])
                index = 1 if match.group(2) == "Execute" else 0
                if len(args) > index:
                    alt_url_args.append(args[index])
        for match in _GO_RESTY_REQUEST_SINK.finditer(line):
            if match.group(1) in resty_request_vars:
                args = _go_split_args(line[match.end():])
                index = 1 if match.group(2) == "Execute" else 0
                if len(args) > index:
                    alt_url_args.append(args[index])
        for match in _GO_RESTY_BASE_CHAIN_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if args:
                alt_url_args.append(args[0])
        for match in _GO_RESTY_BASE_SINK.finditer(line):
            if match.group(1) in resty_client_vars:
                args = _go_split_args(line[match.end():])
                if args:
                    alt_url_args.append(args[0])
        # No url_build_guarded here: that stand-down
        # exists only where a call-site pattern owns
        # the https-build shape (http.Get and
        # friends). No call-site pattern covers the
        # alternate clients, so a concatenated or
        # formatted base URL — SetBaseURL(
        # "https://" + v) — must flag here or nowhere.
        if any(
            _go_arg_tainted(
                arg,
                url_tainted,
                reader_vars=reader_vars,
                extra_read=extra_read,
            )
            for arg in alt_url_args
        ) and ("SSRF-prone dynamic URL", line_no) not in seen:
            seen.add(("SSRF-prone dynamic URL", line_no))
            findings.append(
                Finding(
                    "source",
                    "SSRF-prone dynamic URL",
                    "high",
                    f"{source}:{line_no}",
                    "Build request URLs from validated parts; "
                    "never interpolate untrusted input into the URL.",
                )
            )
        for pattern, addr_index in (
            (_GO_DIAL_SINK, 1),
            (_GO_DIAL_WITH_DIALER_SINK, 2),
            (_GO_LOOKUP_SINK, 0),
            (_GO_RESOLVER_LOOKUP_SINK, 1),
        ):
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if (
                    len(args) > addr_index
                    and _go_arg_output_tainted(
                        args[addr_index],
                        tainted | url_tainted,
                        reader_vars,
                        extra_read,
                    )
                    and (
                        "SSRF-prone dynamic network address",
                        line_no,
                    )
                    not in seen
                ):
                    seen.add(
                        ("SSRF-prone dynamic network address", line_no)
                    )
                    findings.append(
                        Finding(
                            "source",
                            "SSRF-prone dynamic network address",
                            "high",
                            f"{source}:{line_no}",
                            "Dial and resolve only fixed or "
                            "allow-listed addresses; never let "
                            "request data name the host.",
                        )
                    )
        for match in _GO_DIALER_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            addr_index = 2 if match.group(1) == "DialContext" else 1
            if (
                len(args) > addr_index
                and _go_arg_output_tainted(
                    args[addr_index],
                    tainted | url_tainted,
                    reader_vars,
                    extra_read,
                )
                and (
                    "SSRF-prone dynamic network address",
                    line_no,
                )
                not in seen
            ):
                seen.add(
                    ("SSRF-prone dynamic network address", line_no)
                )
                findings.append(
                    Finding(
                        "source",
                        "SSRF-prone dynamic network address",
                        "high",
                        f"{source}:{line_no}",
                        "Dial and resolve only fixed or "
                        "allow-listed addresses; never let "
                        "request data name the host.",
                    )
                )
        network_args: list[str] = []
        for match in _GO_DIALER_VAR_SINK.finditer(line):
            if match.group(1) in dialer_vars:
                args = _go_split_args(line[match.end():])
                index = 2 if match.group(2) == "DialContext" else 1
                if len(args) > index:
                    network_args.append(args[index])
        for match in _GO_DIALER_INLINE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            index = 2 if match.group(1) == "DialContext" else 1
            if len(args) > index:
                network_args.append(args[index])
        for match in _GO_DIALER_ALIAS_INLINE_SINK.finditer(line):
            if alias_kinds.get(match.group(1)) != (
                "dialer", False, False
            ):
                continue
            args = _go_split_args(line[match.end():])
            index = 2 if match.group(2) == "DialContext" else 1
            if len(args) > index:
                network_args.append(args[index])
        for match in _GO_RESOLVER_ALIAS_INLINE_SINK.finditer(line):
            if alias_kinds.get(match.group(1)) != (
                "resolver", False, False
            ):
                continue
            args = _go_split_args(line[match.end():])
            method = match.group(2)
            index = (
                3 if method == "LookupSRV"
                else 2 if method == "LookupPort"
                else 1
            )
            if len(args) > index:
                network_args.append(args[index])
        for pattern, receiver_group, method_group in (
            (_GO_RESOLVER_VAR_SINK, 1, 2),
            (_GO_RESOLVER_INLINE_SINK, None, 1),
        ):
            for match in pattern.finditer(line):
                if (
                    receiver_group is not None
                    and match.group(receiver_group) not in resolver_vars
                ):
                    continue
                args = _go_split_args(line[match.end():])
                method = match.group(method_group)
                index = (
                    3
                    if method == "LookupSRV"
                    else 2
                    if method == "LookupPort"
                    else 1
                )
                if len(args) > index:
                    network_args.append(args[index])
        for match in _GO_DIALER_FIELD_SINK.finditer(line):
            path = match.group(1)
            if path in dialer_fields or (
                field_name_kinds.get(path.rsplit(".", 1)[1])
                == "dialer"
            ) or embedded_field_known(path, "dialer"):
                args = _go_split_args(line[match.end():])
                index = 2 if match.group(2) == "DialContext" else 1
                if len(args) > index:
                    network_args.append(args[index])
        for match in _GO_DIALER_HELPER_SINK.finditer(line):
            if helper_kinds.get(match.group(1)) == (
                "dialer", 0
            ) or embedded_helper_known(match.group(1), "dialer"):
                args = _go_split_args(line[match.end():])
                index = 2 if match.group(2) == "DialContext" else 1
                if len(args) > index:
                    network_args.append(args[index])
        for pattern, kind in (
            (_GO_RESOLVER_FIELD_SINK, "field"),
            (_GO_RESOLVER_HELPER_SINK, "helper"),
        ):
            for match in pattern.finditer(line):
                if kind == "field":
                    path = match.group(1)
                    known = path in resolver_fields or (
                        field_name_kinds.get(
                            path.rsplit(".", 1)[1]
                        ) == "resolver"
                    ) or embedded_field_known(path, "resolver")
                else:
                    known = helper_kinds.get(
                        match.group(1)
                    ) == ("resolver", 0) or embedded_helper_known(
                        match.group(1), "resolver"
                    )
                if not known:
                    continue
                args = _go_split_args(line[match.end():])
                method = match.group(2)
                index = (
                    3
                    if method == "LookupSRV"
                    else 2
                    if method == "LookupPort"
                    else 1
                )
                if len(args) > index:
                    network_args.append(args[index])
        for match in _GO_DIALER_ELEMENT_SINK.finditer(line):
            if match.group(1) in dialer_collection_vars:
                args = _go_split_args(line[match.end():])
                index = 2 if match.group(2) == "DialContext" else 1
                if len(args) > index:
                    network_args.append(args[index])
        for match in _GO_DIALER_FIELD_ELEMENT_SINK.finditer(line):
            path = match.group(1)
            if path in dialer_collection_fields or (
                field_name_collection_kinds.get(
                    path.rsplit(".", 1)[1]
                ) == "dialer"
            ) or embedded_field_known(
                path, "dialer", collection=True
            ):
                args = _go_split_args(line[match.end():])
                index = 2 if match.group(2) == "DialContext" else 1
                if len(args) > index:
                    network_args.append(args[index])
        for match in _GO_DIALER_INLINE_ELEMENT_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            index = 2 if match.group(1) == "DialContext" else 1
            if len(args) > index:
                network_args.append(args[index])
        for match in _GO_DIALER_HELPER_ELEMENT_SINK.finditer(line):
            if helper_collection_kinds.get(match.group(1)) == (
                "dialer", 0
            ) or embedded_helper_known(
                match.group(1), "dialer", collection=True
            ):
                args = _go_split_args(line[match.end():])
                index = 2 if match.group(2) == "DialContext" else 1
                if len(args) > index:
                    network_args.append(args[index])
        for pattern, kind in (
            (_GO_RESOLVER_ELEMENT_SINK, "var"),
            (_GO_RESOLVER_FIELD_ELEMENT_SINK, "field"),
            (_GO_RESOLVER_INLINE_ELEMENT_SINK, "inline"),
            (_GO_RESOLVER_HELPER_ELEMENT_SINK, "helper"),
        ):
            for match in pattern.finditer(line):
                if kind == "var":
                    known = (
                        match.group(1)
                        in resolver_collection_vars
                    )
                    method = match.group(2)
                elif kind == "field":
                    path = match.group(1)
                    known = (
                        path in resolver_collection_fields
                        or field_name_collection_kinds.get(
                            path.rsplit(".", 1)[1]
                        ) == "resolver"
                        or embedded_field_known(
                            path, "resolver", collection=True
                        )
                    )
                    method = match.group(2)
                elif kind == "inline":
                    known = True
                    method = match.group(1)
                else:
                    known = helper_collection_kinds.get(
                        match.group(1)
                    ) == ("resolver", 0) or embedded_helper_known(
                        match.group(1), "resolver", collection=True
                    )
                    method = match.group(2)
                if not known:
                    continue
                args = _go_split_args(line[match.end():])
                index = (
                    3
                    if method == "LookupSRV"
                    else 2
                    if method == "LookupPort"
                    else 1
                )
                if len(args) > index:
                    network_args.append(args[index])
        for match in re.finditer(
            r"\(?\s*&?\s*([A-Za-z_]\w*)"
            r"(?:\[[^\]]*\])?\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"\s*\)?\s*\.(DialContext|Dial)\s*\(",
            line,
        ):
            entry = embedded_type_map.get(match.group(1))
            if entry is not None and "dialer" in entry[0] \
                    and not entry[1]:
                args = _go_split_args(line[match.end():])
                index = 2 if match.group(2) == "DialContext" else 1
                if len(args) > index:
                    network_args.append(args[index])
        for match in re.finditer(
            r"\(?\s*&?\s*([A-Za-z_]\w*)"
            r"(?:\[[^\]]*\])?\s*\{(?:[^{}]|\{[^{}]*\})*\}"
            r"\s*\)?\s*\.(LookupHost|LookupIPAddr|LookupAddr"
            r"|LookupCNAME|LookupMX|LookupNS|LookupTXT"
            r"|LookupSRV|LookupPort)\s*\(",
            line,
        ):
            entry = embedded_type_map.get(match.group(1))
            if entry is not None and "resolver" in entry[0] \
                    and not entry[1]:
                args = _go_split_args(line[match.end():])
                method = match.group(2)
                index = (
                    3 if method == "LookupSRV"
                    else 2 if method == "LookupPort"
                    else 1
                )
                if len(args) > index:
                    network_args.append(args[index])
        for kind, method, args in direct_sink_args:
            if kind == "client":
                continue
            index = (
                3 if method == "LookupSRV"
                else 2 if method == "LookupPort"
                else 2 if method == "DialContext"
                else 1
            )
            if len(args) > index:
                network_args.append(args[index])
        for kind, method, args, shift in method_value_calls:
            if kind == "client":
                continue
            index = (
                3 if method == "LookupSRV"
                else 2 if method == "LookupPort"
                else 2 if method == "DialContext"
                else 1
            ) + (1 if shift else 0)
            if len(args) > index:
                network_args.append(args[index])
        if any(
            _go_arg_output_tainted(
                arg,
                tainted | url_tainted,
                reader_vars,
                extra_read,
            )
            for arg in network_args
        ) and (
            "SSRF-prone dynamic network address",
            line_no,
        ) not in seen:
            seen.add(
                ("SSRF-prone dynamic network address", line_no)
            )
            findings.append(
                Finding(
                    "source",
                    "SSRF-prone dynamic network address",
                    "high",
                    f"{source}:{line_no}",
                    "Dial and resolve only fixed or "
                    "allow-listed addresses; never let "
                    "request data name the host.",
                )
            )
        for match in _GO_EXEC_SINK.finditer(line):
            for arg in _go_split_args(line[match.end():]):
                if _go_arg_tainted(arg, tainted, reader_vars=reader_vars, extra_read=extra_read):
                    if (
                        "Command execution from request input",
                        line_no,
                    ) not in seen:
                        seen.add(
                            ("Command execution from request input", line_no)
                        )
                        findings.append(
                            Finding(
                                "source",
                                "Command execution from request input",
                                "high",
                                f"{source}:{line_no}",
                                "Never pass request data to a command; "
                                "use a fixed command and validate request "
                                "values against an allow-list first.",
                            )
                        )
                    break
        for match in _GO_SQL_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            method = match.group(1)
            if method in ("GetContext", "SelectContext"):
                query_index = 2
            elif method == "Select" and len(args) == 1:
                # The clause-builder spelling takes
                # only the column list; the wrapper
                # spelling takes a destination first.
                query_index = 0
            elif method in ("Get", "Select") or method.endswith(
                "Context"
            ):
                query_index = 1
            else:
                query_index = 0
            if (
                len(args) > query_index
                and _go_arg_request_derived(
                    args[query_index], tainted, reader_vars, extra_read
                )
                and ("SQL injection from request input", line_no)
                not in seen
            ):
                seen.add(("SQL injection from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "SQL injection from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Use parameterized queries; never pass "
                        "request data as the query text itself.",
                    )
                )
        for match in _GO_FILE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if args:
                first = args[0].strip()
                if (
                    _go_arg_tainted(first, tainted, reader_vars=reader_vars, extra_read=extra_read)
                    and ("Path traversal from request input", line_no)
                    not in seen
                ):
                    seen.add(("Path traversal from request input", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Path traversal from request input",
                            "high",
                            f"{source}:{line_no}",
                            "Resolve request-supplied names inside a "
                            "fixed directory and reject paths that "
                            "escape it.",
                        )
                    )
        for match in _GO_DELETE_SINK.finditer(line):
            for arg in _go_split_args(line[match.end():]):
                if _go_arg_tainted(arg, tainted, reader_vars=reader_vars, extra_read=extra_read):
                    if (
                        "File deletion or rename from request input",
                        line_no,
                    ) not in seen:
                        seen.add(
                            (
                                "File deletion or rename from request input",
                                line_no,
                            )
                        )
                        findings.append(
                            Finding(
                                "source",
                                "File deletion or rename from request input",
                                "high",
                                f"{source}:{line_no}",
                                "Resolve request-supplied names inside a "
                                "fixed directory and reject paths that "
                                "escape it before deleting or renaming.",
                            )
                        )
                    break
        for match in _GO_FS_MUTATE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                args
                and _go_arg_output_tainted(
                    args[0], tainted, reader_vars, extra_read
                )
                and ("Path traversal from request input", line_no)
                not in seen
            ):
                seen.add(("Path traversal from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Path traversal from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Resolve request-supplied names inside a "
                        "fixed directory and reject paths that "
                        "escape it.",
                    )
                )
        for match in _GO_FS_LINK_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                any(
                    _go_arg_output_tainted(
                        arg, tainted, reader_vars, extra_read
                    )
                    for arg in args[:2]
                )
                and ("Path traversal from request input", line_no)
                not in seen
            ):
                seen.add(("Path traversal from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Path traversal from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Resolve request-supplied names inside a "
                        "fixed directory and reject paths that "
                        "escape it.",
                    )
                )
        for match in _GO_FS_TEMP_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                any(
                    _go_arg_output_tainted(
                        arg, tainted, reader_vars, extra_read
                    )
                    for arg in args[:2]
                )
                and ("Path traversal from request input", line_no)
                not in seen
            ):
                seen.add(("Path traversal from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Path traversal from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Resolve request-supplied names inside a "
                        "fixed directory and reject paths that "
                        "escape it.",
                    )
                )
        for match in _GO_PLUGIN_OPEN_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                args
                and _go_arg_output_tainted(
                    args[0], tainted, reader_vars, extra_read
                )
                and ("Request-named code load", line_no) not in seen
            ):
                seen.add(("Request-named code load", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Request-named code load",
                        "high",
                        f"{source}:{line_no}",
                        "Load plugins only from fixed paths you "
                        "control; never let request data name "
                        "code to run in this process.",
                    )
                )
        for match in _GO_REGEXP_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                args
                and _go_arg_output_tainted(
                    args[0], tainted, reader_vars, extra_read
                )
                and ("Regex injection from request input", line_no)
                not in seen
            ):
                seen.add(("Regex injection from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Regex injection from request input",
                        "medium",
                        f"{source}:{line_no}",
                        "Escape request values before using them "
                        "in patterns; never compile request data "
                        "as a regular expression.",
                    )
                )
        for match in _GO_SMTP_SEND_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                len(args) > 3
                and any(
                    _go_arg_output_tainted(
                        arg, tainted, reader_vars, extra_read
                    )
                    for arg in args[2:4]
                )
                and ("Request-controlled mail address", line_no)
                not in seen
            ):
                seen.add(("Request-controlled mail address", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Request-controlled mail address",
                        "high",
                        f"{source}:{line_no}",
                        "Send mail only from and to fixed or "
                        "allow-listed addresses; never let "
                        "request data name the sender or the "
                        "recipients.",
                    )
                )
        for match in _GO_SETENV_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                any(
                    _go_arg_output_tainted(
                        arg, tainted, reader_vars, extra_read
                    )
                    for arg in args[:2]
                )
                and (
                    "Environment variable set from request input",
                    line_no,
                )
                not in seen
            ):
                seen.add(
                    ("Environment variable set from request input", line_no)
                )
                findings.append(
                    Finding(
                        "source",
                        "Environment variable set from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Set environment variables only to fixed "
                        "values; never let request data name or "
                        "fill one.",
                    )
                )
        for match in _GO_UNSETENV_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                args
                and _go_arg_output_tainted(
                    args[0], tainted, reader_vars, extra_read
                )
                and (
                    "Environment variable removed from request input",
                    line_no,
                )
                not in seen
            ):
                seen.add(
                    (
                        "Environment variable removed from request input",
                        line_no,
                    )
                )
                findings.append(
                    Finding(
                        "source",
                        "Environment variable removed from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Remove environment variables only by fixed "
                        "names; never let request data name one.",
                    )
                )
        for match in _GO_SAVE_UPLOAD_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                len(args) > 1
                and _go_arg_output_tainted(
                    args[1], tainted, reader_vars, extra_read
                )
                and ("Path traversal from request input", line_no)
                not in seen
            ):
                seen.add(("Path traversal from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Path traversal from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Save uploads under a server-generated "
                        "name inside a fixed directory; never "
                        "let request data name the destination.",
                    )
                )
        for match in _GO_SQL_OPEN_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                any(
                    _go_arg_output_tainted(
                        arg, tainted, reader_vars, extra_read
                    )
                    for arg in args[:2]
                )
                and (
                    "Database connection string from request input",
                    line_no,
                )
                not in seen
            ):
                seen.add(
                    (
                        "Database connection string from request input",
                        line_no,
                    )
                )
                findings.append(
                    Finding(
                        "source",
                        "Database connection string from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Connect only with a fixed driver and "
                        "connection string; never let request "
                        "data name the database server.",
                    )
                )
        for pattern, target_index in _GO_CONN_TARGET_SINKS:
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if (
                    len(args) > target_index
                    and _go_arg_output_tainted(
                        args[target_index],
                        tainted,
                        reader_vars,
                        extra_read,
                    )
                    and (
                        "Database connection string from request input",
                        line_no,
                    )
                    not in seen
                ):
                    seen.add(
                        (
                            "Database connection string from request input",
                            line_no,
                        )
                    )
                    findings.append(
                        Finding(
                            "source",
                            "Database connection string "
                            "from request input",
                            "high",
                            f"{source}:{line_no}",
                            "Connect only with a fixed driver and "
                            "connection string; never let request "
                            "data name the database server.",
                        )
                    )
        for match in _GO_CACHE_CLIENT_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                args
                and (
                    args[0].strip().lstrip("&").strip()
                    in cache_target_vars
                    or any(
                        _go_arg_output_tainted(
                            field.group(1),
                            tainted,
                            reader_vars,
                            extra_read,
                        )
                        for field in _GO_CACHE_TARGET_FIELD.finditer(
                            args[0]
                        )
                    )
                )
                and (
                    "Database connection string from request input",
                    line_no,
                )
                not in seen
            ):
                seen.add(
                    (
                        "Database connection string from request input",
                        line_no,
                    )
                )
                findings.append(
                    Finding(
                        "source",
                        "Database connection string from request input",
                        "high",
                        f"{source}:{line_no}",
                        "Connect only with a fixed driver and "
                        "connection string; never let request "
                        "data name the database server.",
                    )
                )
        for pattern, addr_index in _GO_RESOLVE_SINKS + _GO_SERVICE_DIAL_SINKS:
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if (
                    len(args) > addr_index
                    and _go_arg_output_tainted(
                        args[addr_index],
                        tainted | url_tainted,
                        reader_vars,
                        extra_read,
                    )
                    and (
                        "SSRF-prone dynamic network address",
                        line_no,
                    )
                    not in seen
                ):
                    seen.add(
                        ("SSRF-prone dynamic network address", line_no)
                    )
                    findings.append(
                        Finding(
                            "source",
                            "SSRF-prone dynamic network address",
                            "high",
                            f"{source}:{line_no}",
                            "Dial and resolve only fixed or "
                            "allow-listed addresses; never let "
                            "request data name the host.",
                        )
                    )
        for pattern, path_indexes in _GO_FS_ROOT_SINKS:
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if (
                    any(
                        len(args) > index
                        and _go_arg_output_tainted(
                            args[index], tainted, reader_vars, extra_read
                        )
                        for index in path_indexes
                    )
                    and ("Path traversal from request input", line_no)
                    not in seen
                ):
                    seen.add(("Path traversal from request input", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Path traversal from request input",
                            "high",
                            f"{source}:{line_no}",
                            "Resolve request-supplied names inside a "
                            "fixed directory and reject paths that "
                            "escape it.",
                        )
                    )
        for pattern, target_index, title, severity, advice in (
            _GO_SYSTEM_TARGET_SINKS
        ):
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if (
                    len(args) > target_index
                    and _go_arg_output_tainted(
                        args[target_index],
                        tainted,
                        reader_vars,
                        extra_read,
                    )
                    and (title, line_no) not in seen
                ):
                    seen.add((title, line_no))
                    findings.append(
                        Finding(
                            "source",
                            title,
                            severity,
                            f"{source}:{line_no}",
                            advice,
                        )
                    )
        for match in _GO_FILE_JOIN_SINK.finditer(line):
            for arg in _go_split_args(line[match.end():]):
                if _go_arg_tainted(arg, tainted, reader_vars=reader_vars, extra_read=extra_read):
                    if (
                        "Path traversal from request input",
                        line_no,
                    ) not in seen:
                        seen.add(
                            ("Path traversal from request input", line_no)
                        )
                        findings.append(
                            Finding(
                                "source",
                                "Path traversal from request input",
                                "high",
                                f"{source}:{line_no}",
                                "Resolve request-supplied names inside "
                                "a fixed directory and reject paths "
                                "that escape it.",
                            )
                        )
                    break
        for match in _GO_SERVE_FILE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if len(args) >= 3:
                third = args[2].strip()
                if (
                    _go_arg_tainted(third, tainted, reader_vars=reader_vars, extra_read=extra_read)
                    and ("Path traversal from request input", line_no)
                    not in seen
                ):
                    seen.add(("Path traversal from request input", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Path traversal from request input",
                            "high",
                            f"{source}:{line_no}",
                            "Resolve request-supplied names inside a "
                            "fixed directory and reject paths that "
                            "escape it.",
                        )
                    )
        for match in _GO_SERVE_CONTENT_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if len(args) >= 3:
                third = args[2].strip()
                if (
                    _go_arg_tainted(third, tainted, reader_vars=reader_vars, extra_read=extra_read)
                    and ("Path traversal from request input", line_no)
                    not in seen
                ):
                    seen.add(("Path traversal from request input", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Path traversal from request input",
                            "high",
                            f"{source}:{line_no}",
                            "Resolve request-supplied names inside a "
                            "fixed directory and reject paths that "
                            "escape it.",
                        )
                    )
        for match in _GO_REDIRECT_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if len(args) >= 3:
                third = args[2].strip()
                if (
                    _go_arg_tainted(third, url_tainted, reader_vars=reader_vars, extra_read=extra_read)
                    and ("Open redirect from request input", line_no)
                    not in seen
                ):
                    seen.add(("Open redirect from request input", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Open redirect from request input",
                            "medium",
                            f"{source}:{line_no}",
                            "Redirect only to fixed paths or an "
                            "allow-listed set of targets.",
                        )
                    )
        for pattern, header_indexes in (
            (_GO_HEADER_SINK, (0, 1)),
            (_GO_GIN_SET_COOKIE_SINK, (0, 1, 3, 4)),
        ):
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if any(
                    len(args) > index
                    and _go_arg_request_derived(
                        args[index], tainted, reader_vars, extra_read
                    )
                    for index in header_indexes
                ):
                    if (
                        "Response header injection from request input",
                        line_no,
                    ) not in seen:
                        seen.add(
                            (
                                "Response header injection from request input",
                                line_no,
                            )
                        )
                        findings.append(
                            Finding(
                                "source",
                                "Response header injection from request input",
                                "medium",
                                f"{source}:{line_no}",
                                "Never copy request data into response "
                                "headers; validate values against an "
                                "allow-list first.",
                            )
                        )
        for pattern in (
            _GO_TEMPLATE_FILE_SINK,
            _GO_TEMPLATE_NEW_PARSE_SINK,
        ):
            for match in pattern.finditer(line):
                args = _go_split_args(line[match.end():])
                if args and _go_arg_request_derived(args[0], tainted, reader_vars, extra_read):
                    if (
                        "Server-side template injection",
                        line_no,
                    ) not in seen:
                        seen.add(
                            ("Server-side template injection", line_no)
                        )
                        findings.append(
                            Finding(
                                "source",
                                "Server-side template injection",
                                "high",
                                f"{source}:{line_no}",
                                "Render fixed templates with user data "
                                "as context values; never build template "
                                "source from input.",
                            )
                        )
        for match in _GO_TEMPLATE_VAR_PARSE_SINK.finditer(line):
            if match.group(1) not in template_vars:
                continue
            args = _go_split_args(line[match.end():])
            checked = args[1:] if match.group(2) == "ParseFS" else args[:1]
            if any(
                _go_arg_request_derived(
                    arg, tainted, reader_vars, extra_read
                )
                for arg in checked
            ) and (
                "Server-side template injection",
                line_no,
            ) not in seen:
                seen.add(("Server-side template injection", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Server-side template injection",
                        "high",
                        f"{source}:{line_no}",
                        "Render fixed templates with user data "
                        "as context values; never build template "
                        "source from input.",
                    )
                )
        for match in _GO_GIN_HTML_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if (
                len(args) > 1
                and _go_arg_request_derived(
                    args[1], tainted, reader_vars, extra_read
                )
                and ("Template name from request input", line_no)
                not in seen
            ):
                seen.add(("Template name from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Template name from request input",
                        "medium",
                        f"{source}:{line_no}",
                        "Render only fixed or allow-listed "
                        "templates; never let request data "
                        "name the template.",
                    )
                )
        for match in _GO_TEMPLATE_EXECUTE_SINK.finditer(line):
            if match.group(1) not in template_vars and match.group(1) not in (
                "tmpl",
                "template",
                "tpl",
            ):
                continue
            args = _go_split_args(line[match.end():])
            if (
                len(args) > 1
                and _go_arg_request_derived(
                    args[1], tainted, reader_vars, extra_read
                )
                and ("Template name from request input", line_no)
                not in seen
            ):
                seen.add(("Template name from request input", line_no))
                findings.append(
                    Finding(
                        "source",
                        "Template name from request input",
                        "medium",
                        f"{source}:{line_no}",
                        "Render only fixed or allow-listed "
                        "templates; never let request data "
                        "name the template.",
                    )
                )
        for match in _GO_TEMPLATE_HTML_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if args and any(
                _go_arg_request_derived(arg, tainted, reader_vars, extra_read) for arg in args
            ):
                if (
                    "Request data marked as safe HTML",
                    line_no,
                ) not in seen:
                    seen.add(("Request data marked as safe HTML", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Request data marked as safe HTML",
                            "high",
                            f"{source}:{line_no}",
                            "Pass request data as plain strings so the "
                            "template escapes it; use these trusted-type "
                            "conversions only for fixed markup you wrote.",
                        )
                    )
        for match in _GO_LOG_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if any(
                _go_arg_request_derived(arg, tainted, reader_vars, extra_read) for arg in args
            ):
                if (
                    "Request data written to logs",
                    line_no,
                ) not in seen:
                    seen.add(("Request data written to logs", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Request data written to logs",
                            "medium",
                            f"{source}:{line_no}",
                            "Never log request data as-is; log a fixed "
                            "event and redact or hash any value you "
                            "must record.",
                        )
                    )
        for match in _GO_WRITE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if any(
                _go_arg_request_derived(arg, tainted, reader_vars, extra_read) for arg in args[1:]
            ):
                if (
                    "Reflected XSS in Go output",
                    line_no,
                ) not in seen:
                    seen.add(("Reflected XSS in Go output", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in Go output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values before writing them "
                            "to the response; never print raw request "
                            "data into HTML.",
                        )
                    )
        for match in _GO_RESPONSE_WRITE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if any(_go_arg_output_tainted(arg, tainted, reader_vars, extra_read) for arg in args):
                if (
                    "Reflected XSS in Go output",
                    line_no,
                ) not in seen:
                    seen.add(("Reflected XSS in Go output", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in Go output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values before writing them "
                            "to the response; never print raw request "
                            "data into HTML.",
                        )
                    )
        for match in _GO_WRITE_STRING_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if any(
                _go_arg_output_tainted(arg, tainted, reader_vars, extra_read) for arg in args[1:]
            ):
                if (
                    "Reflected XSS in Go output",
                    line_no,
                ) not in seen:
                    seen.add(("Reflected XSS in Go output", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in Go output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values before writing them "
                            "to the response; never print raw request "
                            "data into HTML.",
                        )
                    )
        for match in _GO_GIN_STRING_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if any(
                _go_arg_output_tainted(arg, tainted, reader_vars, extra_read) for arg in args[1:]
            ):
                if (
                    "Reflected XSS in Go output",
                    line_no,
                ) not in seen:
                    seen.add(("Reflected XSS in Go output", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in Go output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values before writing them "
                            "to the response; never print raw request "
                            "data into HTML.",
                        )
                    )
        for match in _GO_SEND_STRING_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if any(
                _go_arg_output_tainted(arg, tainted, reader_vars, extra_read) for arg in args
            ):
                if (
                    "Reflected XSS in Go output",
                    line_no,
                ) not in seen:
                    seen.add(("Reflected XSS in Go output", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in Go output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values before writing them "
                            "to the response; never print raw request "
                            "data into HTML.",
                        )
                    )
        for match in _GO_GIN_DATA_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            if len(args) >= 3 and _go_arg_output_tainted(
                args[2], tainted, extra_read=extra_read
            ):
                if (
                    "Reflected XSS in Go output",
                    line_no,
                ) not in seen:
                    seen.add(("Reflected XSS in Go output", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in Go output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values before writing them "
                            "to the response; never print raw request "
                            "data into HTML.",
                        )
                    )
        for match in _GO_GIN_REDIRECT_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            # One handler style puts the target first
            # — c.Redirect(url) or c.Redirect(url,
            # 302) — while the others put the status
            # first. A bare status number is never the
            # target, so the first argument is only
            # inspected when it is not one.
            targets = []
            if args and re.fullmatch(r"\d+", args[0].strip()) is None:
                targets.append(args[0])
            if len(args) >= 2:
                targets.append(args[1])
            if any(
                _go_arg_request_derived(
                    target, url_tainted, extra_read=extra_read
                )
                for target in targets
            ):
                if (
                    "Open redirect from request input",
                    line_no,
                ) not in seen:
                    seen.add(("Open redirect from request input", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Open redirect from request input",
                            "medium",
                            f"{source}:{line_no}",
                            "Redirect only to fixed paths or an "
                            "allow-listed set of targets.",
                        )
                    )
        for match in _GO_GIN_FILE_SINK.finditer(line):
            args = _go_split_args(line[match.end():])
            # No call-site pattern covers c.File, so
            # an inline r.* / c.Request.* call read
            # flags here too instead of standing down
            # the way _go_arg_tainted does at sinks a
            # call-site pattern already owns.
            if args and (
                _go_arg_tainted(args[0], tainted, reader_vars=reader_vars, extra_read=extra_read)
                or _GO_CALL_READ.search(args[0])
            ):
                if (
                    "Path traversal from request input",
                    line_no,
                ) not in seen:
                    seen.add(("Path traversal from request input", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Path traversal from request input",
                            "high",
                            f"{source}:{line_no}",
                            "Resolve request-supplied names inside a "
                            "fixed directory and reject paths that "
                            "escape it.",
                        )
                    )
        # A bind or body-decode call fills the struct
        # it is handed, so that struct taints from
        # this statement on — the sinks above already
        # ran for this statement, and the statements
        # after it see the taint. A streaming body
        # read fills its destination the same way, so
        # the destination variable taints; copied
        # straight to a response writer the body
        # reaches the browser unescaped, so that
        # spelling flags as reflected output.
        for match in _GO_GIN_BIND.finditer(line):
            tainted.add(match.group(1))
            url_tainted.add(match.group(1))
        for match in _GO_DECODE_BODY_BIND.finditer(line):
            tainted.add(match.group(1))
            url_tainted.add(match.group(1))
        for match in _GO_UNMARSHAL_CALL.finditer(line):
            args = _go_split_args(line[match.end():])
            if len(args) >= 2 and (
                _go_arg_tainted(args[0], tainted, reader_vars=reader_vars, extra_read=extra_read)
                or _GO_CALL_READ.search(args[0])
                or _GO_BODY_READ.search(args[0])
            ):
                struct_match = _GO_STRUCT_ARG.match(args[1])
                if struct_match is not None:
                    tainted.add(struct_match.group(1))
                    url_tainted.add(struct_match.group(1))
        for match in _GO_DECODE_CALL.finditer(line):
            if match.group(1) in decoder_vars:
                tainted.add(match.group(2))
                url_tainted.add(match.group(2))
        for match in _GO_IO_COPY_BODY.finditer(line):
            src = match.group(2).strip()
            if not (
                re.search(_GO_REQUEST_BODY, src)
                or src in tainted
                or src in reader_vars
            ):
                continue
            dst = match.group(1).replace("&", "").strip()
            if dst in _GO_RESPONSE_WRITER_NAMES or dst.endswith(
                ".Writer"
            ):
                if (
                    "Reflected XSS in Go output",
                    line_no,
                ) not in seen:
                    seen.add(("Reflected XSS in Go output", line_no))
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in Go output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values before writing them "
                            "to the response; never print raw request "
                            "data into HTML.",
                        )
                    )
            else:
                tainted.add(dst)
                url_tainted.add(dst)
        for match in _GO_READ_FROM_BODY.finditer(line):
            src = match.group(2).strip()
            if (
                re.search(_GO_REQUEST_BODY, src)
                or src in tainted
                or src in reader_vars
            ):
                tainted.add(match.group(1))
                url_tainted.add(match.group(1))
        cache_field_match = _GO_CACHE_TARGET_FIELD_ASSIGN.match(line)
        if cache_field_match is not None and _go_arg_output_tainted(
            cache_field_match.group(2), tainted, reader_vars, extra_read
        ):
            cache_target_vars.add(cache_field_match.group(1))
        # A field line inside an unclosed composite
        # literal — fetch: &http.Client{}, — assigns
        # the field exactly like a field assignment;
        # a closing line pops the literal it closes.
        if pending_literals:
            stripped = line.strip()
            code = _GO_STRING_LITERAL.sub('""', line)
            delta = code.count("{") - code.count("}")
            prefix = pending_literals[-1]
            field_match = (
                _GO_LITERAL_FIELD.match(stripped)
                if prefix != ""
                else None
            )
            if delta < 0 and field_match is None:
                for _ in range(min(-delta, len(pending_literals))):
                    pending_literals.pop()
            elif field_match is not None:
                rhs = field_match.group(2)
                remember_field(
                    prefix, field_match.group(1), rhs
                )
                if delta > 0 and not (
                    value_kind(rhs) is None
                    and _GO_COMPOSITE_LITERAL.match(rhs.strip())
                ):
                    # The value's own literal continues;
                    # its fields are not outer fields.
                    pending_literals.append("")
                if delta < 0:
                    for _ in range(
                        min(-delta, len(pending_literals))
                    ):
                        pending_literals.pop()
        # A returned constructor literal — return
        # &Server{fetch: &http.Client{}} — or a
        # returned local built from one hands the
        # field to whoever holds the result, so the
        # field name is remembered for the method
        # that later fetches through it.
        return_match = re.match(r"^\s*return\s+(.+)$", line)
        if return_match is not None:
            returned = return_match.group(1).strip()
            if _GO_COMPOSITE_LITERAL.match(returned) and (
                value_kind(returned) is None
            ):
                remember_literal(None, returned)
            elif re.fullmatch(r"&?[A-Za-z_]\w*\s*\}?", returned):
                local = returned.lstrip("&").rstrip("}").strip()
                for kind, paths in field_sets.items():
                    for path in list(paths):
                        if path.startswith(local + "."):
                            field = path.rsplit(".", 1)[1]
                            if field_name_kinds.get(
                                field, kind
                            ) != kind:
                                field_name_kinds.pop(field, None)
                            else:
                                field_name_kinds[field] = kind
                for kind, paths in collection_field_sets.items():
                    for path in list(paths):
                        if path.startswith(local + "."):
                            field = path.rsplit(".", 1)[1]
                            if field_name_collection_kinds.get(
                                field, kind
                            ) != kind:
                                field_name_collection_kinds.pop(
                                    field, None
                                )
                            else:
                                field_name_collection_kinds[
                                    field
                                ] = kind
                for path, entry in list(
                    method_value_fields.items()
                ):
                    if path.startswith(local + "."):
                        field = path.rsplit(".", 1)[1]
                        if method_value_field_names.get(
                            field, entry
                        ) != entry:
                            method_value_field_names.pop(
                                field, None
                            )
                        else:
                            method_value_field_names[field] = entry
                for path, entry in list(
                    method_value_collection_fields.items()
                ):
                    if path.startswith(local + "."):
                        field = path.rsplit(".", 1)[1]
                        if (
                            method_value_collection_field_names.get(
                                field, entry
                            ) != entry
                        ):
                            method_value_collection_field_names.pop(
                                field, None
                            )
                        else:
                            method_value_collection_field_names[
                                field
                            ] = entry
                for path, methods in list(
                    interface_fields.items()
                ):
                    if path.startswith(local + "."):
                        field = path.rsplit(".", 1)[1]
                        if interface_field_name_methods.get(
                            field, methods
                        ) != methods:
                            interface_field_name_methods.pop(
                                field, None
                            )
                        else:
                            interface_field_name_methods[field] = (
                                methods
                            )
                for path, methods in list(
                    interface_collection_fields.items()
                ):
                    if path.startswith(local + "."):
                        field = path.rsplit(".", 1)[1]
                        if (
                            interface_field_name_collection_methods.get(
                                field, methods
                            ) != methods
                        ):
                            interface_field_name_collection_methods.pop(
                                field, None
                            )
                        else:
                            interface_field_name_collection_methods[
                                field
                            ] = methods
        # A field assignment — s.fetch = &http.Client{},
        # a helper result, or an alias — remembers the
        # path; any other value drops it, exactly as a
        # clean reassignment drops a variable.
        field_assign = _GO_FIELD_ASSIGN.match(line)
        if field_assign is not None:
            path, rhs = field_assign.group(1), field_assign.group(2)
            kind = value_kind(rhs)
            for name, paths in field_sets.items():
                if name == kind:
                    paths.add(path)
                else:
                    paths.discard(path)
            coll_kind = collection_kind(rhs)
            embedded_kinds = embedded_rhs_kinds(rhs)
            for name, paths in collection_field_sets.items():
                if name == coll_kind:
                    paths.add(path)
                else:
                    paths.discard(path)
            seed_embedded_field(path, rhs, embedded_kinds)
            channel = channel_expr_kinds(rhs)
            if channel is not None:
                channel_field_kinds[path] = channel
            else:
                channel_field_kinds.pop(path, None)
            channel_collection = (
                channel_collection_expr_kinds(rhs)
            )
            if channel_collection is not None:
                channel_collection_field_kinds[path] = (
                    channel_collection
                )
            else:
                channel_collection_field_kinds.pop(path, None)
            interface_channel = (
                interface_channel_expr_methods(rhs)
            )
            if interface_channel is not None:
                interface_channel_field_methods[path] = (
                    interface_channel
                )
            else:
                interface_channel_field_methods.pop(path, None)
            interface_channel_collection = (
                interface_channel_collection_expr_methods(rhs)
            )
            if interface_channel_collection is not None:
                interface_channel_collection_field_methods[
                    path
                ] = interface_channel_collection
            else:
                interface_channel_collection_field_methods.pop(
                    path, None
                )
            mv_channel = method_value_channel_expr(rhs)
            if mv_channel is not None:
                method_value_channel_field_kinds[path] = (
                    mv_channel
                )
            else:
                method_value_channel_field_kinds.pop(path, None)
            mv_channel_collection = (
                method_value_channel_collection_expr(rhs)
            )
            if mv_channel_collection is not None:
                method_value_channel_collection_field_kinds[
                    path
                ] = mv_channel_collection
            else:
                method_value_channel_collection_field_kinds.pop(
                    path, None
                )
            for outer_classifier, outer_store in (
                (
                    channel_channel_expr_kinds,
                    channel_channel_field_kinds,
                ),
                (
                    channel_channel_collection_expr_kinds,
                    channel_channel_collection_field_kinds,
                ),
                (
                    interface_channel_channel_expr_methods,
                    interface_channel_channel_field_methods,
                ),
                (
                    interface_channel_channel_collection_expr_methods,
                    interface_channel_channel_collection_field_methods,
                ),
                (
                    method_value_channel_channel_expr,
                    method_value_channel_channel_field_kinds,
                ),
                (
                    method_value_channel_channel_collection_expr,
                    method_value_channel_channel_collection_field_kinds,
                ),
                (
                    triple_channel_expr_kinds,
                    triple_channel_field_kinds,
                ),
                (
                    quad_channel_expr_kinds,
                    quad_channel_field_kinds,
                ),
                (
                    triple_channel_collection_expr_kinds,
                    triple_channel_collection_field_kinds,
                ),
                (
                    quad_channel_collection_expr_kinds,
                    quad_channel_collection_field_kinds,
                ),
                (
                    chan_collection_expr_kinds,
                    chan_collection_field_kinds,
                ),
                (
                    chan_collection_collection_expr_kinds,
                    chan_collection_collection_field_kinds,
                ),
                (
                    interface_triple_channel_expr_methods,
                    interface_triple_channel_field_methods,
                ),
                (
                    interface_quad_channel_expr_methods,
                    interface_quad_channel_field_methods,
                ),
                (
                    interface_triple_channel_collection_expr_methods,
                    interface_triple_channel_collection_field_methods,
                ),
                (
                    interface_quad_channel_collection_expr_methods,
                    interface_quad_channel_collection_field_methods,
                ),
                (
                    interface_chan_collection_expr_methods,
                    interface_chan_collection_field_methods,
                ),
                (
                    interface_chan_collection_collection_expr_methods,
                    interface_chan_collection_collection_field_methods,
                ),
                (
                    method_value_triple_channel_expr,
                    method_value_triple_channel_field_kinds,
                ),
                (
                    method_value_quad_channel_expr,
                    method_value_quad_channel_field_kinds,
                ),
                (
                    method_value_triple_channel_collection_expr,
                    method_value_triple_channel_collection_field_kinds,
                ),
                (
                    method_value_quad_channel_collection_expr,
                    method_value_quad_channel_collection_field_kinds,
                ),
                (
                    method_value_chan_collection_expr,
                    method_value_chan_collection_field_kinds,
                ),
                (
                    method_value_chan_collection_collection_expr,
                    method_value_chan_collection_collection_field_kinds,
                ),
            ):
                outer_found = outer_classifier(rhs)
                if outer_found is not None:
                    outer_store[path] = outer_found
                else:
                    outer_store.pop(path, None)
            remember_interface_field(
                path.rpartition(".")[0],
                path.rpartition(".")[2],
                rhs,
            )
            remember_method_value_field(
                path.rpartition(".")[0],
                path.rpartition(".")[2],
                rhs,
            )
            if kind is None and coll_kind is None and (
                _GO_COMPOSITE_LITERAL.match(rhs.strip())
            ):
                remember_literal(path, rhs)
            continue
        # An element assignment — clients[0] =
        # &http.Client{}, m["a"] = &http.Client{},
        # s.clients[0] = ... — names the collection
        # by the value stored in it, exactly as a
        # field assignment names the field. Any other
        # stored value leaves a remembered collection
        # alone: its element type does not change.
        element_assign = _GO_ELEMENT_ASSIGN.match(line)
        if element_assign is not None:
            base = element_assign.group(1)
            kind = value_kind(element_assign.group(2))
            embedded_scalar, _embedded_coll = embedded_rhs_kinds(
                element_assign.group(2)
            )
            kinds = ({kind} if kind is not None else set()) | (
                embedded_scalar
            )
            for element_kind in kinds:
                if "." in base:
                    collection_field_sets[element_kind].add(base)
                else:
                    collection_var_sets[element_kind].add(base)
            stored_channel = channel_expr_kinds(
                element_assign.group(2)
            )
            if stored_channel is not None:
                if "." in base:
                    channel_collection_field_kinds[base] = (
                        stored_channel
                    )
                else:
                    channel_collection_var_kinds[base] = (
                        stored_channel
                    )
            stored_interface_channel = (
                interface_channel_expr_methods(
                    element_assign.group(2)
                )
            )
            if stored_interface_channel is not None:
                if "." in base:
                    interface_channel_collection_field_methods[
                        base
                    ] = stored_interface_channel
                else:
                    interface_channel_collection_var_methods[
                        base
                    ] = stored_interface_channel
            stored_mv_channel = method_value_channel_expr(
                element_assign.group(2)
            )
            if stored_mv_channel is not None:
                if "." in base:
                    method_value_channel_collection_field_kinds[
                        base
                    ] = stored_mv_channel
                else:
                    method_value_channel_collection_var_kinds[
                        base
                    ] = stored_mv_channel
            for outer_classifier, outer_var, outer_field in (
                (
                    channel_channel_expr_kinds,
                    channel_channel_collection_var_kinds,
                    channel_channel_collection_field_kinds,
                ),
                (
                    interface_channel_channel_expr_methods,
                    interface_channel_channel_collection_var_methods,
                    interface_channel_channel_collection_field_methods,
                ),
                (
                    method_value_channel_channel_expr,
                    method_value_channel_channel_collection_var_kinds,
                    method_value_channel_channel_collection_field_kinds,
                ),
            ):
                stored_outer = outer_classifier(
                    element_assign.group(2)
                )
                if stored_outer is not None:
                    if "." in base:
                        outer_field[base] = stored_outer
                    else:
                        outer_var[base] = stored_outer
            stored_method = method_value_kind(
                element_assign.group(2)
            )
            if stored_method is not None:
                if "." in base:
                    method_value_collection_fields[base] = (
                        stored_method
                    )
                    method_value_collection_clean_paths.discard(
                        base
                    )
                else:
                    method_value_collection_vars[base] = (
                        stored_method
                    )
            stored_interface = interface_rhs_methods(
                element_assign.group(2)
            )
            if (
                stored_interface is not None
                and not stored_interface[1]
            ):
                if "." in base:
                    interface_collection_fields[base] = (
                        stored_interface[0]
                    )
                else:
                    interface_collection_vars[base] = (
                        stored_interface[0]
                    )
            continue
        append_match = _GO_APPEND_ASSIGN.match(line)
        if append_match is not None:
            name, rhs = append_match.group(1), append_match.group(2)
            taint, url_taint = _go_rhs_taint(rhs, tainted, url_tainted, reader_vars, extra_read)
            if taint or name in tainted:
                tainted.add(name)
            if url_taint or name in url_tainted:
                url_tainted.add(name)
            continue
        multi_match = _GO_MULTI_ASSIGN.match(line)
        if multi_match is not None:
            names = [
                name.strip()
                for name in multi_match.group(1).split(",")
            ]
            parts = _go_split_args(multi_match.group(2))
            # A cloned template (t2, err := t.Clone())
            # is a template variable like its source;
            # any other multi-assignment drops the
            # memory for the names it writes.
            clone_match = (
                _GO_TEMPLATE_CLONE.match(parts[0])
                if len(parts) == 1
                else None
            )
            for name in names:
                template_vars.discard(name)
                reader_vars.discard(name)
                decoder_vars.discard(name)
                zip_vars.discard(name)
                cache_target_vars.discard(name)
                fast_client_vars.discard(name)
                fast_request_vars.discard(name)
                resty_client_vars.discard(name)
                resty_request_vars.discard(name)
                http_client_vars.discard(name)
                dialer_vars.discard(name)
                resolver_vars.discard(name)
                http_client_collection_vars.discard(name)
                dialer_collection_vars.discard(name)
                resolver_collection_vars.discard(name)
                channel_var_kinds.pop(name, None)
                channel_collection_var_kinds.pop(name, None)
                interface_channel_var_methods.pop(name, None)
                interface_channel_collection_var_methods.pop(
                    name, None
                )
                method_value_channel_var_kinds.pop(name, None)
                method_value_channel_collection_var_kinds.pop(
                    name, None
                )
                channel_channel_var_kinds.pop(name, None)
                channel_channel_collection_var_kinds.pop(
                    name, None
                )
                interface_channel_channel_var_methods.pop(
                    name, None
                )
                interface_channel_channel_collection_var_methods.pop(
                    name, None
                )
                method_value_channel_channel_var_kinds.pop(
                    name, None
                )
                method_value_channel_channel_collection_var_kinds.pop(
                    name, None
                )
                triple_channel_var_kinds.pop(name, None)
                quad_channel_var_kinds.pop(name, None)
                triple_channel_collection_var_kinds.pop(name, None)
                quad_channel_collection_var_kinds.pop(name, None)
                chan_collection_var_kinds.pop(name, None)
                chan_collection_collection_var_kinds.pop(name, None)
                interface_triple_channel_var_methods.pop(name, None)
                interface_quad_channel_var_methods.pop(name, None)
                interface_triple_channel_collection_var_methods.pop(name, None)
                interface_quad_channel_collection_var_methods.pop(name, None)
                interface_chan_collection_var_methods.pop(name, None)
                interface_chan_collection_collection_var_methods.pop(name, None)
                method_value_triple_channel_var_kinds.pop(name, None)
                method_value_quad_channel_var_kinds.pop(name, None)
                method_value_triple_channel_collection_var_kinds.pop(name, None)
                method_value_quad_channel_collection_var_kinds.pop(name, None)
                method_value_chan_collection_var_kinds.pop(name, None)
                method_value_chan_collection_collection_var_kinds.pop(name, None)
                method_value_vars.pop(name, None)
                method_value_collection_vars.pop(name, None)
                interface_vars.pop(name, None)
                interface_collection_vars.pop(name, None)
                for names_set in (
                    nested_collection_var_sets.values()
                ):
                    names_set.discard(name)
                interface_nested_collection_vars.pop(name, None)
                for names_set in map_key_var_sets.values():
                    names_set.discard(name)
                interface_map_key_vars.pop(name, None)
            if (
                clone_match is not None
                and clone_match.group(1) in template_vars
            ):
                template_vars.add(names[0])
            # A helper returning (client, error) hands
            # the value to the result at its declared
            # index; several right-hand sides each hand
            # theirs to their own name.
            if len(parts) == 1:
                helper = re.fullmatch(
                    r"(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)"
                    r"\s*\(.*\)",
                    parts[0].strip(),
                    re.DOTALL,
                )
                found = (
                    helper_kinds.get(helper.group(1))
                    if helper is not None
                    else None
                )
                if found is not None and found[1] < len(names):
                    var_sets[found[0]].add(names[found[1]])
                found_coll = (
                    helper_collection_kinds.get(helper.group(1))
                    if helper is not None
                    else None
                )
                if (
                    found_coll is not None
                    and found_coll[1] < len(names)
                ):
                    collection_var_sets[found_coll[0]].add(
                        names[found_coll[1]]
                    )
                found_nested = (
                    helper_nested_kinds.get(helper.group(1))
                    if helper is not None
                    else None
                )
                if (
                    found_nested is not None
                    and found_nested[1] < len(names)
                ):
                    nested_collection_var_sets[
                        found_nested[0]
                    ].add(names[found_nested[1]])
                found_nested_i = (
                    helper_interface_nested_kinds.get(
                        helper.group(1)
                    )
                    if helper is not None
                    else None
                )
                if (
                    found_nested_i is not None
                    and found_nested_i[1] < len(names)
                ):
                    interface_nested_collection_vars[
                        names[found_nested_i[1]]
                    ] = found_nested_i[0]
                found_map_key = (
                    helper_map_key_kinds.get(helper.group(1))
                    if helper is not None
                    else None
                )
                if (
                    found_map_key is not None
                    and found_map_key[1] < len(names)
                ):
                    for map_kind in found_map_key[0]:
                        map_key_var_sets[map_kind].add(
                            names[found_map_key[1]]
                        )
                found_map_key_i = (
                    helper_interface_map_key_kinds.get(
                        helper.group(1)
                    )
                    if helper is not None
                    else None
                )
                if (
                    found_map_key_i is not None
                    and found_map_key_i[1] < len(names)
                ):
                    interface_map_key_vars[
                        names[found_map_key_i[1]]
                    ] = found_map_key_i[0]
                # The two-value assertion spelling
                # hands the map to its first name
                # exactly as the single-value
                # spelling does.
                asserted_map = _go_asserted_type(parts[0])
                if asserted_map is not None and names:
                    asserted_map = asserted_map.strip()
                    asserted_kinds = map_key_type_map.get(
                        asserted_map
                    )
                    asserted_methods = (
                        interface_map_key_type_map.get(
                            asserted_map
                        )
                    )
                    if (
                        asserted_kinds is None
                        and asserted_methods is None
                    ):
                        unnamed_asserted = (
                            _go_unnamed_map_key_kinds(
                                asserted_map, alias_kinds,
                                interface_type_map,
                                embedded_type_map, reconcile,
                            )
                        )
                        if unnamed_asserted is not None:
                            asserted_kinds = (
                                unnamed_asserted[0] or None
                            )
                            asserted_methods = (
                                unnamed_asserted[1]
                            )
                    if names[0] != "_":
                        for map_kind in asserted_kinds or ():
                            map_key_var_sets[map_kind].add(
                                names[0]
                            )
                        if asserted_methods is not None:
                            interface_map_key_vars[names[0]] = (
                                asserted_methods
                            )
                found_embedded = (
                    helper_embedded_kinds.get(helper.group(1))
                    if helper is not None
                    else None
                )
                if (
                    found_embedded is not None
                    and found_embedded[1] < len(names)
                ):
                    seeded = (
                        collection_var_sets
                        if found_embedded[2]
                        else var_sets
                    )
                    for embedded_kind in found_embedded[0]:
                        seeded[embedded_kind].add(
                            names[found_embedded[1]]
                        )
                found_channel = (
                    helper_channel_kinds.get(helper.group(1))
                    if helper is not None
                    else None
                )
                if (
                    found_channel is not None
                    and found_channel[2] < len(names)
                    and names[found_channel[2]] != "_"
                ):
                    channel_var_kinds[
                        names[found_channel[2]]
                    ] = (found_channel[0], found_channel[1])
                found_channel_collection = (
                    helper_channel_collection_kinds.get(
                        helper.group(1)
                    )
                    if helper is not None
                    else None
                )
                if (
                    found_channel_collection is not None
                    and found_channel_collection[2] < len(names)
                    and names[found_channel_collection[2]] != "_"
                ):
                    channel_collection_var_kinds[
                        names[found_channel_collection[2]]
                    ] = (
                        found_channel_collection[0],
                        found_channel_collection[1],
                    )
                found_interface_channel = (
                    helper_interface_channel_methods.get(
                        helper.group(1)
                    )
                    if helper is not None
                    else None
                )
                if (
                    found_interface_channel is not None
                    and found_interface_channel[2] < len(names)
                    and names[found_interface_channel[2]] != "_"
                ):
                    interface_channel_var_methods[
                        names[found_interface_channel[2]]
                    ] = (
                        found_interface_channel[0],
                        found_interface_channel[1],
                    )
                found_interface_channel_collection = (
                    helper_interface_channel_collection_methods.get(
                        helper.group(1)
                    )
                    if helper is not None
                    else None
                )
                if (
                    found_interface_channel_collection is not None
                    and found_interface_channel_collection[2]
                    < len(names)
                    and names[
                        found_interface_channel_collection[2]
                    ] != "_"
                ):
                    interface_channel_collection_var_methods[
                        names[
                            found_interface_channel_collection[2]
                        ]
                    ] = (
                        found_interface_channel_collection[0],
                        found_interface_channel_collection[1],
                    )
                for found_mv_channel, mv_channel_store in (
                    (
                        helper_method_value_channel_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_channel_var_kinds,
                    ),
                    (
                        helper_method_value_channel_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_channel_collection_var_kinds,
                    ),
                    (
                        helper_channel_channel_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        channel_channel_var_kinds,
                    ),
                    (
                        helper_channel_channel_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        channel_channel_collection_var_kinds,
                    ),
                    (
                        helper_interface_channel_channel_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_channel_channel_var_methods,
                    ),
                    (
                        helper_interface_channel_channel_collection_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_channel_channel_collection_var_methods,
                    ),
                    (
                        helper_method_value_channel_channel_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_channel_channel_var_kinds,
                    ),
                    (
                        helper_method_value_channel_channel_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_channel_channel_collection_var_kinds,
                    ),
                    (
                        helper_triple_channel_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        triple_channel_var_kinds,
                    ),
                    (
                        helper_quad_channel_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        quad_channel_var_kinds,
                    ),
                    (
                        helper_triple_channel_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        triple_channel_collection_var_kinds,
                    ),
                    (
                        helper_quad_channel_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        quad_channel_collection_var_kinds,
                    ),
                    (
                        helper_chan_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        chan_collection_var_kinds,
                    ),
                    (
                        helper_chan_collection_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        chan_collection_collection_var_kinds,
                    ),
                    (
                        helper_interface_triple_channel_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_triple_channel_var_methods,
                    ),
                    (
                        helper_interface_quad_channel_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_quad_channel_var_methods,
                    ),
                    (
                        helper_interface_triple_channel_collection_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_triple_channel_collection_var_methods,
                    ),
                    (
                        helper_interface_quad_channel_collection_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_quad_channel_collection_var_methods,
                    ),
                    (
                        helper_interface_chan_collection_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_chan_collection_var_methods,
                    ),
                    (
                        helper_interface_chan_collection_collection_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        interface_chan_collection_collection_var_methods,
                    ),
                    (
                        helper_method_value_triple_channel_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_triple_channel_var_kinds,
                    ),
                    (
                        helper_method_value_quad_channel_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_quad_channel_var_kinds,
                    ),
                    (
                        helper_method_value_triple_channel_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_triple_channel_collection_var_kinds,
                    ),
                    (
                        helper_method_value_quad_channel_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_quad_channel_collection_var_kinds,
                    ),
                    (
                        helper_method_value_chan_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_chan_collection_var_kinds,
                    ),
                    (
                        helper_method_value_chan_collection_collection_kinds.get(
                            helper.group(1)
                        )
                        if helper is not None else None,
                        method_value_chan_collection_collection_var_kinds,
                    ),
                ):
                    if (
                        found_mv_channel is not None
                        and found_mv_channel[2] < len(names)
                        and names[found_mv_channel[2]] != "_"
                    ):
                        mv_channel_store[
                            names[found_mv_channel[2]]
                        ] = (
                            found_mv_channel[0],
                            found_mv_channel[1],
                        )
                found_mv_collection = (
                    helper_method_value_collection_kinds.get(
                        helper.group(1)
                    )
                    if helper is not None
                    else None
                )
                if (
                    found_mv_collection is not None
                    and found_mv_collection[1] < len(names)
                    and names[found_mv_collection[1]] != "_"
                ):
                    method_value_collection_vars[
                        names[found_mv_collection[1]]
                    ] = found_mv_collection[0]
                # A comma-ok type assertion — cl, ok :=
                # x.(*http.Client) — hands the asserted
                # value to the first name and the bool
                # to the second; a comma-ok channel
                # receive and a map element of a
                # remembered collection twin it. The
                # value and collection classifiers
                # already refuse a helper result at any
                # other position, so seeding the first
                # name here cannot steal a later one.
                if names[0] != "_":
                    kind = value_kind(parts[0])
                    if kind is not None:
                        var_sets[kind].add(names[0])
                    coll_kind = collection_kind(parts[0])
                    if coll_kind is not None:
                        collection_var_sets[coll_kind].add(
                            names[0]
                        )
                    seed_embedded_var(names[0], parts[0])
                    channel_collection = (
                        channel_collection_expr_kinds(parts[0])
                    )
                    if channel_collection is not None:
                        channel_collection_var_kinds[names[0]] = (
                            channel_collection
                        )
                    channel = channel_expr_kinds(parts[0])
                    if channel is not None:
                        channel_var_kinds[names[0]] = channel
                    interface_channel = (
                        interface_channel_expr_methods(parts[0])
                    )
                    if interface_channel is not None:
                        interface_channel_var_methods[
                            names[0]
                        ] = interface_channel
                    interface_channel_collection = (
                        interface_channel_collection_expr_methods(
                            parts[0]
                        )
                    )
                    if interface_channel_collection is not None:
                        interface_channel_collection_var_methods[
                            names[0]
                        ] = interface_channel_collection
                    interface = interface_rhs_methods(parts[0])
                    if interface is not None:
                        seeded_methods = (
                            interface_collection_vars
                            if interface[1] else interface_vars
                        )
                        seeded_methods[names[0]] = interface[0]
                    helper_interface = (
                        helper_interface_methods.get(
                            helper.group(1)
                        )
                        if helper is not None else None
                    )
                    if (
                        helper_interface is not None
                        and helper_interface[1] < len(names)
                    ):
                        seeded_methods = (
                            interface_collection_vars
                            if helper_interface[2]
                            else interface_vars
                        )
                        seeded_methods[
                            names[helper_interface[1]]
                        ] = helper_interface[0]
                    mv_collection = (
                        method_value_collection_kind(parts[0])
                    )
                    if mv_collection is not None:
                        method_value_collection_vars[
                            names[0]
                        ] = mv_collection
                    method_value = method_value_kind(parts[0])
                    if method_value is not None:
                        method_value_vars[names[0]] = (
                            method_value
                        )
                    mv_channel = method_value_channel_expr(
                        parts[0]
                    )
                    if mv_channel is not None:
                        method_value_channel_var_kinds[
                            names[0]
                        ] = mv_channel
                    mv_channel_collection = (
                        method_value_channel_collection_expr(
                            parts[0]
                        )
                    )
                    if mv_channel_collection is not None:
                        method_value_channel_collection_var_kinds[
                            names[0]
                        ] = mv_channel_collection
                    for outer_classifier, outer_store in (
                        (
                            channel_channel_expr_kinds,
                            channel_channel_var_kinds,
                        ),
                        (
                            channel_channel_collection_expr_kinds,
                            channel_channel_collection_var_kinds,
                        ),
                        (
                            interface_channel_channel_expr_methods,
                            interface_channel_channel_var_methods,
                        ),
                        (
                            interface_channel_channel_collection_expr_methods,
                            interface_channel_channel_collection_var_methods,
                        ),
                        (
                            method_value_channel_channel_expr,
                            method_value_channel_channel_var_kinds,
                        ),
                        (
                            method_value_channel_channel_collection_expr,
                            method_value_channel_channel_collection_var_kinds,
                        ),
                        (
                            triple_channel_expr_kinds,
                            triple_channel_var_kinds,
                        ),
                        (
                            quad_channel_expr_kinds,
                            quad_channel_var_kinds,
                        ),
                        (
                            triple_channel_collection_expr_kinds,
                            triple_channel_collection_var_kinds,
                        ),
                        (
                            quad_channel_collection_expr_kinds,
                            quad_channel_collection_var_kinds,
                        ),
                        (
                            chan_collection_expr_kinds,
                            chan_collection_var_kinds,
                        ),
                        (
                            chan_collection_collection_expr_kinds,
                            chan_collection_collection_var_kinds,
                        ),
                        (
                            interface_triple_channel_expr_methods,
                            interface_triple_channel_var_methods,
                        ),
                        (
                            interface_quad_channel_expr_methods,
                            interface_quad_channel_var_methods,
                        ),
                        (
                            interface_triple_channel_collection_expr_methods,
                            interface_triple_channel_collection_var_methods,
                        ),
                        (
                            interface_quad_channel_collection_expr_methods,
                            interface_quad_channel_collection_var_methods,
                        ),
                        (
                            interface_chan_collection_expr_methods,
                            interface_chan_collection_var_methods,
                        ),
                        (
                            interface_chan_collection_collection_expr_methods,
                            interface_chan_collection_collection_var_methods,
                        ),
                        (
                            method_value_triple_channel_expr,
                            method_value_triple_channel_var_kinds,
                        ),
                        (
                            method_value_quad_channel_expr,
                            method_value_quad_channel_var_kinds,
                        ),
                        (
                            method_value_triple_channel_collection_expr,
                            method_value_triple_channel_collection_var_kinds,
                        ),
                        (
                            method_value_quad_channel_collection_expr,
                            method_value_quad_channel_collection_var_kinds,
                        ),
                        (
                            method_value_chan_collection_expr,
                            method_value_chan_collection_var_kinds,
                        ),
                        (
                            method_value_chan_collection_collection_expr,
                            method_value_chan_collection_collection_var_kinds,
                        ),
                    ):
                        outer_found = outer_classifier(parts[0])
                        if outer_found is not None:
                            outer_store[names[0]] = outer_found
            elif len(parts) == len(names):
                for name, part in zip(names, parts, strict=True):
                    kind = value_kind(part)
                    if kind is not None:
                        var_sets[kind].add(name)
                    coll_kind = collection_kind(part)
                    if coll_kind is not None:
                        collection_var_sets[coll_kind].add(name)
                    seed_embedded_var(name, part)
                    channel = channel_expr_kinds(part)
                    if channel is not None and name != "_":
                        channel_var_kinds[name] = channel
                    channel_collection = (
                        channel_collection_expr_kinds(part)
                    )
                    if (
                        channel_collection is not None
                        and name != "_"
                    ):
                        channel_collection_var_kinds[name] = (
                            channel_collection
                        )
                    interface_channel = (
                        interface_channel_expr_methods(part)
                    )
                    if (
                        interface_channel is not None
                        and name != "_"
                    ):
                        interface_channel_var_methods[name] = (
                            interface_channel
                        )
                    interface_channel_collection = (
                        interface_channel_collection_expr_methods(
                            part
                        )
                    )
                    if (
                        interface_channel_collection is not None
                        and name != "_"
                    ):
                        interface_channel_collection_var_methods[
                            name
                        ] = interface_channel_collection
                    mv_channel = method_value_channel_expr(part)
                    if mv_channel is not None and name != "_":
                        method_value_channel_var_kinds[name] = (
                            mv_channel
                        )
                    mv_channel_collection = (
                        method_value_channel_collection_expr(part)
                    )
                    if (
                        mv_channel_collection is not None
                        and name != "_"
                    ):
                        method_value_channel_collection_var_kinds[
                            name
                        ] = mv_channel_collection
                    if name != "_":
                        for outer_classifier, outer_store in (
                            (
                                channel_channel_expr_kinds,
                                channel_channel_var_kinds,
                            ),
                            (
                                channel_channel_collection_expr_kinds,
                                channel_channel_collection_var_kinds,
                            ),
                            (
                                interface_channel_channel_expr_methods,
                                interface_channel_channel_var_methods,
                            ),
                            (
                                interface_channel_channel_collection_expr_methods,
                                interface_channel_channel_collection_var_methods,
                            ),
                            (
                                method_value_channel_channel_expr,
                                method_value_channel_channel_var_kinds,
                            ),
                            (
                                method_value_channel_channel_collection_expr,
                                method_value_channel_channel_collection_var_kinds,
                            ),
                            (
                                triple_channel_expr_kinds,
                                triple_channel_var_kinds,
                            ),
                            (
                                quad_channel_expr_kinds,
                                quad_channel_var_kinds,
                            ),
                            (
                                triple_channel_collection_expr_kinds,
                                triple_channel_collection_var_kinds,
                            ),
                            (
                                quad_channel_collection_expr_kinds,
                                quad_channel_collection_var_kinds,
                            ),
                            (
                                chan_collection_expr_kinds,
                                chan_collection_var_kinds,
                            ),
                            (
                                chan_collection_collection_expr_kinds,
                                chan_collection_collection_var_kinds,
                            ),
                            (
                                interface_triple_channel_expr_methods,
                                interface_triple_channel_var_methods,
                            ),
                            (
                                interface_quad_channel_expr_methods,
                                interface_quad_channel_var_methods,
                            ),
                            (
                                interface_triple_channel_collection_expr_methods,
                                interface_triple_channel_collection_var_methods,
                            ),
                            (
                                interface_quad_channel_collection_expr_methods,
                                interface_quad_channel_collection_var_methods,
                            ),
                            (
                                interface_chan_collection_expr_methods,
                                interface_chan_collection_var_methods,
                            ),
                            (
                                interface_chan_collection_collection_expr_methods,
                                interface_chan_collection_collection_var_methods,
                            ),
                            (
                                method_value_triple_channel_expr,
                                method_value_triple_channel_var_kinds,
                            ),
                            (
                                method_value_quad_channel_expr,
                                method_value_quad_channel_var_kinds,
                            ),
                            (
                                method_value_triple_channel_collection_expr,
                                method_value_triple_channel_collection_var_kinds,
                            ),
                            (
                                method_value_quad_channel_collection_expr,
                                method_value_quad_channel_collection_var_kinds,
                            ),
                            (
                                method_value_chan_collection_expr,
                                method_value_chan_collection_var_kinds,
                            ),
                            (
                                method_value_chan_collection_collection_expr,
                                method_value_chan_collection_collection_var_kinds,
                            ),
                        ):
                            outer_found = outer_classifier(part)
                            if outer_found is not None:
                                outer_store[name] = outer_found
                    method_value = method_value_kind(part)
                    if method_value is not None and name != "_":
                        method_value_vars[name] = method_value
                    mv_collection = (
                        method_value_collection_kind(part)
                    )
                    if mv_collection is not None and name != "_":
                        method_value_collection_vars[name] = (
                            mv_collection
                        )
                    interface = interface_rhs_methods(part)
                    if interface is not None and name != "_":
                        seeded_methods = (
                            interface_collection_vars
                            if interface[1] else interface_vars
                        )
                        seeded_methods[name] = interface[0]
            if len(parts) == 1 and _GO_MULTIPART_REQUEST_READER.search(
                parts[0]
            ):
                # MultipartReader hands back the
                # reader and an error; the reader is
                # remembered like a buffered reader
                # so its NextPart taints, and neither
                # name is request data itself.
                if names[0] != "_":
                    reader_vars.add(names[0])
                for name in names:
                    tainted.discard(name)
                    url_tainted.discard(name)
            elif len(parts) == 1 and _go_archive_reader_rhs(
                parts[0]
            ) is not None:
                # The gzip and zlib spellings hand back
                # the reader and an error; the reader is
                # remembered like a buffered reader when
                # it decompresses the body or tainted
                # bytes, and neither name is request
                # data itself.
                archive_match = _go_archive_reader_rhs(parts[0])
                archive_args = _go_split_args(
                    parts[0].strip()[archive_match.end():]
                )
                reader = archive_args[0] if archive_args else ""
                if names[0] != "_" and _go_reader_over_request(
                    reader, tainted, reader_vars, extra_read
                ):
                    reader_vars.add(names[0])
                for name in names:
                    tainted.discard(name)
                    url_tainted.discard(name)
            elif len(parts) == 1 and _GO_ZIP_READER.match(
                parts[0].strip()
            ):
                # A zip reader over request bytes or a
                # request-named archive is remembered
                # so ranging its File slice taints the
                # entry; over fixed input it is not,
                # and the returned error stays clean.
                zip_match = _GO_ZIP_READER.match(parts[0].strip())
                zip_args = _go_split_args(
                    parts[0].strip()[zip_match.end():]
                )
                zip_input = zip_args[0] if zip_args else ""
                if names[0] != "_" and (
                    _go_reader_over_request(
                        zip_input, tainted, reader_vars, extra_read
                    )
                    or _go_arg_output_tainted(
                        zip_input, tainted, reader_vars, extra_read
                    )
                ):
                    zip_vars.add(names[0])
                    tainted.add(names[0])
                    url_tainted.add(names[0])
                else:
                    tainted.discard(names[0])
                    url_tainted.discard(names[0])
                for name in names[1:]:
                    tainted.discard(name)
                    url_tainted.discard(name)
            elif len(parts) == 1 and (
                _GO_FORM_FILE_CALL.search(parts[0])
                or _GO_GIN_FORM_FILE_CALL.search(parts[0])
            ):
                # FormFile hands back the uploaded
                # file and its header (the context
                # spelling only the header); both
                # carry caller-chosen data, the
                # trailing error does not.
                header_index = (
                    1 if _GO_FORM_FILE_CALL.search(parts[0]) else 0
                )
                for index, name in enumerate(names):
                    if index <= header_index:
                        tainted.add(name)
                        url_tainted.add(name)
                    else:
                        tainted.discard(name)
                        url_tainted.discard(name)
            elif len(parts) == 1 and _GO_BASIC_AUTH_CALL.search(
                parts[0]
            ):
                # BasicAuth hands back the username
                # and password the caller sent; the
                # trailing bool is not request data.
                for index, name in enumerate(names):
                    if index <= 1:
                        tainted.add(name)
                        url_tainted.add(name)
                    else:
                        tainted.discard(name)
                        url_tainted.discard(name)
            elif len(parts) == 1:
                taint, url_taint = _go_rhs_taint(
                    parts[0], tainted, url_tainted, reader_vars, extra_read
                )
                if taint:
                    tainted.add(names[0])
                else:
                    tainted.discard(names[0])
                if url_taint:
                    url_tainted.add(names[0])
                else:
                    url_tainted.discard(names[0])
                for name in names[1:]:
                    tainted.discard(name)
                    url_tainted.discard(name)
            elif len(parts) == len(names):
                for name, part in zip(names, parts, strict=True):
                    taint, url_taint = _go_rhs_taint(
                        part, tainted, url_tainted, reader_vars, extra_read
                    )
                    if taint:
                        tainted.add(name)
                    else:
                        tainted.discard(name)
                    if url_taint:
                        url_tainted.add(name)
                    else:
                        url_tainted.discard(name)
            continue
        assign_match = _GO_ASSIGN.match(line)
        if assign_match is not None:
            name, rhs = assign_match.group(1), assign_match.group(2)
            zip_vars.discard(name)
            # Remember cache options whose target
            # field carries request data, and the
            # alternate-client / request values
            # built by their constructors (aliases
            # included); any other assignment to
            # the name drops the memory.
            bare_rhs = rhs.strip().lstrip("&").strip()
            if (
                _GO_CACHE_OPTIONS_LITERAL.match(rhs.strip())
                and any(
                    _go_arg_output_tainted(
                        field.group(1),
                        tainted,
                        reader_vars,
                        extra_read,
                    )
                    for field in _GO_CACHE_TARGET_FIELD.finditer(rhs)
                )
            ) or bare_rhs in cache_target_vars:
                cache_target_vars.add(name)
            else:
                cache_target_vars.discard(name)
            if re.match(r"&?\s*fasthttp\.Client\s*\{", rhs.strip()) or (
                bare_rhs in fast_client_vars
            ):
                fast_client_vars.add(name)
            else:
                fast_client_vars.discard(name)
            if re.match(
                r"(?:fasthttp\.AcquireRequest\s*\(\)"
                r"|&?\s*fasthttp\.Request\s*\{)",
                rhs.strip(),
            ) or bare_rhs in fast_request_vars:
                fast_request_vars.add(name)
            else:
                fast_request_vars.discard(name)
            resty_req_rhs = bool(
                re.search(r"\.R\s*\(\)", rhs)
                and (
                    re.search(r"\bresty\.New\s*\(", rhs)
                    or (
                        (m := re.match(r"([A-Za-z_]\w*)\.", rhs.strip()))
                        is not None
                        and m.group(1) in resty_client_vars
                    )
                )
            )
            if resty_req_rhs or bare_rhs in resty_request_vars:
                resty_request_vars.add(name)
            else:
                resty_request_vars.discard(name)
            if (
                re.search(r"\bresty\.New\s*\(", rhs)
                and not resty_req_rhs
            ) or bare_rhs in resty_client_vars:
                resty_client_vars.add(name)
            else:
                resty_client_vars.discard(name)
            # A constructor, default value, alias of a
            # remembered variable or field, or helper
            # result remembers the name; any other
            # assignment drops the memory. A composite
            # literal remembers its network fields
            # under the variable's path instead.
            kind = value_kind(rhs)
            embedded_kinds = embedded_rhs_kinds(rhs)
            for name_kind, names_set in var_sets.items():
                if name_kind == kind:
                    names_set.add(name)
                else:
                    names_set.discard(name)
            coll_kind = collection_kind(rhs)
            for name_kind, names_set in (
                collection_var_sets.items()
            ):
                if name_kind == coll_kind:
                    names_set.add(name)
                else:
                    names_set.discard(name)
            nested_expr = nested_collection_expr(rhs)
            for name_kind, names_set in (
                nested_collection_var_sets.items()
            ):
                if (
                    nested_expr is not None
                    and name_kind == nested_expr[0]
                ):
                    names_set.add(name)
                else:
                    names_set.discard(name)
            if (
                nested_expr is not None
                and nested_expr[1] is not None
            ):
                interface_nested_collection_vars[name] = (
                    nested_expr[1]
                )
            else:
                interface_nested_collection_vars.pop(name, None)
            map_key_expr = map_key_collection_expr(rhs)
            for name_kind, names_set in (
                map_key_var_sets.items()
            ):
                if (
                    map_key_expr is not None
                    and name_kind in (map_key_expr[0] or ())
                ):
                    names_set.add(name)
                else:
                    names_set.discard(name)
            if (
                map_key_expr is not None
                and map_key_expr[1] is not None
            ):
                interface_map_key_vars[name] = map_key_expr[1]
            else:
                interface_map_key_vars.pop(name, None)
            seed_embedded_var(name, rhs, embedded_kinds)
            channel = channel_expr_kinds(rhs)
            if channel is not None:
                channel_var_kinds[name] = channel
            else:
                channel_var_kinds.pop(name, None)
            channel_collection = channel_collection_expr_kinds(
                rhs
            )
            if channel_collection is not None:
                channel_collection_var_kinds[name] = (
                    channel_collection
                )
            else:
                channel_collection_var_kinds.pop(name, None)
            interface_channel = (
                interface_channel_expr_methods(rhs)
            )
            if interface_channel is not None:
                interface_channel_var_methods[name] = (
                    interface_channel
                )
            else:
                interface_channel_var_methods.pop(name, None)
            interface_channel_collection = (
                interface_channel_collection_expr_methods(rhs)
            )
            if interface_channel_collection is not None:
                interface_channel_collection_var_methods[
                    name
                ] = interface_channel_collection
            else:
                interface_channel_collection_var_methods.pop(
                    name, None
                )
            mv_channel = method_value_channel_expr(rhs)
            if mv_channel is not None:
                method_value_channel_var_kinds[name] = (
                    mv_channel
                )
            else:
                method_value_channel_var_kinds.pop(name, None)
            mv_channel_collection = (
                method_value_channel_collection_expr(rhs)
            )
            if mv_channel_collection is not None:
                method_value_channel_collection_var_kinds[
                    name
                ] = mv_channel_collection
            else:
                method_value_channel_collection_var_kinds.pop(
                    name, None
                )
            for outer_classifier, outer_store in (
                (
                    channel_channel_expr_kinds,
                    channel_channel_var_kinds,
                ),
                (
                    channel_channel_collection_expr_kinds,
                    channel_channel_collection_var_kinds,
                ),
                (
                    interface_channel_channel_expr_methods,
                    interface_channel_channel_var_methods,
                ),
                (
                    interface_channel_channel_collection_expr_methods,
                    interface_channel_channel_collection_var_methods,
                ),
                (
                    method_value_channel_channel_expr,
                    method_value_channel_channel_var_kinds,
                ),
                (
                    method_value_channel_channel_collection_expr,
                    method_value_channel_channel_collection_var_kinds,
                ),
                (
                    triple_channel_expr_kinds,
                    triple_channel_var_kinds,
                ),
                (
                    quad_channel_expr_kinds,
                    quad_channel_var_kinds,
                ),
                (
                    triple_channel_collection_expr_kinds,
                    triple_channel_collection_var_kinds,
                ),
                (
                    quad_channel_collection_expr_kinds,
                    quad_channel_collection_var_kinds,
                ),
                (
                    chan_collection_expr_kinds,
                    chan_collection_var_kinds,
                ),
                (
                    chan_collection_collection_expr_kinds,
                    chan_collection_collection_var_kinds,
                ),
                (
                    interface_triple_channel_expr_methods,
                    interface_triple_channel_var_methods,
                ),
                (
                    interface_quad_channel_expr_methods,
                    interface_quad_channel_var_methods,
                ),
                (
                    interface_triple_channel_collection_expr_methods,
                    interface_triple_channel_collection_var_methods,
                ),
                (
                    interface_quad_channel_collection_expr_methods,
                    interface_quad_channel_collection_var_methods,
                ),
                (
                    interface_chan_collection_expr_methods,
                    interface_chan_collection_var_methods,
                ),
                (
                    interface_chan_collection_collection_expr_methods,
                    interface_chan_collection_collection_var_methods,
                ),
                (
                    method_value_triple_channel_expr,
                    method_value_triple_channel_var_kinds,
                ),
                (
                    method_value_quad_channel_expr,
                    method_value_quad_channel_var_kinds,
                ),
                (
                    method_value_triple_channel_collection_expr,
                    method_value_triple_channel_collection_var_kinds,
                ),
                (
                    method_value_quad_channel_collection_expr,
                    method_value_quad_channel_collection_var_kinds,
                ),
                (
                    method_value_chan_collection_expr,
                    method_value_chan_collection_var_kinds,
                ),
                (
                    method_value_chan_collection_collection_expr,
                    method_value_chan_collection_collection_var_kinds,
                ),
            ):
                outer_found = outer_classifier(rhs)
                if outer_found is not None:
                    outer_store[name] = outer_found
                else:
                    outer_store.pop(name, None)
            method_value = method_value_kind(rhs)
            if method_value is not None:
                method_value_vars[name] = method_value
            else:
                method_value_vars.pop(name, None)
            mv_collection = method_value_collection_kind(rhs)
            if mv_collection is not None:
                method_value_collection_vars[name] = (
                    mv_collection
                )
            else:
                method_value_collection_vars.pop(name, None)
            interface = interface_rhs_methods(rhs)
            if interface is not None and not interface[1]:
                methods = interface[0]
                declared = interface_vars.get(name)
                if declared is not None:
                    methods = methods & declared
                if methods:
                    interface_vars[name] = methods
                else:
                    interface_vars.pop(name, None)
            else:
                interface_vars.pop(name, None)
            if interface is not None and interface[1]:
                methods = interface[0]
                declared = interface_collection_vars.get(name)
                if declared is not None:
                    methods = methods & declared
                if methods:
                    interface_collection_vars[name] = methods
                else:
                    interface_collection_vars.pop(name, None)
            else:
                interface_collection_vars.pop(name, None)
            if kind is None and coll_kind is None and (
                _GO_COMPOSITE_LITERAL.match(rhs.strip())
            ):
                remember_literal(name, rhs)
            # A decoder built over the request body
            # or over tainted bytes is remembered, so
            # its Decode(&req) fills req with taint;
            # the decoder itself is not request data.
            # Any other assignment to the name drops
            # the memory, exactly as a clean
            # reassignment drops taint.
            bufio_match = (
                _GO_BUFIO_READER.search(rhs)
                or _GO_CSV_READER.search(rhs)
                or _GO_MULTIPART_READER.search(rhs)
                or _GO_ARCHIVE_READER.search(rhs)
            )
            if bufio_match is not None:
                bufio_args = _go_split_args(rhs[bufio_match.end():])
                reader = bufio_args[0] if bufio_args else ""
                if _go_reader_over_request(
                    reader, tainted, reader_vars, extra_read
                ):
                    reader_vars.add(name)
                else:
                    reader_vars.discard(name)
                decoder_vars.discard(name)
                template_vars.discard(name)
                tainted.discard(name)
                url_tainted.discard(name)
                continue
            decoder_match = _GO_BODY_DECODER.search(rhs)
            if decoder_match is not None:
                decoder_args = _go_split_args(
                    rhs[decoder_match.end():]
                )
                reader = decoder_args[0] if decoder_args else ""
                if _go_reader_over_request(
                    reader, tainted, reader_vars, extra_read
                ):
                    decoder_vars.add(name)
                else:
                    decoder_vars.discard(name)
                reader_vars.discard(name)
                template_vars.discard(name)
                tainted.discard(name)
                url_tainted.discard(name)
                continue
            decoder_vars.discard(name)
            reader_vars.discard(name)
            # A variable assigned template.New — or
            # chained from a tracked template through
            # Funcs / Delims / Option / New, which
            # hand the template back — is remembered
            # for the Parse sink above; any other
            # assignment drops the memory.
            clone_match = _GO_TEMPLATE_CLONE.match(rhs)
            if (
                _GO_TEMPLATE_NEW.search(rhs)
                or (
                    clone_match is not None
                    and clone_match.group(1) in template_vars
                )
                or (
                    name in template_vars
                    and re.match(
                        re.escape(name)
                        + r"\.(?:Funcs|Delims|Option|New)\s*\(",
                        rhs.strip(),
                    )
                )
            ):
                template_vars.add(name)
            else:
                template_vars.discard(name)
            taint, url_taint = _go_rhs_taint(rhs, tainted, url_tainted, reader_vars, extra_read)
            if taint:
                tainted.add(name)
            else:
                tainted.discard(name)
            if url_taint:
                url_tainted.add(name)
            else:
                url_tainted.discard(name)
        else:
            # A typed declaration — var cl http.Client,
            # var cl *http.Client = ..., an alias of
            # the value or of a collection of it, a
            # struct type embedding the value, or
            # grouped names sharing the type, in a
            # grouped var block included — names the
            # same remembered value without a plain
            # assignment for the block above to read.
            decl_line = line.strip()
            if re.fullmatch(r"var\s*\(", decl_line):
                in_var_block = True
                decl_line = ""
            elif decl_line == ")" and in_var_block:
                in_var_block = False
                decl_line = ""
            elif decl_line.startswith("var ("):
                in_var_block = True
                decl_line = decl_line[5:].strip()
            elif decl_line.startswith("var "):
                decl_line = decl_line[4:].strip()
            elif in_var_block:
                if decl_line.endswith(")"):
                    in_var_block = False
                    decl_line = decl_line[:-1].strip()
            else:
                decl_line = ""
            var_decl = re.match(
                r"^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
                r"\s+(.+)$",
                decl_line,
                re.DOTALL,
            ) if decl_line else None
            if var_decl is not None:
                type_text, _eq, decl_rhs = (
                    var_decl.group(2).partition("=")
                )
                type_text = type_text.strip()
                if in_var_block:
                    # The group's closing paren may
                    # ride the entry's own line — var
                    # ( get func(string) (...) ) —
                    # and is no part of the type or
                    # the right-hand side it spells.
                    cleaned = []
                    for part in (type_text, decl_rhs):
                        part = part.strip()
                        while part.endswith(")") and (
                            _GO_STRING_LITERAL.sub(
                                '""', part
                            ).count(")")
                            > _GO_STRING_LITERAL.sub(
                                '""', part
                            ).count("(")
                        ):
                            part = part[:-1].strip()
                        cleaned.append(part)
                    type_text, decl_rhs = cleaned
                if not type_text.startswith("..."):
                    decl_kind = _go_param_type_kind(
                        type_text, alias_kinds
                    )
                    embedded_decl = _go_embedded_type_kind(
                        type_text, embedded_type_map,
                        alias_kinds, reconcile,
                    )
                    unnamed_map_decl = (
                        _go_unnamed_map_key_kinds(
                            type_text, alias_kinds,
                            interface_type_map,
                            embedded_type_map, reconcile,
                        )
                    )
                    channel_decl = _go_channel_element_kinds(
                        type_text,
                        alias_kinds,
                        embedded_type_map,
                        channel_type_map,
                        reconcile,
                    )
                    channel_collection_decl = (
                        _go_channel_collection_element_kinds(
                            type_text,
                            alias_kinds,
                            embedded_type_map,
                            channel_type_map,
                            channel_collection_type_map,
                            reconcile,
                        )
                    )
                    interface_channel_decl = (
                        _go_channel_interface_methods(
                            type_text,
                            interface_type_map,
                            interface_channel_type_map,
                            reconcile,
                        )
                    )
                    if interface_channel_decl is None and (
                        decl_rhs.strip()
                    ):
                        interface_channel_decl = (
                            interface_channel_expr_methods(
                                decl_rhs
                            )
                        )
                    interface_channel_collection_decl = (
                        _go_channel_collection_interface_methods(
                            type_text,
                            interface_type_map,
                            interface_channel_type_map,
                            interface_channel_collection_type_map,
                            reconcile,
                        )
                    )
                    if (
                        interface_channel_collection_decl is None
                        and decl_rhs.strip()
                    ):
                        interface_channel_collection_decl = (
                            interface_channel_collection_expr_methods(
                                decl_rhs
                            )
                        )
                    mv_channel_decl = _go_channel_method_value(
                        type_text,
                        method_value_type_map,
                        method_value_channel_type_map,
                    )
                    if mv_channel_decl is None and (
                        decl_rhs.strip()
                    ):
                        mv_channel_decl = (
                            method_value_channel_expr(decl_rhs)
                        )
                    mv_channel_collection_decl = (
                        _go_channel_collection_method_value(
                            type_text,
                            method_value_type_map,
                            method_value_channel_type_map,
                            method_value_channel_collection_type_map,
                        )
                    )
                    if (
                        mv_channel_collection_decl is None
                        and decl_rhs.strip()
                    ):
                        mv_channel_collection_decl = (
                            method_value_channel_collection_expr(
                                decl_rhs
                            )
                        )
                    outer_decls = [
                        (
                            parse_outer(
                                type_text, None, None, None
                            ),
                            outer_store_name,
                        )
                        for parse_outer, outer_store_name in (
                            (
                                parse_channel_channel,
                                0,
                            ),
                            (
                                parse_channel_channel_collection,
                                1,
                            ),
                            (
                                parse_interface_channel_channel,
                                2,
                            ),
                            (
                                parse_interface_channel_channel_collection,
                                3,
                            ),
                            (
                                parse_method_value_channel_channel,
                                4,
                            ),
                            (
                                parse_method_value_channel_channel_collection,
                                5,
                            ),
                            (
                                parse_triple_channel,
                                6,
                            ),
                            (
                                parse_triple_channel_collection,
                                7,
                            ),
                            (
                                parse_chan_collection,
                                8,
                            ),
                            (
                                parse_chan_collection_collection,
                                9,
                            ),
                            (
                                parse_interface_triple_channel,
                                10,
                            ),
                            (
                                parse_interface_triple_channel_collection,
                                11,
                            ),
                            (
                                parse_interface_chan_collection,
                                12,
                            ),
                            (
                                parse_interface_chan_collection_collection,
                                13,
                            ),
                            (
                                parse_method_value_triple_channel,
                                14,
                            ),
                            (
                                parse_method_value_triple_channel_collection,
                                15,
                            ),
                            (
                                parse_method_value_chan_collection,
                                16,
                            ),
                            (
                                parse_method_value_chan_collection_collection,
                                17,
                            ),
                            (
                                parse_quad_channel,
                                18,
                            ),
                            (
                                parse_quad_channel_collection,
                                19,
                            ),
                            (
                                parse_interface_quad_channel,
                                20,
                            ),
                            (
                                parse_interface_quad_channel_collection,
                                21,
                            ),
                            (
                                parse_method_value_quad_channel,
                                22,
                            ),
                            (
                                parse_method_value_quad_channel_collection,
                                23,
                            ),
                        )
                    ]
                    if decl_rhs.strip():
                        outer_rhs = [
                            classifier(decl_rhs)
                            for classifier in (
                                channel_channel_expr_kinds,
                                channel_channel_collection_expr_kinds,
                                interface_channel_channel_expr_methods,
                                interface_channel_channel_collection_expr_methods,
                                method_value_channel_channel_expr,
                                method_value_channel_channel_collection_expr,
                                triple_channel_expr_kinds,
                                triple_channel_collection_expr_kinds,
                                chan_collection_expr_kinds,
                                chan_collection_collection_expr_kinds,
                                interface_triple_channel_expr_methods,
                                interface_triple_channel_collection_expr_methods,
                                interface_chan_collection_expr_methods,
                                interface_chan_collection_collection_expr_methods,
                                method_value_triple_channel_expr,
                                method_value_triple_channel_collection_expr,
                                method_value_chan_collection_expr,
                                method_value_chan_collection_collection_expr,
                                quad_channel_expr_kinds,
                                quad_channel_collection_expr_kinds,
                                interface_quad_channel_expr_methods,
                                interface_quad_channel_collection_expr_methods,
                                method_value_quad_channel_expr,
                                method_value_quad_channel_collection_expr,
                            )
                        ]
                        outer_decls = [
                            (
                                found if found is not None
                                else rhs_found,
                                store_name,
                            )
                            for (found, store_name), rhs_found
                            in zip(
                                outer_decls, outer_rhs,
                                strict=True,
                            )
                        ]
                    method_decl = (
                        method_value_kind(decl_rhs)
                        if decl_rhs.strip()
                        else None
                    )
                    mv_collection_decl = (
                        method_value_collection_kind(decl_rhs)
                        if decl_rhs.strip()
                        else None
                    )
                    # A var typed as the exact
                    # signature of a client, dialer
                    # or resolver method holds that
                    # fetch or dial with no
                    # initializer to seed from,
                    # exactly as the parameter
                    # spelling does.
                    mv_type_decl = (
                        _go_method_value_type_entry(
                            type_text, method_value_type_map
                        )
                    )
                    interface_decl = _go_interface_type_entry(
                        type_text, interface_type_map,
                        reconcile,
                    )
                    for decl_name in var_decl.group(1).split(","):
                        decl_name = decl_name.strip()
                        if decl_name == "_":
                            continue
                        channel_var_kinds.pop(decl_name, None)
                        channel_collection_var_kinds.pop(
                            decl_name, None
                        )
                        interface_channel_var_methods.pop(
                            decl_name, None
                        )
                        interface_channel_collection_var_methods.pop(
                            decl_name, None
                        )
                        method_value_channel_var_kinds.pop(
                            decl_name, None
                        )
                        method_value_channel_collection_var_kinds.pop(
                            decl_name, None
                        )
                        method_value_vars.pop(decl_name, None)
                        method_value_collection_vars.pop(
                            decl_name, None
                        )
                        interface_vars.pop(decl_name, None)
                        interface_collection_vars.pop(
                            decl_name, None
                        )
                        if channel_decl is not None:
                            channel_var_kinds[decl_name] = (
                                channel_decl
                            )
                        if channel_collection_decl is not None:
                            channel_collection_var_kinds[
                                decl_name
                            ] = channel_collection_decl
                        if interface_channel_decl is not None:
                            interface_channel_var_methods[
                                decl_name
                            ] = interface_channel_decl
                        if (
                            interface_channel_collection_decl
                            is not None
                        ):
                            interface_channel_collection_var_methods[
                                decl_name
                            ] = (
                                interface_channel_collection_decl
                            )
                        if mv_channel_decl is not None:
                            method_value_channel_var_kinds[
                                decl_name
                            ] = mv_channel_decl
                        if mv_channel_collection_decl is not None:
                            method_value_channel_collection_var_kinds[
                                decl_name
                            ] = mv_channel_collection_decl
                        for outer_found, outer_store_name in (
                            outer_decls
                        ):
                            outer_stores = (
                                channel_channel_var_kinds,
                                channel_channel_collection_var_kinds,
                                interface_channel_channel_var_methods,
                                interface_channel_channel_collection_var_methods,
                                method_value_channel_channel_var_kinds,
                                method_value_channel_channel_collection_var_kinds,
                                triple_channel_var_kinds,
                                triple_channel_collection_var_kinds,
                                chan_collection_var_kinds,
                                chan_collection_collection_var_kinds,
                                interface_triple_channel_var_methods,
                                interface_triple_channel_collection_var_methods,
                                interface_chan_collection_var_methods,
                                interface_chan_collection_collection_var_methods,
                                method_value_triple_channel_var_kinds,
                                method_value_triple_channel_collection_var_kinds,
                                method_value_chan_collection_var_kinds,
                                method_value_chan_collection_collection_var_kinds,
                                quad_channel_var_kinds,
                                quad_channel_collection_var_kinds,
                                interface_quad_channel_var_methods,
                                interface_quad_channel_collection_var_methods,
                                method_value_quad_channel_var_kinds,
                                method_value_quad_channel_collection_var_kinds,
                            )
                            outer_store = outer_stores[
                                outer_store_name
                            ]
                            if outer_found is not None:
                                outer_store[decl_name] = (
                                    outer_found
                                )
                            else:
                                outer_store.pop(
                                    decl_name, None
                                )
                        if method_decl is not None:
                            method_value_vars[decl_name] = (
                                method_decl
                            )
                        if mv_collection_decl is not None:
                            method_value_collection_vars[
                                decl_name
                            ] = mv_collection_decl
                        if mv_type_decl is not None:
                            seeded_values = (
                                method_value_collection_vars
                                if mv_type_decl[2]
                                else method_value_vars
                            )
                            seeded_values.setdefault(
                                decl_name,
                                (
                                    mv_type_decl[0],
                                    mv_type_decl[1],
                                    False,
                                ),
                            )
                        if interface_decl is not None:
                            seeded_methods = (
                                interface_collection_vars
                                if interface_decl[1]
                                else interface_vars
                            )
                            seeded_methods[decl_name] = (
                                interface_decl[0]
                            )
                        if decl_kind is not None:
                            seeded = (
                                collection_var_sets
                                if decl_kind[1] else var_sets
                            )
                            seeded[decl_kind[0]].add(decl_name)
                        if (
                            type_text
                            in nested_collection_type_map
                        ):
                            nested_collection_var_sets[
                                nested_collection_type_map[
                                    type_text
                                ]
                            ].add(decl_name)
                        if (
                            type_text
                            in interface_nested_collection_type_map
                        ):
                            interface_nested_collection_vars[
                                decl_name
                            ] = (
                                interface_nested_collection_type_map[
                                    type_text
                                ]
                            )
                        for map_kind in (
                            map_key_type_map.get(type_text, ())
                        ):
                            map_key_var_sets[map_kind].add(
                                decl_name
                            )
                        if (
                            type_text
                            in interface_map_key_type_map
                        ):
                            interface_map_key_vars[
                                decl_name
                            ] = (
                                interface_map_key_type_map[
                                    type_text
                                ]
                            )
                        if unnamed_map_decl is not None:
                            for map_kind in (
                                unnamed_map_decl[0]
                            ):
                                map_key_var_sets[
                                    map_kind
                                ].add(decl_name)
                            if unnamed_map_decl[1] is not None:
                                interface_map_key_vars[
                                    decl_name
                                ] = unnamed_map_decl[1]
                        if embedded_decl is not None:
                            seeded = (
                                collection_var_sets
                                if embedded_decl[1] else var_sets
                            )
                            for embedded_kind in embedded_decl[0]:
                                seeded[embedded_kind].add(
                                    decl_name
                                )
                    if not type_text and decl_rhs.strip():
                        # An untyped initializer riding
                        # the grouped opener — var (
                        # cl = &http.Client{} ) or the
                        # first entry joined onto the
                        # var ( line — reaches this
                        # branch with no type to seed
                        # from, so its right-hand side
                        # seeds exactly as the plain
                        # assignment (and the later
                        # grouped entries) do, clearing
                        # a shadowed outer name. The
                        # group's closing paren may
                        # ride the same line.
                        rhs = decl_rhs.strip()
                        while rhs.endswith(")") and (
                            _GO_STRING_LITERAL.sub(
                                '""', rhs
                            ).count(")")
                            > _GO_STRING_LITERAL.sub(
                                '""', rhs
                            ).count("(")
                        ):
                            rhs = rhs[:-1].strip()
                        decl_names = [
                            name.strip()
                            for name in var_decl.group(1).split(",")
                        ]
                        seed_network_names(decl_names, rhs)
                        seed_taint_names(decl_names, rhs)
    return findings


# A PHP superglobal interpolated into a
# double-quoted string is only half the story:
# the echo / print / printf branches flag the
# superglobal on the same line as the output
# call, so a value first assigned to a variable
# — $msg = "Hello $_GET['name']" — and echoed
# later audited clean. This light
# intra-procedural taint pass mirrors the Go
# one: a variable assigned a right-hand side
# carrying a superglobal read (direct,
# interpolated, or concatenated) is tainted,
# taint flows through plain assignments and .=
# appends, a reassignment to a clean value or
# an htmlspecialchars() wrap clears it, and an
# echo / print / printf / vprintf / <?= of a
# tainted variable flags. Taint resets at a
# function boundary, exactly as the Go pass
# resets on a func decl. $_SERVER stays out,
# exactly as the echo pattern leaves it clean.
# Statements are split on semicolons (outside
# quotes and parentheses), so an assignment
# and its echo on one line — $msg =
# $_GET['q']; echo $msg; — are seen in order
# instead of the assignment swallowing the
# echo for the whole line.
_PHP_SUPERGLOBAL = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b")
_PHP_ASSIGN = re.compile(r"^\s*\$([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$")
_PHP_APPEND_ASSIGN = re.compile(r"^\s*\$([A-Za-z_]\w*)\s*\.=\s*(.+)$")
_PHP_FUNCTION_DECL = re.compile(r"^\s*function\b")
_PHP_OUTPUT = re.compile(
    r"\becho\b|\bprint\b|\bprintf\b|\bvprintf\b|<\?="
)
_PHP_VAR = re.compile(r"\$([A-Za-z_]\w*)")
_PHP_ESCAPED = re.compile(r"\bhtmlspecialchars\s*\(")


def _php_statements(line: str) -> list[str]:
    """Split a PHP line into `;`-separated statements, keeping
    semicolons inside single/double-quoted strings and inside
    parentheses (a for header) intact, so a statement's
    semicolon is a real statement boundary."""
    statements: list[str] = []
    current: list[str] = []
    quote: str | None = None
    escaped = False
    depth = 0
    for char in line:
        if quote is not None:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            current.append(char)
        elif char == "(":
            depth += 1
            current.append(char)
        elif char == ")":
            depth = max(0, depth - 1)
            current.append(char)
        elif char == ";" and depth == 0:
            statements.append("".join(current))
            current = []
        else:
            current.append(char)
    if current:
        statements.append("".join(current))
    return statements


def _php_tainted_output_findings(text: str, *, source: str) -> list[Finding]:
    """Flag echo / print / printf / vprintf / <?= of a variable
    tainted by a PHP request superglobal. An interpolated
    superglobal on the output line itself is already flagged
    by the Reflected XSS in PHP output pattern, so this pass
    only ever fires on the variable spelling — the two never
    double-report the same line."""
    findings: list[Finding] = []
    seen: set[int] = set()
    tainted: set[str] = set()
    for line_no, line in enumerate(text.split("\n"), start=1):
        if _PHP_FUNCTION_DECL.match(line):
            tainted = set()
        for statement in _php_statements(line):
            statement = statement.strip()
            if statement.startswith("<?php"):
                statement = statement[len("<?php"):].strip()
            if not statement:
                continue
            if _PHP_FUNCTION_DECL.match(statement):
                tainted = set()
                continue
            append_match = _PHP_APPEND_ASSIGN.match(statement)
            if append_match is not None:
                name, rhs = append_match.group(1), append_match.group(2)
                if _PHP_SUPERGLOBAL.search(rhs):
                    tainted.add(name)
                continue
            assign_match = _PHP_ASSIGN.match(statement)
            if assign_match is not None:
                name, rhs = assign_match.group(1), assign_match.group(2)
                if _PHP_ESCAPED.search(rhs):
                    tainted.discard(name)
                elif _PHP_SUPERGLOBAL.search(rhs) or (
                    set(_PHP_VAR.findall(rhs)) & tainted
                ):
                    tainted.add(name)
                else:
                    tainted.discard(name)
                continue
            if _PHP_OUTPUT.search(statement) and not _PHP_ESCAPED.search(
                statement
            ):
                if (
                    set(_PHP_VAR.findall(statement)) & tainted
                ) and line_no not in seen:
                    seen.add(line_no)
                    findings.append(
                        Finding(
                            "source",
                            "Reflected XSS in PHP output",
                            "medium",
                            f"{source}:{line_no}",
                            "Escape request values with htmlspecialchars "
                            "before echoing them.",
                        )
                    )
    return findings


def audit_source(text: str, *, source: str = "input") -> list[Finding]:
    findings: list[Finding] = []
    for label, pattern, severity, fix in _PATTERNS:
        for match in pattern.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(Finding("source", label, severity, f"{source}:{line_no}", fix))
    findings.extend(_go_tainted_sink_findings(text, source=source))
    findings.extend(_go_wildcard_addr_findings(text, source=source))
    findings.extend(_php_tainted_output_findings(text, source=source))
    findings.extend(_go_cookie_findings(text, source=source))
    findings.extend(scan_secrets(text, source=source))
    return findings
