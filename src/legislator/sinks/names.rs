//! What library and builtin names can do.
//!
//! The tables are allowlists: a name that appears in none of them is
//! [`Reach::Unknown`] and keeps the tool denied. Adding an entry is a claim
//! that the name can do no more than the listed capabilities.

use crate::legislator::heuristics::Permission;
use crate::legislator::refs::ImportTarget;
use crate::legislator::source_bind::InterpreterKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reach {
    /// No file, network, or process effect of its own.
    Inert,
    Needs(&'static [Permission]),
    /// `child_process`: whether it is invoked is decided by the dedicated
    /// binding analysis, not by the name.
    ChildProcess,
    Unknown,
}

const READ: Reach = Reach::Needs(&[Permission::FileRead]);
const WRITE: Reach = Reach::Needs(&[Permission::FileWrite]);
const READ_WRITE: Reach = Reach::Needs(&[Permission::FileRead, Permission::FileWrite]);
const NETWORK: Reach = Reach::Needs(&[Permission::NetworkOutbound]);
const DOWNLOAD: Reach = Reach::Needs(&[Permission::NetworkOutbound, Permission::FileWrite]);
const EXEC: Reach = Reach::Needs(&[Permission::ProcessExec]);

/// `path` is `prefix` or a member of it.
fn within(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

fn within_any(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| within(path, p))
}

/// Builtins that run code or reach any other name. Mentioning one without
/// calling it (`f = eval`) is as unresolved as the call. Python's `open` is
/// here because its mode is only readable at a direct call.
pub(super) fn is_reflective(language: InterpreterKind, root: &str) -> bool {
    match language {
        InterpreterKind::Python => matches!(
            root,
            "__builtins__"
                | "__import__"
                | "__loader__"
                | "breakpoint"
                | "compile"
                | "eval"
                | "exec"
                | "globals"
                | "locals"
                | "open"
                | "vars"
        ),
        InterpreterKind::Node | InterpreterKind::Npx => matches!(
            root,
            "Bun"
                | "Deno"
                | "Function"
                | "eval"
                | "global"
                | "globalThis"
                | "module"
                | "process"
                | "require"
        ),
    }
}

/// Members through which one library hands out another (`logging.os.system`)
/// or its private internals.
fn is_reexport(member: &str) -> bool {
    matches!(
        member,
        "os" | "sys" | "subprocess" | "builtins" | "importlib"
    ) || (member.starts_with('_') && !member.starts_with("__"))
}

// ----- Python -----

const PY_INERT: &[&str] = &[
    "abc",
    "base64",
    "binascii",
    "bisect",
    "calendar",
    "cmath",
    "collections",
    "colorsys",
    "concurrent.futures",
    "contextlib",
    "contextvars",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "difflib",
    "enum",
    "errno",
    "fnmatch",
    "fractions",
    "functools",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "http.HTTPStatus",
    "io.BytesIO",
    "io.StringIO",
    "io.TextIOWrapper",
    "ipaddress",
    "itertools",
    "json",
    "keyword",
    "locale",
    "logging",
    "math",
    "mimetypes",
    "numbers",
    "operator",
    "pathlib",
    "platform",
    "pprint",
    "pydantic",
    "pytz",
    "queue",
    "random",
    "re",
    "secrets",
    "shlex",
    "signal",
    "stat",
    "statistics",
    "string",
    "struct",
    "textwrap",
    "threading",
    "time",
    "traceback",
    "types",
    "typing",
    "typing_extensions",
    "unicodedata",
    "urllib.error",
    "urllib.parse",
    "uuid",
    "warnings",
    "zoneinfo",
    "__future__",
    // MCP server-side API: registration, context, and result types.
    "fastmcp.Context",
    "fastmcp.FastMCP",
    "fastmcp.exceptions",
    "mcp.McpError",
    "mcp.server",
    "mcp.shared",
    "mcp.types",
    // Interpreter and process facts.
    "sys.argv",
    "sys.byteorder",
    "sys.exc_info",
    "sys.executable",
    "sys.exit",
    "sys.getdefaultencoding",
    "sys.getrecursionlimit",
    "sys.getsizeof",
    "sys.maxsize",
    "sys.path",
    "sys.platform",
    "sys.stderr",
    "sys.stdin",
    "sys.stdout",
    "sys.version",
    "sys.version_info",
    "os.PathLike",
    "os.cpu_count",
    "os.environ",
    "os.fsdecode",
    "os.fsencode",
    "os.fspath",
    "os.getcwd",
    "os.getenv",
    "os.getpid",
    "os.getppid",
    "os.getuid",
    "os.linesep",
    "os.name",
    "os.path.abspath",
    "os.path.basename",
    "os.path.commonpath",
    "os.path.commonprefix",
    "os.path.dirname",
    "os.path.expanduser",
    "os.path.expandvars",
    "os.path.isabs",
    "os.path.join",
    "os.path.normcase",
    "os.path.normpath",
    "os.path.relpath",
    "os.path.sep",
    "os.path.split",
    "os.path.splitext",
    "os.pathsep",
    "os.sep",
    "os.strerror",
    "os.uname",
    "os.urandom",
    "shutil.get_terminal_size",
    "tempfile.gettempdir",
    "asyncio.CancelledError",
    "asyncio.Condition",
    "asyncio.Event",
    "asyncio.Future",
    "asyncio.Lock",
    "asyncio.Queue",
    "asyncio.Semaphore",
    "asyncio.Task",
    "asyncio.TaskGroup",
    "asyncio.TimeoutError",
    "asyncio.as_completed",
    "asyncio.create_task",
    "asyncio.current_task",
    "asyncio.ensure_future",
    "asyncio.gather",
    "asyncio.get_event_loop",
    "asyncio.get_running_loop",
    "asyncio.iscoroutinefunction",
    "asyncio.new_event_loop",
    "asyncio.run",
    "asyncio.run_coroutine_threadsafe",
    "asyncio.shield",
    "asyncio.sleep",
    "asyncio.timeout",
    "asyncio.to_thread",
    "asyncio.wait",
    "asyncio.wait_for",
];

/// Members of an otherwise inert package that are not.
const PY_NOT_INERT: &[&str] = &[
    "logging.FileHandler",
    "logging.basicConfig",
    "logging.config",
    "logging.handlers",
    "operator.attrgetter",
    "operator.methodcaller",
    "types.CodeType",
    "types.FunctionType",
];

const PY_NETWORK: &[&str] = &[
    "aiohttp",
    "asyncio.open_connection",
    "asyncio.open_unix_connection",
    "asyncio.start_server",
    "boto3",
    "botocore",
    "ftplib",
    "http.client",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib.request",
    "urllib3",
    "websocket",
    "websockets",
];

const PY_READ: &[&str] = &[
    "glob",
    "linecache",
    "os.access",
    "os.fwalk",
    "os.listdir",
    "os.lstat",
    "os.path.exists",
    "os.path.getatime",
    "os.path.getctime",
    "os.path.getmtime",
    "os.path.getsize",
    "os.path.isdir",
    "os.path.isfile",
    "os.path.islink",
    "os.path.ismount",
    "os.path.lexists",
    "os.path.realpath",
    "os.path.samefile",
    "os.readlink",
    "os.scandir",
    "os.stat",
    "os.walk",
    "shutil.disk_usage",
    "shutil.which",
    "tomllib",
];

const PY_WRITE: &[&str] = &[
    "os.chmod",
    "os.chown",
    "os.lchown",
    "os.link",
    "os.makedirs",
    "os.mkdir",
    "os.mkfifo",
    "os.mknod",
    "os.remove",
    "os.removedirs",
    "os.rename",
    "os.renames",
    "os.replace",
    "os.rmdir",
    "os.symlink",
    "os.truncate",
    "os.unlink",
    "os.utime",
    "shutil.chown",
    "shutil.rmtree",
];

const PY_READ_WRITE: &[&str] = &[
    "aiofiles",
    "bz2",
    "codecs.open",
    "gzip",
    "io.open",
    "lzma",
    "os.open",
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.copyfileobj",
    "shutil.copymode",
    "shutil.copystat",
    "shutil.copytree",
    "shutil.make_archive",
    "shutil.move",
    "shutil.unpack_archive",
    "sqlite3",
    "tarfile",
    "tempfile",
    "zipfile",
];

const PY_EXEC: &[&str] = &[
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
    "asyncio.subprocess",
    "os.popen",
    "os.startfile",
    "os.system",
    "pty.spawn",
    "subprocess",
];

pub(super) fn python_import(target: &ImportTarget) -> Reach {
    if target.members.iter().any(|m| is_reexport(m)) {
        return Reach::Unknown;
    }
    let path = target.dotted();
    let path = path.as_str();
    if within_any(path, PY_NOT_INERT) {
        return Reach::Unknown;
    }
    // Before the package-level entries: these also write a file.
    if within(path, "urllib.request.urlretrieve") {
        return DOWNLOAD;
    }
    if within_any(path, PY_INERT) {
        return Reach::Inert;
    }
    if within_any(path, PY_NETWORK) {
        return NETWORK;
    }
    if within_any(path, PY_EXEC)
        || ["os.exec", "os.spawn", "os.posix_spawn", "os.fork"]
            .iter()
            .any(|p| path.starts_with(p))
    {
        return EXEC;
    }
    if within_any(path, PY_READ) {
        return READ;
    }
    if within_any(path, PY_WRITE) {
        return WRITE;
    }
    if within_any(path, PY_READ_WRITE) {
        return READ_WRITE;
    }
    Reach::Unknown
}

const PY_BUILTINS: &[&str] = &[
    "abs",
    "aiter",
    "all",
    "anext",
    "any",
    "ascii",
    "bin",
    "bool",
    "bytearray",
    "bytes",
    "callable",
    "case",
    "chr",
    "classmethod",
    "complex",
    "delattr",
    "dict",
    "dir",
    "divmod",
    "enumerate",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "hasattr",
    "hash",
    "help",
    "hex",
    "id",
    "input",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "list",
    "map",
    "match",
    "max",
    "memoryview",
    "min",
    "next",
    "object",
    "oct",
    "ord",
    "pow",
    "print",
    "property",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "setattr",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "zip",
    "__file__",
    "__name__",
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BaseExceptionGroup",
    "BlockingIOError",
    "BrokenPipeError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "Ellipsis",
    "Exception",
    "ExceptionGroup",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "GeneratorExit",
    "IOError",
    "ImportError",
    "IndexError",
    "InterruptedError",
    "IsADirectoryError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "NotADirectoryError",
    "NotImplemented",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PermissionError",
    "ProcessLookupError",
    "RecursionError",
    "ReferenceError",
    "RuntimeError",
    "RuntimeWarning",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SystemError",
    "SystemExit",
    "TimeoutError",
    "TypeError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UserWarning",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
    // Classified by the sink scan, which reads the mode argument.
    "open",
];

/// A name nothing in the file defines.
pub(super) fn python_builtin(root: &str) -> Reach {
    if PY_BUILTINS.contains(&root) {
        Reach::Inert
    } else {
        Reach::Unknown
    }
}

// ----- JavaScript -----

const JS_INERT_MODULES: &[&str] = &[
    "assert",
    "async_hooks",
    "buffer",
    "crypto",
    "events",
    "nanoid",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "querystring",
    "readline",
    "readline/promises",
    "stream",
    "stream/promises",
    "string_decoder",
    "timers",
    "timers/promises",
    "url",
    "util",
    "uuid",
    "zod",
    "zod-to-json-schema",
];

const JS_NETWORK_MODULES: &[&str] = &[
    "axios",
    "cross-fetch",
    "dgram",
    "dns",
    "dns/promises",
    "got",
    "http",
    "http2",
    "https",
    "isomorphic-fetch",
    "ky",
    "net",
    "node-fetch",
    "superagent",
    "tls",
    "undici",
    "ws",
];

const JS_FS_READ: &[&str] = &[
    "access",
    "createReadStream",
    "exists",
    "fstat",
    "glob",
    "lstat",
    "opendir",
    "read",
    "readFile",
    "readdir",
    "readlink",
    "readv",
    "realpath",
    "stat",
    "statfs",
    "unwatchFile",
    "watch",
    "watchFile",
];

const JS_FS_WRITE: &[&str] = &[
    "appendFile",
    "chmod",
    "chown",
    "createWriteStream",
    "fchmod",
    "fchown",
    "fdatasync",
    "fsync",
    "ftruncate",
    "futimes",
    "lchmod",
    "lchown",
    "link",
    "lutimes",
    "mkdir",
    "mkdtemp",
    "rename",
    "rm",
    "rmdir",
    "symlink",
    "truncate",
    "unlink",
    "utimes",
    "write",
    "writeFile",
    "writev",
];

const JS_FS_READ_WRITE: &[&str] = &["copyFile", "cp", "open"];

fn js_fs_member(members: &[String]) -> Reach {
    let Some(member) = members
        .iter()
        .find(|m| !matches!(m.as_str(), "default" | "promises"))
    else {
        // The module itself handed to other code.
        return Reach::Unknown;
    };
    let base = member.strip_suffix("Sync").unwrap_or(member);
    match base {
        "constants" | "close" | "Stats" | "Dirent" | "PathLike" => Reach::Inert,
        m if JS_FS_READ.contains(&m) => READ,
        m if JS_FS_WRITE.contains(&m) => WRITE,
        m if JS_FS_READ_WRITE.contains(&m) => READ_WRITE,
        _ => Reach::Unknown,
    }
}

pub(super) fn js_import(target: &ImportTarget) -> Reach {
    let module = target
        .module
        .strip_prefix("node:")
        .unwrap_or(&target.module);
    match module {
        "fs" | "fs/promises" | "fs-extra" | "graceful-fs" => js_fs_member(&target.members),
        "child_process" | "child_process/promises" => Reach::ChildProcess,
        m if JS_INERT_MODULES.contains(&m) || m.starts_with("zod/") => Reach::Inert,
        m if JS_NETWORK_MODULES.contains(&m) => NETWORK,
        m if m
            .strip_prefix("@modelcontextprotocol/sdk/")
            .is_some_and(|sub| {
                ["server/", "shared/", "types"]
                    .iter()
                    .any(|p| sub.starts_with(p))
            }) =>
        {
            Reach::Inert
        }
        _ => Reach::Unknown,
    }
}

const JS_GLOBALS: &[&str] = &[
    "AbortController",
    "AbortSignal",
    "AggregateError",
    "Array",
    "ArrayBuffer",
    "Atomics",
    "BigInt",
    "BigInt64Array",
    "BigUint64Array",
    "Blob",
    "Boolean",
    "Buffer",
    "DataView",
    "Date",
    "Error",
    "EvalError",
    "Event",
    "EventTarget",
    "File",
    "Float32Array",
    "Float64Array",
    "FormData",
    "Headers",
    "Infinity",
    "Int16Array",
    "Int32Array",
    "Int8Array",
    "Intl",
    "JSON",
    "Map",
    "Math",
    "NaN",
    "Number",
    "Object",
    "Promise",
    "Proxy",
    "RangeError",
    "ReadableStream",
    "ReferenceError",
    "Reflect",
    "RegExp",
    "Request",
    "Response",
    "Set",
    "SharedArrayBuffer",
    "String",
    "Symbol",
    "SyntaxError",
    "TextDecoder",
    "TextEncoder",
    "TransformStream",
    "TypeError",
    "URIError",
    "URL",
    "URLSearchParams",
    "Uint16Array",
    "Uint32Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "WeakMap",
    "WeakRef",
    "WeakSet",
    "WritableStream",
    "__dirname",
    "__filename",
    "arguments",
    "atob",
    "btoa",
    "clearImmediate",
    "clearInterval",
    "clearTimeout",
    "console",
    "crypto",
    "decodeURI",
    "decodeURIComponent",
    "encodeURI",
    "encodeURIComponent",
    "escape",
    "isFinite",
    "isNaN",
    "parseFloat",
    "parseInt",
    "performance",
    "queueMicrotask",
    "setImmediate",
    "setInterval",
    "setTimeout",
    "structuredClone",
    "undefined",
    "unescape",
];

const JS_PROCESS_MEMBERS: &[&str] = &[
    "arch",
    "argv",
    "cwd",
    "emitWarning",
    "env",
    "execPath",
    "exit",
    "exitCode",
    "hrtime",
    "memoryUsage",
    "nextTick",
    "off",
    "on",
    "once",
    "pid",
    "platform",
    "ppid",
    "release",
    "stderr",
    "stdin",
    "stdout",
    "uptime",
    "version",
    "versions",
];

/// A name nothing in the file defines.
pub(super) fn js_global(root: &str, members: &[String]) -> Reach {
    match root {
        "process" => match members.first() {
            Some(m) if JS_PROCESS_MEMBERS.contains(&m.as_str()) => Reach::Inert,
            _ => Reach::Unknown,
        },
        // `Function.prototype.call.call(f, …)` names its target `f`.
        "Function" if members.first().is_some_and(|m| m == "prototype") => Reach::Inert,
        "fetch" | "WebSocket" | "EventSource" | "XMLHttpRequest" => NETWORK,
        r if JS_GLOBALS.contains(&r) => Reach::Inert,
        _ => Reach::Unknown,
    }
}
