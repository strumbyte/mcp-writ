//! What library and builtin names can do.
//!
//! The tables are allowlists: a name that appears in none of them is
//! [`Reach::Unknown`] and keeps the tool denied. Adding an entry is a claim
//! that the name can do no more than the listed capabilities.

use crate::legislator::heuristics::Permission;
use crate::legislator::refs::{COMPUTED_MEMBER, ImportTarget};
use crate::legislator::words::Words;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reach {
    /// No file, network, or process effect of its own.
    Inert,
    Needs(&'static [Permission]),
    /// It can run a program, and what else it does cannot be told.
    ExecAndUnknown,
    Unknown,
}

const READ: Reach = Reach::Needs(&[Permission::FileRead]);
const WRITE: Reach = Reach::Needs(&[Permission::FileWrite]);
const READ_WRITE: Reach = Reach::Needs(&[Permission::FileRead, Permission::FileWrite]);
/// A database in files, not on a server.
const FILE_DATABASE: Reach = Reach::Needs(&[Permission::DatabaseAccess]);
const NETWORK: Reach = Reach::Needs(&[Permission::NetworkOutbound]);
const DOWNLOAD: Reach = Reach::Needs(&[Permission::NetworkOutbound, Permission::FileWrite]);
const EXEC: Reach = Reach::Needs(&[Permission::ProcessExec]);

/// Builtins that run code or reach any other name. Mentioning one without
/// calling it (`f = eval`) is as unresolved as the call. Python's `open` is
/// here because its mode is only readable at a direct call.
pub(super) fn is_reflective(python: bool, root: &str) -> bool {
    if python {
        matches!(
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
        )
    } else {
        matches!(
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
        )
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

/// Whether `rest`, the members that follow a harmless package, leads into
/// another library: `codecs.open` in `json.codecs.open`. The standard library's
/// modules hold the modules they import, and the entry of the first one says
/// nothing about those.
fn leads_to_other_library(rest: &str) -> bool {
    // Libraries that have no entry of their own, or only for some members.
    const LIBRARIES: &[&str] = &[
        "anyio",
        "asyncio",
        "codecs",
        "concurrent",
        "encodings",
        "fcntl",
        "genericpath",
        "http",
        "inspect",
        "io",
        "ntpath",
        "pathlib",
        "pickle",
        "posixpath",
        "shutil",
        "tokenize",
        "urllib",
    ];
    let mut members = rest.trim_start_matches('.').split('.').peekable();
    while let Some(member) = members.next() {
        let has_effect = |name: &str| PY_LIBRARY.get(name).is_some_and(|e| !e.is_empty());
        if LIBRARIES.contains(&member)
            || has_effect(member)
            || members
                .peek()
                .is_some_and(|next| has_effect(&format!("{member}.{next}")))
        {
            return true;
        }
    }
    false
}

// ----- Python -----

/// Packages and their members with what using them takes: `r` read, `w` write,
/// `n` network, `d` a database in files, `x` run a program, `?` can run or load any other code, and
/// nothing for none of these. The entry closest to a name decides. Includes
/// the MCP server-side API: registration, context, result types.
static PY_LIBRARY: Words<1024> = Words::new(
    "\
    __future__ abc aiofiles=rw aiohttp=n asyncio.CancelledError asyncio.Condition \
    asyncio.Event asyncio.Future asyncio.Lock asyncio.Queue asyncio.Semaphore \
    asyncio.Task asyncio.TaskGroup asyncio.TimeoutError asyncio.as_completed \
    asyncio.create_subprocess_exec=x asyncio.create_subprocess_shell=x \
    asyncio.create_task asyncio.current_task asyncio.ensure_future asyncio.gather \
    asyncio.get_event_loop asyncio.get_running_loop asyncio.iscoroutinefunction \
    asyncio.new_event_loop asyncio.open_connection=n asyncio.open_unix_connection=n \
    asyncio.run asyncio.run_coroutine_threadsafe asyncio.shield asyncio.sleep \
    asyncio.start_server=n asyncio.subprocess=x asyncio.timeout asyncio.to_thread \
    asyncio.wait asyncio.wait_for base64 binascii bisect boto3=n botocore=n bz2=rw \
    calendar cmath codecs.open=rw collections colorsys concurrent.futures \
    concurrent.futures.ProcessPoolExecutor=x contextlib contextvars copy csv \
    dataclasses datetime decimal difflib enum errno fastmcp.Context fastmcp.FastMCP \
    fastmcp.exceptions fastmcp.utilities.types.Audio=r fastmcp.utilities.types.File=r \
    fastmcp.utilities.types.Image=r fnmatch fractions ftplib=n functools glob=r \
    gzip=rw hashlib heapq hmac html http.HTTPStatus http.client=n httpx=n imaplib=n \
    io.BytesIO io.StringIO io.TextIOWrapper io.open=rw ipaddress itertools json \
    keyword linecache=r locale logging logging.FileHandler=? logging.basicConfig=? \
    logging.config=? logging.handlers=? lzma=rw math mcp.McpError mcp.server \
    mcp.server.fastmcp.Audio=r mcp.server.fastmcp.Image=r \
    mcp.server.fastmcp.utilities.types=r mcp.shared mcp.types mimetypes \
    mimetypes.guess_type=r mimetypes.init=r mimetypes.read_mime_types=r numbers \
    operator operator.attrgetter=? operator.methodcaller=? os.PathLike os.access=r \
    os.chmod=w os.chown=w os.cpu_count os.environ os.fsdecode os.fsencode os.fspath \
    os.fwalk=r os.getcwd os.getenv os.getpid os.getppid os.getuid os.lchown=w \
    os.linesep os.link=w os.listdir=r os.lstat=r os.makedirs=w os.mkdir=w os.mkfifo=w \
    os.mknod=w os.name os.open=rw os.path.abspath os.path.basename os.path.commonpath \
    os.path.commonprefix os.path.dirname os.path.exists=r os.path.expanduser \
    os.path.expandvars os.path.getatime=r os.path.getctime=r os.path.getmtime=r \
    os.path.getsize=r os.path.isabs os.path.isdir=r os.path.isfile=r os.path.islink=r \
    os.path.ismount=r os.path.join os.path.lexists=r os.path.normcase os.path.normpath \
    os.path.realpath=r os.path.relpath os.path.samefile=r os.path.sep os.path.split \
    os.path.splitext os.pathsep os.popen=x os.readlink=r os.remove=w os.removedirs=w \
    os.rename=w os.renames=w os.replace=w os.rmdir=w os.scandir=r os.sep \
    os.startfile=x os.stat=r os.strerror os.symlink=w os.system=x os.truncate=w \
    os.uname os.unlink=w os.urandom os.utime=w os.walk=r pathlib platform \
    platform.architecture=x platform.processor=x poplib=n pprint pty.spawn=x pydantic \
    pytz queue random re requests=n secrets shlex shutil.chown=w shutil.copy=rw \
    shutil.copy2=rw shutil.copyfile=rw shutil.copyfileobj=rw shutil.copymode=rw \
    shutil.copystat=rw shutil.copytree=rw shutil.disk_usage=r shutil.get_terminal_size \
    shutil.make_archive=rw shutil.move=rw shutil.rmtree=w shutil.unpack_archive=rw \
    shutil.which=r signal smtplib=n socket=n sqlite3=d ssl=n stat statistics string \
    struct subprocess=x sys.argv sys.byteorder sys.exc_info sys.executable sys.exit \
    sys.getdefaultencoding sys.getrecursionlimit sys.getsizeof sys.maxsize sys.path \
    sys.platform sys.stderr sys.stdin sys.stdout sys.version sys.version_info \
    tarfile=rw telnetlib=n tempfile=rw tempfile.gettempdir textwrap threading time \
    tomllib=r traceback types types.CodeType=? types.FunctionType=? typing \
    typing_extensions unicodedata urllib.error urllib.parse urllib.request=n \
    urllib.request.urlretrieve=nw urllib3=n uuid warnings websocket=n websockets=n \
    zipfile=rw zoneinfo",
);

pub(super) fn python_import(target: &ImportTarget<'_>) -> Reach {
    if target.members.iter().any(|m| is_reexport(m)) {
        return Reach::Unknown;
    }
    let path = target.dotted();
    if ["os.exec", "os.spawn", "os.posix_spawn", "os.fork"]
        .iter()
        .any(|p| path.starts_with(p))
    {
        return EXEC;
    }
    let mut name = path.as_str();
    loop {
        if let Some(effect) = PY_LIBRARY.get(name) {
            return match effect {
                "" if leads_to_other_library(&path[name.len()..]) => Reach::Unknown,
                "" => Reach::Inert,
                "r" => READ,
                "w" => WRITE,
                "rw" => READ_WRITE,
                "n" => NETWORK,
                "d" => FILE_DATABASE,
                "nw" => DOWNLOAD,
                "x" => EXEC,
                _ => Reach::Unknown,
            };
        }
        match name.rsplit_once('.') {
            Some((package, _)) if !package.is_empty() => name = package,
            _ => return Reach::Unknown,
        }
    }
}

/// `open` is judged where it is called, by its mode argument.
static PY_BUILTINS: Words<512> = Words::new(
    "\
    ArithmeticError AssertionError AttributeError BaseException BaseExceptionGroup \
    BlockingIOError BrokenPipeError BufferError BytesWarning ChildProcessError \
    ConnectionAbortedError ConnectionError ConnectionRefusedError ConnectionResetError \
    DeprecationWarning EOFError Ellipsis EncodingWarning Exception ExceptionGroup \
    FileExistsError FileNotFoundError FloatingPointError FutureWarning GeneratorExit \
    IOError ImportError ImportWarning IndentationError IndexError InterruptedError \
    IsADirectoryError KeyError KeyboardInterrupt LookupError MemoryError \
    ModuleNotFoundError NameError NotADirectoryError NotImplemented NotImplementedError \
    OSError OverflowError PendingDeprecationWarning PermissionError ProcessLookupError \
    PythonFinalizationError RecursionError ReferenceError ResourceWarning RuntimeError \
    RuntimeWarning StopAsyncIteration StopIteration SyntaxError SyntaxWarning \
    SystemError SystemExit TabError TimeoutError TypeError UnboundLocalError \
    UnicodeDecodeError UnicodeEncodeError UnicodeError UnicodeTranslateError \
    UnicodeWarning UserWarning ValueError Warning ZeroDivisionError __debug__ __doc__ \
    __file__ __name__ __package__ __spec__ abs aiter all anext any ascii bin bool \
    bytearray bytes callable chr classmethod complex delattr dict dir divmod enumerate \
    filter float format frozenset getattr hasattr hash help hex id input int isinstance \
    issubclass iter len list map max memoryview min next object oct open ord pow print \
    property range repr reversed round set setattr slice sorted staticmethod str sum \
    super tuple type zip",
);

/// A name nothing in the file defines.
pub(super) fn python_builtin(root: &str) -> Reach {
    if PY_BUILTINS.contains(root) {
        Reach::Inert
    } else {
        Reach::Unknown
    }
}

// ----- JavaScript -----

static JS_INERT_MODULES: Words<64> = Words::new(
    "\
    assert async_hooks buffer crypto events nanoid os path path/posix path/win32 \
    perf_hooks querystring readline readline/promises stream stream/promises \
    string_decoder timers timers/promises url util uuid zod zod-to-json-schema",
);

static JS_NETWORK_MODULES: Words<64> = Words::new(
    "\
    axios cross-fetch dgram dns dns/promises got http http2 https isomorphic-fetch ky \
    net node-fetch superagent tls undici ws",
);

static JS_FS_READ: Words<64> = Words::new(
    "\
    access createReadStream exists fstat glob lstat opendir read readFile readdir \
    readlink readv realpath stat statfs unwatchFile watch watchFile",
);

static JS_FS_WRITE: Words<64> = Words::new(
    "\
    appendFile chmod chown createWriteStream fchmod fchown fdatasync fsync ftruncate \
    futimes lchmod lchown link lutimes mkdir mkdtemp rename rm rmdir symlink truncate \
    unlink utimes write writeFile writev",
);

static JS_FS_READ_WRITE: Words<16> = Words::new(
    "\
    copyFile cp open",
);

fn js_fs_member(members: &[&str]) -> Reach {
    let Some(member) = members
        .iter()
        .find(|m| !matches!(**m, "default" | "promises"))
    else {
        // The module itself handed to other code.
        return Reach::Unknown;
    };
    let base = member.strip_suffix("Sync").unwrap_or(member);
    match base {
        "constants" | "close" | "Stats" | "Dirent" | "PathLike" => Reach::Inert,
        m if JS_FS_READ.contains(m) => READ,
        m if JS_FS_WRITE.contains(m) => WRITE,
        m if JS_FS_READ_WRITE.contains(m) => READ_WRITE,
        _ => Reach::Unknown,
    }
}

/// Whatever the code does with a function of the module, the worst is that a
/// program runs. A computed member may lead further, to `Function`, and so may
/// whatever other code does with the module itself (`f(cp)`, `.then(f)`).
fn js_child_process(members: &[&str]) -> Reach {
    if members.contains(&COMPUTED_MEMBER) {
        return Reach::Unknown;
    }
    let handed_over = members
        .iter()
        .all(|m| matches!(*m, "default" | "promises" | "then" | "catch" | "finally"));
    if handed_over {
        Reach::ExecAndUnknown
    } else {
        EXEC
    }
}

pub(super) fn js_import(target: &ImportTarget<'_>) -> Reach {
    let module = target.module.strip_prefix("node:").unwrap_or(target.module);
    match module {
        "fs" | "fs/promises" | "fs-extra" | "graceful-fs" => js_fs_member(&target.members),
        "child_process" | "child_process/promises" => js_child_process(&target.members),
        m if JS_INERT_MODULES.contains(m) || m.starts_with("zod/") => Reach::Inert,
        m if JS_NETWORK_MODULES.contains(m) => NETWORK,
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

static JS_GLOBALS: Words<256> = Words::new(
    "\
    AbortController AbortSignal AggregateError Array ArrayBuffer Atomics BigInt \
    BigInt64Array BigUint64Array Blob Boolean Buffer DataView Date Error EvalError Event \
    EventTarget File Float32Array Float64Array FormData Headers Infinity Int16Array \
    Int32Array Int8Array Intl JSON Map Math NaN Number Object Promise Proxy RangeError \
    ReadableStream ReferenceError Reflect RegExp Request Response Set SharedArrayBuffer \
    String Symbol SyntaxError TextDecoder TextEncoder TransformStream TypeError URIError \
    URL URLSearchParams Uint16Array Uint32Array Uint8Array Uint8ClampedArray WeakMap \
    WeakRef WeakSet WritableStream __dirname __filename arguments atob btoa \
    clearImmediate clearInterval clearTimeout console crypto decodeURI \
    decodeURIComponent encodeURI encodeURIComponent escape isFinite isNaN parseFloat \
    parseInt performance queueMicrotask setImmediate setInterval setTimeout \
    structuredClone undefined unescape",
);

static JS_PROCESS_MEMBERS: Words<64> = Words::new(
    "\
    arch argv cwd emitWarning env execPath exit exitCode hrtime memoryUsage nextTick off \
    on once pid platform ppid release stderr stdin stdout uptime version versions",
);

/// A name nothing in the file defines.
pub(super) fn js_global(root: &str, members: &[&str]) -> Reach {
    match root {
        "process" => match members.first() {
            Some(m) if JS_PROCESS_MEMBERS.contains(m) => Reach::Inert,
            _ => Reach::Unknown,
        },
        // `Function.prototype.call.call(f, …)` names its target `f`.
        "Function" if members.first().is_some_and(|m| *m == "prototype") => Reach::Inert,
        "child_process" => js_child_process(members),
        "fetch" | "WebSocket" | "EventSource" | "XMLHttpRequest" => NETWORK,
        r if JS_GLOBALS.contains(r) => Reach::Inert,
        _ => Reach::Unknown,
    }
}
