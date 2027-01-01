//! The functions that start a program, each with a stand-in that starts it so
//! that the library stays with it (`handoff.rs`). One whose environment does
//! not carry the library is started as it is.

use super::handoff::{self, Around, FILE, Fit, Launch, VARIABLE};
use std::ffi::{CStr, CString, OsStr, OsString, c_char, c_int, c_void};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::ptr::null;

/// A list of C strings that ends with a null.
type List = *const *const c_char;

#[cfg(target_os = "macos")]
pub mod symbols {
    use super::{List, c_char, c_int, c_void};
    unsafe extern "C" {
        pub fn execve(path: *const c_char, args: List, env: List) -> c_int;
        pub fn execv(path: *const c_char, args: List) -> c_int;
        pub fn execvp(file: *const c_char, args: List) -> c_int;
        pub fn posix_spawn(
            pid: *mut c_int,
            path: *const c_char,
            actions: *const c_void,
            attributes: *const c_void,
            args: List,
            env: List,
        ) -> c_int;
        pub fn posix_spawnp(
            pid: *mut c_int,
            file: *const c_char,
            actions: *const c_void,
            attributes: *const c_void,
            args: List,
            env: List,
        ) -> c_int;
    }
}

/// The functions themselves.
mod real {
    use super::{List, c_char, c_int, c_void};
    pub type Execve = unsafe extern "C" fn(*const c_char, List, List) -> c_int;
    pub type Execv = unsafe extern "C" fn(*const c_char, List) -> c_int;
    pub type Spawn = unsafe extern "C" fn(
        *mut c_int,
        *const c_char,
        *const c_void,
        *const c_void,
        List,
        List,
    ) -> c_int;

    macro_rules! real {
        ($($name:ident: $type:ty = $spelled:literal;)*) => {$(
            #[cfg(target_os = "macos")]
            pub fn $name() -> $type {
                super::symbols::$name
            }
            #[cfg(target_os = "linux")]
            pub fn $name() -> $type {
                // SAFETY: this is the type that the C library gives the function.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { std::mem::transmute::<*mut c_void, $type>(super::super::real::next($spelled)) }
            }
        )*};
    }
    real! {
        execve: Execve = c"execve";
        execv: Execv = c"execv";
        execvp: Execv = c"execvp";
        posix_spawn: Spawn = c"posix_spawn";
        posix_spawnp: Spawn = c"posix_spawnp";
    }
}

fn own_environment() -> List {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn _NSGetEnviron() -> *const List;
        }
        // SAFETY: points to the variable that holds the environment.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { *_NSGetEnviron() }
    }
    #[cfg(target_os = "linux")]
    {
        unsafe extern "C" {
            static environ: List;
        }
        // SAFETY: a variable of the C library.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { environ }
    }
}

/// # Safety
/// `list` has to be null, or a list of C strings that ends with a null and
/// outlives the result.
unsafe fn strings<'a>(list: List) -> Vec<&'a CStr> {
    let mut out = Vec::new();
    if !list.is_null() {
        // SAFETY: what the caller promises.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            while let Some(text) = (*list.add(out.len())).as_ref() {
                out.push(CStr::from_ptr(text));
            }
        }
    }
    out
}

fn value<'a>(env: &[&'a CStr], name: &str) -> Option<&'a OsStr> {
    env.iter().find_map(|entry| {
        let rest = entry.to_bytes().strip_prefix(name.as_bytes())?;
        rest.strip_prefix(b"=").map(OsStr::from_bytes)
    })
}

/// A start in the form that the C library takes.
struct Changed {
    program: CString,
    _args: Vec<CString>,
    arg_list: Vec<*const c_char>,
    env_list: Vec<*const c_char>,
}

/// What to start in place of `program`, if anything else. `searches` says that
/// a bare name is looked for on the PATH of this process.
///
/// # Safety
/// As for `execve`.
unsafe fn changed(
    program: *const c_char,
    args: List,
    env: List,
    searches: bool,
    same_folder: bool,
) -> Option<Changed> {
    if program.is_null() {
        return None;
    }
    // SAFETY: what the caller promises `execve`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (program, args, env) = unsafe { (CStr::from_ptr(program), strings(args), strings(env)) };
    let libraries = value(&env, VARIABLE)?;
    let ours = |library: &[u8]| library.ends_with(FILE.as_bytes());
    if args.is_empty() || !libraries.as_bytes().split(|b| *b == b':').any(ours) {
        return None;
    }
    let mut around = Around {
        libraries,
        path: None,
        shell_file: ["BASH_ENV", "ENV"]
            .iter()
            .any(|name| value(&env, name).is_some()),
        same_folder,
    };
    let name = OsStr::from_bytes(program.to_bytes());
    let found = if searches && !program.to_bytes().contains(&b'/') {
        // SAFETY: as above, for the environment of this process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        around.path = value(&unsafe { strings(own_environment()) }, "PATH");
        handoff::find(name, &around)?
    } else {
        PathBuf::from(name)
    };
    // It is another file in another folder.
    if found.is_relative() && !same_folder {
        return None;
    }
    around.path = value(&env, "PATH");
    let given = Launch {
        program: found,
        args: args
            .iter()
            .map(|arg| OsStr::from_bytes(arg.to_bytes()).into())
            .collect(),
    };
    let kept = handoff::keep_library(&given, &around);
    let ends = handoff::fit(kept.as_ref().unwrap_or(&given)) == Fit::Dies;
    if kept.is_none() && !ends {
        return None;
    }
    let launch = kept.unwrap_or(given);
    let text = |text: OsString| CString::new(text.into_vec()).ok();
    let program = text(launch.program.into())?;
    let args: Vec<_> = launch.args.into_iter().map(text).collect::<Option<_>>()?;
    let list =
        |texts: &mut dyn Iterator<Item = *const c_char>| texts.chain([null()]).collect::<Vec<_>>();
    let stays = |entry: &&&CStr| !ends || value(&[**entry], VARIABLE).is_none();
    Some(Changed {
        program,
        arg_list: list(&mut args.iter().map(|arg| arg.as_ptr())),
        _args: args,
        env_list: list(&mut env.iter().filter(stays).map(|entry| entry.as_ptr())),
    })
}

/// # Safety
/// As for `execve`, with `original` for what was asked for.
unsafe fn exec(
    program: *const c_char,
    args: List,
    env: List,
    searches: bool,
    original: impl FnOnce() -> c_int,
) -> c_int {
    // SAFETY: what the caller promises; then what `changed` made.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        match changed(program, args, env, searches, true) {
            Some(new) => real::execve()(
                new.program.as_ptr(),
                new.arg_list.as_ptr(),
                new.env_list.as_ptr(),
            ),
            None => original(),
        }
    }
}

/// # Safety
/// As for the function of this name.
#[cfg_attr(target_os = "linux", unsafe(no_mangle))]
pub unsafe extern "C" fn execve(path: *const c_char, args: List, env: List) -> c_int {
    // SAFETY: what the caller promises.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { exec(path, args, env, false, || real::execve()(path, args, env)) }
}

/// # Safety
/// As for the function of this name.
#[cfg_attr(target_os = "linux", unsafe(no_mangle))]
pub unsafe extern "C" fn execv(path: *const c_char, args: List) -> c_int {
    let env = own_environment();
    // SAFETY: what the caller promises.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { exec(path, args, env, false, || real::execv()(path, args)) }
}

/// # Safety
/// As for the function of this name.
#[cfg_attr(target_os = "linux", unsafe(no_mangle))]
pub unsafe extern "C" fn execvp(file: *const c_char, args: List) -> c_int {
    let env = own_environment();
    // SAFETY: what the caller promises.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { exec(file, args, env, true, || real::execvp()(file, args)) }
}

/// # Safety
/// As for the function of this name.
#[cfg_attr(target_os = "linux", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawn(
    pid: *mut c_int,
    path: *const c_char,
    actions: *const c_void,
    attributes: *const c_void,
    args: List,
    env: List,
) -> c_int {
    // SAFETY: what the caller promises; then what `changed` made. The actions
    // may go to another folder.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        match changed(path, args, env, false, actions.is_null()) {
            Some(new) => {
                let (args, env) = (new.arg_list.as_ptr(), new.env_list.as_ptr());
                real::posix_spawn()(pid, new.program.as_ptr(), actions, attributes, args, env)
            }
            None => real::posix_spawn()(pid, path, actions, attributes, args, env),
        }
    }
}

/// # Safety
/// As for the function of this name.
#[cfg_attr(target_os = "linux", unsafe(no_mangle))]
pub unsafe extern "C" fn posix_spawnp(
    pid: *mut c_int,
    file: *const c_char,
    actions: *const c_void,
    attributes: *const c_void,
    args: List,
    env: List,
) -> c_int {
    // SAFETY: as for `posix_spawn`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        match changed(file, args, env, true, actions.is_null()) {
            Some(new) => {
                let (args, env) = (new.arg_list.as_ptr(), new.env_list.as_ptr());
                real::posix_spawn()(pid, new.program.as_ptr(), actions, attributes, args, env)
            }
            None => real::posix_spawnp()(pid, file, actions, attributes, args, env),
        }
    }
}
