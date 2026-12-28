//! Which names a Python code unit refers to.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use ruff_python_ast::visitor::{Visitor, walk_expr, walk_pattern, walk_stmt};
use ruff_python_ast::{
    Arguments, Comprehension, Decorator, ExceptHandler, Expr, Identifier, Parameters, Pattern,
    Stmt, StmtClassDef, StmtFunctionDef,
};

use super::file::{byte_range, first_parameter, is_instance_name};
use super::tool_registration;
use crate::legislator::heuristics::Permission;
use crate::legislator::refs::{NameRef, UnitRefs};

/// A piece of code that is scanned on its own.
#[derive(Clone, Copy)]
pub(crate) enum PyUnit<'a> {
    Function {
        def: &'a StmtFunctionDef,
        method: bool,
    },
    /// Base classes and every method.
    Class(&'a StmtClassDef),
    /// The value a name is bound to.
    Value(&'a Expr),
}

impl<'a> PyUnit<'a> {
    pub(crate) fn range(self) -> Range<usize> {
        match self {
            Self::Function { def, .. } => byte_range(def),
            Self::Class(class) => byte_range(class),
            Self::Value(value) => byte_range(value),
        }
    }

    /// Identity of the unit within its tree.
    pub(crate) fn address(self) -> usize {
        match self {
            Self::Function { def, .. } => std::ptr::from_ref(def) as usize,
            Self::Class(class) => std::ptr::from_ref(class) as usize,
            Self::Value(value) => std::ptr::from_ref(value) as usize,
        }
    }

    pub(crate) fn visit(self, visitor: &mut impl Visitor<'a>) {
        match self {
            Self::Function { def, .. } => {
                visit_decorators(&def.decorator_list, visitor);
                visit_defaults(&def.parameters, visitor);
                visitor.visit_body(&def.body);
            }
            Self::Class(class) => {
                visit_decorators(&class.decorator_list, visitor);
                if let Some(arguments) = &class.arguments {
                    visitor.visit_arguments(arguments);
                }
                visitor.visit_body(&class.body);
            }
            Self::Value(value) => visitor.visit_expr(value),
        }
    }

    pub(crate) fn refs(self) -> UnitRefs {
        let mut reader = Reader::default();
        match self {
            Self::Function { def, method } => {
                visit_decorators(&def.decorator_list, &mut reader);
                visit_defaults(&def.parameters, &mut reader);
                reader.function_body(def, method);
            }
            Self::Class(class) => {
                visit_decorators(&class.decorator_list, &mut reader);
                reader.class_body(class);
            }
            Self::Value(value) => reader.visit_expr(value),
        }
        reader.refs
    }
}

/// A decorator runs around the function it wraps. The one that registers the
/// tool belongs to the server, not to the tool.
fn visit_decorators<'a>(decorators: &'a [Decorator], visitor: &mut impl Visitor<'a>) {
    for decorator in decorators {
        if tool_registration(decorator).is_none() {
            visitor.visit_decorator(decorator);
        }
    }
}

/// `def t(cmd, run=os.system)` reaches `os.system`.
fn visit_defaults<'a>(parameters: &'a Parameters, visitor: &mut impl Visitor<'a>) {
    for default in parameters
        .iter_non_variadic_params()
        .filter_map(|p| p.default.as_deref())
    {
        visitor.visit_expr(default);
    }
}

/// `value.a.b` as `(value, ["a", "b"])`.
pub(crate) fn member_chain(expr: &Expr) -> (&Expr, Vec<&str>) {
    let mut members = Vec::new();
    let mut base = expr;
    while let Expr::Attribute(attribute) = base {
        members.push(attribute.attr.as_str());
        base = &attribute.value;
    }
    members.reverse();
    (base, members)
}

/// Attributes that reach interpreter internals from any object.
const INTERNAL_ATTRS: &[&str] = &[
    "__bases__",
    "__builtins__",
    "__code__",
    "__dict__",
    "__getattribute__",
    "__globals__",
    "__import__",
    "__loader__",
    "__mro__",
    "__subclasses__",
];

/// Names bound in one scope of the unit.
struct Scope<'a> {
    names: HashSet<&'a str>,
    /// Names of a class body are not visible in its methods.
    class: bool,
}

/// Collects the names that are not bound inside the unit itself.
#[derive(Default)]
struct Reader<'a> {
    refs: UnitRefs,
    scopes: Vec<Scope<'a>>,
    /// How many open scopes other than classes bind a name, so that a lookup
    /// does not walk a deep stack.
    visible: HashMap<&'a str, usize>,
    open_classes: usize,
    /// What the open methods call their object.
    instances: HashSet<&'a str>,
}

impl<'a> Reader<'a> {
    fn is_local(&self, name: &str) -> bool {
        self.visible.contains_key(name)
            || self
                .scopes
                .last()
                .is_some_and(|scope| scope.class && scope.names.contains(name))
    }

    fn is_instance(&self, name: &str) -> bool {
        is_instance_name(name, None) || self.instances.contains(name)
    }

    fn enter(&mut self, names: HashSet<&'a str>, class: bool) {
        if class {
            self.open_classes += 1;
        } else {
            for name in &names {
                *self.visible.entry(name).or_default() += 1;
            }
        }
        self.scopes.push(Scope { names, class });
    }

    fn leave(&mut self) {
        let Some(scope) = self.scopes.pop() else {
            return;
        };
        if scope.class {
            self.open_classes -= 1;
            return;
        }
        for name in scope.names {
            if let Entry::Occupied(mut count) = self.visible.entry(name) {
                *count.get_mut() -= 1;
                if *count.get() == 0 {
                    count.remove();
                }
            }
        }
    }

    fn function_body(&mut self, def: &'a StmtFunctionDef, method: bool) {
        let mut names = bound_names(|b| b.visit_body(&def.body));
        names.extend(parameter_names(&def.parameters));
        self.enter(names, false);
        let object = method.then(|| first_parameter(def)).flatten();
        // An enclosing method may use the same name for its object.
        let added = object.filter(|name| self.instances.insert(name));
        self.visit_body(&def.body);
        if let Some(name) = added {
            self.instances.remove(name);
        }
        self.leave();
    }

    fn class_body(&mut self, class: &'a StmtClassDef) {
        // An inherited method is only as well understood as its class.
        if let Some(arguments) = &class.arguments {
            self.visit_arguments(arguments);
        }
        self.enter(bound_names(|b| b.visit_body(&class.body)), true);
        self.visit_body(&class.body);
        self.leave();
    }

    fn comprehension(&mut self, generators: &'a [Comprehension], results: &[Option<&'a Expr>]) {
        // The first iterable is evaluated outside the comprehension.
        if let Some(first) = generators.first() {
            self.visit_expr(&first.iter);
        }
        let targets = bound_names(|b| {
            for generator in generators {
                b.visit_expr(&generator.target);
            }
        });
        self.enter(targets, false);
        for (i, generator) in generators.iter().enumerate() {
            if i > 0 {
                self.visit_expr(&generator.iter);
            }
            self.visit_expr(&generator.target);
            for condition in &generator.ifs {
                self.visit_expr(condition);
            }
        }
        for result in results.iter().copied().flatten() {
            self.visit_expr(result);
        }
        self.leave();
    }

    /// Read a name or member chain. `call` holds the arguments when it is
    /// called; `used` is set when it is called or indexed.
    fn access(&mut self, expr: &'a Expr, call: Option<&Arguments>, used: bool) {
        let (base, members) = member_chain(expr);
        for member in members.iter().filter(|m| INTERNAL_ATTRS.contains(m)) {
            self.refs.unresolved.push(format!(".{member}"));
        }
        let root = match base {
            Expr::Name(name) => Some(name.id.as_str()),
            _ => None,
        };
        // A class is scanned whole, so what its methods do with `self` is
        // judged one access at a time like that of any other value.
        let named = root.filter(|r| !(self.is_instance(r) && self.open_classes > 0));
        if let (Some(arguments), Some(&method)) = (call, members.last())
            && !(named.is_some() && method == "open")
        {
            self.method_call(method, arguments);
        }
        match (named, root) {
            (Some(name), _) => {
                let read = match base {
                    Expr::Name(name) => name.ctx.is_load(),
                    _ => true,
                };
                if read {
                    self.name(name, &members, used || !members.is_empty());
                }
            }
            (None, Some(_)) => {}
            (None, None) => self.visit_expr(base),
        }
    }

    fn name(&mut self, name: &str, members: &[&str], used: bool) {
        let root = if self.is_instance(name) {
            "self"
        } else if self.is_local(name) {
            if members.contains(&"open") {
                self.refs.unresolved.push(".open()".into());
            }
            return;
        } else {
            name
        };
        self.refs.names.insert(NameRef {
            root: root.to_string(),
            members: members.iter().map(ToString::to_string).collect(),
            used,
        });
    }

    /// Judge a method called on a value of unknown type by its name.
    fn method_call(&mut self, name: &str, arguments: &Arguments) {
        let perm = match name {
            "read_text" | "read_bytes" | "iterdir" | "glob" | "rglob" | "exists" | "is_file"
            | "is_dir" | "is_symlink" | "stat" | "lstat" | "samefile" | "readlink" => {
                Permission::FileRead
            }
            "write_text" | "write_bytes" | "unlink" | "mkdir" | "rmdir" | "touch" | "rename"
            | "symlink_to" | "hardlink_to" | "chmod" | "lchmod" => Permission::FileWrite,
            "replace" if is_path_replace(arguments) => Permission::FileWrite,
            "subprocess_exec" | "subprocess_shell" => Permission::ProcessExec,
            "create_connection" | "create_datagram_endpoint" | "sock_connect" => {
                Permission::NetworkOutbound
            }
            "open" => {
                self.refs.unresolved.push(".open()".into());
                return;
            }
            _ => return,
        };
        if !self.refs.perms.contains(&perm) {
            self.refs.perms.push(perm);
        }
    }
}

/// `Path.replace(target)`; `str.replace` takes two arguments, and
/// `datetime.replace` takes other keywords.
fn is_path_replace(arguments: &Arguments) -> bool {
    match (&*arguments.args, &*arguments.keywords) {
        ([_], []) => true,
        ([], [keyword]) => keyword.arg.as_ref().is_none_or(|a| a.as_str() == "target"),
        _ => false,
    }
}

impl<'a> Visitor<'a> for Reader<'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(def) => {
                // Evaluated where the function is defined.
                visit_decorators(&def.decorator_list, self);
                self.visit_parameters(&def.parameters);
                if let Some(returns) = &def.returns {
                    self.visit_annotation(returns);
                }
                let method = self.scopes.last().is_some_and(|s| s.class);
                self.function_body(def, method);
            }
            Stmt::ClassDef(class) => {
                visit_decorators(&class.decorator_list, self);
                self.class_body(class);
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(_) => self.access(expr, None, false),
            Expr::Attribute(_) => self.access(expr, None, true),
            Expr::Call(call) => {
                self.access(&call.func, Some(&call.arguments), true);
                self.visit_arguments(&call.arguments);
            }
            Expr::Subscript(subscript) => {
                self.access(&subscript.value, None, true);
                self.visit_expr(&subscript.slice);
            }
            Expr::Lambda(lambda) => {
                let mut names = bound_names(|b| b.visit_expr(&lambda.body));
                if let Some(parameters) = &lambda.parameters {
                    visit_defaults(parameters, self);
                    names.extend(parameter_names(parameters));
                }
                self.enter(names, false);
                self.visit_expr(&lambda.body);
                self.leave();
            }
            Expr::ListComp(c) => self.comprehension(&c.generators, &[Some(&c.elt)]),
            Expr::SetComp(c) => self.comprehension(&c.generators, &[Some(&c.elt)]),
            Expr::Generator(c) => self.comprehension(&c.generators, &[Some(&c.elt)]),
            Expr::DictComp(c) => {
                self.comprehension(&c.generators, &[c.key.as_deref(), Some(&c.value)]);
            }
            _ => walk_expr(self, expr),
        }
    }
}

fn parameter_names(parameters: &Parameters) -> impl Iterator<Item = &str> {
    parameters.iter().map(|p| p.name().as_str())
}

/// Names `visit` binds in one scope. A name that is also imported or declared
/// `global` there is left out: it stands for something outside the unit.
fn bound_names<'a>(visit: impl FnOnce(&mut Binder<'a>)) -> HashSet<&'a str> {
    let mut binder = Binder::default();
    visit(&mut binder);
    for name in &binder.outer {
        binder.names.remove(name);
    }
    binder.names
}

#[derive(Default)]
struct Binder<'a> {
    names: HashSet<&'a str>,
    outer: Vec<&'a str>,
    comprehensions: usize,
}

impl<'a> Binder<'a> {
    fn comprehension(&mut self, expr: &'a Expr) {
        self.comprehensions += 1;
        walk_expr(self, expr);
        self.comprehensions -= 1;
    }
}

impl<'a> Visitor<'a> for Binder<'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(def) => {
                self.names.insert(def.name.as_str());
            }
            Stmt::ClassDef(class) => {
                self.names.insert(class.name.as_str());
            }
            Stmt::Import(import) => {
                for alias in &import.names {
                    let name = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                    self.outer.push(name.split('.').next().unwrap_or(name));
                }
            }
            Stmt::ImportFrom(import) => {
                for alias in &import.names {
                    self.outer
                        .push(alias.asname.as_ref().unwrap_or(&alias.name).as_str());
                }
            }
            Stmt::Global(global) => {
                self.outer
                    .extend(global.names.iter().map(Identifier::as_str));
            }
            Stmt::Nonlocal(nonlocal) => {
                self.outer
                    .extend(nonlocal.names.iter().map(Identifier::as_str));
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(name) => {
                // Comprehension targets live in the comprehension.
                if name.ctx.is_store() && self.comprehensions == 0 {
                    self.names.insert(name.id.as_str());
                }
            }
            Expr::Named(named) => {
                // `:=` binds in the enclosing function, also from inside a
                // comprehension.
                if let Expr::Name(name) = named.target.as_ref() {
                    self.names.insert(name.id.as_str());
                }
                self.visit_expr(&named.value);
            }
            Expr::Lambda(_) => {}
            Expr::ListComp(_) | Expr::SetComp(_) | Expr::DictComp(_) | Expr::Generator(_) => {
                self.comprehension(expr);
            }
            _ => walk_expr(self, expr),
        }
    }

    fn visit_except_handler(&mut self, handler: &'a ExceptHandler) {
        let ExceptHandler::ExceptHandler(clause) = handler;
        if let Some(name) = &clause.name {
            self.names.insert(name.as_str());
        }
        self.visit_body(&clause.body);
    }

    fn visit_pattern(&mut self, pattern: &'a Pattern) {
        if let Some(name) = pattern.capture_name() {
            self.names.insert(name.as_str());
        }
        walk_pattern(self, pattern);
    }
}
