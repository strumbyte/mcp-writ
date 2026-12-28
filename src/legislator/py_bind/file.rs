//! What a Python file defines: functions, classes, imports, assignments.

use std::collections::HashSet;
use std::ops::Range;

use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{Expr, Identifier, Stmt, StmtClassDef, StmtFunctionDef};
use ruff_text_size::Ranged;

use super::parse::Parsed;
use super::refs::PyUnit;
use super::tool_registration;
use crate::legislator::refs::{CodeUnit, FileScope, ImportTarget, UnitKind};
use crate::legislator::source_bind::MAX_SOURCE_FUNCTIONS;

pub(crate) struct PyFunction<'a> {
    pub(crate) def: &'a StmtFunctionDef,
    /// Bound to a file-level name: not nested in a function or class, or
    /// declared `global` there.
    pub(crate) top_level: bool,
    /// Defined directly in a class body.
    pub(crate) method: bool,
}

impl<'a> PyFunction<'a> {
    pub(crate) fn name(&self) -> &'a str {
        self.def.name.as_str()
    }

    pub(crate) fn unit(&self) -> PyUnit<'a> {
        PyUnit::Function {
            def: self.def,
            method: self.method,
        }
    }
}

/// A parsed file and the tables its tools are resolved against.
pub(crate) struct PyFile<'a> {
    pub(crate) source: &'a str,
    pub(crate) body: &'a [Stmt],
    pub(crate) syntax_error: Option<&'a str>,
    /// Every `def`, nested ones included — a handler registered inside a
    /// factory function is as real as a top-level one.
    pub(crate) functions: Vec<PyFunction<'a>>,
    /// The function cap stopped collection before the end of the file.
    pub(crate) functions_truncated: bool,
    /// Classes under a tool decorator.
    pub(crate) tool_classes: Vec<&'a str>,
    pub(crate) scope: FileScope,
    /// The code of each entry in `scope.units`.
    pub(crate) declarations: Vec<PyUnit<'a>>,
}

impl<'a> PyFile<'a> {
    pub(crate) fn new(source: &'a str, parsed: &'a Parsed) -> Self {
        let mut collector = Collector {
            file: Self {
                source,
                body: &parsed.module.body,
                syntax_error: parsed.syntax_error.as_deref(),
                functions: Vec::new(),
                functions_truncated: false,
                tool_classes: Vec::new(),
                scope: FileScope::default(),
                declarations: Vec::new(),
            },
            place: Place::Module,
            globals: HashSet::new(),
            instance: None,
        };
        collector.visit_body(&parsed.module.body);
        collector.file
    }

    pub(crate) fn text(&self, node: &impl Ranged) -> &'a str {
        &self.source[byte_range(node)]
    }
}

pub(super) fn byte_range(node: &impl Ranged) -> Range<usize> {
    let range = node.range();
    range.start().into()..range.end().into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Module,
    Class,
    Function,
}

struct Collector<'a> {
    file: PyFile<'a>,
    place: Place,
    /// Names the current function or class body declares `global`.
    globals: HashSet<&'a str>,
    /// What the current method calls its object, usually `self`.
    instance: Option<&'a str>,
}

impl<'a> Collector<'a> {
    fn is_file_level(&self, name: &str) -> bool {
        self.place == Place::Module || self.globals.contains(name)
    }

    fn visit_nested(&mut self, place: Place, instance: Option<&'a str>, body: &'a [Stmt]) {
        let outer = (
            std::mem::replace(&mut self.place, place),
            std::mem::replace(&mut self.globals, declared_global(body)),
            std::mem::replace(&mut self.instance, instance),
        );
        self.visit_body(body);
        (self.place, self.globals, self.instance) = outer;
    }

    fn add_unit(&mut self, names: Vec<String>, kind: UnitKind, code: PyUnit<'a>) {
        let unit = CodeUnit {
            range: code.range(),
            kind,
            file_visible: names.iter().any(|n| self.is_file_level(n)),
        };
        if self.file.scope.add_unit(names, unit) {
            self.file.declarations.push(code);
        }
    }

    /// `target = value`, or any statement that binds `target` to something
    /// read from `value`.
    fn add_assignment(&mut self, targets: &'a [Expr], value: &'a Expr) {
        let mut names = Vec::new();
        for target in targets {
            target_names(target, self.instance, &mut names);
        }
        self.add_unit(names, UnitKind::Initializer, PyUnit::Value(value));
    }

    fn add_function(&mut self, def: &'a StmtFunctionDef) {
        if self.file.functions.len() >= MAX_SOURCE_FUNCTIONS {
            self.file.functions_truncated = true;
            return;
        }
        self.file.functions.push(PyFunction {
            def,
            top_level: self.is_file_level(def.name.as_str()),
            method: self.place == Place::Class,
        });
    }

    fn add_class(&mut self, class: &'a StmtClassDef) {
        if class
            .decorator_list
            .iter()
            .any(|d| tool_registration(d).is_some())
        {
            self.file.tool_classes.push(class.name.as_str());
        }
        self.add_unit(
            vec![class.name.to_string()],
            UnitKind::Class,
            PyUnit::Class(class),
        );
    }
}

impl<'a> Visitor<'a> for Collector<'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(def) => {
                self.add_function(def);
                for decorator in &def.decorator_list {
                    self.visit_decorator(decorator);
                }
                self.visit_parameters(&def.parameters);
                let instance = (self.place == Place::Class)
                    .then(|| first_parameter(def))
                    .flatten();
                self.visit_nested(Place::Function, instance, &def.body);
                return;
            }
            Stmt::ClassDef(class) => {
                self.add_class(class);
                for decorator in &class.decorator_list {
                    self.visit_decorator(decorator);
                }
                if let Some(arguments) = &class.arguments {
                    self.visit_arguments(arguments);
                }
                self.visit_nested(Place::Class, None, &class.body);
                return;
            }
            Stmt::Import(import) => {
                for alias in &import.names {
                    let module = alias.name.as_str();
                    // `import a.b` binds `a`; `import a.b as c` binds `a.b`.
                    let (name, target) = match &alias.asname {
                        Some(asname) => (asname.as_str(), module),
                        None => {
                            let root = module.split('.').next().unwrap_or(module);
                            (root, root)
                        }
                    };
                    self.file
                        .scope
                        .add_import(name.to_string(), ImportTarget::new(target, Vec::new()));
                }
            }
            Stmt::ImportFrom(import) => {
                let module = format!(
                    "{}{}",
                    ".".repeat(import.level as usize),
                    import.module.as_ref().map_or("", Identifier::as_str)
                );
                // `import *` binds unknown names; each one used stays
                // unresolved because nothing in the file defines it.
                for alias in import.names.iter().filter(|a| a.name.as_str() != "*") {
                    let name = alias.name.to_string();
                    self.file.scope.add_import(
                        alias.asname.as_ref().unwrap_or(&alias.name).to_string(),
                        ImportTarget::new(module.as_str(), vec![name]),
                    );
                }
            }
            Stmt::Assign(assign) => self.add_assignment(&assign.targets, &assign.value),
            Stmt::AnnAssign(assign) => {
                if let Some(value) = &assign.value {
                    self.add_assignment(std::slice::from_ref(&assign.target), value);
                }
            }
            Stmt::AugAssign(assign) => {
                self.add_assignment(std::slice::from_ref(&assign.target), &assign.value);
            }
            Stmt::For(stmt) => {
                self.add_assignment(std::slice::from_ref(&stmt.target), &stmt.iter);
            }
            Stmt::With(stmt) => {
                for item in &stmt.items {
                    if let Some(target) = &item.optional_vars {
                        self.add_assignment(std::slice::from_ref(target), &item.context_expr);
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Named(named) = expr {
            self.add_assignment(std::slice::from_ref(&named.target), &named.value);
        }
        walk_expr(self, expr);
    }
}

/// Names a target binds. An attribute of the object a method works on is
/// reported as `self.name`; setting any other attribute or item changes an
/// object and binds nothing.
fn target_names(target: &Expr, instance: Option<&str>, out: &mut Vec<String>) {
    match target {
        Expr::Name(name) => out.push(name.id.to_string()),
        Expr::Attribute(attribute) => {
            if let Expr::Name(object) = attribute.value.as_ref()
                && is_instance_name(object.id.as_str(), instance)
            {
                out.push(format!("self.{}", attribute.attr));
            }
        }
        Expr::Starred(starred) => target_names(&starred.value, instance, out),
        Expr::Tuple(tuple) => {
            for element in &tuple.elts {
                target_names(element, instance, out);
            }
        }
        Expr::List(list) => {
            for element in &list.elts {
                target_names(element, instance, out);
            }
        }
        _ => {}
    }
}

pub(super) fn is_instance_name(name: &str, instance: Option<&str>) -> bool {
    matches!(name, "self" | "cls") || instance == Some(name)
}

pub(super) fn first_parameter(def: &StmtFunctionDef) -> Option<&str> {
    let parameters = &def.parameters;
    parameters
        .posonlyargs
        .first()
        .or(parameters.args.first())
        .map(|p| p.parameter.name.as_str())
}

/// Names declared `global` in one body, not counting nested scopes.
fn declared_global(body: &[Stmt]) -> HashSet<&str> {
    struct Globals<'a>(HashSet<&'a str>);
    impl<'a> Visitor<'a> for Globals<'a> {
        fn visit_stmt(&mut self, stmt: &'a Stmt) {
            match stmt {
                Stmt::Global(global) => {
                    self.0.extend(global.names.iter().map(Identifier::as_str));
                }
                Stmt::FunctionDef(_) | Stmt::ClassDef(_) => {}
                _ => walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, _: &'a Expr) {}
    }
    let mut globals = Globals(HashSet::new());
    globals.visit_body(body);
    globals.0
}
