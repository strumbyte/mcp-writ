//! Tool registrations of a Python server, read from its syntax tree.

use std::collections::HashMap;

use ruff_python_ast::visitor::{Visitor, walk_expr};
use ruff_python_ast::{Arguments, Decorator, Expr, ExprCall};

use crate::legislator::source_bind::{MAX_SOURCE_FUNCTIONS, MAX_TOOL_BINDINGS};

mod file;
mod parse;
mod refs;
pub(crate) use file::{PyFile, PyFunction};
pub(crate) use parse::{Parsed, with_parsed};
pub(crate) use refs::{PyUnit, member_chain};

/// A tool and the function that handles it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PyBinding {
    pub(crate) tool_name: String,
    pub(crate) function_name: Option<String>,
    /// Index of the handler in [`PyFile::functions`]. `None` for a bound tool
    /// means that `function_name` is something other than a file-level `def`;
    /// the capability scan resolves the name itself and marks the tool
    /// incomplete when that fails.
    pub(crate) function: Option<usize>,
    /// Why the handler is not proven. `None` when the tool is bound.
    pub(crate) unbound: Option<String>,
}

impl PyBinding {
    pub(crate) fn unproven(tool_name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            tool_name: tool_name.into(),
            function_name: None,
            function: None,
            unbound: Some(reason.into()),
        }
    }
}

/// Bind literal decorators and `add_tool` calls without executing Python.
/// Dynamic registrations stay unbound and need manual review.
pub(crate) fn bind_python(file: &PyFile<'_>) -> Vec<PyBinding> {
    let mut binder = ToolBinder {
        file,
        bindings: Vec::new(),
        truncated: false,
    };
    binder.bind_decorators();
    binder.visit_body(file.body);

    let mut notes: Vec<String> = Vec::new();
    if binder.truncated {
        notes.push(format!(
            "the {MAX_TOOL_BINDINGS}-binding limit was reached; later \
             decorators/registrations were not analyzed"
        ));
    }
    if file.functions_truncated {
        notes.push(format!(
            "the {MAX_SOURCE_FUNCTIONS}-function limit was reached; later functions and \
             the tools they register were not analyzed"
        ));
    }
    notes.extend(file.syntax_error.map(str::to_string));
    let mut bindings = binder.bindings;
    if !notes.is_empty() {
        // One record for the whole file, after every binding, so it cannot
        // displace one. It reaches `cross_validate_source` as a finding.
        bindings.push(PyBinding::unproven("<unbound>", notes.join("; ")));
    }
    bindings
}

/// The arguments of a `@….tool` / `@….tool(…)` decorator, or `None` for any
/// other decorator.
#[allow(clippy::option_option)]
pub(crate) fn tool_registration(decorator: &Decorator) -> Option<Option<&Arguments>> {
    let (callee, arguments) = match &decorator.expression {
        Expr::Call(call) => (call.func.as_ref(), Some(&call.arguments)),
        other => (other, None),
    };
    (callee_name(callee) == Some("tool")).then_some(arguments)
}

/// `f` for both `f` and `value.f`.
fn callee_name(callee: &Expr) -> Option<&str> {
    match callee {
        Expr::Name(name) => Some(name.id.as_str()),
        Expr::Attribute(attribute) => Some(attribute.attr.as_str()),
        _ => None,
    }
}

fn string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::StringLiteral(literal) => Some(literal.value.to_str().to_string()),
        _ => None,
    }
}

struct ToolBinder<'f, 'a> {
    file: &'f PyFile<'a>,
    bindings: Vec<PyBinding>,
    truncated: bool,
}

impl ToolBinder<'_, '_> {
    fn push(&mut self, binding: impl FnOnce(&Self) -> PyBinding) {
        if self.bindings.len() >= MAX_TOOL_BINDINGS {
            self.truncated = true;
        } else {
            let binding = binding(self);
            self.bindings.push(binding);
        }
    }

    fn bind_decorators(&mut self) {
        let file = self.file;
        let mut definitions: HashMap<(&str, bool), usize> = HashMap::new();
        for function in &file.functions {
            *definitions
                .entry((function.name(), function.top_level))
                .or_default() += 1;
        }
        for (index, function) in file.functions.iter().enumerate() {
            let name = function.name();
            for decorator in &function.def.decorator_list {
                let Some(arguments) = tool_registration(decorator) else {
                    continue;
                };
                let literal = self.decorated_name(decorator, arguments);
                // Which definition of a repeated name the server registered
                // depends on evaluation order.
                let unbound = if definitions[&(name, function.top_level)] > 1 {
                    Some(duplicate_definition(name))
                } else {
                    literal.as_ref().err().cloned()
                };
                self.push(|_| PyBinding {
                    tool_name: literal.ok().flatten().unwrap_or_else(|| name.to_string()),
                    function_name: Some(name.to_string()),
                    function: Some(index),
                    unbound,
                });
            }
        }
        for class in &file.tool_classes {
            self.push(|_| {
                PyBinding::unproven(
                    *class,
                    "Unbound: a class is registered as a tool; review required",
                )
            });
        }
    }

    /// The name a tool decorator gives, `None` when the tool is named after
    /// the function, or why the name is unknown.
    fn decorated_name(
        &self,
        decorator: &Decorator,
        arguments: Option<&Arguments>,
    ) -> Result<Option<String>, String> {
        let Some(arguments) = arguments else {
            return Ok(None);
        };
        // An unpacked mapping may carry `name`.
        let unpacked = arguments.keywords.iter().any(|k| k.arg.is_none());
        let name = arguments
            .find_keyword("name")
            .map(|k| &k.value)
            .or(arguments.args.first());
        match name {
            None if !unpacked => Ok(None),
            Some(value) if !unpacked && string_literal(value).is_some() => {
                Ok(string_literal(value))
            }
            _ => {
                let shown: String = self
                    .file
                    .text(&decorator.expression)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(200)
                    .collect();
                Err(format!(
                    "Unbound: dynamic tool name in decorator (@{shown})"
                ))
            }
        }
    }

    /// `add_tool("name", handler)`
    fn add_tool(&self, call: &ExprCall) -> PyBinding {
        let arguments = &call.arguments.args;
        let Some(name) = arguments.first().and_then(string_literal) else {
            return PyBinding::unproven(
                "<unbound>",
                "Unbound: add_tool first argument is not a string literal",
            );
        };
        let Some(Expr::Name(handler)) = arguments.get(1) else {
            return PyBinding::unproven(
                name,
                "Unbound: add_tool handler is not a plain function name; review required",
            );
        };
        let handler = handler.id.as_str();
        let mut definitions = (0..self.file.functions.len()).filter(|&i| {
            let function = &self.file.functions[i];
            function.top_level && function.name() == handler
        });
        let function = definitions.next();
        PyBinding {
            tool_name: name,
            function_name: Some(handler.to_string()),
            function,
            unbound: definitions.next().map(|_| duplicate_definition(handler)),
        }
    }
}

impl<'a> Visitor<'a> for ToolBinder<'_, 'a> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr
            && callee_name(&call.func) == Some("add_tool")
        {
            self.push(|binder| binder.add_tool(call));
        }
        walk_expr(self, expr);
    }
}

fn duplicate_definition(name: &str) -> String {
    format!(
        "Unbound: function '{name}' is defined more than once — the \
         registered handler cannot be proven"
    )
}

#[cfg(test)]
mod tests;
