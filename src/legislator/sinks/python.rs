//! Capabilities and risks a Python code unit shows by the names it calls.

use ruff_python_ast::visitor::{Visitor, walk_expr};
use ruff_python_ast::{Arguments, Expr};

use super::{push_perm, push_risk};
use crate::legislator::heuristics::Permission;
use crate::legislator::py_bind::{PyUnit, member_chain};

pub(super) fn scan_python_sinks(unit: PyUnit<'_>) -> (Vec<Permission>, Vec<String>) {
    let mut sinks = Sinks::default();
    unit.visit(&mut sinks);
    let mut perms = Vec::new();
    for (found, perm) in [
        (sinks.write, Permission::FileWrite),
        (sinks.read, Permission::FileRead),
        (sinks.exec, Permission::ProcessExec),
        (sinks.network, Permission::NetworkOutbound),
    ] {
        if found {
            push_perm(&mut perms, perm);
        }
    }
    (perms, sinks.risks)
}

#[derive(Default)]
struct Sinks {
    read: bool,
    write: bool,
    exec: bool,
    network: bool,
    risks: Vec<String>,
}

impl Sinks {
    /// Names are matched wherever they stand in a chain, so the effect is
    /// also seen through an object that hands out a module.
    fn chain(&mut self, names: &[&str]) {
        self.network |= names
            .iter()
            .any(|n| n.contains("urlopen") || n.contains("httpx"));
        for pair in names.windows(2) {
            let (owner, member) = (pair[0], pair[1]);
            self.exec |= owner == "subprocess"
                || owner == "os"
                    && (matches!(member, "system" | "popen") || member.starts_with("exec"));
            self.network |= owner.ends_with("requests")
                || owner.ends_with("socket")
                || owner.contains("urllib") && !matches!(member, "parse" | "error");
            if owner.ends_with("pickle") && matches!(member, "load" | "loads") {
                push_risk(&mut self.risks, "pickle.loads");
            }
        }
    }

    fn call(&mut self, callee: &Expr, arguments: &Arguments) {
        let (base, members) = member_chain(callee);
        let name = match (members.last(), base) {
            (Some(&member), _) => member,
            (None, Expr::Name(name)) => name.id.as_str(),
            _ => return,
        };
        match name {
            "eval" | "exec" => push_risk(&mut self.risks, name),
            // `p.open()` is some other object's method.
            "open" if members.is_empty() => {
                if open_may_write(arguments) {
                    self.write = true;
                } else {
                    self.read = true;
                }
            }
            _ => {}
        }
    }
}

impl<'a> Visitor<'a> for Sinks {
    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(_) | Expr::Attribute(_) => {
                let (base, mut names) = member_chain(expr);
                if let Expr::Name(name) = base {
                    names.insert(0, name.id.as_str());
                } else {
                    self.visit_expr(base);
                }
                self.chain(&names);
            }
            Expr::Call(call) => {
                self.call(&call.func, &call.arguments);
                walk_expr(self, expr);
            }
            _ => walk_expr(self, expr),
        }
    }
}

/// Whether an `open(…)` call may write. A mode that is not a literal may be
/// anything.
fn open_may_write(arguments: &Arguments) -> bool {
    let unpacked = arguments.args.iter().take(2).any(Expr::is_starred_expr)
        || arguments.keywords.iter().any(|k| k.arg.is_none());
    match arguments.find_argument_value("mode", 1) {
        Some(Expr::StringLiteral(mode)) => mode.value.to_str().contains(['w', 'a', 'x', '+']),
        Some(_) => true,
        None => unpacked,
    }
}
