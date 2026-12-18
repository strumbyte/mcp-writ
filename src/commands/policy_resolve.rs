//! `mcp-writ policy resolve` — the composed-policy inspector (PR-24).
//!
//! Composes a KDL policy exactly the way a launch does — `extends`,
//! `include`, and matching `when` blocks resolved — then prints the
//! effective document via [`Policy::to_kdl`](crate::policy::Policy::to_kdl) together with the
//! provenance the composition recorded: for every field the composition
//! wrote, which file wrote it and what the write did
//! (`set`/`union`/`replace`/`prune`). Validation is document-level
//! so the document hash stays available to cross-OS guest exports and
//! DNS even when the native filesystem cannot supply an approval.
//! Each enforcement consumer re-validates
//! for its real target before enforcing. The load's warnings (schema
//! laxity, replacements that dropped inherited entries, weakened
//! postures, inbound notes) ride along — on stderr in `kdl` mode,
//! in-band in `json` mode.
//!
//! Output contract: `--format kdl` (default) writes only the composed
//! KDL to stdout so it can be piped to a file or re-loaded;
//! `--format json` writes one object `{schema_version, policy, kdl,
//! provenance, review_markers, warnings}` — `policy.hash` is `null`
//! when the approval-grade canonical hash could not be computed or the
//! emitted effective document does not round-trip the same enforcement
//! contract. Exit codes match
//! `plan`'s convention — `0` resolved, `1` load/bind failure,
//! `2` invalid input.

use std::path::Path;

use crate::cli::{PolicyResolveArgs, ResolveFormat};
use crate::error::PolicyError;
use crate::policy::SchemaFileAccess;
use crate::policy::kdl_loader::load_kdl_policy_document_scanned_rules_with_schema_access;
use crate::policy::provenance::{LoadDiagnostics, ProvRecord};
use crate::policy::version_diff::{VersionDiff, compute_version_diff};

/// Schema version of the JSON `--format json` produces.
const RESOLVE_REPORT_SCHEMA_VERSION: &str = "1";

/// Outputs the JSON literal `null` — the local counterpart of the
/// `enforcement` module's private `JsonNull`.
struct JsonNull;

impl nojson::DisplayJson for JsonNull {
    fn fmt(&self, f: &mut nojson::JsonFormatter<'_, '_>) -> std::fmt::Result {
        write!(f.inner_mut(), "null")
    }
}

/// Run `policy resolve` and exit the process with the result's code.
pub fn run_policy_resolve(args: PolicyResolveArgs) -> ! {
    crate::commands::tracing_init::init_tracing(args.verbose);
    // Parse/semantic errors are already a result: status invalid.
    if let Some(ref msg) = args.invalid_input {
        let msg = msg.clone();
        emit_invalid(&args, &msg);
    }
    let policy_path = args
        .policy
        .as_deref()
        .expect("invalid_input covers a missing --policy");

    // The scanned load returns the warnings an enforcing loader would
    // print — `resolve` surfaces them but never enforces
    // `MCP_WRIT_REPLACE_MODE`/`MCP_WRIT_REVIEW_MODE`: an inspector that
    // died at load would hide the findings it exists to show. Validation
    // is document-level rather than native-target: the document hash
    // this command prints must be producible for every enforcement
    // surface the operator reviews (a native launch, a cross-OS guest
    // export, the `dns-gate` resolver), and each of those re-validates
    // for its real workload target at launch, export, or listener
    // startup.
    let env = args
        .env
        .clone()
        .unwrap_or_else(|| std::env::var("MCP_WRIT_ENV").unwrap_or_default());
    let schema_access = if args.allow_external_schema {
        SchemaFileAccess::AllowExternal
    } else {
        SchemaFileAccess::Confined
    };
    let (policy, diagnostics) = match load_kdl_policy_document_scanned_rules_with_schema_access(
        policy_path,
        &env,
        None,
        schema_access,
    ) {
        Ok(loaded) => loaded,
        Err(e) => emit_failure(&args, policy_path, &e),
    };

    // Bind exactly like `run`/`plan`/`check` do — `--server` selects
    // the identity a multi-server policy resolves for.
    let bound = match policy.bind_to_server(args.server.as_deref()) {
        Ok(b) => b,
        Err(e) => emit_failure(&args, policy_path, &e),
    };

    // `--version-diff` (PR-28): replay the same documents under the
    // other composition-rules version and report which effective fields
    // the rule change moves — union-vs-replace defaults, deny pruning,
    // profile composition. The simulated load only changes merge
    // semantics; declaration grammar stays at each file's declared
    // version, so a v3 document never gets rejected for carrying v3
    // syntax while the diff counts what v2 rules would have granted.
    let version_diff = if args.version_diff {
        Some(compute_version_diff(
            policy_path,
            &env,
            args.server.as_deref(),
            &bound,
            schema_access,
        ))
    } else {
        None
    };

    emit_resolved(&args, &bound, &diagnostics, version_diff.as_ref());
}

/// Exit with the machine-readable (or human) `invalid` result — the
/// `plan`/`check` convention, exit 2.
fn emit_invalid(args: &PolicyResolveArgs, msg: &str) -> ! {
    match args.format {
        ResolveFormat::Json => {
            println!(
                "{}",
                nojson::object(|f| {
                    f.member("schema_version", RESOLVE_REPORT_SCHEMA_VERSION)?;
                    f.member("status", "invalid")?;
                    f.member("reason", msg)
                })
            );
        }
        ResolveFormat::Kdl => eprintln!("Error: {msg}"),
    }
    std::process::exit(2);
}

/// Exit with a load/bind failure — exit 1, JSON when requested so the
/// machine channel stays machine-readable.
fn emit_failure(args: &PolicyResolveArgs, path: &Path, e: &PolicyError) -> ! {
    let detail = format!("{}: {e}", path.display());
    match args.format {
        ResolveFormat::Json => {
            println!(
                "{}",
                nojson::object(|f| {
                    f.member("schema_version", RESOLVE_REPORT_SCHEMA_VERSION)?;
                    f.member("status", "error")?;
                    f.member("reason", detail.as_str())
                })
            );
        }
        ResolveFormat::Kdl => eprintln!("Error: {detail}"),
    }
    std::process::exit(1);
}

/// Emit the resolved policy and exit 0.
fn emit_resolved(
    args: &PolicyResolveArgs,
    policy: &crate::policy::Policy,
    diagnostics: &LoadDiagnostics,
    version_diff: Option<&VersionDiff>,
) -> ! {
    match args.format {
        ResolveFormat::Kdl => {
            // stdout is the document; warnings, review markers, and the
            // provenance log go to stderr so `--format kdl` stays
            // re-loadable. `resolve` reports the markers without
            // enforcing them — the same listing
            // `MCP_WRIT_REVIEW_MODE=warn` would print, minus the gate.
            // The version-diff rides in `//` comments — KDL-tolerable,
            // still re-loadable.
            if let Some(d) = version_diff {
                for line in d.comment_lines() {
                    println!("// {line}");
                }
            }
            print!("{}", policy.to_kdl());
            diagnostics.emit_warnings();
            let _ = crate::policy::review::ReviewMode::Warn.enforce(&diagnostics.review_markers);
            if let Some(prov) = policy.provenance.as_deref() {
                for rec in &prov.records {
                    // Record fields carry policy-derived text (file
                    // paths, declared names) — sanitize before stderr.
                    eprintln!(
                        "  # {}",
                        crate::termutil::sanitize_for_terminal(&describe_record(rec))
                    );
                }
            }
        }
        ResolveFormat::Json => {
            println!("{}", resolved_json(policy, diagnostics, version_diff));
        }
    }
    std::process::exit(0);
}

/// The human provenance line for `kdl` mode — `field <- op by
/// file:line (dropped N from other.kdl)`.
fn describe_record(rec: &ProvRecord) -> String {
    let mut line = format!(
        "{} {} by {}",
        rec.field,
        rec.op.as_str(),
        rec.file.display()
    );
    if let Some(l) = rec.line {
        line.push_str(&format!(":{l}"));
    }
    if !rec.replaced.is_empty() {
        let parts: Vec<String> = rec
            .replaced
            .iter()
            .map(|(f, n)| format!("{n} from {}", f.display()))
            .collect();
        line.push_str(&format!(" (dropped {})", parts.join(", ")));
    }
    line
}

/// Serialize the resolved result as one JSON object.
fn resolved_json(
    policy: &crate::policy::Policy,
    diagnostics: &LoadDiagnostics,
    version_diff: Option<&VersionDiff>,
) -> String {
    let kdl = policy.to_kdl();
    // A hash failure must not masquerade as an empty-string digest —
    // `null` keeps the field truthful about what the emitter produced.
    let document = crate::policy::authority::document_hash_for_approval(policy);
    // Show the exact snapshot we hash. A second filesystem lookup here
    // could show a harmless target but authenticate a different one.
    let snapshot = crate::policy::grant_binding::GrantBindings::capture(policy);
    let records: &[ProvRecord] = policy
        .provenance
        .as_deref()
        .map(|p| p.records.as_slice())
        .unwrap_or(&[]);
    nojson::object(|f| {
        f.member("schema_version", RESOLVE_REPORT_SCHEMA_VERSION)?;
        f.member("status", "resolved")?;
        f.member(
            "policy",
            nojson::object(|f| {
                f.member("version", policy.version)?;
                match &document {
                    Ok(h) => f.member("document_hash", h.as_str())?,
                    Err(_) => f.member("document_hash", JsonNull)?,
                }
                match (&document, &snapshot) {
                    (Ok(doc), Ok(bindings)) => {
                        match crate::policy::authority::approval_digest(doc, bindings.as_deref()) {
                            Ok(digest) => f.member("hash", digest.as_str())?,
                            Err(error) => {
                                f.member("hash", JsonNull)?;
                                f.member("approval_error", error.to_string().as_str())?;
                            }
                        }
                    }
                    _ => f.member("hash", JsonNull)?,
                }
                match &snapshot {
                    Ok(Some(bindings)) => {
                        f.member(
                            "trusted_root",
                            bindings.cwd.resolved.to_string_lossy().as_ref(),
                        )?;
                        f.member(
                            "trusted_root_identity",
                            bindings.cwd.identity_label().as_str(),
                        )?;
                        f.member(
                            "filesystem",
                            nojson::array(|array| {
                                for (spelling, grant) in &bindings.entries {
                                    array.element(nojson::object(|o| {
                                        o.member("declared", spelling.as_str())?;
                                        o.member("resolved", grant.resolved_pattern().as_str())?;
                                        o.member("exists", grant.identity.is_some())?;
                                        if grant.identity.is_none() {
                                            o.member(
                                                "existing_ancestor",
                                                grant.anchor.to_string_lossy().as_ref(),
                                            )?;
                                        }
                                        o.member("identity", grant.identity_label().as_str())
                                    }))?;
                                }
                                Ok(())
                            }),
                        )?;
                    }
                    Err(error) => f.member("approval_error", error.as_str())?,
                    Ok(None) => {}
                }
                Ok(())
            }),
        )?;
        f.member("kdl", kdl.as_str())?;
        f.member(
            "provenance",
            nojson::array(|f| {
                for rec in records {
                    f.element(nojson::object(|o| write_record(o, rec)))?;
                }
                Ok(())
            }),
        )?;
        // The `// REVIEW` markers the load collected — invisible in
        // `kdl` mode's stdout, so they carry the same `{file, line,
        // text}` shape `check` reports.
        f.member(
            "review_markers",
            nojson::array(|f| {
                for m in &diagnostics.review_markers {
                    f.element(nojson::object(|o| {
                        o.member("file", m.path.display().to_string().as_str())?;
                        o.member("line", m.line)?;
                        o.member(
                            "text",
                            crate::termutil::sanitize_for_terminal(&m.text).as_str(),
                        )
                    }))?;
                }
                Ok(())
            }),
        )?;
        f.member(
            "warnings",
            nojson::array(|f| {
                for w in &diagnostics.warnings {
                    f.element(nojson::object(|o| {
                        o.member("kind", w.kind.as_str())?;
                        o.member("file", w.file.display().to_string().as_str())?;
                        match w.line {
                            Some(l) => o.member("line", l)?,
                            None => o.member("line", JsonNull)?,
                        }
                        o.member(
                            "message",
                            crate::termutil::sanitize_for_terminal(&w.message).as_str(),
                        )
                    }))?;
                }
                Ok(())
            }),
        )?;
        // `--version-diff` — present only when requested. `fields`
        // lists each effective field the other rules version moves
        // with both values; `simulated_error` stands in for the list
        // when the simulated load cannot complete.
        match version_diff {
            Some(VersionDiff::Diff {
                declared,
                simulated,
                fields,
            }) => f.member(
                "version_diff",
                nojson::object(|o| {
                    o.member("declared_version", *declared)?;
                    o.member("simulated_version", *simulated)?;
                    o.member(
                        "fields",
                        nojson::array(|a| {
                            for d in fields {
                                a.element(nojson::object(|e| {
                                    e.member(
                                        "field",
                                        crate::termutil::sanitize_for_terminal(&d.field).as_str(),
                                    )?;
                                    e.member(
                                        "declared",
                                        nojson::array(|v| {
                                            for i in &d.declared {
                                                v.element(
                                                    crate::termutil::sanitize_for_terminal(i)
                                                        .as_str(),
                                                )?;
                                            }
                                            Ok(())
                                        }),
                                    )?;
                                    e.member(
                                        "simulated",
                                        nojson::array(|v| {
                                            for i in &d.simulated {
                                                v.element(
                                                    crate::termutil::sanitize_for_terminal(i)
                                                        .as_str(),
                                                )?;
                                            }
                                            Ok(())
                                        }),
                                    )
                                }))?;
                            }
                            Ok(())
                        }),
                    )
                }),
            )?,
            Some(VersionDiff::SimFailed {
                declared,
                simulated,
                reason,
            }) => f.member(
                "version_diff",
                nojson::object(|o| {
                    o.member("declared_version", *declared)?;
                    o.member("simulated_version", *simulated)?;
                    o.member("simulated_error", reason.as_str())
                }),
            )?,
            None => {}
        }
        Ok(())
    })
    .to_string()
}

/// Serialize one provenance record — `{field, file, line, op, items,
/// replaced}`. `items` carries what the write added (`set`/`union`) or
/// dropped (`replace`/`prune`); `replaced` names, per contributing
/// file, how many entries the write removed.
fn write_record(
    f: &mut nojson::JsonObjectFormatter<'_, '_, '_>,
    r: &ProvRecord,
) -> std::fmt::Result {
    f.member("field", r.field.as_str())?;
    f.member("op", r.op.as_str())?;
    f.member("file", r.file.display().to_string().as_str())?;
    match r.line {
        Some(l) => f.member("line", l)?,
        None => f.member("line", JsonNull)?,
    }
    f.member(
        "items",
        nojson::array(|f| {
            for i in &r.items {
                f.element(i.as_str())?;
            }
            Ok(())
        }),
    )?;
    f.member(
        "replaced",
        nojson::array(|f| {
            for (file, n) in &r.replaced {
                f.element(nojson::object(|o| {
                    o.member("file", file.display().to_string().as_str())?;
                    o.member("count", *n)
                }))?;
            }
            Ok(())
        }),
    )
}
