//! Leaf-level JSON-RPC / MCP field extraction.
//!
//! These helpers pull member values out of a parsed frame so the Auditor
//! can build `policy::mcp` decision inputs. They return plain values plus
//! protocol enums — never policy types — so `protocol` stays dependency
//! free of `policy`. Correlation lookups (pending request ids, progress
//! tokens, subscription ids) are the Auditor's job; this module only reads
//! the wire fields those lookups key on.

use crate::protocol::{META_CLIENT_CAPABILITIES, META_PROTOCOL_VERSION};

/// Flattened capability names one frame may mint. The bound is enforced
/// while the object iterates — never by truncating an already-expanded
/// vector — so a long parent name cannot amplify inside the guard.
pub const MAX_CAPABILITY_NAMES: usize = 512;

/// Byte cap on one flattened capability name. This intentionally matches
/// the Auditor's retained peer-string budget; enforcement happens before
/// the string is allocated, not after it lands in the ledger.
pub const MAX_CAPABILITY_NAME_BYTES: usize = 1024;

/// Aggregate byte budget across all flattened names in one capability
/// object. Count and per-name caps alone still permit roughly half a
/// megabyte of expansion per frame; this tighter aggregate keeps the
/// transient expansion small even before the wire ledger judges it.
pub const MAX_CAPABILITY_AGGREGATE_BYTES: usize = 64 * 1024;

/// Which capability-expansion budget a frame exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityBudgetError {
    /// More than [`MAX_CAPABILITY_NAMES`] flattened names.
    TooManyNames,
    /// One flattened name exceeded [`MAX_CAPABILITY_NAME_BYTES`].
    OversizedName,
    /// The flattened names together exceeded
    /// [`MAX_CAPABILITY_AGGREGATE_BYTES`].
    AggregateBytes,
}

impl std::fmt::Display for CapabilityBudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyNames => write!(
                f,
                "capability expansion exceeds {MAX_CAPABILITY_NAMES} names"
            ),
            Self::OversizedName => write!(
                f,
                "capability name exceeds {MAX_CAPABILITY_NAME_BYTES} bytes"
            ),
            Self::AggregateBytes => write!(
                f,
                "capability expansion exceeds {MAX_CAPABILITY_AGGREGATE_BYTES} aggregate bytes"
            ),
        }
    }
}

impl std::error::Error for CapabilityBudgetError {}

/// Raw element ceiling for one `resourceSubscriptions` array. This
/// intentionally matches the Auditor's active-subscription cap; applying it
/// while iterating keeps an oversized array from first materializing as a
/// large `Vec<String>`.
pub const MAX_SUBSCRIPTION_URI_ENTRIES: usize = 256;

/// Byte cap on one subscription URI. This intentionally matches the
/// Auditor's retained peer-string budget and is checked before cloning the
/// borrowed wire text.
pub const MAX_SUBSCRIPTION_URI_BYTES: usize = 1024;

/// Aggregate byte budget across the unique URIs in one
/// `resourceSubscriptions` array. Together with the element ceiling this
/// bounds both string contents and per-element allocation overhead before
/// any retained copy is made.
pub const MAX_SUBSCRIPTION_URI_AGGREGATE_BYTES: usize = 64 * 1024;

/// `params._meta` / `result._meta` key that correlates a subscription
/// notification with the owning `subscriptions/listen` request id
/// (`2026-07-28`).
pub const META_SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

/// `params._meta` key carrying the log level a `2026-07-28` request asked
/// to receive `notifications/message` for.
pub const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";

/// A scalar wire field checked against the revision schema.
///
/// Used for `resultType` neighbours (`ttlMs`, `cacheScope`) and the
/// `_meta` `clientCapabilities` member, where the policy decision only
/// needs presence/validity, not the value itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SchemaField {
    /// Member absent or `null`.
    #[default]
    Absent,
    /// Member present but wrong type or outside the schema value set.
    Invalid,
    /// Member present and schema-valid.
    Valid,
}

/// `2026-07-28` `subscriptions/listen` filter names, exactly as they
/// appear in `params.notifications`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubscriptionFilter {
    ToolsListChanged,
    PromptsListChanged,
    ResourcesListChanged,
    /// Gate for `resourceSubscriptions` URI entries; the URIs themselves
    /// are carried separately.
    ResourceSubscriptions,
}

impl SubscriptionFilter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToolsListChanged => "toolsListChanged",
            Self::PromptsListChanged => "promptsListChanged",
            Self::ResourcesListChanged => "resourcesListChanged",
            Self::ResourceSubscriptions => "resourceSubscriptions",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "toolsListChanged" => Some(Self::ToolsListChanged),
            "promptsListChanged" => Some(Self::PromptsListChanged),
            "resourcesListChanged" => Some(Self::ResourcesListChanged),
            "resourceSubscriptions" => Some(Self::ResourceSubscriptions),
            _ => None,
        }
    }

    /// The notification `method` this filter gates, if it maps to one.
    pub const fn notification_method(self) -> &'static str {
        match self {
            Self::ToolsListChanged => "notifications/tools/list_changed",
            Self::PromptsListChanged => "notifications/prompts/list_changed",
            Self::ResourcesListChanged => "notifications/resources/list_changed",
            Self::ResourceSubscriptions => "notifications/resources/updated",
        }
    }
}

/// Parsed `params.notifications` filter set of a `subscriptions/listen`
/// request or a `notifications/subscriptions/acknowledged` notification.
///
/// `Option<bool>` members keep the three-way distinction the spec needs:
/// absent, present-false, and present-true are different facts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ListenFilters {
    pub tools_list_changed: Option<bool>,
    pub prompts_list_changed: Option<bool>,
    pub resources_list_changed: Option<bool>,
    /// URI strings verbatim — never normalised as host paths. Parser output
    /// is bounded in count and bytes, and duplicate-free.
    pub resource_subscriptions: Option<Vec<String>>,
    /// Member names not in the schema, or known members with a malformed
    /// value (wrong type). Non-empty means fail closed.
    pub unknown: Vec<String>,
}

impl ListenFilters {
    /// Filters explicitly enabled (`true`, or a present URI list).
    pub fn enabled(&self) -> Vec<SubscriptionFilter> {
        let mut out = Vec::new();
        if self.tools_list_changed == Some(true) {
            out.push(SubscriptionFilter::ToolsListChanged);
        }
        if self.prompts_list_changed == Some(true) {
            out.push(SubscriptionFilter::PromptsListChanged);
        }
        if self.resources_list_changed == Some(true) {
            out.push(SubscriptionFilter::ResourcesListChanged);
        }
        if self.resource_subscriptions.is_some() {
            out.push(SubscriptionFilter::ResourceSubscriptions);
        }
        out
    }

    /// True when the filter set requests nothing beyond the free
    /// `toolsListChanged` filter (possibly none at all).
    pub fn only_free_filters(&self) -> bool {
        self.prompts_list_changed != Some(true)
            && self.resources_list_changed != Some(true)
            && self.resource_subscriptions.is_none()
    }
}

/// `params._meta` claims attached to a `2026-07-28` request.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    /// The `_meta` member itself was present but not an object — the
    /// member is malformed, not missing; all other fields stay empty.
    pub malformed: bool,
    /// `io.modelcontextprotocol/protocolVersion` verbatim; `None` when
    /// absent or not a string.
    pub protocol_version: Option<String>,
    /// `io.modelcontextprotocol/clientCapabilities` member state —
    /// required as an object on every `2026-07-28` request; `Invalid`
    /// distinguishes "present but not an object" from absent.
    pub client_capabilities_shape: SchemaField,
    /// Capability names flattened one level: `{"roots":{"listChanged":true}}`
    /// becomes `["roots", "roots.listChanged"]`. Only `true` nested
    /// members flatten; deeper objects keep the parent name only.
    /// Empty unless `client_capabilities_shape` is `Valid` and expansion
    /// stayed inside budget.
    pub client_capabilities: Vec<String>,
    /// Expansion overran a protocol budget. This is distinct from a
    /// non-object member: the frame is fail-closed because authorizing a
    /// truncated subset would rewrite the peer's declaration.
    pub client_capabilities_error: Option<CapabilityBudgetError>,
    /// `io.modelcontextprotocol/logLevel` the request asked for.
    pub log_level: Option<String>,
    /// `io.modelcontextprotocol/subscriptionId` raw member text — the
    /// Auditor compares it (type + value) to the tracked listen request id.
    pub subscription_id: Option<String>,
}

/// `2025-11-25` `initialize` params shape check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InitializeShape {
    pub has_protocol_version: bool,
    pub has_capabilities: bool,
    pub has_client_info: bool,
}

impl InitializeShape {
    pub const fn complete(self) -> bool {
        self.has_protocol_version && self.has_capabilities && self.has_client_info
    }
}

/// Read `params._meta` claims of a request/notification/result object.
///
/// `params_or_result` is the member holding `_meta` (`params` on a
/// request/notification, `result` on a response). Returns `None` when
/// `_meta` is absent; a present-but-non-object `_meta` yields `Some`
/// with `malformed` set so callers can distinguish it from missing.
pub fn request_meta(holder: nojson::RawJsonValue<'_, '_>) -> Option<RequestMeta> {
    let meta = holder.to_member("_meta").ok()?.optional()?;
    if meta.to_object().is_err() {
        return Some(RequestMeta {
            malformed: true,
            ..RequestMeta::default()
        });
    }
    let protocol_version = meta
        .to_member(META_PROTOCOL_VERSION)
        .ok()
        .and_then(|m| m.optional())
        .and_then(|v| v.as_string_str().ok())
        .map(str::to_string);
    let caps_member = meta
        .to_member(META_CLIENT_CAPABILITIES)
        .ok()
        .and_then(|m| m.optional());
    let client_capabilities_shape = match caps_member {
        None => SchemaField::Absent,
        Some(c) if c.to_object().is_err() => SchemaField::Invalid,
        Some(_) => SchemaField::Valid,
    };
    let (client_capabilities, client_capabilities_error) =
        match caps_member.map(flatten_capabilities) {
            Some(Ok(caps)) => (caps, None),
            Some(Err(e)) => (Vec::new(), Some(e)),
            None => (Vec::new(), None),
        };
    let log_level = meta
        .to_member(META_LOG_LEVEL)
        .ok()
        .and_then(|m| m.optional())
        .and_then(|v| v.as_string_str().ok())
        .map(str::to_string);
    let subscription_id = meta
        .to_member(META_SUBSCRIPTION_ID)
        .ok()
        .and_then(|m| m.optional())
        .map(|v| v.as_raw_str().to_string());
    Some(RequestMeta {
        malformed: false,
        protocol_version,
        client_capabilities_shape,
        client_capabilities,
        client_capabilities_error,
        log_level,
        subscription_id,
    })
}

/// Reserve one flattened name before allocating it. `existing` is the
/// number of names already accepted; every budget decision happens at
/// this boundary so an overrun never first materializes as heap memory.
fn reserve_capability_name(
    existing: usize,
    total_bytes: &mut usize,
    name_bytes: usize,
) -> Result<(), CapabilityBudgetError> {
    if existing >= MAX_CAPABILITY_NAMES {
        return Err(CapabilityBudgetError::TooManyNames);
    }
    if name_bytes > MAX_CAPABILITY_NAME_BYTES {
        return Err(CapabilityBudgetError::OversizedName);
    }
    let next_total = total_bytes.saturating_add(name_bytes);
    if next_total > MAX_CAPABILITY_AGGREGATE_BYTES {
        return Err(CapabilityBudgetError::AggregateBytes);
    }
    *total_bytes = next_total;
    Ok(())
}

/// Flatten a capability object one level: each member whose value is an
/// object is a capability and contributes `name.subName` for every
/// nested `true` member; a scalar-valued member declares nothing. The
/// iteration itself is budget-aware: the first over-limit name is an
/// explicit error and no partially flattened authority is returned.
fn flatten_capabilities(
    caps: nojson::RawJsonValue<'_, '_>,
) -> Result<Vec<String>, CapabilityBudgetError> {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let Ok(members) = caps.to_object() else {
        return Ok(out);
    };
    for (key, value) in members {
        let Ok(name) = key.to_unquoted_string_str() else {
            continue;
        };
        // Capability declarations are object-valued (`"sampling": {}`,
        // `"roots": {"listChanged": true}`) — a scalar value is not a
        // capability and must not mint a name the gates would honor.
        let Ok(nested) = value.to_object() else {
            continue;
        };
        reserve_capability_name(out.len(), &mut total_bytes, name.len())?;
        let name = name.into_owned();
        out.push(name.clone());
        for (sub_key, sub_value) in nested {
            let Ok(sub_name) = sub_key.to_unquoted_string_str() else {
                continue;
            };
            if sub_value.as_boolean_str().ok() == Some("true") {
                let child_len = name.len() + 1 + sub_name.len();
                reserve_capability_name(out.len(), &mut total_bytes, child_len)?;
                out.push(format!("{name}.{}", sub_name.as_ref()));
            }
        }
    }
    Ok(out)
}

/// Flattened capability names of a capabilities-shaped member
/// (`initialize` params/result `capabilities`, `_meta` clientCapabilities).
/// Returns an empty list when the member is absent, null, or not an object;
/// a budget overrun is an explicit error rather than a truncated list.
pub fn capability_names(
    caps: nojson::RawJsonValue<'_, '_>,
) -> Result<Vec<String>, CapabilityBudgetError> {
    flatten_capabilities(caps)
}

/// `2025-11-25` `initialize` params required-member check.
pub fn initialize_shape(params: Option<nojson::RawJsonValue<'_, '_>>) -> InitializeShape {
    let Some(params) = params else {
        return InitializeShape::default();
    };
    let has_protocol_version = params
        .to_member("protocolVersion")
        .ok()
        .and_then(|m| m.optional())
        .is_some_and(|v| v.as_string_str().is_ok());
    let has_capabilities = params
        .to_member("capabilities")
        .ok()
        .and_then(|m| m.optional())
        .is_some_and(|v| v.to_object().is_ok());
    let has_client_info = params
        .to_member("clientInfo")
        .ok()
        .and_then(|m| m.optional())
        .is_some_and(|v| v.to_object().is_ok());
    InitializeShape {
        has_protocol_version,
        has_capabilities,
        has_client_info,
    }
}

/// Parse `params.notifications` of a `subscriptions/listen` request or a
/// `notifications/subscriptions/acknowledged` notification.
///
/// A missing `notifications` member yields the default (empty) set.
/// Non-object `notifications`, non-boolean flag members, malformed
/// `resourceSubscriptions` values, duplicate URIs, and URI budget overruns
/// all land in `unknown` so the caller fails closed.
pub fn listen_filters(params: Option<nojson::RawJsonValue<'_, '_>>) -> ListenFilters {
    let Some(params) = params else {
        return ListenFilters::default();
    };
    let Some(notifications) = params
        .to_member("notifications")
        .ok()
        .and_then(|m| m.optional())
    else {
        return ListenFilters::default();
    };
    let Ok(members) = notifications.to_object() else {
        return ListenFilters {
            unknown: vec!["notifications".to_string()],
            ..ListenFilters::default()
        };
    };
    let mut out = ListenFilters::default();
    let mut seen = std::collections::HashSet::new();
    for (key, value) in members {
        let Ok(name) = key.to_unquoted_string_str() else {
            continue;
        };
        let name = name.into_owned();
        // A repeated member name is a duplicate-key hazard — last-wins
        // would let a second value silently override the first, so the
        // repeat is reported as unknown and its value never applied.
        if !seen.insert(name.clone()) {
            out.unknown.push(name);
            continue;
        }
        match SubscriptionFilter::parse(&name) {
            Some(SubscriptionFilter::ResourceSubscriptions) => {
                out.resource_subscriptions = Some(parse_uri_list(value, &name, &mut out.unknown));
            }
            Some(flag) => {
                let target = match flag {
                    SubscriptionFilter::ToolsListChanged => &mut out.tools_list_changed,
                    SubscriptionFilter::PromptsListChanged => &mut out.prompts_list_changed,
                    SubscriptionFilter::ResourcesListChanged => &mut out.resources_list_changed,
                    SubscriptionFilter::ResourceSubscriptions => unreachable!(),
                };
                match value.as_boolean_str().ok() {
                    Some("true") => *target = Some(true),
                    Some("false") => *target = Some(false),
                    _ => out.unknown.push(name),
                }
            }
            None => out.unknown.push(name),
        }
    }
    out
}

fn parse_uri_list(
    value: nojson::RawJsonValue<'_, '_>,
    name: &str,
    unknown: &mut Vec<String>,
) -> Vec<String> {
    let Ok(items) = value.to_array() else {
        unknown.push(name.to_string());
        return Vec::new();
    };
    let mut uris: Vec<String> = Vec::new();
    let mut elements = 0usize;
    let mut total_bytes = 0usize;
    for item in items {
        elements += 1;
        if elements > MAX_SUBSCRIPTION_URI_ENTRIES {
            unknown.push(name.to_string());
            return Vec::new();
        }
        let Ok(uri) = item.as_string_str() else {
            unknown.push(name.to_string());
            return Vec::new();
        };
        // Subscription URIs behave as a set. A repeated entry carries no
        // extra authority, but retaining it would multiply allocator work,
        // so duplicates are malformed rather than normalized away.
        if uri.len() > MAX_SUBSCRIPTION_URI_BYTES || uris.iter().any(|seen| seen.as_str() == uri) {
            unknown.push(name.to_string());
            return Vec::new();
        }
        let next_total = total_bytes.saturating_add(uri.len());
        if next_total > MAX_SUBSCRIPTION_URI_AGGREGATE_BYTES {
            unknown.push(name.to_string());
            return Vec::new();
        }
        total_bytes = next_total;
        uris.push(uri.to_string());
    }
    uris
}

/// A string `params` member (`uri`, `level`, `reason`, ...). `None` when
/// absent, `null`, or not a string.
pub fn string_param(params: Option<nojson::RawJsonValue<'_, '_>>, name: &str) -> Option<String> {
    params
        .and_then(|p| p.to_member(name).ok())
        .and_then(|m| m.optional())
        .and_then(|v| v.as_string_str().ok())
        .map(str::to_string)
}

/// `params.requestId` of `notifications/cancelled`, as raw JSON text —
/// the Auditor canonicalises it like a request `id`.
pub fn request_id_param(params: Option<nojson::RawJsonValue<'_, '_>>) -> Option<String> {
    params
        .and_then(|p| p.to_member("requestId").ok())
        .and_then(|m| m.optional())
        .map(|v| v.as_raw_str().to_string())
}

/// `params.progressToken` of `notifications/progress`, raw JSON text.
pub fn progress_token_param(params: Option<nojson::RawJsonValue<'_, '_>>) -> Option<String> {
    params
        .and_then(|p| p.to_member("progressToken").ok())
        .and_then(|m| m.optional())
        .map(|v| v.as_raw_str().to_string())
}

/// `params._meta` of a `subscriptions/listen` request: the minted
/// `subscriptionId`, raw JSON text (present only on listen requests).
pub fn listen_subscription_id(params: Option<nojson::RawJsonValue<'_, '_>>) -> Option<String> {
    let params = params?;
    let meta = params.to_member("_meta").ok()?.optional()?;
    meta.to_member(META_SUBSCRIPTION_ID)
        .ok()
        .and_then(|m| m.optional())
        .map(|v| v.as_raw_str().to_string())
}

/// `result.resultType` verbatim (`complete`, `input_required`, ...).
pub fn result_type(result: nojson::RawJsonValue<'_, '_>) -> Option<String> {
    result
        .to_member("resultType")
        .ok()
        .and_then(|m| m.optional())
        .and_then(|v| v.as_string_str().ok())
        .map(str::to_string)
}

/// `result.ttlMs` — valid when a non-negative integer.
pub fn ttl_ms(result: nojson::RawJsonValue<'_, '_>) -> SchemaField {
    let Some(value) = result.to_member("ttlMs").ok().and_then(|m| m.optional()) else {
        return SchemaField::Absent;
    };
    match value.kind() {
        nojson::JsonValueKind::Integer => match value.as_raw_str().parse::<i64>() {
            Ok(v) if v >= 0 => SchemaField::Valid,
            _ => SchemaField::Invalid,
        },
        _ => SchemaField::Invalid,
    }
}

/// `result.cacheScope` — valid when `"public"` or `"private"`.
pub fn cache_scope(result: nojson::RawJsonValue<'_, '_>) -> SchemaField {
    let Some(value) = result
        .to_member("cacheScope")
        .ok()
        .and_then(|m| m.optional())
    else {
        return SchemaField::Absent;
    };
    match value.as_string_str() {
        Ok("public") | Ok("private") => SchemaField::Valid,
        _ => SchemaField::Invalid,
    }
}

/// One `result.inputRequests` map entry (MRTR interim result, 2026-07-28).
#[derive(Debug, PartialEq, Eq)]
pub struct InputRequestEntry {
    /// Server-assigned request key — the retry's `params.inputResponses`
    /// member answers under the same keys.
    pub key: String,
    /// `method` of the request descriptor — `None` when the entry failed
    /// the shape gate (non-object value, missing/non-string `method`,
    /// non-object `params`, or a member outside `{method, params}`).
    pub method: Option<String>,
}

/// Maximum `inputRequests` map entries per interim result — a protocol
/// bound so one response cannot amplify into unbounded per-entry verdict
/// and audit work. A larger map is rejected whole: the continuation set
/// is the server's unit of work and forwarding a truncated subset would
/// rewrite what the client is asked.
pub const MAX_INPUT_REQUESTS: usize = 64;

/// `result.inputRequests` member state (MRTR, 2026-07-28).
///
/// The spec defines `inputRequests` as a map from request keys to
/// `{method, params?}` request descriptors — never an array.
#[derive(Debug, PartialEq)]
pub enum InputRequests {
    /// Member absent or `null`.
    Absent,
    /// Present and an object; entries keep their own shape verdicts so a
    /// single malformed descriptor can fail the whole result.
    Map(Vec<InputRequestEntry>),
    /// Present but not an object — fail closed.
    Malformed,
    /// Present and an object but over [`MAX_INPUT_REQUESTS`] — rejected
    /// before the entries are allocated or evaluated.
    Overrun,
}

/// Read `result.inputRequests` as the MRTR map of request descriptors.
pub fn input_requests(result: nojson::RawJsonValue<'_, '_>) -> InputRequests {
    let Some(value) = result
        .to_member("inputRequests")
        .ok()
        .and_then(|m| m.optional())
    else {
        return InputRequests::Absent;
    };
    let Ok(members) = value.to_object() else {
        return InputRequests::Malformed;
    };
    let mut entries = Vec::new();
    for (key, entry) in members {
        if entries.len() >= MAX_INPUT_REQUESTS {
            return InputRequests::Overrun;
        }
        // An unconvertible key is an unchecked entry the verbatim
        // forward would smuggle past the gate — fail the whole result.
        let Ok(key) = key.to_unquoted_string_str() else {
            return InputRequests::Malformed;
        };
        entries.push(InputRequestEntry {
            key: key.into_owned(),
            method: input_request_method(entry),
        });
    }
    InputRequests::Map(entries)
}

/// `method` of one `inputRequests` entry — `None` when the descriptor is
/// not a pure `{method, params?}` request shape. A descriptor is not a
/// JSON-RPC frame, so members like `id`, `jsonrpc`, or `result` fail the
/// gate; `params` (an object per the ledger methods) is opaque.
fn input_request_method(entry: nojson::RawJsonValue<'_, '_>) -> Option<String> {
    let Ok(members) = entry.to_object() else {
        return None;
    };
    let mut method = None;
    let mut method_seen = false;
    let mut params_seen = false;
    for (key, value) in members {
        let Ok(name) = key.to_unquoted_string_str() else {
            return None;
        };
        match name.as_ref() {
            "method" => {
                // A repeated key is a duplicate-member hazard: parsers
                // that keep first-wins vs last-wins would disagree on
                // the method, so the descriptor fails the shape gate.
                if method_seen {
                    return None;
                }
                method_seen = true;
                method = Some(value.as_string_str().ok()?.to_string());
            }
            "params" => {
                if params_seen || value.to_object().is_err() {
                    return None;
                }
                params_seen = true;
            }
            _ => return None,
        }
    }
    method
}

/// `result.requestState` — an opaque string the guard never interprets.
/// `Invalid` marks a present non-string member.
pub fn request_state(result: nojson::RawJsonValue<'_, '_>) -> SchemaField {
    let Some(value) = result
        .to_member("requestState")
        .ok()
        .and_then(|m| m.optional())
    else {
        return SchemaField::Absent;
    };
    match value.as_string_str() {
        Ok(_) => SchemaField::Valid,
        Err(_) => SchemaField::Invalid,
    }
}

/// RFC 5424 severity rank for an MCP log level name; `None` for any
/// other string. Higher rank means more severe; a request for `warning`
/// subscribes to rank >= 3.
pub fn rfc5424_rank(level: &str) -> Option<u8> {
    match level {
        "debug" => Some(0),
        "info" => Some(1),
        "notice" => Some(2),
        "warning" => Some(3),
        "error" => Some(4),
        "critical" => Some(5),
        "alert" => Some(6),
        "emergency" => Some(7),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{MessageDirection, MessageKind};

    fn parse(line: &str) -> nojson::RawJson<'_> {
        nojson::RawJson::parse(line).unwrap()
    }

    fn member<'a>(
        value: nojson::RawJsonValue<'a, 'a>,
        name: &str,
    ) -> Option<nojson::RawJsonValue<'a, 'a>> {
        value.to_member(name).ok().and_then(|m| m.optional())
    }

    #[test]
    fn direction_and_kind_labels() {
        assert_eq!(MessageDirection::ClientToServer.as_str(), "c2s");
        assert_eq!(MessageDirection::ServerToClient.as_str(), "s2c");
        assert_eq!(
            MessageDirection::parse("c2s"),
            Some(MessageDirection::ClientToServer)
        );
        assert_eq!(
            MessageDirection::parse("s2c"),
            Some(MessageDirection::ServerToClient)
        );
        assert_eq!(MessageDirection::parse("sideways"), None);
        assert_ne!(MessageKind::Request, MessageKind::Notification);
    }

    #[test]
    fn request_meta_reads_reserved_keys() {
        let json = parse(
            r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"roots":{"listChanged":true},"sampling":{}},"io.modelcontextprotocol/logLevel":"warning"}}"#,
        );
        let meta = request_meta(json.value()).unwrap();
        assert!(!meta.malformed);
        assert_eq!(meta.protocol_version.as_deref(), Some("2026-07-28"));
        assert_eq!(meta.client_capabilities_shape, SchemaField::Valid);
        assert_eq!(
            meta.client_capabilities,
            vec!["roots", "roots.listChanged", "sampling"]
        );
        assert_eq!(meta.log_level.as_deref(), Some("warning"));
        assert_eq!(meta.subscription_id, None);
    }

    #[test]
    fn capability_names_require_object_values() {
        // `"logging": true` or `"elicitation": "url"` are not capability
        // declarations — a scalar value must not mint a name the
        // capability gates would honor.
        let json = parse(
            r#"{"roots":{"listChanged":true},"sampling":{},"logging":true,"elicitation":"yes"}"#,
        );
        assert_eq!(
            capability_names(json.value()).unwrap(),
            vec!["roots", "roots.listChanged", "sampling"]
        );
    }

    #[test]
    fn capability_expansion_enforces_budgets_before_allocation() {
        // Count: the parent consumes one slot, so 512 nested true
        // members already exceed the 512-name ceiling.
        let nested = (0..MAX_CAPABILITY_NAMES)
            .map(|n| format!(r#""n{n}":true"#))
            .collect::<Vec<_>>()
            .join(",");
        let src = format!(r#"{{"p":{{{nested}}}}}"#);
        let json = parse(&src);
        assert_eq!(
            capability_names(json.value()),
            Err(CapabilityBudgetError::TooManyNames)
        );

        // Per-name bytes: an overlong parent is rejected before the
        // parser allocates or repeats it into child names.
        let long = "p".repeat(MAX_CAPABILITY_NAME_BYTES + 1);
        let src = format!(r#"{{"{long}":{{"child":true}}}}"#);
        let json = parse(&src);
        assert_eq!(
            capability_names(json.value()),
            Err(CapabilityBudgetError::OversizedName)
        );

        // Aggregate bytes: many individually legal expansions still
        // stop at the frame-level expansion budget.
        let parent = "p".repeat(900);
        let nested = (0..70)
            .map(|n| format!(r#""{}{n}":true"#, "c".repeat(96)))
            .collect::<Vec<_>>()
            .join(",");
        let src = format!(r#"{{"{parent}":{{{nested}}}}}"#);
        let json = parse(&src);
        assert_eq!(
            capability_names(json.value()),
            Err(CapabilityBudgetError::AggregateBytes)
        );
    }

    #[test]
    fn request_meta_reports_capability_overrun_as_fail_closed() {
        let long = "p".repeat(MAX_CAPABILITY_NAME_BYTES + 1);
        let src = format!(
            r#"{{"_meta":{{"io.modelcontextprotocol/clientCapabilities":{{"{long}":{{"child":true}}}}}}}}"#
        );
        let json = parse(&src);
        let meta = request_meta(json.value()).unwrap();
        assert_eq!(meta.client_capabilities_shape, SchemaField::Valid);
        assert!(meta.client_capabilities.is_empty());
        assert_eq!(
            meta.client_capabilities_error,
            Some(CapabilityBudgetError::OversizedName)
        );
    }

    #[test]
    fn request_meta_missing_meta_is_none() {
        let json = parse(r#"{"uri":"file:///a"}"#);
        assert!(request_meta(json.value()).is_none());
    }

    #[test]
    fn request_meta_distinguishes_malformed_from_missing() {
        // A non-object `_meta` is malformed, not absent.
        let json = parse(r#"{"_meta":"none"}"#);
        let meta = request_meta(json.value()).unwrap();
        assert!(meta.malformed);

        // A non-object `clientCapabilities` member is Invalid — present
        // but unusable, distinct from an absent one.
        let json = parse(
            r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":"yes"}}"#,
        );
        let meta = request_meta(json.value()).unwrap();
        assert!(!meta.malformed);
        assert_eq!(meta.client_capabilities_shape, SchemaField::Invalid);
        assert!(meta.client_capabilities.is_empty());

        let json = parse(r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}"#);
        let meta = request_meta(json.value()).unwrap();
        assert_eq!(meta.client_capabilities_shape, SchemaField::Absent);
    }

    #[test]
    fn initialize_shape_needs_three_members() {
        let full = parse(
            r#"{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"x"}}"#,
        );
        assert!(
            initialize_shape(member(full.value(), "x").or_else(|| Some(full.value()))).complete()
        );
        let thin = parse(r#"{"protocolVersion":"2025-11-25"}"#);
        let shape = initialize_shape(Some(thin.value()));
        assert!(!shape.complete());
        assert!(shape.has_protocol_version);
        assert!(!shape.has_capabilities);
    }

    #[test]
    fn listen_filters_parse_flags_and_uris() {
        let json = parse(
            r#"{"notifications":{"toolsListChanged":true,"promptsListChanged":false,"resourceSubscriptions":["file:///a","file:///b"]}}"#,
        );
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.tools_list_changed, Some(true));
        assert_eq!(filters.prompts_list_changed, Some(false));
        assert_eq!(filters.resources_list_changed, None);
        assert_eq!(
            filters.resource_subscriptions.as_deref(),
            Some(&["file:///a".to_string(), "file:///b".to_string()][..])
        );
        assert!(filters.unknown.is_empty());
        assert_eq!(
            filters.enabled(),
            vec![
                SubscriptionFilter::ToolsListChanged,
                SubscriptionFilter::ResourceSubscriptions
            ]
        );
    }

    #[test]
    fn listen_filters_fail_closed_on_unknown() {
        let json = parse(r#"{"notifications":{"exotic":true,"toolsListChanged":"yes"}}"#);
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.unknown, vec!["exotic", "toolsListChanged"]);
        assert_eq!(filters.tools_list_changed, None);
    }

    #[test]
    fn listen_filters_fail_closed_on_duplicate_members() {
        // A repeated member name is the duplicate-key hazard — the first
        // occurrence applies, the repeat is reported unknown (never
        // parsed); the non-empty `unknown` keeps the caller fail-closed.
        let json = parse(r#"{"notifications":{"toolsListChanged":true,"toolsListChanged":false}}"#);
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.tools_list_changed, Some(true));
        assert_eq!(filters.unknown, vec!["toolsListChanged"]);

        // Repeating an already-unknown name is still reported.
        let json = parse(r#"{"notifications":{"exotic":1,"exotic":2}}"#);
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.unknown, vec!["exotic", "exotic"]);
    }

    #[test]
    fn listen_filters_reject_duplicate_uris() {
        let json =
            parse(r#"{"notifications":{"resourceSubscriptions":["file:///a","file:///a"]}}"#);
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.unknown, vec!["resourceSubscriptions"]);
        assert!(filters.resource_subscriptions.unwrap().is_empty());
    }

    #[test]
    fn listen_filter_uri_budgets_apply_before_allocation() {
        // Raw element count: the exact ceiling remains valid.
        let entries = (0..MAX_SUBSCRIPTION_URI_ENTRIES)
            .map(|n| format!(r#""u{n}""#))
            .collect::<Vec<_>>()
            .join(",");
        let src = format!(r#"{{"notifications":{{"resourceSubscriptions":[{entries}]}}}}"#);
        let json = parse(&src);
        let filters = listen_filters(Some(json.value()));
        assert!(filters.unknown.is_empty());
        assert_eq!(
            filters.resource_subscriptions.as_deref().unwrap().len(),
            MAX_SUBSCRIPTION_URI_ENTRIES
        );

        // The over-limit element is rejected before it can become another
        // retained allocation.
        let entries = (0..=MAX_SUBSCRIPTION_URI_ENTRIES)
            .map(|n| format!(r#""u{n}""#))
            .collect::<Vec<_>>()
            .join(",");
        let src = format!(r#"{{"notifications":{{"resourceSubscriptions":[{entries}]}}}}"#);
        let json = parse(&src);
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.unknown, vec!["resourceSubscriptions"]);
        assert!(filters.resource_subscriptions.unwrap().is_empty());

        // Per-URI bytes: the cap boundary itself remains valid.
        let ok = "u".repeat(MAX_SUBSCRIPTION_URI_BYTES);
        let src = format!(r#"{{"notifications":{{"resourceSubscriptions":["{ok}"]}}}}"#);
        let json = parse(&src);
        let filters = listen_filters(Some(json.value()));
        assert!(filters.unknown.is_empty());
        assert_eq!(filters.resource_subscriptions.as_deref().unwrap().len(), 1);

        let long = "u".repeat(MAX_SUBSCRIPTION_URI_BYTES + 1);
        let src = format!(r#"{{"notifications":{{"resourceSubscriptions":["{long}"]}}}}"#);
        let json = parse(&src);
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.unknown, vec!["resourceSubscriptions"]);
        assert!(filters.resource_subscriptions.unwrap().is_empty());

        // Aggregate bytes: individually legal URIs still stop at the
        // array-level expansion budget. Zero-padded numbers keep every test
        // URI unique at exactly the per-URI cap.
        let at_cap = MAX_SUBSCRIPTION_URI_AGGREGATE_BYTES / MAX_SUBSCRIPTION_URI_BYTES;
        let array_with = |count: usize| {
            let entries = (0..count)
                .map(|n| format!(r#""{:0>width$}""#, n, width = MAX_SUBSCRIPTION_URI_BYTES))
                .collect::<Vec<_>>()
                .join(",");
            format!(r#"{{"notifications":{{"resourceSubscriptions":[{entries}]}}}}"#)
        };
        let src = array_with(at_cap);
        let json = parse(&src);
        let filters = listen_filters(Some(json.value()));
        assert!(filters.unknown.is_empty());
        assert_eq!(
            filters.resource_subscriptions.as_deref().unwrap().len(),
            at_cap
        );

        let src = array_with(at_cap + 1);
        let json = parse(&src);
        let filters = listen_filters(Some(json.value()));
        assert_eq!(filters.unknown, vec!["resourceSubscriptions"]);
        assert!(filters.resource_subscriptions.unwrap().is_empty());
    }

    #[test]
    fn result_scalar_fields_validate() {
        let json = parse(
            r#"{"resultType":"complete","ttlMs":3600000,"cacheScope":"private","requestState":"opaque"}"#,
        );
        assert_eq!(result_type(json.value()).as_deref(), Some("complete"));
        assert_eq!(ttl_ms(json.value()), SchemaField::Valid);
        assert_eq!(cache_scope(json.value()), SchemaField::Valid);
        assert_eq!(request_state(json.value()), SchemaField::Valid);
        assert_eq!(input_requests(json.value()), InputRequests::Absent);
    }

    #[test]
    fn input_requests_reads_the_request_key_map() {
        // MRTR: `inputRequests` is a map — request key → {method, params?}.
        let json = parse(
            r#"{"resultType":"input_required","inputRequests":{"login":{"method":"elicitation/create","params":{"message":"hi"}},"web":{"method":"sampling/createMessage"}}}"#,
        );
        assert_eq!(
            input_requests(json.value()),
            InputRequests::Map(vec![
                InputRequestEntry {
                    key: "login".to_string(),
                    method: Some("elicitation/create".to_string()),
                },
                InputRequestEntry {
                    key: "web".to_string(),
                    method: Some("sampling/createMessage".to_string()),
                },
            ])
        );
    }

    #[test]
    fn input_requests_fail_closed_on_bad_shape() {
        // Not an object at all.
        let json = parse(r#"{"inputRequests":[{"method":"elicitation/create"}]}"#);
        assert_eq!(input_requests(json.value()), InputRequests::Malformed);
        let json = parse(r#"{"inputRequests":"x"}"#);
        assert_eq!(input_requests(json.value()), InputRequests::Malformed);

        // Entry values that are not `{method, params?}` descriptors.
        for entry in [
            r#""str""#,                        // non-object entry
            r#"{"method":42}"#,                // non-string method
            r#"{"params":{}}"#,                // missing method
            r#"{"method":"ping","id":7}"#,     // frame member leaks
            r#"{"method":"ping","params":5}"#, // non-object params
            // Duplicate members — first-wins vs last-wins parsers would
            // disagree on the bound method.
            r#"{"method":"ping","method":"pong"}"#,
            r#"{"method":"ping","params":{},"params":{}}"#,
        ] {
            let src = format!(r#"{{"inputRequests":{{"k":{entry}}}}}"#);
            let json = parse(&src);
            assert_eq!(
                input_requests(json.value()),
                InputRequests::Map(vec![InputRequestEntry {
                    key: "k".to_string(),
                    method: None,
                }]),
                "entry {entry} must fail the shape gate"
            );
        }
    }

    #[test]
    fn result_scalar_fields_reject_bad_types() {
        let json = parse(r#"{"resultType":"complete","ttlMs":-1,"cacheScope":"global"}"#);
        assert_eq!(ttl_ms(json.value()), SchemaField::Invalid);
        assert_eq!(cache_scope(json.value()), SchemaField::Invalid);
        let json = parse(r#"{"ttlMs":"3600"}"#);
        assert_eq!(ttl_ms(json.value()), SchemaField::Invalid);
    }

    #[test]
    fn rfc5424_ordering() {
        assert!(rfc5424_rank("warning") > rfc5424_rank("info"));
        assert_eq!(rfc5424_rank("debug"), Some(0));
        assert_eq!(rfc5424_rank("emergency"), Some(7));
        assert_eq!(rfc5424_rank("chatty"), None);
    }
}
