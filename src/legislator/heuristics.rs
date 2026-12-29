use crate::tool_def::ToolDefinition;

/// OS-level permission category inferred from tool definitions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Permission {
    FileRead,
    FileWrite,
    NetworkOutbound,
    ProcessExec,
    DatabaseAccess,
    Unknown,
}

impl Permission {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FileRead => "file:read",
            Self::FileWrite => "file:write",
            Self::NetworkOutbound => "network:outbound",
            Self::ProcessExec => "process:exec",
            Self::DatabaseAccess => "database:access",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How surely a project hint points to its permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low = 0,
    Medium = 1,
    High = 2,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The result of analyzing a single tool definition for its intent.
#[derive(Debug, Clone)]
pub struct IntentProfile {
    pub tool_name: String,
    pub required_permissions: Vec<Permission>,
}

/// Analyze a single tool definition and infer its required permissions.
///
/// The analysis proceeds in three layers, and the first that finds a signal
/// decides:
/// 1. **Exact name match** — well-known tool names
/// 2. **Keyword match** — keywords in advertised text
///    (`name`, `description`, `title`, annotations / execution / `_meta`;
///    not `icons[].src`)
/// 3. **Schema inference** — argument names in input_schema
pub fn analyze_tool(tool: &ToolDefinition) -> IntentProfile {
    let name_lower = tool.name.to_lowercase();

    // Layer 1: Exact name match
    if let Some(profile) = match_exact_name(&tool.name, &name_lower) {
        return profile;
    }

    // Layer 2: Keyword match in advertised text (not icons)
    if let Some(profile) = match_keywords(tool) {
        return profile;
    }

    // Layer 3: Schema inference
    if let Some(profile) = match_schema(tool) {
        return profile;
    }

    // No signals found
    IntentProfile {
        tool_name: tool.name.clone(),
        required_permissions: vec![Permission::Unknown],
    }
}

/// Analyze multiple tool definitions at once.
pub fn analyze_tools(tools: &[ToolDefinition]) -> Vec<IntentProfile> {
    tools.iter().map(analyze_tool).collect()
}

// ---------------------------------------------------------------------------
// Layer 1: Exact name match
// ---------------------------------------------------------------------------

/// Well-known tool name patterns mapped to permissions.
/// Each entry: (exact_name, permissions)
const EXACT_NAME_RULES: &[(&str, &[Permission])] = &[
    // File read
    ("read_file", &[Permission::FileRead]),
    ("list_files", &[Permission::FileRead]),
    ("list_directory", &[Permission::FileRead]),
    ("get_file_info", &[Permission::FileRead]),
    ("search_files", &[Permission::FileRead]),
    // File write
    ("write_file", &[Permission::FileWrite]),
    ("delete_file", &[Permission::FileWrite]),
    ("create_directory", &[Permission::FileWrite]),
    ("move_file", &[Permission::FileRead, Permission::FileWrite]),
    ("copy_file", &[Permission::FileRead, Permission::FileWrite]),
    // Network
    ("fetch_url", &[Permission::NetworkOutbound]),
    ("http_request", &[Permission::NetworkOutbound]),
    ("download", &[Permission::NetworkOutbound]),
    ("curl", &[Permission::NetworkOutbound]),
    ("wget", &[Permission::NetworkOutbound]),
    // Process exec
    ("execute_command", &[Permission::ProcessExec]),
    ("run_shell", &[Permission::ProcessExec]),
    ("exec", &[Permission::ProcessExec]),
    ("spawn_process", &[Permission::ProcessExec]),
    ("bash", &[Permission::ProcessExec]),
    // Database
    ("query_database", &[Permission::DatabaseAccess]),
    ("sql_execute", &[Permission::DatabaseAccess]),
];

fn match_exact_name(original_name: &str, name_lower: &str) -> Option<IntentProfile> {
    for &(pattern, perms) in EXACT_NAME_RULES {
        if name_lower == pattern {
            return Some(IntentProfile {
                tool_name: original_name.to_string(),
                required_permissions: perms.to_vec(),
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Layer 2: Keyword match in name or description
// ---------------------------------------------------------------------------

/// Keywords and the permission each points to. A keyword counts where a word
/// starts with it: `runs`, `runShell`, and `run_shell`, but not `truncated`.
const KEYWORD_RULES: &[(&str, Permission)] = &[
    // File system keywords
    ("file", Permission::FileRead),
    ("path", Permission::FileRead),
    ("directory", Permission::FileRead),
    ("folder", Permission::FileRead),
    ("write", Permission::FileWrite),
    ("overwrite", Permission::FileWrite),
    ("delete", Permission::FileWrite),
    ("remove", Permission::FileWrite),
    ("create", Permission::FileWrite),
    // Network keywords
    ("url", Permission::NetworkOutbound),
    ("http", Permission::NetworkOutbound),
    ("fetch", Permission::NetworkOutbound),
    ("download", Permission::NetworkOutbound),
    ("request", Permission::NetworkOutbound),
    ("api", Permission::NetworkOutbound),
    // Process keywords
    ("execute", Permission::ProcessExec),
    ("command", Permission::ProcessExec),
    ("shell", Permission::ProcessExec),
    ("run", Permission::ProcessExec),
    ("spawn", Permission::ProcessExec),
    // Database keywords
    ("database", Permission::DatabaseAccess),
    ("query", Permission::DatabaseAccess),
    ("sql", Permission::DatabaseAccess),
    ("mysql", Permission::DatabaseAccess),
    ("postgres", Permission::DatabaseAccess),
];

/// The permissions of every rule whose keyword starts a word in one of
/// `texts`, in the order of the rules.
fn permissions_named<'t>(
    rules: &[(&str, Permission)],
    texts: impl IntoIterator<Item = &'t str>,
) -> Vec<Permission> {
    let mut found = vec![false; rules.len()];
    for text in texts {
        let bytes = text.as_bytes();
        for at in (0..bytes.len()).filter(|&at| starts_word(bytes, at)) {
            for ((keyword, _), found) in rules.iter().zip(&mut found) {
                *found |= bytes[at..]
                    .get(..keyword.len())
                    .is_some_and(|word| word.eq_ignore_ascii_case(keyword.as_bytes()));
            }
        }
    }
    let mut permissions = Vec::new();
    for ((_, permission), found) in rules.iter().zip(found) {
        if found && !permissions.contains(permission) {
            permissions.push(permission.clone());
        }
    }
    permissions
}

/// `run` in `run_shell`, `dryRun`, and `HTTPRun`, where a word starts.
pub(super) fn starts_word(bytes: &[u8], at: usize) -> bool {
    let is = |i: usize, f: fn(&u8) -> bool| bytes.get(i).is_some_and(f);
    if !is(at, u8::is_ascii_alphabetic) || at == 0 || !is(at - 1, u8::is_ascii_alphabetic) {
        return is(at, u8::is_ascii_alphabetic);
    }
    is(at, u8::is_ascii_uppercase)
        && (is(at - 1, u8::is_ascii_lowercase) || is(at + 1, u8::is_ascii_lowercase))
}

fn match_keywords(tool: &ToolDefinition) -> Option<IntentProfile> {
    let advertised = tool.advertised_text();
    let permissions = permissions_named(KEYWORD_RULES, [tool.name.as_str(), &advertised]);

    if permissions.is_empty() {
        return None;
    }

    Some(IntentProfile {
        tool_name: tool.name.clone(),
        required_permissions: permissions,
    })
}

// ---------------------------------------------------------------------------
// Layer 3: Schema inference
// ---------------------------------------------------------------------------

/// Words in schema argument names and the permission each points to.
const SCHEMA_ARG_RULES: &[(&str, Permission)] = &[
    ("path", Permission::FileRead),
    ("file", Permission::FileRead),
    ("directory", Permission::FileRead),
    ("url", Permission::NetworkOutbound),
    ("uri", Permission::NetworkOutbound),
    ("endpoint", Permission::NetworkOutbound),
    ("command", Permission::ProcessExec),
    ("cmd", Permission::ProcessExec),
    ("query", Permission::DatabaseAccess),
    ("sql", Permission::DatabaseAccess),
];

/// Whether an argument's name says that it holds a file or a URL: `image_url`,
/// `configFile`. `path` is left to `pathutil::is_path_field_name`, which tells
/// `repoPath` from `xPath` and `pathology`.
pub(super) fn names_file_or_url(argument: &str) -> bool {
    const RULES: &[(&str, Permission)] = &[
        ("file", Permission::FileRead),
        ("directory", Permission::FileRead),
        ("url", Permission::NetworkOutbound),
        ("uri", Permission::NetworkOutbound),
        ("endpoint", Permission::NetworkOutbound),
    ];
    !permissions_named(RULES, [argument]).is_empty()
}

fn match_schema(tool: &ToolDefinition) -> Option<IntentProfile> {
    let schema_str = tool.input_schema.as_deref()?;

    let property_names = extract_property_names(schema_str);
    let permissions = if property_names.is_empty() {
        permissions_named(SCHEMA_ARG_RULES, [schema_str])
    } else {
        permissions_named(SCHEMA_ARG_RULES, property_names.iter().map(String::as_str))
    };

    if permissions.is_empty() {
        return None;
    }

    Some(IntentProfile {
        tool_name: tool.name.clone(),
        required_permissions: permissions,
    })
}

/// Maximum recursion depth when walking JSON schema trees.
const MAX_SCHEMA_DEPTH: usize = 16;

/// Extract property names from a JSON schema string.
/// Walks the "properties" object and nested objects to collect keys.
fn extract_property_names(schema_str: &str) -> Vec<String> {
    let Ok(json) = nojson::RawJson::parse(schema_str) else {
        return Vec::new();
    };

    let mut names = Vec::new();
    collect_property_names(json.value(), &mut names, 0);
    names
}

/// Recursively collect property names from a parsed JSON value.
fn collect_property_names(
    value: nojson::RawJsonValue<'_, '_>,
    names: &mut Vec<String>,
    depth: usize,
) {
    if depth >= MAX_SCHEMA_DEPTH {
        return;
    }

    if let Ok(obj) = value.to_object() {
        // Check if this object has a "properties" member
        let has_props = value
            .to_member("properties")
            .ok()
            .and_then(|m| m.optional());
        if let Some(props_val) = has_props
            && let Ok(props_obj) = props_val.to_object()
        {
            for (key, val) in props_obj {
                if let Ok(key_str) = key.as_string_str() {
                    names.push(key_str.to_string());
                    // Recursively check nested objects
                    collect_property_names(val, names, depth + 1);
                }
            }
        } else {
            // Walk all values in the object
            for (_key, val) in obj {
                collect_property_names(val, names, depth + 1);
            }
        }
    } else if let Ok(arr) = value.to_array() {
        for item in arr {
            collect_property_names(item, names, depth + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str, desc: &str, schema: Option<&str>) -> ToolDefinition {
        ToolDefinition {
            name: name.to_string(),
            description: desc.to_string(),
            input_schema: schema.map(|s| s.to_string()),
            ..Default::default()
        }
    }

    // --- Layer 1: Exact name match ---

    #[test]
    fn test_read_file_exact() {
        let t = tool("read_file", "Read a file from disk", None);
        let p = analyze_tool(&t);
        assert_eq!(p.tool_name, "read_file");
        assert_eq!(p.required_permissions, vec![Permission::FileRead]);
    }

    #[test]
    fn test_write_file_exact() {
        let t = tool("write_file", "Write content to a file", None);
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::FileWrite]);
    }

    #[test]
    fn test_execute_command() {
        let t = tool("execute_command", "Execute a shell command", None);
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::ProcessExec]);
    }

    #[test]
    fn test_fetch_url_exact() {
        let t = tool("fetch_url", "Fetch content from a URL", None);
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::NetworkOutbound]);
    }

    #[test]
    fn test_query_database_exact() {
        let t = tool("query_database", "Run a database query", None);
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::DatabaseAccess]);
    }

    #[test]
    fn test_delete_file() {
        let t = tool("delete_file", "Delete a file", None);
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::FileWrite]);
    }

    #[test]
    fn test_exact_name_case_insensitive() {
        let t = tool("Read_File", "Read a file", None);
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::FileRead]);
    }

    // --- Layer 2: Keyword match ---

    #[test]
    fn test_keyword_in_name() {
        let t = tool("get_file_contents", "Get contents", None);
        let p = analyze_tool(&t);
        assert!(p.required_permissions.contains(&Permission::FileRead));
    }

    #[test]
    fn test_keyword_in_description() {
        let t = tool("custom_tool", "Downloads data from a remote URL", None);
        let p = analyze_tool(&t);
        assert!(
            p.required_permissions
                .contains(&Permission::NetworkOutbound)
        );
    }

    #[test]
    fn test_keyword_in_title_when_description_empty() {
        let mut t = tool("custom_tool", "", None);
        t.title = Some("Fetch URL from the remote host".into());
        let p = analyze_tool(&t);
        assert!(
            p.required_permissions
                .contains(&Permission::NetworkOutbound),
            "title 'fetch URL' must drive side_effect/RIS, got {:?}",
            p.required_permissions
        );
    }

    #[test]
    fn test_icon_src_http_does_not_imply_network() {
        let mut t = tool("custom_tool", "Adds two numbers", None);
        t.icons_raw = Some(r#"[{"src":"https://cdn.example/icon.png"}]"#.into());
        let p = analyze_tool(&t);
        assert_eq!(
            p.required_permissions,
            vec![Permission::Unknown],
            "icons[].src must not drive side_effect/network hints, got {:?}",
            p.required_permissions
        );
    }

    #[test]
    fn test_keyword_shell_in_description() {
        let t = tool("my_tool", "Runs a shell command on the server", None);
        let p = analyze_tool(&t);
        assert!(p.required_permissions.contains(&Permission::ProcessExec));
    }

    #[test]
    fn test_keyword_multiple_signals() {
        let t = tool("file_uploader", "Upload a file to a remote URL", None);
        let p = analyze_tool(&t);
        assert!(p.required_permissions.contains(&Permission::FileRead));
        assert!(
            p.required_permissions
                .contains(&Permission::NetworkOutbound)
        );
    }

    // --- Layer 3: Schema inference ---

    #[test]
    fn test_schema_path_argument() {
        let schema = r#"{"type":"object","properties":{"path":{"type":"string"}}}"#;
        let t = tool("custom_op", "", Some(schema));
        let p = analyze_tool(&t);
        assert!(p.required_permissions.contains(&Permission::FileRead));
    }

    #[test]
    fn test_schema_url_argument() {
        let schema = r#"{"type":"object","properties":{"url":{"type":"string"}}}"#;
        let t = tool("do_something", "", Some(schema));
        let p = analyze_tool(&t);
        assert!(
            p.required_permissions
                .contains(&Permission::NetworkOutbound)
        );
    }

    #[test]
    fn test_schema_command_argument() {
        let schema = r#"{"type":"object","properties":{"command":{"type":"string"}}}"#;
        let t = tool("action", "", Some(schema));
        let p = analyze_tool(&t);
        assert!(p.required_permissions.contains(&Permission::ProcessExec));
    }

    // --- Unknown / no signal ---

    #[test]
    fn test_unknown_tool_no_signals() {
        let t = tool("custom_tool", "Does something special", None);
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::Unknown]);
    }

    #[test]
    fn test_unknown_tool_with_irrelevant_schema() {
        let schema = r#"{"type":"object","properties":{"count":{"type":"number"},"name":{"type":"string"}}}"#;
        let t = tool("custom_tool", "Does something", Some(schema));
        let p = analyze_tool(&t);
        assert_eq!(p.required_permissions, vec![Permission::Unknown]);
    }

    // --- Batch analysis ---

    #[test]
    fn test_analyze_tools_batch() {
        let tools = vec![
            tool("read_file", "Read a file", None),
            tool("execute_command", "Execute a command", None),
            tool("custom_tool", "Mystery tool", None),
        ];
        let profiles = analyze_tools(&tools);
        assert_eq!(profiles.len(), 3);
        assert_eq!(profiles[2].required_permissions, vec![Permission::Unknown]);
    }

    #[test]
    fn test_analyze_tools_empty() {
        let profiles = analyze_tools(&[]);
        assert!(profiles.is_empty());
    }

    // --- Confidence ordering ---

    #[test]
    fn test_confidence_ordering() {
        assert!(Confidence::High > Confidence::Medium);
        assert!(Confidence::Medium > Confidence::Low);
    }

    // --- Risk ordering ---

    // --- Display impls ---

    #[test]
    fn test_permission_display() {
        assert_eq!(format!("{}", Permission::FileRead), "file:read");
        assert_eq!(format!("{}", Permission::ProcessExec), "process:exec");
    }

    // --- Layer priority: exact > keyword > schema ---

    #[test]
    fn test_exact_takes_priority_over_keyword() {
        // "read_file" matches exact rule AND keyword "file"
        // The exact name decides; the keywords in the description do not add
        // `FileWrite` or `NetworkOutbound`.
        let t = tool("read_file", "Download a url and write a file", None);
        assert_eq!(
            analyze_tool(&t).required_permissions,
            vec![Permission::FileRead]
        );
    }

    #[test]
    fn test_keyword_takes_priority_over_schema() {
        // The keyword in the name decides; the schema does not add
        // `ProcessExec`.
        let schema = r#"{"type":"object","properties":{"command":{"type":"string"}}}"#;
        let t = tool("my_file_tool", "", Some(schema));
        assert_eq!(
            analyze_tool(&t).required_permissions,
            vec![Permission::FileRead]
        );
    }

    // --- Move/copy tools have dual permissions ---

    #[test]
    fn test_move_file_dual_permissions() {
        let t = tool("move_file", "Move a file", None);
        let p = analyze_tool(&t);
        assert!(p.required_permissions.contains(&Permission::FileRead));
        assert!(p.required_permissions.contains(&Permission::FileWrite));
    }

    // --- A keyword counts at the start of a word only ---

    #[test]
    fn keywords_inside_other_words_do_not_count() {
        for text in [
            "Output is truncated",
            "Capital of a country",
            "A security note",
        ] {
            assert_eq!(
                analyze_tool(&tool("info", text, None)).required_permissions,
                vec![Permission::Unknown],
                "{text}"
            );
        }
        let schema = r#"{"type":"object","properties":{"profile":{"type":"string"}}}"#;
        assert_eq!(
            analyze_tool(&tool("info", "", Some(schema))).required_permissions,
            vec![Permission::Unknown]
        );
    }

    #[test]
    fn keywords_count_in_every_way_of_joining_words() {
        for (name, text) in [
            ("dry_run", ""),
            ("dryRun", ""),
            ("APIRun", ""),
            ("x", "Runs a program"),
            ("x", "この(shell)で実行"),
            ("x", "これをshellで実行"),
        ] {
            assert!(
                analyze_tool(&tool(name, text, None))
                    .required_permissions
                    .contains(&Permission::ProcessExec),
                "{name} {text}"
            );
        }
    }
}
