//! What a tool's `inputSchema` says about its arguments: whether a call can
//! name a path, and the smallest call the schema should accept.

use nojson::{Json, RawJsonValue};

use crate::schema_spec::{member_opt, str_val};

/// Nesting past this is not followed.
const MAX_DEPTH: usize = 32;
/// Bound on a sampled string or array, whatever minimum the schema asks for.
const MAX_SAMPLE_LEN: usize = 256;
/// Bound on the text of a whole sample. Nested arrays multiply, so the bound
/// on each one does not hold the sample down.
const MAX_SAMPLE_BYTES: usize = 64 * 1024;

/// `true` when `schema` declares, at any depth, an argument that the Auditor
/// reads as a path by its name. A schema that cannot be read, or that nests
/// too deeply to follow, counts as naming one.
pub(crate) fn schema_names_path(schema: &str) -> bool {
    nojson::RawJson::parse(schema).map_or(true, |json| names_path(json.value(), 0))
}

fn names_path(value: RawJsonValue<'_, '_>, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    if let Ok(items) = value.to_array() {
        return items.into_iter().any(|v| names_path(v, depth + 1));
    }
    let Ok(members) = value.to_object() else {
        return false;
    };
    path_arguments(value).next().is_some()
        || members.into_iter().any(|(_, v)| names_path(v, depth + 1))
}

/// The `properties` of one schema object whose names the Auditor reads as
/// paths. One that can only be a number or a boolean never carries a path,
/// whatever its name.
fn path_arguments<'t, 'r>(
    schema: RawJsonValue<'t, 'r>,
) -> impl Iterator<Item = (String, RawJsonValue<'t, 'r>)> {
    member_opt(schema, "properties")
        .and_then(|p| p.to_object().ok())
        .into_iter()
        .flatten()
        .filter_map(|(k, sub)| Some((str_val(k).ok()?.into_owned(), sub)))
        .filter(|(name, sub)| {
            let types = type_names(*sub);
            crate::pathutil::is_path_field_name(name)
                && (types.is_empty()
                    || types
                        .iter()
                        .any(|t| !matches!(t.as_str(), "integer" | "number" | "boolean")))
        })
}

/// The top-level arguments of `schema` that take a path.
pub(crate) fn top_level_path_arguments(schema: &str) -> Vec<String> {
    nojson::RawJson::parse(schema)
        .map(|json| path_arguments(json.value()).map(|(name, _)| name).collect())
        .unwrap_or_default()
}

/// The types a schema names, other than `null`.
fn type_names(schema: RawJsonValue<'_, '_>) -> Vec<String> {
    let Some(ty) = member_opt(schema, "type") else {
        return Vec::new();
    };
    let names: Vec<_> = match ty.to_array() {
        Ok(types) => types.collect(),
        Err(_) => vec![ty],
    };
    names
        .into_iter()
        .filter_map(|t| Some(str_val(t).ok()?.into_owned()))
        .filter(|t| t != "null")
        .collect()
}

/// The smallest `arguments` object `schema` should accept, plus `path` under
/// the argument `path.0`. `None` when the schema needs more than this can
/// build, such as a `$ref`.
///
/// The result is a guess: only the Auditor says whether the schema takes it.
pub(crate) fn sample_arguments(schema: Option<&str>, path: Option<(&str, &str)>) -> Option<String> {
    let parsed = match schema {
        Some(s) => Some(nojson::RawJson::parse(s).ok()?),
        None => None,
    };
    let mut members = match &parsed {
        Some(json) => sample_members(json.value(), 0)?,
        None => Vec::new(),
    };
    if let Some((key, path)) = path {
        let takes_array = parsed
            .as_ref()
            .and_then(|json| member_opt(member_opt(json.value(), "properties")?, key))
            .map(type_names)
            .is_some_and(|types| {
                types.iter().any(|t| t == "array") && !types.iter().any(|t| t == "string")
            });
        let value = if takes_array {
            Json([path]).to_string()
        } else {
            Json(path).to_string()
        };
        members.retain(|(k, _)| k != key);
        members.push((key.to_string(), value));
    }
    let text = object_text(&members);
    (text.len() <= MAX_SAMPLE_BYTES).then_some(text)
}

fn object_text(members: &[(String, String)]) -> String {
    let body: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("{}:{v}", Json(k)))
        .collect();
    format!("{{{}}}", body.join(","))
}

/// A value for each member `schema` requires. `None` past the bounds.
fn sample_members(schema: RawJsonValue<'_, '_>, depth: usize) -> Option<Vec<(String, String)>> {
    let Some(required) = member_opt(schema, "required") else {
        return Some(Vec::new());
    };
    let properties = member_opt(schema, "properties");
    let mut out = Vec::new();
    // The braces, and with each member its colon and comma.
    let mut bytes = 2usize;
    for name in required.to_array().ok()? {
        if out.len() == MAX_SAMPLE_LEN {
            return None;
        }
        let name = str_val(name).ok()?.into_owned();
        let value = match properties.and_then(|p| member_opt(p, &name)) {
            Some(sub) => sample_value(sub, depth + 1)?,
            None => "\"sample\"".to_string(),
        };
        bytes += Json(&name).to_string().len() + value.len() + 2;
        if bytes > MAX_SAMPLE_BYTES {
            return None;
        }
        out.push((name, value));
    }
    Some(out)
}

fn sample_value(schema: RawJsonValue<'_, '_>, depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    for key in ["const", "default"] {
        if let Some(v) = member_opt(schema, key) {
            return Some(v.as_raw_str().to_string());
        }
    }
    if let Some(values) = member_opt(schema, "enum") {
        return Some(values.to_array().ok()?.next()?.as_raw_str().to_string());
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = member_opt(schema, key) {
            return sample_value(branches.to_array().ok()?.next()?, depth + 1);
        }
    }
    let count = |key: &str| -> usize {
        member_opt(schema, key)
            .and_then(|v| v.as_raw_str().parse().ok())
            .unwrap_or(0)
    };
    match type_names(schema).first()?.as_str() {
        "string" => {
            let len = count("minLength").max("sample".len()).min(MAX_SAMPLE_LEN);
            let max = member_opt(schema, "maxLength").map_or(len, |_| count("maxLength"));
            let text: String = "sample".chars().cycle().take(len.min(max)).collect();
            Some(Json(&text).to_string())
        }
        "integer" | "number" => Some(
            ["minimum", "maximum"]
                .iter()
                .find_map(|key| member_opt(schema, key))
                .map_or("1".to_string(), |v| v.as_raw_str().to_string()),
        ),
        "boolean" => Some("false".to_string()),
        "array" => {
            let len = count("minItems");
            if len == 0 {
                return Some("[]".to_string());
            }
            if len > MAX_SAMPLE_LEN {
                return None;
            }
            let item = match member_opt(schema, "items") {
                Some(items) => sample_value(items, depth + 1)?,
                None => "\"sample\"".to_string(),
            };
            if (item.len() + 1) * len + 1 > MAX_SAMPLE_BYTES {
                return None;
            }
            Some(format!("[{}]", vec![item; len].join(",")))
        }
        "object" => Some(object_text(&sample_members(schema, depth)?)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_named_arguments_are_found_at_any_depth() {
        for schema in [
            r#"{"type":"object","properties":{"path":{"type":"string"}}}"#,
            r#"{"properties":{"repoPath":{"type":["string","null"]}}}"#,
            r#"{"properties":{"path":{"type":["integer","string"]}}}"#,
            r#"{"properties":{"paths":{"type":"array","items":{"type":"string"}}}}"#,
            r#"{"properties":{"edit":{"type":"object","properties":{"file":{"type":"string"}}}}}"#,
            r##"{"properties":{"a":{"$ref":"#/$defs/A"}},"$defs":{"A":{"properties":{"dir":{}}}}}"##,
            r#"{"properties":{"a":{"anyOf":[{"type":"null"},{"properties":{"cwd":{}}}]}}}"#,
            "not json",
        ] {
            assert!(schema_names_path(schema), "{schema}");
        }
    }

    #[test]
    fn other_arguments_name_no_path() {
        for schema in [
            r#"{"type":"object","properties":{}}"#,
            r#"{"type":"object"}"#,
            r#"{"properties":{"url":{"type":"string"},"sql":{"type":"string"}}}"#,
            r#"{"properties":{"root":{"type":"integer"},"xPath":{"type":"string"}}}"#,
            r#"{"properties":{"root":{"type":["null","integer","boolean"]}}}"#,
            r#"{"required":["path"],"properties":{"note":{"description":"path"}}}"#,
        ] {
            assert!(!schema_names_path(schema), "{schema}");
        }
    }

    #[test]
    fn sample_arguments_pass_the_schema_they_come_from() {
        for schema in [
            r#"{"type":"object"}"#,
            r#"{"type":"object","properties":{"s":{"type":"string","minLength":9}},"required":["s"]}"#,
            r#"{"type":"object","properties":{"s":{"type":"string","maxLength":2}},"required":["s"]}"#,
            r#"{"type":"object","properties":{"n":{"type":"integer","minimum":5},"m":{"type":"number","maximum":-2}},"required":["n","m"]}"#,
            r#"{"type":"object","properties":{"e":{"enum":["a","b"]},"b":{"type":"boolean"}},"required":["e","b"]}"#,
            r#"{"type":"object","properties":{"l":{"type":"array","minItems":2,"items":{"type":"object","properties":{"k":{"type":"string"}},"required":["k"]}}},"required":["l"],"additionalProperties":false}"#,
            r#"{"type":"object","properties":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]}},"required":["a"]}"#,
        ] {
            let args = sample_arguments(Some(schema), None).unwrap();
            let kdl = format!(
                "policy version=2\nserver \"s\" {{ tool \"t\" args_schema=\"{}\" }}\n",
                schema.replace('\\', "\\\\").replace('"', "\\\"")
            );
            let policy = crate::policy::kdl_loader::parse_kdl_policy(&kdl).unwrap();
            let call = crate::legislator::self_test::build_tools_call(1, "t", &args);
            crate::auditor::checker::check_request(&call, &policy)
                .unwrap_or_else(|e| panic!("{schema} refused {args}: {}", e.reason));
        }
    }

    #[test]
    fn a_path_is_added_in_the_type_the_schema_declares() {
        let one = r#"{"properties":{"path":{"type":"string"}},"required":["path"]}"#;
        let many = r#"{"properties":{"paths":{"type":"array"}},"required":["paths"]}"#;
        let args = |schema, key| sample_arguments(schema, Some((key, "/a"))).unwrap();
        assert_eq!(args(Some(one), "path"), r#"{"path":"/a"}"#);
        assert_eq!(args(Some(many), "paths"), r#"{"paths":["/a"]}"#);
        assert_eq!(args(None, "path"), r#"{"path":"/a"}"#);
    }

    #[test]
    fn a_schema_that_cannot_be_sampled_gives_nothing() {
        let schema = r##"{"properties":{"a":{"$ref":"#/$defs/A"}},"required":["a"]}"##;
        assert_eq!(sample_arguments(Some(schema), None), None);
    }

    /// The bound is on the text as it is sent: names as JSON writes them, the
    /// punctuation, and the path that the caller adds.
    #[test]
    fn the_sample_bound_counts_the_text_that_is_sent() {
        let schema = |unit: &str, len: usize| {
            let names: Vec<String> = (0..MAX_SAMPLE_LEN)
                .map(|i| Json(format!("{i:03}{}", unit.repeat(len))).to_string())
                .collect();
            let properties: Vec<String> = names
                .iter()
                .map(|n| format!(r#"{n}:{{"type":"boolean"}}"#))
                .collect();
            format!(
                r#"{{"required":[{}],"properties":{{{}}}}}"#,
                names.join(","),
                properties.join(",")
            )
        };
        let fits = schema("a", 200);
        let text = sample_arguments(Some(&fits), None).unwrap();
        assert!(text.len() <= MAX_SAMPLE_BYTES);
        let path = "/a".repeat(MAX_SAMPLE_BYTES / 2);
        for (schema, path) in [
            (schema("a", 248), None),
            (schema("\u{1}", 60), None),
            (fits, Some(("path", path.as_str()))),
        ] {
            assert_eq!(sample_arguments(Some(&schema), path), None);
        }
    }

    /// Each level multiplies the one inside it, and each member adds to the
    /// rest, so a bound on one array does not bound the sample.
    #[test]
    fn a_small_schema_cannot_ask_for_a_large_sample() {
        let mut nested = r#"{"type":"string"}"#.to_string();
        for _ in 0..3 {
            nested = format!(r#"{{"type":"array","minItems":200,"items":{nested}}}"#);
        }
        let many: Vec<String> = (0..200).map(|i| format!("\"k{i}\"")).collect();
        let wide = format!(
            r#"{{"type":"object","additionalProperties":true,"required":[{}],"properties":{{{}}}}}"#,
            many.join(","),
            many.iter()
                .map(|k| format!(r#"{k}:{{"type":"array","minItems":200}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let nested = format!(r#"{{"required":["a"],"properties":{{"a":{nested}}}}}"#);
        for schema in [nested, wide] {
            assert_eq!(sample_arguments(Some(&schema), None), None);
        }
    }
}
