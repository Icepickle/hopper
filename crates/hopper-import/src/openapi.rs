//! OpenAPI 3.0 / 3.1 and Swagger 2.0 (JSON & YAML) importer with server-to-environment derivation.

use std::collections::{BTreeMap, HashSet};

use hopper_core::{
    ApiKeyLocation, ApiRequest, AuthConfig, AuthValue, Collection, Environment, EnvironmentEntry,
    Folder, HttpMethod, KeyValueEntry, RequestBody,
};
use serde_json::{Map, Value};

use crate::ImportError;

const MAX_REF_DEPTH: usize = 8;
const MAX_SCHEMA_SYNTHESIS_NODES: usize = 256;

/// Preview of a single derived server/environment from an OpenAPI/Swagger document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiServerPreview {
    pub name: String,
    pub base_url: String,
    pub variables: Vec<(String, String)>,
}

/// Editable user overrides applied right before materializing a Hopper [`Collection`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenApiImportOverrides {
    /// Optional replacement collection name.
    pub collection_name: Option<String>,
    /// Optional replacement `base_url` when importing a single-server or server-less spec.
    pub base_url_override: Option<String>,
    /// Optional edited `(environment_name, base_url)` list when importing multi-server specs.
    pub server_overrides: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    name: String,
    description: Option<String>,
    tag: Option<String>,
    method: HttpMethod,
    path_template: String,
    query_params: Vec<KeyValueEntry>,
    headers: Vec<KeyValueEntry>,
    body: RequestBody,
}

#[derive(Debug, Clone)]
struct ParsedOpenApiSpec {
    auth: AuthConfig,
    endpoints: Vec<ParsedEndpoint>,
}

/// Parsed preview of an OpenAPI 3.0/3.1 or Swagger 2.0 document, allowing callers/UI
/// to inspect derived servers, folders, and warnings and customize `base_url` before importing.
#[derive(Debug, Clone)]
pub struct OpenApiImportPreview {
    pub title: String,
    pub description: Option<String>,
    pub spec_version: String,
    pub servers: Vec<OpenApiServerPreview>,
    pub endpoint_count: usize,
    pub tag_folders: Vec<String>,
    pub warnings: Vec<String>,
    spec: ParsedOpenApiSpec,
}

impl OpenApiImportPreview {
    /// Materializes a Hopper [`Collection`] using the parsed spec and any user overrides.
    pub fn build_collection(
        self,
        overrides: &OpenApiImportOverrides,
    ) -> Result<Collection, ImportError> {
        let name = overrides
            .collection_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.title);
        let mut collection = Collection::new(name)?;
        collection.set_description(self.description);
        collection.set_auth(self.spec.auth);

        // Apply derived server URLs & variables into Base Environment / Named Environments.
        let effective_servers: Vec<OpenApiServerPreview> = if !overrides.server_overrides.is_empty()
        {
            overrides
                .server_overrides
                .iter()
                .enumerate()
                .map(|(idx, (env_name, url))| {
                    let vars = self
                        .servers
                        .get(idx)
                        .map(|s| s.variables.clone())
                        .unwrap_or_default();
                    OpenApiServerPreview {
                        name: env_name.clone(),
                        base_url: trim_trailing_slash(url.trim()),
                        variables: vars,
                    }
                })
                .collect()
        } else if self.servers.len() <= 1 {
            let mut single = self
                .servers
                .into_iter()
                .next()
                .unwrap_or(OpenApiServerPreview {
                    name: "Default".to_owned(),
                    base_url: String::new(),
                    variables: Vec::new(),
                });
            if let Some(custom_url) = &overrides.base_url_override {
                single.base_url = trim_trailing_slash(custom_url.trim());
            }
            vec![single]
        } else {
            self.servers
        };

        if effective_servers.len() <= 1 {
            if let Some(srv) = effective_servers.first() {
                for (k, v) in &srv.variables {
                    if let Ok(entry) = EnvironmentEntry::plain(
                        k,
                        if v.is_empty() { None } else { Some(v.clone()) },
                    ) {
                        collection.upsert_base_environment_entry(entry);
                    }
                }
            }
            let base_url = effective_servers
                .first()
                .map(|s| s.base_url.as_str())
                .unwrap_or("");
            let entry = EnvironmentEntry::plain(
                "base_url",
                if base_url.is_empty() {
                    None
                } else {
                    Some(base_url.to_owned())
                },
            )?;
            collection.upsert_base_environment_entry(entry);
        } else {
            let mut first_env_id = None;
            for (idx, srv) in effective_servers.iter().enumerate() {
                let env_name = if srv.name.trim().is_empty() {
                    format!("Server {}", idx + 1)
                } else {
                    srv.name.trim().to_owned()
                };
                let mut env = Environment::new(env_name)?;
                env.upsert_entry(EnvironmentEntry::plain(
                    "base_url",
                    if srv.base_url.is_empty() {
                        None
                    } else {
                        Some(srv.base_url.clone())
                    },
                )?);
                // Scope each server's variables to its own named environment so servers don't clobber each other.
                for (k, v) in &srv.variables {
                    if let Ok(entry) = EnvironmentEntry::plain(
                        k,
                        if v.is_empty() { None } else { Some(v.clone()) },
                    ) {
                        env.upsert_entry(entry);
                    }
                }
                if first_env_id.is_none() {
                    first_env_id = Some(env.id());
                }
                collection.add_environment(env);
            }
            if let Some(def_id) = first_env_id {
                collection.set_default_environment(Some(def_id))?;
            }
        }

        // Group endpoints by primary tag into Folders (untagged at Collection root).
        let mut folders_by_tag: BTreeMap<String, Folder> = BTreeMap::new();
        let mut root_requests: Vec<ApiRequest> = Vec::new();

        for ep in self.spec.endpoints {
            let full_url = format!("{{{{base_url}}}}{}", ep.path_template);
            let mut req = ApiRequest::new(ep.name, ep.method, full_url)?;
            req.set_description(ep.description);
            req.set_query_params(ep.query_params);
            req.set_headers(ep.headers);
            req.set_body(ep.body);

            if let Some(tag) = ep.tag {
                let folder = if let Some(existing) = folders_by_tag.get_mut(&tag) {
                    existing
                } else {
                    folders_by_tag.insert(tag.clone(), Folder::new(&tag)?);
                    folders_by_tag.get_mut(&tag).expect("folder just inserted")
                };
                folder.add_request(req);
            } else {
                root_requests.push(req);
            }
        }

        for (_, folder) in folders_by_tag {
            collection.add_folder(folder);
        }
        for req in root_requests {
            collection.add_request(req);
        }

        Ok(collection)
    }
}

/// Parses an OpenAPI 3.0/3.1 or Swagger 2.0 JSON/YAML document into an editable [`OpenApiImportPreview`].
pub fn parse_openapi_preview(raw: &str) -> Result<OpenApiImportPreview, ImportError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(ImportError::EmptyInput);
    }

    let doc = parse_json_or_yaml(trimmed)?;
    let root = doc.as_object().ok_or_else(|| {
        ImportError::UnsupportedSpec("document root must be a JSON/YAML object".to_owned())
    })?;

    let (is_openapi3, spec_version) = if let Some(ver) = root.get("openapi").and_then(Value::as_str)
    {
        if !ver.starts_with("3.") {
            return Err(ImportError::UnsupportedSpec(format!(
                "unsupported OpenAPI version '{ver}' (expected 3.0.x or 3.1.x)"
            )));
        }
        (true, format!("OpenAPI {ver}"))
    } else if let Some(ver) = root.get("swagger").and_then(Value::as_str) {
        if ver != "2.0" {
            return Err(ImportError::UnsupportedSpec(format!(
                "unsupported Swagger version '{ver}' (expected 2.0)"
            )));
        }
        (false, "Swagger 2.0".to_owned())
    } else {
        return Err(ImportError::UnsupportedSpec(
            "missing 'openapi' (3.x) or 'swagger' (2.0) version field".to_owned(),
        ));
    };

    let mut warnings = Vec::new();

    let info = root.get("info").and_then(Value::as_object);
    let title = info
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Imported OpenAPI")
        .to_owned();
    let description = info
        .and_then(|i| i.get("description"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let servers = if is_openapi3 {
        extract_openapi3_servers(root, &mut warnings)
    } else {
        extract_swagger2_servers(root, &mut warnings)
    };

    let auth = extract_security_skeleton(root, is_openapi3, &mut warnings);
    let endpoints = extract_endpoints(&doc, root, is_openapi3, &mut warnings);

    let mut tag_set: Vec<String> = Vec::new();
    for ep in &endpoints {
        if let Some(tag) = &ep.tag
            && !tag_set.contains(tag)
        {
            tag_set.push(tag.clone());
        }
    }
    tag_set.sort();

    Ok(OpenApiImportPreview {
        title,
        description,
        spec_version,
        servers,
        endpoint_count: endpoints.len(),
        tag_folders: tag_set,
        warnings,
        spec: ParsedOpenApiSpec { auth, endpoints },
    })
}

fn parse_json_or_yaml(raw: &str) -> Result<Value, ImportError> {
    if raw.starts_with('{') {
        match serde_json::from_str::<Value>(raw) {
            Ok(v) => return Ok(v),
            Err(json_err) => {
                // Flow-style YAML mappings also begin with `{`, so fall back to YAML before failing.
                if let Ok(v) = serde_saphyr::from_str::<Value>(raw) {
                    return Ok(v);
                }
                return Err(ImportError::ParseJson(json_err.to_string()));
            }
        }
    }
    serde_saphyr::from_str::<Value>(raw).map_err(|err| ImportError::ParseYaml(err.to_string()))
}

fn extract_openapi3_servers(
    root: &Map<String, Value>,
    warnings: &mut Vec<String>,
) -> Vec<OpenApiServerPreview> {
    let Some(servers_arr) = root.get("servers").and_then(Value::as_array) else {
        warnings.push(
            "No 'servers' defined in OpenAPI spec; set base_url before importing or in Base Environment."
                .to_owned(),
        );
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    for (idx, srv) in servers_arr.iter().enumerate() {
        let Some(obj) = srv.as_object() else {
            continue;
        };
        let Some(raw_url) = obj.get("url").and_then(Value::as_str) else {
            continue;
        };
        let base_url = trim_trailing_slash(&convert_single_braces_to_hopper(raw_url.trim()));

        let mut variables = Vec::new();
        if let Some(vars_obj) = obj.get("variables").and_then(Value::as_object) {
            for (var_name, var_spec) in vars_obj {
                let default_val = var_spec
                    .as_object()
                    .and_then(|o| o.get("default"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                variables.push((var_name.clone(), default_val));
            }
        }

        let base_name = obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                url::Url::parse(raw_url)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
            })
            .unwrap_or_else(|| format!("Server {}", idx + 1));

        let mut name = base_name.clone();
        let mut suffix = 2usize;
        while !seen_names.insert(name.to_ascii_lowercase()) {
            name = format!("{base_name} ({suffix})");
            suffix += 1;
        }

        if base_url.starts_with('/') {
            warnings.push(format!(
                "Server '{name}' uses a relative URL ('{base_url}'); prepend your scheme & host in base_url."
            ));
        }

        out.push(OpenApiServerPreview {
            name,
            base_url,
            variables,
        });
    }

    if out.is_empty() {
        warnings.push(
            "No valid server URLs found; set base_url before importing or in Base Environment."
                .to_owned(),
        );
    }
    out
}

fn extract_swagger2_servers(
    root: &Map<String, Value>,
    warnings: &mut Vec<String>,
) -> Vec<OpenApiServerPreview> {
    let scheme = root
        .get("schemes")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .find(|s| s.eq_ignore_ascii_case("https"))
                .or_else(|| arr.iter().find_map(Value::as_str))
        })
        .unwrap_or("https");
    let host = root
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let base_path = root
        .get("basePath")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    if host.is_empty() {
        if !base_path.is_empty() {
            warnings.push(format!(
                "Swagger 2.0 spec has no 'host' (only basePath '{base_path}'); set full base_url before importing."
            ));
            return vec![OpenApiServerPreview {
                name: "Default".to_owned(),
                base_url: trim_trailing_slash(base_path),
                variables: Vec::new(),
            }];
        }
        warnings.push("Swagger 2.0 spec has no 'host'; set base_url before importing.".to_owned());
        return Vec::new();
    }

    let combined = if base_path.is_empty() || base_path == "/" {
        format!("{scheme}://{host}")
    } else if base_path.starts_with('/') {
        format!("{scheme}://{host}{base_path}")
    } else {
        format!("{scheme}://{host}/{base_path}")
    };

    vec![OpenApiServerPreview {
        name: host.to_owned(),
        base_url: trim_trailing_slash(&combined),
        variables: Vec::new(),
    }]
}

fn extract_security_skeleton(
    root: &Map<String, Value>,
    is_openapi3: bool,
    warnings: &mut Vec<String>,
) -> AuthConfig {
    let schemes = if is_openapi3 {
        root.get("components")
            .and_then(Value::as_object)
            .and_then(|c| c.get("securitySchemes"))
            .and_then(Value::as_object)
    } else {
        root.get("securityDefinitions").and_then(Value::as_object)
    };

    let Some(schemes) = schemes else {
        return AuthConfig::None;
    };

    // Honor top-level `security: [...]` preference order before falling back to map order.
    let mut preferred_names: Vec<String> = Vec::new();
    if let Some(sec_arr) = root.get("security").and_then(Value::as_array) {
        for req_obj in sec_arr {
            if let Some(map) = req_obj.as_object() {
                for key in map.keys() {
                    if !preferred_names.contains(key) {
                        preferred_names.push(key.clone());
                    }
                }
            }
        }
    }
    for key in schemes.keys() {
        if !preferred_names.contains(key) {
            preferred_names.push(key.clone());
        }
    }

    for name in &preferred_names {
        let Some(obj) = schemes.get(name).and_then(Value::as_object) else {
            continue;
        };
        let scheme_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
        match scheme_type {
            "http" => {
                let http_scheme = obj
                    .get("scheme")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if http_scheme == "bearer" {
                    return AuthConfig::Bearer {
                        token: AuthValue::Secret(None),
                    };
                }
                if http_scheme == "basic" {
                    return AuthConfig::Basic {
                        username: String::new(),
                        password: AuthValue::Secret(None),
                    };
                }
            }
            "basic" => {
                return AuthConfig::Basic {
                    username: String::new(),
                    password: AuthValue::Secret(None),
                };
            }
            "apiKey" => {
                let key = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("X-API-Key")
                    .to_owned();
                let location = match obj.get("in").and_then(Value::as_str) {
                    Some("query") => ApiKeyLocation::Query,
                    Some("header") | None => ApiKeyLocation::Header,
                    Some(other) => {
                        warnings.push(format!(
                            "Security scheme '{name}' uses unsupported apiKey location '{other}'; configure it manually."
                        ));
                        continue;
                    }
                };
                return AuthConfig::ApiKey {
                    key,
                    value: AuthValue::Secret(None),
                    location,
                    prefix: None,
                };
            }
            "oauth2" => {
                // Map Client Credentials flows directly to Hopper's OAuth2ClientCredentials skeleton.
                let cc_flow = if is_openapi3 {
                    obj.get("flows")
                        .and_then(Value::as_object)
                        .and_then(|f| f.get("clientCredentials"))
                        .and_then(Value::as_object)
                } else if obj.get("flow").and_then(Value::as_str) == Some("application") {
                    Some(obj)
                } else {
                    None
                };

                if let Some(flow) = cc_flow {
                    let token_url = flow
                        .get("tokenUrl")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let scopes = flow
                        .get("scopes")
                        .and_then(Value::as_object)
                        .map(|m| m.keys().cloned().collect::<Vec<_>>().join(" "))
                        .filter(|s| !s.is_empty());
                    return AuthConfig::OAuth2ClientCredentials(
                        hopper_core::OAuth2ClientCredentialsConfig {
                            token_url,
                            client_id: String::new(),
                            client_secret: AuthValue::Secret(None),
                            scope: scopes,
                            client_auth: hopper_core::OAuth2ClientAuthMethod::BasicHeader,
                        },
                    );
                }

                warnings.push(format!(
                    "Security scheme '{name}' ({scheme_type}) mapped to Bearer secret placeholder."
                ));
                return AuthConfig::Bearer {
                    token: AuthValue::Secret(None),
                };
            }
            "openIdConnect" => {
                warnings.push(format!(
                    "Security scheme '{name}' ({scheme_type}) mapped to Bearer secret placeholder."
                ));
                return AuthConfig::Bearer {
                    token: AuthValue::Secret(None),
                };
            }
            _ => {}
        }
    }

    AuthConfig::None
}

fn extract_endpoints(
    doc: &Value,
    root: &Map<String, Value>,
    is_openapi3: bool,
    warnings: &mut Vec<String>,
) -> Vec<ParsedEndpoint> {
    let Some(paths) = root.get("paths").and_then(Value::as_object) else {
        warnings.push("No 'paths' object found in specification.".to_owned());
        return Vec::new();
    };

    let mut endpoints = Vec::new();
    for (raw_path, path_item_val) in paths {
        let Some(path_item) =
            resolve_value(doc, path_item_val, 0, warnings).and_then(Value::as_object)
        else {
            continue;
        };

        let path_level_params = path_item
            .get("parameters")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for (method_key, http_method) in [
            ("get", HttpMethod::Get),
            ("post", HttpMethod::Post),
            ("put", HttpMethod::Put),
            ("patch", HttpMethod::Patch),
            ("delete", HttpMethod::Delete),
            ("head", HttpMethod::Head),
            ("options", HttpMethod::Options),
        ] {
            let Some(op) = path_item.get(method_key).and_then(Value::as_object) else {
                continue;
            };

            let name = op
                .get("summary")
                .and_then(Value::as_str)
                .or_else(|| op.get("operationId").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{} {raw_path}", method_key.to_ascii_uppercase()));

            let description = op
                .get("description")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let tag = op
                .get("tags")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let mut query_params = Vec::new();
            let mut headers = Vec::new();
            let mut swagger2_body_schema: Option<&Value> = None;

            let op_params = op
                .get("parameters")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            // Merge path-level and operation-level parameters per OpenAPI spec:
            // operation parameters override path parameters with the same `(name, in)`.
            let mut merged_params: Vec<&Map<String, Value>> = Vec::new();
            let mut seen_keys: Vec<(String, String)> = Vec::new();
            for param_val in path_level_params.iter().chain(op_params.iter()) {
                let Some(param) =
                    resolve_value(doc, param_val, 0, warnings).and_then(Value::as_object)
                else {
                    continue;
                };
                let param_in = param.get("in").and_then(Value::as_str).unwrap_or("");
                let param_name = param.get("name").and_then(Value::as_str).unwrap_or("");
                let key = (param_name.to_owned(), param_in.to_owned());
                if let Some(pos) = seen_keys.iter().position(|k| k == &key) {
                    merged_params[pos] = param;
                } else {
                    seen_keys.push(key);
                    merged_params.push(param);
                }
            }

            for param in merged_params {
                let param_in = param.get("in").and_then(Value::as_str).unwrap_or("");
                let param_name = param.get("name").and_then(Value::as_str).unwrap_or("");
                let required = param
                    .get("required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                match param_in {
                    "query" if !param_name.is_empty() => {
                        let sample = extract_param_sample(doc, param, warnings);
                        let mut entry = KeyValueEntry::new(param_name, sample);
                        entry.enabled = required;
                        query_params.push(entry);
                    }
                    "header" if !param_name.is_empty() => {
                        let sample = extract_param_sample(doc, param, warnings);
                        let mut entry = KeyValueEntry::new(param_name, sample);
                        entry.enabled = required;
                        headers.push(entry);
                    }
                    "body" if !is_openapi3 => {
                        swagger2_body_schema = param.get("schema");
                    }
                    _ => {}
                }
            }

            let body = if is_openapi3 {
                extract_openapi3_body(doc, op, warnings)
            } else if let Some(schema) = swagger2_body_schema {
                let sample = synthesize_schema_sample(doc, schema, 0, warnings);
                let content = serde_json::to_string_pretty(&sample).unwrap_or_else(|_| "{}".into());
                RequestBody::Text {
                    content,
                    content_type: Some("application/json".to_owned()),
                }
            } else {
                RequestBody::None
            };

            let normalized_path = if raw_path.starts_with('/') {
                convert_single_braces_to_hopper(raw_path)
            } else {
                format!("/{}", convert_single_braces_to_hopper(raw_path))
            };

            endpoints.push(ParsedEndpoint {
                name,
                description,
                tag,
                method: http_method,
                path_template: normalized_path,
                query_params,
                headers,
                body,
            });
        }
    }

    endpoints
}

fn extract_openapi3_body(
    doc: &Value,
    op: &Map<String, Value>,
    warnings: &mut Vec<String>,
) -> RequestBody {
    let Some(req_body_raw) = op.get("requestBody") else {
        return RequestBody::None;
    };
    let Some(req_body) = resolve_value(doc, req_body_raw, 0, warnings).and_then(Value::as_object)
    else {
        return RequestBody::None;
    };
    let Some(content_map) = req_body.get("content").and_then(Value::as_object) else {
        return RequestBody::None;
    };

    // Prefer application/json (or *+json), falling back to the first media type.
    let selected = content_map
        .iter()
        .find(|(ct, _)| ct.eq_ignore_ascii_case("application/json"))
        .or_else(|| content_map.iter().find(|(ct, _)| ct.contains("json")))
        .or_else(|| content_map.iter().next());

    let Some((media_type, media_val)) = selected else {
        return RequestBody::None;
    };
    let Some(media_obj) = media_val.as_object() else {
        return RequestBody::None;
    };

    let sample_val = media_obj
        .get("example")
        .cloned()
        .or_else(|| {
            media_obj
                .get("examples")
                .and_then(Value::as_object)
                .and_then(|ex_map| ex_map.values().next())
                .and_then(|ex| resolve_value(doc, ex, 0, warnings))
                .and_then(|ex| ex.get("value"))
                .cloned()
        })
        .or_else(|| {
            media_obj
                .get("schema")
                .map(|schema| synthesize_schema_sample(doc, schema, 0, warnings))
        });

    let Some(val) = sample_val else {
        return RequestBody::None;
    };

    let content = if media_type.contains("json") {
        serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".to_owned())
    } else if let Some(s) = val.as_str() {
        s.to_owned()
    } else {
        serde_json::to_string_pretty(&val).unwrap_or_default()
    };

    RequestBody::Text {
        content,
        content_type: Some(media_type.clone()),
    }
}

fn extract_param_sample(
    doc: &Value,
    param: &Map<String, Value>,
    warnings: &mut Vec<String>,
) -> String {
    if let Some(ex) = param.get("example") {
        return value_to_param_string(ex);
    }
    if let Some(def) = param.get("default") {
        return value_to_param_string(def);
    }
    if let Some(schema) = param.get("schema")
        && let Some(resolved) = resolve_value(doc, schema, 0, warnings).and_then(Value::as_object)
    {
        if let Some(ex) = resolved.get("example") {
            return value_to_param_string(ex);
        }
        if let Some(def) = resolved.get("default") {
            return value_to_param_string(def);
        }
        if let Some(first_enum) = resolved
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            return value_to_param_string(first_enum);
        }
    }
    String::new()
}

fn value_to_param_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn synthesize_schema_sample(
    doc: &Value,
    schema: &Value,
    depth: usize,
    warnings: &mut Vec<String>,
) -> Value {
    let mut visited = HashSet::new();
    let mut budget = MAX_SCHEMA_SYNTHESIS_NODES;
    synthesize_schema_sample_inner(doc, schema, depth, &mut visited, &mut budget, warnings)
}

fn synthesize_schema_sample_inner(
    doc: &Value,
    schema: &Value,
    depth: usize,
    visited: &mut HashSet<String>,
    budget: &mut usize,
    warnings: &mut Vec<String>,
) -> Value {
    if depth >= MAX_REF_DEPTH || *budget == 0 {
        return Value::Object(Map::new());
    }
    *budget -= 1;

    let mut local_refs: Vec<String> = Vec::new();
    let mut current = schema;
    let mut ref_hops = 0;
    while let Some(ref_str) = current
        .as_object()
        .and_then(|o| o.get("$ref"))
        .and_then(Value::as_str)
    {
        if ref_hops >= MAX_REF_DEPTH || !visited.insert(ref_str.to_owned()) {
            for r in &local_refs {
                visited.remove(r);
            }
            return Value::Object(Map::new());
        }
        local_refs.push(ref_str.to_owned());
        let Some(target) = resolve_single_ref(doc, ref_str, warnings) else {
            for r in &local_refs {
                visited.remove(r);
            }
            return Value::Null;
        };
        current = target;
        ref_hops += 1;
    }

    let result = (|| {
        let Some(obj) = current.as_object() else {
            return Value::Null;
        };

        if let Some(example) = obj.get("example") {
            return example.clone();
        }
        if let Some(default) = obj.get("default") {
            return default.clone();
        }
        if let Some(first_enum) = obj
            .get("enum")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            return first_enum.clone();
        }

        if let Some(all_of) = obj.get("allOf").and_then(Value::as_array) {
            let mut merged = Map::new();
            for sub in all_of {
                if let Value::Object(sub_map) =
                    synthesize_schema_sample_inner(doc, sub, depth + 1, visited, budget, warnings)
                {
                    for (k, v) in sub_map {
                        merged.insert(k, v);
                    }
                }
            }
            return Value::Object(merged);
        }

        if let Some(one_of) = obj
            .get("oneOf")
            .or_else(|| obj.get("anyOf"))
            .and_then(Value::as_array)
            && let Some(first) = one_of.first()
        {
            return synthesize_schema_sample_inner(
                doc,
                first,
                depth + 1,
                visited,
                budget,
                warnings,
            );
        }

        let schema_type = obj.get("type").and_then(|t| {
            t.as_str().or_else(|| {
                // OpenAPI 3.1 allows type arrays like ["string", "null"]
                t.as_array()
                    .and_then(|arr| arr.iter().find_map(|v| v.as_str().filter(|&s| s != "null")))
            })
        });

        if obj.contains_key("properties") || schema_type == Some("object") {
            let mut map = Map::new();
            if let Some(props) = obj.get("properties").and_then(Value::as_object) {
                for (prop_name, prop_schema) in props {
                    map.insert(
                        prop_name.clone(),
                        synthesize_schema_sample_inner(
                            doc,
                            prop_schema,
                            depth + 1,
                            visited,
                            budget,
                            warnings,
                        ),
                    );
                }
            }
            return Value::Object(map);
        }

        match schema_type {
            Some("array") => {
                if let Some(items) = obj.get("items") {
                    Value::Array(vec![synthesize_schema_sample_inner(
                        doc,
                        items,
                        depth + 1,
                        visited,
                        budget,
                        warnings,
                    )])
                } else {
                    Value::Array(Vec::new())
                }
            }
            Some("integer") => Value::from(0),
            Some("number") => Value::from(0.0),
            Some("boolean") => Value::from(false),
            Some("string") => {
                let sample = match obj.get("format").and_then(Value::as_str) {
                    Some("email") => "user@example.com",
                    Some("uuid") => "00000000-0000-0000-0000-000000000000",
                    Some("date") => "2026-01-01",
                    Some("date-time") => "2026-01-01T00:00:00Z",
                    Some("uri" | "url") => "https://example.com",
                    _ => "string",
                };
                Value::from(sample)
            }
            _ => Value::Object(Map::new()),
        }
    })();

    for r in &local_refs {
        visited.remove(r);
    }
    result
}

fn resolve_single_ref<'a>(
    doc: &'a Value,
    ref_str: &str,
    warnings: &mut Vec<String>,
) -> Option<&'a Value> {
    let Some(pointer) = ref_str.strip_prefix('#') else {
        let msg = format!("Skipped unsupported external $ref '{ref_str}'");
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    };
    let decoded = percent_decode_uri_fragment(pointer);
    let Some(target) = doc.pointer(&decoded) else {
        let msg = format!("Skipped unresolvable $ref '{ref_str}'");
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
        return None;
    };
    Some(target)
}

fn percent_decode_uri_fragment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Resolves local JSON Pointer `$ref` links (e.g. `#/components/schemas/Order`) safely with a
/// cycle check and depth cap.
fn resolve_value<'a>(
    doc: &'a Value,
    value: &'a Value,
    depth: usize,
    warnings: &mut Vec<String>,
) -> Option<&'a Value> {
    let mut visited = HashSet::new();
    let mut current = value;
    let mut d = depth;
    while let Some(ref_str) = current
        .as_object()
        .and_then(|o| o.get("$ref"))
        .and_then(Value::as_str)
    {
        if d >= MAX_REF_DEPTH || !visited.insert(ref_str.to_owned()) {
            return None;
        }
        current = resolve_single_ref(doc, ref_str, warnings)?;
        d += 1;
    }
    Some(current)
}

/// Converts OpenAPI single-brace path/server variables (`{id}`) into Hopper `{{id}}` syntax
/// without double-wrapping existing `{{...}}` placeholders or allocating a `Vec<char>`.
fn convert_single_braces_to_hopper(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut cursor = input;
    while let Some(open_idx) = cursor.find('{') {
        out.push_str(&cursor[..open_idx]);
        let after_open = &cursor[open_idx + 1..];
        if let Some(rest) = after_open.strip_prefix('{') {
            out.push_str("{{");
            cursor = rest;
            continue;
        }
        if let Some(close_idx) = after_open.find('}') {
            let inner = &after_open[..close_idx];
            if !inner.is_empty() && !inner.contains('{') {
                out.push_str("{{");
                out.push_str(inner.trim());
                out.push_str("}}");
                cursor = &after_open[close_idx + 1..];
                continue;
            }
        }
        out.push('{');
        cursor = after_open;
    }
    out.push_str(cursor);
    out
}

fn trim_trailing_slash(s: &str) -> String {
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() && s.starts_with('/') {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}
