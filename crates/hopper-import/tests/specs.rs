//! Black-box integration tests validating `specs/import/importers-and-export.md`.

mod curl_import_export {
    use hopper_core::{
        ApiRequest, AuthConfig, AuthValue, HttpMethod, KeyValueEntry, OptionValue, RequestBody,
        RequestOptionsOverrides, SecretText,
    };
    use hopper_import::{
        CurlShell, export_request_as_curl, export_request_as_curl_for_shell, parse_curl,
    };

    /// Validates `specs/import/importers-and-export.md` (IMP-001).
    #[test]
    fn imp_001_parse_curl_handles_headers_json_body_flags_and_extracts_secrets() {
        // Arrange
        let cmd = r#"$ curl -X POST 'https://api.example.com/v1/orders?dry_run=true' \
        -H 'Authorization: Bearer super-secret-jwt-123' \
        -H 'X-Trace: req-42' \
        -H 'Content-Type: application/json' \
        -k -L --max-time 15 \
        --data-raw '{"item":"widget","qty":2}'"#;

        // Act
        let parsed = parse_curl(cmd).expect("parse curl");
        let debug_str = format!("{parsed:?}");

        // Also verify `--flag=value` syntax, URL userinfo extraction, and sensitive header sanitization.
        let eq_cmd = r#"curl --request=PUT --url='https://alice:urlpass99@api.example.com/v1/profile' --header='X-API-Key: sk_live_raw_key' --header='Cookie: sid=rawcookie' --max-time=10 --data-raw='{"ok":true}'"#;
        let parsed_eq = parse_curl(eq_cmd).expect("parse --flag=value curl");
        let eq_debug = format!("{parsed_eq:?}");

        // Assert
        assert_eq!(parsed.request.method(), &HttpMethod::Post);
        assert_eq!(parsed.request.url(), "https://api.example.com/v1/orders");
        assert_eq!(parsed.request.query_params().len(), 1);
        assert_eq!(parsed.request.query_params()[0].name, "dry_run");
        assert_eq!(parsed.request.query_params()[0].value, "true");
        assert!(
            parsed
                .request
                .headers()
                .iter()
                .any(|h| h.name == "X-Trace" && h.value == "req-42")
        );
        assert_eq!(
            parsed.request.body(),
            &RequestBody::Text {
                content: r#"{"item":"widget","qty":2}"#.to_owned(),
                content_type: Some("application/json".to_owned()),
            }
        );
        assert_eq!(
            parsed.request.request_options().verify_tls,
            Some(OptionValue::Literal(false))
        );
        assert_eq!(
            parsed.request.request_options().follow_redirects,
            Some(OptionValue::Literal(true))
        );
        assert_eq!(
            parsed.request.request_options().timeout_ms,
            Some(OptionValue::Literal(15_000))
        );
        // Secret was extracted into zeroizing memory, never stored in plaintext AuthValue::Plain
        assert_eq!(
            parsed.request.auth(),
            &AuthConfig::Bearer {
                token: AuthValue::Secret(None)
            }
        );
        assert_eq!(
            parsed
                .extracted_secret_auth
                .as_ref()
                .map(SecretText::expose),
            Some("super-secret-jwt-123")
        );
        assert!(!debug_str.contains("super-secret-jwt-123"));

        // Verify `--flag=value` and sensitive header / URL userinfo sanitization
        assert_eq!(parsed_eq.request.method(), &HttpMethod::Put);
        assert_eq!(
            parsed_eq.request.url(),
            "https://api.example.com/v1/profile"
        );
        assert_eq!(
            parsed_eq.request.request_options().timeout_ms,
            Some(OptionValue::Literal(10_000))
        );
        assert_eq!(
            parsed_eq.request.auth(),
            &AuthConfig::Basic {
                username: "alice".to_owned(),
                password: AuthValue::Secret(None),
            }
        );
        assert_eq!(
            parsed_eq
                .extracted_secret_auth
                .as_ref()
                .map(SecretText::expose),
            Some("urlpass99")
        );
        assert!(
            parsed_eq
                .request
                .headers()
                .iter()
                .any(|h| h.name == "X-API-Key" && h.value == "{{x_api_key}}")
        );
        assert!(
            parsed_eq
                .request
                .headers()
                .iter()
                .any(|h| h.name == "Cookie" && h.value == "{{cookie}}")
        );
        assert!(!eq_debug.contains("urlpass99"));
        assert!(!eq_debug.contains("sk_live_raw_key"));
        assert!(!eq_debug.contains("rawcookie"));

        // Attached short flags (`-XPOST`, `-uuser:pass`) & unsupported value-taking flags (`-b`, `-U`, `-x`)
        let attached_cmd = "curl -XPOST -uadmin:topsecret99 -b 'session=cookie_secret_xyz' -U proxyuser:proxypass99 -x http://proxy.local:8080 https://api.example.com/v1/submit";
        let parsed_attached = parse_curl(attached_cmd).expect("parse attached short flags");
        let attached_debug = format!("{parsed_attached:?}");
        assert_eq!(parsed_attached.request.method(), &HttpMethod::Post);
        assert_eq!(
            parsed_attached.request.url(),
            "https://api.example.com/v1/submit"
        );
        assert_eq!(
            parsed_attached
                .extracted_secret_auth
                .as_ref()
                .map(SecretText::expose),
            Some("topsecret99")
        );
        assert!(!attached_debug.contains("cookie_secret_xyz"));
        assert!(!attached_debug.contains("proxypass99"));
        assert!(!attached_debug.contains("topsecret99"));
    }

    /// Validates `specs/import/importers-and-export.md` (IMP-002).
    #[test]
    fn imp_002_export_request_as_curl_redacts_secrets_and_preserves_templates() {
        // Arrange
        let mut req = ApiRequest::new("Create", HttpMethod::Post, "{{base_url}}/items")
            .expect("valid request");
        req.add_query_param(KeyValueEntry::new("page", "1"));
        req.add_header(KeyValueEntry::new("Accept", "application/json"));
        req.set_body(RequestBody::Text {
            content: r#"{"name":"hopper"}"#.to_owned(),
            content_type: Some("application/json".to_owned()),
        });

        let secret_auth = AuthConfig::Bearer {
            token: AuthValue::Plain("literal-leaked-token".to_owned()),
        };
        let template_auth = AuthConfig::Bearer {
            token: AuthValue::Plain("{{api_token}}".to_owned()),
        };
        let opts = RequestOptionsOverrides {
            verify_tls: Some(OptionValue::Literal(false)),
            follow_redirects: Some(OptionValue::Literal(true)),
            ..RequestOptionsOverrides::default()
        };

        // Act
        let exported_secret = export_request_as_curl(&req, &secret_auth, &opts);
        let exported_template = export_request_as_curl(&req, &template_auth, &opts);
        let exported_pwsh =
            export_request_as_curl_for_shell(&req, &secret_auth, &opts, CurlShell::PowerShell);
        let exported_cmd =
            export_request_as_curl_for_shell(&req, &secret_auth, &opts, CurlShell::Cmd);

        // Assert
        assert!(exported_secret.starts_with("curl -X 'POST' -k -L"));
        assert!(exported_secret.contains("'Authorization: Bearer [REDACTED]'"));
        assert!(!exported_secret.contains("literal-leaked-token"));
        assert!(exported_secret.contains("'{{base_url}}/items?page=1'"));

        assert!(exported_template.contains("'Authorization: Bearer {{api_token}}'"));

        assert!(exported_pwsh.starts_with("curl.exe -X 'POST' -k -L"));
        assert!(exported_pwsh.contains("'Authorization: Bearer [REDACTED]'"));

        assert!(exported_cmd.starts_with("curl.exe -X \"POST\" -k -L"));
        assert!(exported_cmd.contains(r#"--data-raw "{\"name\":\"hopper\"}""#));
        assert!(!exported_cmd.contains("literal-leaked-token"));

        // Verify query percent-encoding (preserving {{templates}}), literal URL userinfo redaction,
        // and interactive cmd.exe not doubling `%` into `%%`.
        let mut encoded_req = ApiRequest::new(
            "Encoded",
            HttpMethod::Get,
            "https://alice:urlsecret42@api.example.com/search",
        )
        .expect("encoded req");
        encoded_req.add_query_param(KeyValueEntry::new("q", "hello world&x=1"));
        encoded_req.add_query_param(KeyValueEntry::new("tok", "{{api_token}}"));
        let exported_enc_cmd = export_request_as_curl_for_shell(
            &encoded_req,
            &AuthConfig::None,
            &RequestOptionsOverrides::default(),
            CurlShell::Cmd,
        );
        assert!(!exported_enc_cmd.contains("urlsecret42"));
        assert!(exported_enc_cmd.contains("[REDACTED]@api.example.com/search"));
        assert!(exported_enc_cmd.contains("q=hello+world%26x%3D1"));
        assert!(!exported_enc_cmd.contains("%%26"));
        assert!(exported_enc_cmd.contains("tok={{api_token}}"));

        // Mixed template username + literal password must still redact the literal password.
        let mixed_userinfo_req = ApiRequest::new(
            "MixedUserinfo",
            HttpMethod::Get,
            "https://{{user}}:plaintext_pw@api.example.com/profile",
        )
        .expect("mixed userinfo req");
        let exported_mixed = export_request_as_curl(
            &mixed_userinfo_req,
            &AuthConfig::None,
            &RequestOptionsOverrides::default(),
        );
        assert!(!exported_mixed.contains("plaintext_pw"));
        assert!(exported_mixed.contains("https://{{user}}:[REDACTED]@api.example.com/profile"));

        // Mixed template + literal secrets in auth values and sensitive headers must be redacted.
        let mut mixed_hdr_req =
            ApiRequest::new("MixedHdr", HttpMethod::Get, "https://api.example.com/v1")
                .expect("mixed hdr req");
        mixed_hdr_req.add_header(KeyValueEntry::new(
            "Authorization",
            "Bearer {{env}}_real_token",
        ));
        mixed_hdr_req.add_header(KeyValueEntry::new("X-Api-Key", "}}secret{{"));
        let exported_mixed_hdr = export_request_as_curl(
            &mixed_hdr_req,
            &AuthConfig::None,
            &RequestOptionsOverrides::default(),
        );
        assert!(!exported_mixed_hdr.contains("_real_token"));
        assert!(!exported_mixed_hdr.contains("}}secret{{"));
        assert!(exported_mixed_hdr.contains("'Authorization: [REDACTED]'"));
        assert!(exported_mixed_hdr.contains("'X-Api-Key: [REDACTED]'"));

        let mixed_bearer = AuthConfig::Bearer {
            token: AuthValue::Plain("{{prefix}}live_secret_123".to_owned()),
        };
        let exported_mixed_auth = export_request_as_curl(
            &ApiRequest::new("MixedAuth", HttpMethod::Get, "https://api.example.com/v1")
                .expect("req"),
            &mixed_bearer,
            &RequestOptionsOverrides::default(),
        );
        assert!(!exported_mixed_auth.contains("live_secret_123"));
        assert!(exported_mixed_auth.contains("'Authorization: Bearer [REDACTED]'"));

        // Pure scheme + template header remains preserved on export and import.
        let parsed_mixed_import = parse_curl(
            "curl -H 'Authorization: Bearer {{env}}_live_secret' -H 'X-Api-Key: {{prefix}}rawkey' https://api.example.com",
        )
        .expect("parse mixed curl");
        assert!(matches!(
            parsed_mixed_import.request.auth(),
            AuthConfig::Bearer {
                token: AuthValue::Secret(None)
            }
        ));
        assert!(
            parsed_mixed_import
                .request
                .headers()
                .iter()
                .all(|h| !h.value.contains("rawkey"))
        );
    }

    /// Validates `specs/import/importers-and-export.md` (IMP-006).
    #[test]
    fn imp_006_curl_export_includes_api_key_header_prefix_and_omits_query_prefix() {
        // Arrange
        let req = ApiRequest::new(
            "ApiKey Export",
            HttpMethod::Get,
            "https://api.example.com/v1",
        )
        .expect("valid request");
        let opts = RequestOptionsOverrides::default();

        let secret_header_auth = AuthConfig::ApiKey {
            key: "Authorization".to_owned(),
            value: AuthValue::Secret(None),
            location: hopper_core::ApiKeyLocation::Header,
            prefix: Some("ApiKey".to_owned()),
        };
        let template_header_auth = AuthConfig::ApiKey {
            key: "Authorization".to_owned(),
            value: AuthValue::Plain("{{api_key}}".to_owned()),
            location: hopper_core::ApiKeyLocation::Header,
            prefix: Some("ApiKey".to_owned()),
        };
        let query_auth = AuthConfig::ApiKey {
            key: "api_key".to_owned(),
            value: AuthValue::Plain("{{api_key}}".to_owned()),
            location: hopper_core::ApiKeyLocation::Query,
            prefix: Some("ApiKey".to_owned()),
        };

        // Act
        let exported_secret = export_request_as_curl(&req, &secret_header_auth, &opts);
        let exported_template = export_request_as_curl(&req, &template_header_auth, &opts);
        let exported_query = export_request_as_curl(&req, &query_auth, &opts);

        // Assert
        assert!(exported_secret.contains("'Authorization: ApiKey [REDACTED]'"));
        assert!(exported_template.contains("'Authorization: ApiKey {{api_key}}'"));
        assert!(exported_query.contains("api_key={{api_key}}"));
        assert!(!exported_query.contains("ApiKey"));
    }
}

mod hopper_json_export_import {
    use hopper_core::{
        AuthConfig, AuthValue, EncryptedSecret, EnvironmentEntry, EnvironmentValue, HttpMethod,
        KeyValueEntry, MultipartField, MultipartFieldValue, ProxyConfig, RequestBody,
    };

    use hopper_core::{ApiRequest, Collection, Environment, Folder};
    use hopper_import::{
        HopperExportOptions, export_collection_secret_free, import_hopper_collection_json,
    };

    fn fake_encrypted() -> EncryptedSecret {
        EncryptedSecret {
            version: 1,
            algorithm: "xchacha20poly1305".to_owned(),
            nonce: "AAAAAAAAAAAAAAAA".to_owned(),
            ciphertext: "c2VjcmV0LWNpcGhlcnRleHQ=".to_owned(),
        }
    }

    /// Validates `specs/import/importers-and-export.md` (IMP-005).
    #[test]
    fn imp_005_secret_free_export_strips_secrets_and_reimport_mints_fresh_ids() {
        // Arrange
        let mut col = Collection::new("Payments").expect("col");
        col.upsert_base_environment_entry(
            EnvironmentEntry::plain("base_url", Some("https://api.example.com".to_owned()))
                .expect("plain"),
        );
        col.upsert_base_environment_entry(
            EnvironmentEntry::secret("api_key", Some(fake_encrypted())).expect("secret"),
        );
        let mut qa = Environment::new("QA").expect("qa");
        qa.upsert_entry(
            EnvironmentEntry::secret("qa_token", Some(fake_encrypted())).expect("qa secret"),
        );
        let qa_id = qa.id();
        col.add_environment(qa);
        col.set_default_environment(Some(qa_id))
            .expect("default env");
        col.set_auth(AuthConfig::Bearer {
            token: AuthValue::Secret(Some(fake_encrypted())),
        });
        col.set_cookie_jar_enabled(true);
        col.set_proxy(ProxyConfig::Manual {
            url: "http://proxy.internal:8080".to_owned(),
            username: "corp".to_owned(),
            password: Some(AuthValue::Secret(Some(fake_encrypted()))),
            no_proxy: "localhost".to_owned(),
        });

        let mut folder = Folder::new("Orders").expect("folder");
        let mut req = ApiRequest::new("List", HttpMethod::Get, "{{base_url}}/orders").expect("req");
        req.add_query_param(KeyValueEntry::new("k", "{{api_key}}"));
        req.set_body(RequestBody::MultipartForm {
            fields: vec![MultipartField::file("doc", "/etc/passwd", None)],
        });
        let orig_req_id = req.id();
        folder.add_request(req);
        let orig_folder_id = folder.id();
        col.add_folder(folder);

        // Act 1: export twice keeping named environments -> stable IDs for clean Git diffs
        let (exported_json, export_summary) =
            export_collection_secret_free(&col, HopperExportOptions::default())
                .expect("export secret free");
        let (exported_again, _) =
            export_collection_secret_free(&col, HopperExportOptions::default())
                .expect("second export");
        let exported_parsed: Collection =
            serde_json::from_str(&exported_json).expect("parse exported");

        // Act 2: export omitting named environments
        let (no_envs_json, no_envs_summary) = export_collection_secret_free(
            &col,
            HopperExportOptions {
                include_named_environments: false,
            },
        )
        .expect("export without named envs");

        // Act 3: re-import into a workspace -> mints fresh IDs and preserves structure
        let (reimported, _) =
            import_hopper_collection_json(&exported_json).expect("reimport collection");
        let (reimported_no_envs, _) =
            import_hopper_collection_json(&no_envs_json).expect("reimport no envs");

        // Assert: export is deterministic and preserves IDs
        assert_eq!(exported_json, exported_again);
        assert_eq!(exported_parsed.id(), col.id());
        assert_eq!(exported_parsed.folders()[0].id(), orig_folder_id);
        assert_eq!(exported_parsed.folders()[0].requests()[0].id(), orig_req_id);
        assert!(!exported_json.contains("c2VjcmV0LWNpcGhlcnRleHQ="));
        assert!(!exported_json.contains("/etc/passwd"));
        assert_eq!(export_summary.env_secrets_stripped, 2);
        assert_eq!(export_summary.auth_secrets_stripped, 2);
        assert_eq!(export_summary.file_paths_stripped, 1);
        assert_eq!(export_summary.named_environments_stripped, 0);

        assert_eq!(no_envs_summary.named_environments_stripped, 1);
        assert!(reimported_no_envs.environments().is_empty());

        // Fresh IDs minted on import, while proxy & cookie_jar_enabled are preserved (with secret stripped)
        assert_ne!(reimported.id(), col.id());
        assert_eq!(reimported.name(), "Payments");
        assert!(reimported.cookie_jar_enabled());
        assert!(matches!(
            reimported.proxy(),
            ProxyConfig::Manual {
                url,
                password: Some(AuthValue::Secret(None)),
                ..
            } if url == "http://proxy.internal:8080"
        ));
        assert!(matches!(
            reimported.folders()[0].requests()[0].body(),
            RequestBody::MultipartForm { fields }
                if matches!(&fields[0].value, MultipartFieldValue::File { path, .. } if path.is_empty())
        ));
        assert_eq!(reimported.folders().len(), 1);
        assert_ne!(reimported.folders()[0].id(), orig_folder_id);
        assert_ne!(reimported.folders()[0].requests()[0].id(), orig_req_id);
        assert_eq!(reimported.environments().len(), 1);
        assert_eq!(
            reimported.default_environment_id(),
            Some(reimported.environments()[0].id())
        );
        // Secret slots preserved as unset (`None`)
        assert!(matches!(
            reimported.auth(),
            AuthConfig::Bearer {
                token: AuthValue::Secret(None)
            }
        ));
        let api_key_entry = reimported
            .base_environment()
            .iter()
            .find(|e| e.key() == "api_key")
            .expect("api_key key preserved");
        assert!(matches!(
            api_key_entry.value(),
            EnvironmentValue::Secret { value: None }
        ));
    }
}

mod openapi_import {
    use hopper_core::EnvironmentValue;

    use hopper_core::{AuthConfig, AuthValue, EnvironmentEntry, RequestBody};
    use hopper_import::{OpenApiImportOverrides, parse_openapi_preview};
    use serde_json::Value;

    /// Validates `specs/import/importers-and-export.md` (IMP-003).
    #[test]
    fn imp_003_openapi3_yaml_derives_environments_folders_auth_and_json_body() {
        // Arrange
        let yaml = r#"
openapi: 3.0.3
info:
  title: Fleet Service
  description: Telemetry and dispatch API
servers:
  - url: https://{region}.dev.fleet.example.com/v1
    description: Dev
    variables:
      region:
        default: eu-dev
  - url: https://{region}.prod.fleet.example.com/v1
    description: Prod
    variables:
      region:
        default: us-prod
security:
  - bearerAuth: []
components:
  securitySchemes:
    aaaCookie:
      type: apiKey
      in: cookie
      name: sid
    bearerAuth:
      type: http
      scheme: bearer
  schemas:
    CreateVehicle:
      type: object
      properties:
        plate:
          type: string
          example: ABC-123
        active:
          type: boolean
          default: true
paths:
  /vehicles/{vehicleId}:
    parameters:
      - name: include_gps
        in: query
        required: false
        schema:
          type: boolean
          default: false
    get:
      tags:
        - Vehicles
      summary: Get Vehicle
      parameters:
        - name: include_gps
          in: query
          required: true
          schema:
            type: boolean
            default: true
      responses:
        '200':
          description: OK
  /vehicles:
    post:
      tags:
        - Vehicles
      summary: Register Vehicle
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CreateVehicle'
      responses:
        '201':
          description: Created
"#;

        // Act
        let preview = parse_openapi_preview(yaml).expect("parse openapi yaml");
        let spec_ver = preview.spec_version.clone();
        let server_count = preview.servers.len();
        let endpoint_count = preview.endpoint_count;
        let collection = preview
            .build_collection(&OpenApiImportOverrides::default())
            .expect("build collection");

        // Assert
        assert_eq!(spec_ver, "OpenAPI 3.0.3");
        assert_eq!(server_count, 2);
        assert_eq!(endpoint_count, 2);
        assert_eq!(collection.name(), "Fleet Service");
        assert_eq!(collection.environments().len(), 2);
        assert_eq!(collection.environments()[0].name(), "Dev");
        assert_eq!(collection.environments()[1].name(), "Prod");
        assert_eq!(
            collection.default_environment_id(),
            Some(collection.environments()[0].id())
        );
        assert_eq!(
            collection.environments()[0]
                .get_entry("base_url")
                .map(EnvironmentEntry::value),
            Some(&EnvironmentValue::Plain {
                value: Some("https://{{region}}.dev.fleet.example.com/v1".to_owned()),
            })
        );
        // Server variables are scoped to each server's own named environment (no clobbering)
        assert_eq!(
            collection.environments()[0]
                .get_entry("region")
                .map(EnvironmentEntry::value),
            Some(&EnvironmentValue::Plain {
                value: Some("eu-dev".to_owned()),
            })
        );
        assert_eq!(
            collection.environments()[1]
                .get_entry("region")
                .map(EnvironmentEntry::value),
            Some(&EnvironmentValue::Plain {
                value: Some("us-prod".to_owned()),
            })
        );
        // Top-level `security: [bearerAuth]` takes precedence over alphabetically earlier schemes
        assert_eq!(
            collection.auth(),
            &AuthConfig::Bearer {
                token: AuthValue::Secret(None),
            }
        );

        assert_eq!(collection.folders().len(), 1);
        let vehicles = &collection.folders()[0];
        assert_eq!(vehicles.name(), "Vehicles");
        assert_eq!(vehicles.requests().len(), 2);

        // Operation-level `include_gps` overrides path-level parameter without duplication
        let get_req = vehicles
            .requests()
            .iter()
            .find(|r| r.name() == "Get Vehicle")
            .expect("Get Vehicle");
        assert_eq!(get_req.url(), "{{base_url}}/vehicles/{{vehicleId}}");
        assert_eq!(get_req.query_params().len(), 1);
        assert_eq!(get_req.query_params()[0].name, "include_gps");
        assert_eq!(get_req.query_params()[0].value, "true");
        assert!(get_req.query_params()[0].enabled);

        let post_req = vehicles
            .requests()
            .iter()
            .find(|r| r.name() == "Register Vehicle")
            .expect("Register Vehicle");
        match post_req.body() {
            RequestBody::Text {
                content,
                content_type,
            } => {
                assert_eq!(content_type.as_deref(), Some("application/json"));
                let body_json: Value = serde_json::from_str(content).expect("valid sample json");
                assert_eq!(body_json["plate"], "ABC-123");
                assert_eq!(body_json["active"], true);
            }
            other => panic!("expected synthesized JSON body, got {other:?}"),
        }
    }

    /// Validates `specs/import/importers-and-export.md` (IMP-004).
    #[test]
    fn imp_004_swagger2_json_and_base_url_override_work_cleanly() {
        // Arrange (include leading UTF-8 BOM and cookie apiKey to test both)
        let swagger_json = "\u{feff}{\"swagger\":\"2.0\",\"info\":{\"title\":\"Legacy Kafka API\"},\"basePath\":\"/api/v1\",\"securityDefinitions\":{\"cookieKey\":{\"type\":\"apiKey\",\"in\":\"cookie\",\"name\":\"sid\"}},\"paths\":{\"/health\":{\"get\":{\"summary\":\"Health Check\",\"responses\":{\"200\":{\"description\":\"OK\"}}}}}}";

        // Act
        let preview = parse_openapi_preview(swagger_json).expect("parse swagger 2.0");
        assert!(preview.warnings.iter().any(|w| w.contains("cookie")));
        let collection = preview
            .build_collection(&OpenApiImportOverrides {
                collection_name: Some("Kafka Custom".to_owned()),
                base_url_override: Some(
                    "https://siemens-{{service}}{{?env}}.configit.cloud/api/v1/".to_owned(),
                ),
                server_overrides: Vec::new(),
            })
            .expect("build collection with override");

        // Assert
        assert_eq!(collection.name(), "Kafka Custom");
        assert_eq!(collection.auth(), &AuthConfig::None);
        assert_eq!(collection.requests().len(), 1);
        assert_eq!(collection.requests()[0].url(), "{{base_url}}/health");
        let base_entry = collection
            .base_environment()
            .iter()
            .find(|e| e.key() == "base_url")
            .expect("base_url in base env");
        assert_eq!(
            base_entry.value(),
            &EnvironmentValue::Plain {
                value: Some("https://siemens-{{service}}{{?env}}.configit.cloud/api/v1".to_owned()),
            }
        );

        // Swagger 2.0 prefers https over http in schemes[], and flow-style YAML + %20 $ref + cyclic $ref + duplicate server hosts work safely
        let swagger_schemes = r#"{"swagger":"2.0","info":{"title":"Dual Scheme"},"host":"api.example.com","schemes":["http","https"],"paths":{}}"#;
        let dual_preview = parse_openapi_preview(swagger_schemes).expect("dual scheme");
        assert_eq!(dual_preview.servers[0].base_url, "https://api.example.com");

        let flow_yaml_and_refs = r#"{
            openapi: '3.0.3',
            info: { title: 'Flow & Refs' },
            servers: [
                { url: 'https://api.example.com/v1' },
                { url: 'https://api.example.com/v2' }
            ],
            components: {
                schemas: {
                    'My Node': {
                        type: object,
                        properties: {
                            name: { type: string },
                            next: { '$ref': '#/components/schemas/My%20Node' }
                        }
                    }
                }
            },
            paths: {
                '/nodes': {
                    post: {
                        summary: 'Create Node',
                        requestBody: {
                            content: {
                                'application/json': {
                                    schema: { '$ref': '#/components/schemas/My%20Node' }
                                }
                            }
                        },
                        responses: { '200': { description: 'OK' } }
                    }
                }
            }
        }"#;
        let flow_preview = parse_openapi_preview(flow_yaml_and_refs).expect("flow yaml & refs");
        assert_eq!(flow_preview.servers.len(), 2);
        assert_eq!(flow_preview.servers[0].name, "api.example.com");
        assert_eq!(flow_preview.servers[1].name, "api.example.com (2)");
        let flow_col = flow_preview
            .build_collection(&OpenApiImportOverrides::default())
            .expect("build cyclic ref collection");
        assert_eq!(flow_col.requests().len(), 1);
        match flow_col.requests()[0].body() {
            RequestBody::Text { content, .. } => {
                let parsed: Value = serde_json::from_str(content).expect("valid cyclic json");
                assert_eq!(parsed["name"], "string");
            }
            other => panic!("expected synthesized JSON body, got {other:?}"),
        }
    }
}
