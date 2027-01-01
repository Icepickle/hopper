//! Black-box integration tests for `hopper-cli` validating `specs/cli/headless-cli.md`
//! (`CLI-001` through `CLI-006`) against the compiled `hopper-cli` binary.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use hopper_core::{
    ApiRequest, Collection, CollectionStore, Environment, EnvironmentEntry, Folder, HttpMethod,
    KeyValueEntry, RequestId, SecretVault, TestCase, TestCaseId, TestInvocation, TestStep,
    TestSuite, VaultHeaderStore,
};
use hopper_scripting::{ScriptScope, compile_script};
use hopper_secrets::MasterKeyVault;
use hopper_storage::{LocalCollectionStore, LocalVaultHeaderStore};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CLI_BIN: &str = env!("CARGO_BIN_EXE_hopper-cli");

fn run_bin(args: &[&str], env_vars: &[(&str, &str)], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(CLI_BIN);
    cmd.args(args)
        .env_remove("HOPPER_MASTER_KEY")
        .env_remove("HOPPER_WORKSPACE")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn hopper-cli");
    if let Some(bytes) = stdin_bytes {
        let mut stdin = child.stdin.take().expect("stdin handle");
        stdin.write_all(bytes).expect("write stdin");
    }
    child.wait_with_output().expect("wait for hopper-cli")
}

async fn run_bin_async(
    args: Vec<String>,
    env_vars: Vec<(String, String)>,
    stdin_bytes: Option<Vec<u8>>,
) -> Output {
    tokio::task::spawn_blocking(move || {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let env_refs: Vec<(&str, &str)> = env_vars
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        run_bin(&arg_refs, &env_refs, stdin_bytes.as_deref())
    })
    .await
    .expect("join cli task")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Spawns a lightweight local HTTP/1.1 test server returning custom responses per request path
/// while recording every incoming `(method, path, raw_request)`.
async fn spawn_http_server<F>(handler: F) -> (String, Arc<Mutex<Vec<(String, String, String)>>>)
where
    F: Fn(&str, &str, &str) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local tcp");
    let addr = listener.local_addr().expect("local addr");
    let recorded: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let recorded = Arc::clone(&recorded_clone);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = raw.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_owned();
                let path = parts.next().unwrap_or("/").to_owned();
                recorded.lock().expect("lock recorded").push((
                    method.clone(),
                    path.clone(),
                    raw.clone(),
                ));

                let (status, content_type, body) = handler(&method, &path, &raw);
                let reason = match status {
                    200 => "OK",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let header = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&body).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

async fn init_workspace_vault(dir: &Path, master_key: &str) -> MasterKeyVault {
    let vault = MasterKeyVault::new();
    let header = vault.initialize(master_key).await.expect("init vault");
    LocalVaultHeaderStore::new(dir)
        .save_header(&header)
        .await
        .expect("save vault header");
    vault
}

/// Validates `specs/cli/headless-cli.md` (CLI-001).
#[tokio::test]
async fn cli_001_browse_lists_tree_uuids_envs_runnable_tests_and_warnings() {
    // Arrange
    let dir = tempdir().expect("tempdir");
    let store = LocalCollectionStore::new(dir.path());

    let mut col = Collection::new("Shop API").expect("col");
    let dev = Environment::new("Dev").expect("dev");
    let dev_id = dev.id();
    col.add_environment(dev);
    col.set_default_environment(Some(dev_id))
        .expect("set default");

    let health = ApiRequest::new("Health", HttpMethod::Get, "https://shop.test/health").expect("r");
    let health_id = health.id();
    let dormant = ApiRequest::new(
        "Dormant Helper",
        HttpMethod::Get,
        "https://shop.test/helper",
    )
    .expect("r");
    let dormant_id = dormant.id();

    let mut orders = Folder::new("Orders").expect("folder");
    let orders_id = orders.id();
    let list_orders =
        ApiRequest::new("List Orders", HttpMethod::Get, "https://shop.test/orders").expect("r");
    let list_orders_id = list_orders.id();
    orders.add_request(list_orders);
    col.add_folder(orders);
    col.add_request(health);
    col.add_request(dormant);

    // Inline assertion on Health (1 runnable test).
    let health_suite = compile_script(
        &col,
        ScriptScope::Request(health_id),
        "expect { code: 200 }",
    )
    .expect("health suite");
    col.find_request_mut(health_id)
        .unwrap()
        .set_tests(health_suite);

    // Dormant define helper ONLY on Dormant Helper (0 runnable tests).
    let dormant_suite = compile_script(
        &col,
        ScriptScope::Request(dormant_id),
        "define helper_only(ctx)\n  expect { code: 200 }\nend",
    )
    .expect("dormant suite");
    col.find_request_mut(dormant_id)
        .unwrap()
        .set_tests(dormant_suite);

    // Force-broken test reference in Orders folder (1 broken ref + 1 runnable entrypoint).
    let missing_req_id = RequestId::new();
    let broken_case = TestCase::new("broken_orders_flow").expect("case");
    let broken_case_id = broken_case.id;
    let mut broken_case = broken_case;
    broken_case.steps.push(TestStep::UseRequest {
        request_id: missing_req_id,
        with: Vec::new(),
    });
    col.find_folder_mut(orders_id)
        .unwrap()
        .set_tests(TestSuite {
            cases: vec![broken_case],
            entrypoints: vec![TestInvocation {
                target_case_id: broken_case_id,
                with: Vec::new(),
                alias: None,
            }],
            ..TestSuite::default()
        });

    store.save(&col).await.expect("save col");

    // Add a corrupt `<uuid>.json` file alongside the healthy collection.
    let corrupt_id = uuid::Uuid::new_v4();
    std::fs::write(dir.path().join(format!("{corrupt_id}.json")), "{not-json").expect("corrupt");

    let ws = dir.path().to_str().unwrap().to_owned();

    // Act
    let version_out = run_bin(&["--version"], &[], None);
    let help_out = run_bin(&["browse", "--help"], &[], None);
    let text_out = run_bin(&["-w", &ws, "browse"], &[], None);
    let json_out = run_bin(
        &["-w", &ws, "--format", "json", "browse", "Shop API"],
        &[],
        None,
    );

    // Assert
    assert_eq!(version_out.status.code(), Some(0));
    assert!(stdout_str(&version_out).contains("hopper-cli"));
    assert_eq!(help_out.status.code(), Some(0));
    assert!(stdout_str(&help_out).contains("Browse collections"));

    assert_eq!(
        text_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&text_out)
    );
    let text = stdout_str(&text_out);
    assert!(text.contains("Shop API"));
    assert!(text.contains(&col.id().to_string()));
    assert!(text.contains(&list_orders_id.to_string()));
    assert!(text.contains("Dev*"));
    assert!(text.contains("2 test(s)"));
    assert!(text.contains("1 broken ref(s)"));
    assert!(text.contains(&format!("{corrupt_id}.json")));

    assert_eq!(
        json_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&json_out)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout_str(&json_out)).expect("valid browse json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["command"], "browse");
    assert_eq!(parsed["data"]["collections"][0]["runnable_tests"], 2);
    assert_eq!(parsed["data"]["collections"][0]["broken_test_refs"], 1);
    assert_eq!(parsed["data"]["load_errors"].as_array().unwrap().len(), 1);

    // Regression: `--format junit` rejected up front on non-test commands with exit 2.
    let junit_browse = run_bin(&["-w", &ws, "--format", "junit", "browse"], &[], None);
    assert_eq!(junit_browse.status.code(), Some(2));
}

/// Validates `specs/cli/headless-cli.md` (CLI-002).
#[tokio::test]
async fn cli_002_validate_is_read_only_and_reports_corrupt_files_duplicates_broken_refs_and_missing_vars()
 {
    // Arrange — clean workspace
    let clean_dir = tempdir().expect("clean dir");
    let clean_store = LocalCollectionStore::new(clean_dir.path());
    let mut clean_col = Collection::new("Clean API").expect("col");
    clean_col.upsert_base_environment_entry(
        EnvironmentEntry::plain("base_url", Some("https://clean.test".to_owned())).expect("k"),
    );
    clean_col
        .add_request(ApiRequest::new("Ping", HttpMethod::Get, "{{base_url}}/ping").expect("req"));
    clean_store.save(&clean_col).await.expect("save clean");

    let clean_ws = clean_dir.path().to_str().unwrap().to_owned();
    let clean_out = run_bin(&["-w", &clean_ws, "validate", "--strict"], &[], None);
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "stdout: {}",
        stdout_str(&clean_out)
    );

    // Arrange — problematic workspace
    let bad_dir = tempdir().expect("bad dir");
    let bad_store = LocalCollectionStore::new(bad_dir.path());

    let mut col_a = Collection::new("Alpha").expect("col a");
    let shared_req = ApiRequest::new(
        "Missing Var Req",
        HttpMethod::Get,
        "https://{{missing_host}}/v1",
    )
    .expect("req");
    let shared_clone = shared_req.clone();
    col_a.add_request(shared_req);
    // Add broken entrypoint targeting unknown TestCaseId.
    col_a.set_tests(TestSuite {
        entrypoints: vec![TestInvocation {
            target_case_id: TestCaseId::new(),
            with: Vec::new(),
            alias: None,
        }],
        ..TestSuite::default()
    });

    let mut col_b = Collection::new("Beta").expect("col b");
    col_b.add_request(shared_clone); // cross-collection duplicate RequestId!

    bad_store.save(&col_a).await.expect("save a");
    bad_store.save(&col_b).await.expect("save b");
    let corrupt_path = bad_dir
        .path()
        .join(format!("{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&corrupt_path, "{broken").expect("write corrupt");

    // Snapshot file contents before running validate to prove read-only invariant.
    let col_a_path = bad_dir.path().join(format!("{}.json", col_a.id()));
    let before_bytes = std::fs::read(&col_a_path).expect("read before");

    let bad_ws = bad_dir.path().to_str().unwrap().to_owned();

    // Act
    let text_out = run_bin(&["-w", &bad_ws, "validate"], &[], None);
    let json_out = run_bin(
        &["-w", &bad_ws, "--format", "json", "validate", "--strict"],
        &[],
        None,
    );

    // Assert
    assert_eq!(text_out.status.code(), Some(1));
    let text = stdout_str(&text_out);
    assert!(text.contains("corrupt_collection_file"));
    assert!(text.contains("duplicate_id"));
    assert!(text.contains("broken_test_ref"));
    assert!(text.contains("unresolved_variable"));
    assert!(text.contains("hopper-cli tree prune --dry-run"));

    assert_eq!(json_out.status.code(), Some(1));
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout_str(&json_out)).expect("valid validate json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["data"]["valid"], false);
    assert_eq!(parsed["data"]["broken_test_refs"], 1);
    assert!(
        parsed["data"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["kind"] == "unresolved_variable")
    );

    // Byte-for-byte unchanged on disk (strictly read-only).
    let after_bytes = std::fs::read(&col_a_path).expect("read after");
    assert_eq!(before_bytes, after_bytes);
}

/// Validates `specs/cli/headless-cli.md` (CLI-003).
#[tokio::test]
async fn cli_003_selector_resolution_supports_uuid_paths_direct_prefix_slashes_and_flags_ambiguity()
{
    // Arrange
    let (base_url, recorded) = spawn_http_server(|_m, path, _raw| {
        (
            200,
            "application/json",
            format!(r#"{{"path":"{path}"}}"#).into_bytes(),
        )
    })
    .await;

    let dir = tempdir().expect("tempdir");
    let store = LocalCollectionStore::new(dir.path());
    let mut col = Collection::new("Selectors").expect("col");

    let root_ping = ApiRequest::new("Ping", HttpMethod::Get, format!("{base_url}/root-ping"))
        .expect("root ping");
    let root_ping_id = root_ping.id();

    let mut orders = Folder::new("Orders").expect("orders");
    let nested_ping = ApiRequest::new("Ping", HttpMethod::Get, format!("{base_url}/orders-ping"))
        .expect("nested ping");
    let slash_req = ApiRequest::new(
        "GET /orders",
        HttpMethod::Get,
        format!("{base_url}/slash-orders"),
    )
    .expect("slash req");
    orders.add_request(nested_ping);
    orders.add_request(slash_req);
    col.add_folder(orders);
    col.add_request(root_ping);
    store.save(&col).await.expect("save col");

    let ws = dir.path().to_str().unwrap().to_owned();

    // Act — 4 unambiguous forms + ambiguous "Ping" in text & JSON modes.
    let by_uuid = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "run".into(),
            root_ping_id.to_string(),
        ],
        vec![],
        None,
    )
    .await;
    let by_direct = run_bin_async(
        vec!["-w".into(), ws.clone(), "run".into(), "./Ping".into()],
        vec![],
        None,
    )
    .await;
    let by_rel = run_bin_async(
        vec!["-w".into(), ws.clone(), "run".into(), "Orders/Ping".into()],
        vec![],
        None,
    )
    .await;
    let by_slash_short = run_bin_async(
        vec!["-w".into(), ws.clone(), "run".into(), "GET /orders".into()],
        vec![],
        None,
    )
    .await;
    let ambig_text = run_bin_async(
        vec!["-w".into(), ws.clone(), "run".into(), "Ping".into()],
        vec![],
        None,
    )
    .await;
    let ambig_json = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "--format".into(),
            "json".into(),
            "run".into(),
            "Ping".into(),
        ],
        vec![],
        None,
    )
    .await;

    // Assert
    assert_eq!(by_uuid.status.code(), Some(0));
    assert!(stdout_str(&by_uuid).contains("/root-ping"));
    assert_eq!(by_direct.status.code(), Some(0));
    assert!(stdout_str(&by_direct).contains("/root-ping"));
    assert_eq!(by_rel.status.code(), Some(0));
    assert!(stdout_str(&by_rel).contains("/orders-ping"));
    assert_eq!(by_slash_short.status.code(), Some(0));
    assert!(stdout_str(&by_slash_short).contains("/slash-orders"));

    assert_eq!(ambig_text.status.code(), Some(2));
    assert!(stderr_str(&ambig_text).contains("./Ping"));
    assert!(stderr_str(&ambig_text).contains("Orders/Ping"));

    assert_eq!(ambig_json.status.code(), Some(2));
    let err_json: serde_json::Value =
        serde_json::from_str(&stdout_str(&ambig_json)).expect("structured error json");
    assert_eq!(err_json["schema_version"], 1);
    assert_eq!(err_json["error"]["code"], "ambiguous_target");
    assert_eq!(err_json["error"]["candidates"].as_array().unwrap().len(), 2);

    assert_eq!(recorded.lock().unwrap().len(), 4);
}

/// Validates `specs/cli/headless-cli.md` (CLI-004).
#[tokio::test]
async fn cli_004_run_executes_request_with_env_selection_proxy_guard_selective_decryption_and_redaction()
 {
    // Arrange
    let (base_url, recorded) = spawn_http_server(|_m, path, raw| {
        let has_auth = raw.contains("Bearer super-secret-admin-999");
        (
            200,
            "application/json",
            format!(r#"{{"path":"{path}","authed":{has_auth}}}"#).into_bytes(),
        )
    })
    .await;

    let dir = tempdir().expect("tempdir");
    let vault = init_workspace_vault(dir.path(), "run-master-key").await;
    let enc_token = vault
        .encrypt("super-secret-admin-999")
        .await
        .expect("encrypt");

    let mut col = Collection::new("Runtime API").expect("col");
    col.upsert_base_environment_entry(
        EnvironmentEntry::plain("base_url", Some(base_url.clone())).expect("k"),
    );
    col.upsert_base_environment_entry(
        EnvironmentEntry::plain("env_tag", Some("base".to_owned())).expect("k"),
    );
    col.upsert_base_environment_entry(
        EnvironmentEntry::secret("admin_token", Some(enc_token)).expect("k"),
    );

    let mut staging = Environment::new("Staging").expect("env");
    staging
        .upsert_entry(EnvironmentEntry::plain("env_tag", Some("staging".to_owned())).expect("k"));
    let staging_id = staging.id();
    col.add_environment(staging);
    col.set_default_environment(Some(staging_id))
        .expect("default env");

    let pub_req = ApiRequest::new(
        "Public Health",
        HttpMethod::Get,
        "{{base_url}}/health/{{env_tag}}",
    )
    .expect("req");
    let mut sec_req =
        ApiRequest::new("Admin Endpoint", HttpMethod::Get, "{{base_url}}/admin").expect("req");
    sec_req.set_headers(vec![KeyValueEntry::new(
        "Authorization",
        "Bearer {{admin_token}}",
    )]);
    col.add_request(pub_req);
    col.add_request(sec_req);
    LocalCollectionStore::new(dir.path())
        .save(&col)
        .await
        .expect("save col");

    let ws = dir.path().to_str().unwrap().to_owned();

    // Act
    let pub_default = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "run".into(),
            "Public Health".into(),
            "--include-headers".into(),
        ],
        vec![],
        None,
    )
    .await;
    let pub_base = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "--format".into(),
            "json".into(),
            "run".into(),
            "Public Health".into(),
            "--base-only".into(),
        ],
        vec![],
        None,
    )
    .await;
    let sec_locked = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "run".into(),
            "Admin Endpoint".into(),
        ],
        vec![],
        None,
    )
    .await;
    let sec_unlocked = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "--format".into(),
            "json".into(),
            "run".into(),
            "Admin Endpoint".into(),
        ],
        vec![("HOPPER_MASTER_KEY".into(), "run-master-key".into())],
        None,
    )
    .await;
    let bad_proxy = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "run".into(),
            "Public Health".into(),
            "--proxy".into(),
            "http://user:pass@proxy.internal:8080".into(),
        ],
        vec![],
        None,
    )
    .await;

    // Assert
    assert_eq!(
        pub_default.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&pub_default)
    );
    assert!(stdout_str(&pub_default).contains("/health/staging"));
    assert!(stdout_str(&pub_default).contains("content-type: application/json"));

    assert_eq!(pub_base.status.code(), Some(0));
    let base_json: serde_json::Value = serde_json::from_str(&stdout_str(&pub_base)).expect("json");
    assert_eq!(base_json["schema_version"], 1);
    assert!(
        base_json["data"]["url"]
            .as_str()
            .unwrap()
            .contains("/health/base")
    );

    assert_eq!(sec_locked.status.code(), Some(1));
    assert!(stderr_str(&sec_locked).contains("vault is locked"));

    assert_eq!(
        sec_unlocked.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&sec_unlocked)
    );
    let sec_stdout = stdout_str(&sec_unlocked);
    let sec_stderr = stderr_str(&sec_unlocked);
    assert!(sec_stdout.contains(r#"\"authed\":true"#));
    assert!(!sec_stdout.contains("super-secret-admin-999"));
    assert!(!sec_stderr.contains("super-secret-admin-999"));

    assert_eq!(bad_proxy.status.code(), Some(2));
    assert!(stderr_str(&bad_proxy).contains("credentials"));

    assert_eq!(recorded.lock().unwrap().len(), 3);
}

/// Validates `specs/cli/headless-cli.md` (CLI-005).
#[tokio::test]
async fn cli_005_test_handles_locked_vault_inconclusive_fork_pr_env_all_envs_zero_tests_and_junit()
{
    // Arrange
    let (base_url, recorded) = spawn_http_server(|_m, path, raw| {
        let secret_ok = raw
            .to_ascii_lowercase()
            .contains("x-api-key: ci-secret-key-42");
        (
            200,
            "application/json",
            format!(r#"{{"path":"{path}","secret_ok":{secret_ok}}}"#).into_bytes(),
        )
    })
    .await;

    let dir = tempdir().expect("tempdir");
    let vault = init_workspace_vault(dir.path(), "ci-master-pass").await;
    let enc_key = vault.encrypt("ci-secret-key-42").await.expect("encrypt");

    let mut col = Collection::new("CI Suite").expect("col");
    col.upsert_base_environment_entry(
        EnvironmentEntry::plain("base_url", Some(base_url.clone())).expect("k"),
    );
    col.upsert_base_environment_entry(
        EnvironmentEntry::secret("api_key", Some(enc_key)).expect("k"),
    );

    let mut dev = Environment::new("Dev").expect("dev");
    dev.upsert_entry(EnvironmentEntry::plain("env_name", Some("dev".to_owned())).expect("k"));
    let mut staging = Environment::new("Staging").expect("staging");
    staging
        .upsert_entry(EnvironmentEntry::plain("env_name", Some("staging".to_owned())).expect("k"));
    col.add_environment(dev);
    col.add_environment(staging);

    let pub_req = ApiRequest::new(
        "Public Check",
        HttpMethod::Get,
        "{{base_url}}/pub/{{?env_name}}",
    )
    .expect("req");
    let pub_id = pub_req.id();
    let charge_req =
        ApiRequest::new("Create Charge", HttpMethod::Post, "{{base_url}}/charges").expect("req");
    let mut sec_req =
        ApiRequest::new("Secret Check", HttpMethod::Get, "{{base_url}}/sec").expect("req");
    sec_req.set_headers(vec![KeyValueEntry::new("X-Api-Key", "{{api_key}}")]);
    let no_test_req =
        ApiRequest::new("No Tests", HttpMethod::Get, "{{base_url}}/none").expect("req");

    let mut folder = Folder::new("Flows").expect("folder");
    let folder_id = folder.id();
    folder.add_request(pub_req);
    folder.add_request(charge_req);
    folder.add_request(sec_req);
    folder.add_request(no_test_req);
    col.add_folder(folder);

    let pub_suite = compile_script(&col, ScriptScope::Request(pub_id), "expect { code: 200 }")
        .expect("pub suite");
    col.find_request_mut(pub_id).unwrap().set_tests(pub_suite);

    let folder_suite = compile_script(
        &col,
        ScriptScope::Folder(folder_id),
        r#"
define charge_and_secret(ctx)
  use 'Create Charge'
  expect { code: 200 }
  use 'Secret Check'
  expect { code: 200, json: { '$.secret_ok': true } }
end
when charge_and_secret
"#,
    )
    .expect("folder suite");
    col.find_folder_mut(folder_id)
        .unwrap()
        .set_tests(folder_suite);

    LocalCollectionStore::new(dir.path())
        .save(&col)
        .await
        .expect("save col");

    let ws = dir.path().to_str().unwrap().to_owned();
    let junit_path = dir.path().join("nested/reports/hopper-junit.xml");
    let wrong_key_file = dir.path().join("wrong.key");
    std::fs::write(&wrong_key_file, "totally-wrong-key\n").expect("write wrong key");

    // Act (a): Fork-PR empty HOPPER_MASTER_KEY="" -> public passes, secret flow Inconclusive, exit 1.
    let fork_strict = run_bin_async(
        vec!["-w".into(), ws.clone(), "test".into()],
        vec![("HOPPER_MASTER_KEY".into(), String::new())],
        None,
    )
    .await;

    // Verify ZERO `/charges` calls occurred while locked!
    {
        let hits = recorded.lock().unwrap();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].1.starts_with("/pub"));
    }

    // Act (b): Fork-PR empty HOPPER_MASTER_KEY="" + --allow-inconclusive + --junit-output -> exit 0!
    let fork_allow = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "test".into(),
            "--allow-inconclusive".into(),
            "--junit-output".into(),
            junit_path.to_str().unwrap().to_owned(),
        ],
        vec![("HOPPER_MASTER_KEY".into(), String::new())],
        None,
    )
    .await;

    // Act (c): Explicit wrong key via --master-key-file -> fail fast exit 1.
    let wrong_key_out = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "--master-key-file".into(),
            wrong_key_file.to_str().unwrap().to_owned(),
            "test".into(),
        ],
        vec![],
        None,
    )
    .await;

    // Act (d): Valid key via --master-key-stdin + --all-envs -> runs Dev & Staging, exit 0!
    let unlocked_all_envs = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "--master-key-stdin".into(),
            "--format".into(),
            "json".into(),
            "test".into(),
            "--all-envs".into(),
        ],
        vec![],
        Some(b"ci-master-pass\n".to_vec()),
    )
    .await;

    // Act (e): Zero runnable tests -> exit 1 by default, exit 0 with --pass-with-no-tests.
    let zero_fail = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "test".into(),
            "-r".into(),
            "No Tests".into(),
        ],
        vec![],
        None,
    )
    .await;
    let zero_pass = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "test".into(),
            "-r".into(),
            "No Tests".into(),
            "--pass-with-no-tests".into(),
        ],
        vec![],
        None,
    )
    .await;

    // Assert
    assert_eq!(fork_strict.status.code(), Some(1));
    assert!(stdout_str(&fork_strict).contains("[PASS]"));
    assert!(stdout_str(&fork_strict).contains("[INCONCLUSIVE]"));

    assert_eq!(
        fork_allow.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&fork_allow)
    );
    assert!(stdout_str(&fork_allow).contains("1/2 passed, 0 failed, 1 inconclusive"));
    let junit_xml = std::fs::read_to_string(&junit_path).expect("read junit xml");
    assert!(junit_xml.contains("<testsuites "));
    assert!(junit_xml.contains(r#"<skipped type="Inconclusive""#));
    assert!(!junit_xml.contains("ci-secret-key-42"));

    assert_eq!(wrong_key_out.status.code(), Some(1));
    assert!(stderr_str(&wrong_key_out).contains("incorrect master key"));

    assert_eq!(
        unlocked_all_envs.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&unlocked_all_envs)
    );
    let json_text = stdout_str(&unlocked_all_envs);
    assert!(!json_text.contains("ci-secret-key-42"));
    let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("valid test json");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["data"]["suites"].as_array().unwrap().len(), 2);
    assert_eq!(parsed["data"]["passed_cases"], 4);
    assert_eq!(parsed["data"]["failed_cases"], 0);
    assert_eq!(parsed["data"]["inconclusive_cases"], 0);

    assert_eq!(zero_fail.status.code(), Some(1));
    assert_eq!(zero_pass.status.code(), Some(0));

    // Regression 1: Workspace-wide `test -e Staging` across multiple collections where Collection B
    // lacks `Staging` must fail pre-execution with exit 2 and send ZERO HTTP calls.
    let mut col_b = Collection::new("No Staging Env").expect("col b");
    let b_req =
        ApiRequest::new("B Ping", HttpMethod::Get, format!("{base_url}/b-ping")).expect("b req");
    let b_req_id = b_req.id();
    col_b.add_request(b_req);
    let b_suite = compile_script(
        &col_b,
        ScriptScope::Request(b_req_id),
        "expect { code: 200 }",
    )
    .expect("b suite");
    col_b.find_request_mut(b_req_id).unwrap().set_tests(b_suite);
    LocalCollectionStore::new(dir.path())
        .save(&col_b)
        .await
        .expect("save col b");

    let hits_before_bad_env = recorded.lock().unwrap().len();
    let bad_env_multi = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "test".into(),
            "-e".into(),
            "Staging".into(),
        ],
        vec![("HOPPER_MASTER_KEY".into(), "ci-master-pass".into())],
        None,
    )
    .await;
    assert_eq!(bad_env_multi.status.code(), Some(2));
    assert_eq!(
        recorded.lock().unwrap().len(),
        hits_before_bad_env,
        "failing env resolution on Collection B must not fire HTTP requests on Collection A"
    );

    // Regression 2: Workspace-wide `test` must exit 1 (not silently green) when a corrupt
    // `<uuid>.json` file exists in the workspace.
    let corrupt_path = dir.path().join(format!("{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&corrupt_path, "{corrupt").expect("write corrupt");
    let corrupt_test = run_bin_async(
        vec![
            "-w".into(),
            ws.clone(),
            "test".into(),
            "--allow-inconclusive".into(),
        ],
        vec![("HOPPER_MASTER_KEY".into(), "ci-master-pass".into())],
        None,
    )
    .await;
    assert_eq!(corrupt_test.status.code(), Some(1));
    assert!(stderr_str(&corrupt_test).contains("failed to load"));
}

/// Validates `specs/cli/headless-cli.md` (CLI-006).
#[tokio::test]
async fn cli_006_import_and_export_support_openapi_curl_stdin_remote_http_and_vault_safety() {
    // Arrange
    let openapi_yaml = r#"openapi: 3.0.3
info:
  title: Pet Store
  version: "1.0.0"
servers:
  - url: https://pets.example.com
paths:
  /pets:
    get:
      summary: List Pets
      responses:
        "200":
          description: ok
"#;
    let oversized_body = vec![b'a'; 11 * 1024 * 1024];
    let openapi_bytes = openapi_yaml.as_bytes().to_vec();

    let (base_url, _recorded) = spawn_http_server(move |_m, path, _raw| match path {
        "/openapi.yaml" => (200, "application/yaml", openapi_bytes.clone()),
        "/huge.yaml" => (200, "application/yaml", oversized_body.clone()),
        _ => (404, "text/plain", b"not found".to_vec()),
    })
    .await;

    let curl_cmd =
        "curl -X GET https://api.example.com/secret -H 'Authorization: Bearer literal-curl-tok-77'";

    // 1. NoVault workspace: --dry-run OpenAPI + cURL omits secret with warning.
    let no_vault_dir = tempdir().expect("no vault dir");
    let spec_file = no_vault_dir.path().join("petstore.yaml");
    std::fs::write(&spec_file, openapi_yaml).expect("write spec");
    let no_vault_ws = no_vault_dir.path().to_str().unwrap().to_owned();

    let dry_run = run_bin_async(
        vec![
            "-w".into(),
            no_vault_ws.clone(),
            "import".into(),
            spec_file.to_str().unwrap().to_owned(),
            "--dry-run".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(dry_run.status.code(), Some(0));
    assert!(stdout_str(&dry_run).contains("Would import (openapi)"));
    // Verify no `<uuid>.json` file was written on dry-run.
    let (cols_after_dry, _) = LocalCollectionStore::new(no_vault_dir.path())
        .list_resilient()
        .await
        .expect("list");
    assert!(cols_after_dry.is_empty());

    let curl_no_vault = run_bin_async(
        vec![
            "-w".into(),
            no_vault_ws.clone(),
            "import".into(),
            "-".into(),
            "--name".into(),
            "NoVault Curl".into(),
        ],
        vec![],
        Some(curl_cmd.as_bytes().to_vec()),
    )
    .await;
    assert_eq!(curl_no_vault.status.code(), Some(0));
    assert!(stderr_str(&curl_no_vault).contains("omitted because no workspace vault"));
    // Verify zero plaintext token on disk!
    for entry in std::fs::read_dir(no_vault_dir.path()).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            let content = std::fs::read_to_string(&p).unwrap();
            assert!(!content.contains("literal-curl-tok-77"));
        }
    }

    // 2. Vault workspace: LockedReadOnly rejects import; stdin conflict exits 2; Unlocked encrypts;
    //    remote HTTP import works while file:// exits 2 and >10 MiB exits 1; export is secret-free.
    let vault_dir = tempdir().expect("vault dir");
    let _vault = init_workspace_vault(vault_dir.path(), "imp-master-key").await;
    let vault_ws = vault_dir.path().to_str().unwrap().to_owned();

    let locked_imp = run_bin_async(
        vec!["-w".into(), vault_ws.clone(), "import".into(), "-".into()],
        vec![],
        Some(curl_cmd.as_bytes().to_vec()),
    )
    .await;
    assert_eq!(locked_imp.status.code(), Some(1));
    assert!(stderr_str(&locked_imp).contains("locked read-only"));

    let stdin_conflict = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "--master-key-stdin".into(),
            "import".into(),
            "-".into(),
        ],
        vec![],
        Some(curl_cmd.as_bytes().to_vec()),
    )
    .await;
    assert_eq!(stdin_conflict.status.code(), Some(2));
    assert!(stderr_str(&stdin_conflict).contains("cannot be combined"));

    let unlocked_curl = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "import".into(),
            "-".into(),
            "--name".into(),
            "Secured Curl".into(),
        ],
        vec![("HOPPER_MASTER_KEY".into(), "imp-master-key".into())],
        Some(curl_cmd.as_bytes().to_vec()),
    )
    .await;
    assert_eq!(
        unlocked_curl.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&unlocked_curl)
    );

    // Verify encrypted secret is stored (AuthValue::Secret(Some(_))) and zero plaintext on disk.
    let (vault_cols, _) = LocalCollectionStore::new(vault_dir.path())
        .list_resilient()
        .await
        .expect("list vault cols");
    let secured_col = vault_cols
        .iter()
        .find(|c| c.name() == "Secured Curl")
        .expect("secured col");
    assert!(
        secured_col.requests()[0]
            .auth()
            .encrypted_secret()
            .is_some()
    );
    let disk_raw =
        std::fs::read_to_string(vault_dir.path().join(format!("{}.json", secured_col.id())))
            .unwrap();
    assert!(!disk_raw.contains("literal-curl-tok-77"));

    // Remote HTTP import succeeds, file:// exits 2, oversized >10 MiB exits 1.
    let remote_ok = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "import".into(),
            format!("{base_url}/openapi.yaml"),
            "--name".into(),
            "Remote Pets".into(),
        ],
        vec![("HOPPER_MASTER_KEY".into(), "imp-master-key".into())],
        None,
    )
    .await;
    assert_eq!(
        remote_ok.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&remote_ok)
    );
    assert!(stdout_str(&remote_ok).contains("Remote Pets"));

    let bad_scheme = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "import".into(),
            "file:///etc/hosts".into(),
        ],
        vec![("HOPPER_MASTER_KEY".into(), "imp-master-key".into())],
        None,
    )
    .await;
    assert_eq!(bad_scheme.status.code(), Some(2));
    assert!(stderr_str(&bad_scheme).contains("unsupported URL scheme"));

    let huge_fail = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "import".into(),
            format!("{base_url}/huge.yaml"),
        ],
        vec![("HOPPER_MASTER_KEY".into(), "imp-master-key".into())],
        None,
    )
    .await;
    assert_eq!(huge_fail.status.code(), Some(1));

    // Export Secured Curl as secret-free `.hopper.json` to file and stdout.
    let export_file = vault_dir.path().join("exports/secured.hopper.json");
    let export_out = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "--format".into(),
            "json".into(),
            "export".into(),
            "Secured Curl".into(),
            "-o".into(),
            export_file.to_str().unwrap().to_owned(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        export_out.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&export_out)
    );
    let exported_raw = std::fs::read_to_string(&export_file).expect("read export");
    assert!(!exported_raw.contains("literal-curl-tok-77"));
    assert!(exported_raw.contains("Secured Curl"));
    let export_meta: serde_json::Value =
        serde_json::from_str(&stdout_str(&export_out)).expect("export json");
    assert_eq!(export_meta["schema_version"], 1);
    assert_eq!(export_meta["data"]["auth_secrets_stripped"], 1);

    // Regression: blank `--name` exits 2, `--dry-run` warns on LockedReadOnly, and multiline curl
    // (`curl\n  ...`) is auto-detected.
    let blank_name = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "import".into(),
            "-".into(),
            "--name".into(),
            "   ".into(),
        ],
        vec![],
        Some(b"curl\n  https://api.example.com/multi".to_vec()),
    )
    .await;
    assert_eq!(blank_name.status.code(), Some(2));

    let dry_locked = run_bin_async(
        vec![
            "-w".into(),
            vault_ws.clone(),
            "import".into(),
            "-".into(),
            "--dry-run".into(),
        ],
        vec![],
        Some(b"curl\n  https://api.example.com/multi".to_vec()),
    )
    .await;
    assert_eq!(dry_locked.status.code(), Some(0));
    assert!(stdout_str(&dry_locked).contains("Would import (curl)"));
    assert!(stderr_str(&dry_locked).contains("locked read-only"));
}

/// Validates `specs/cli/headless-cli.md` (CLI-007).
#[tokio::test]
async fn cli_007_collection_folder_request_authoring_assertions_and_safe_delete() {
    // Arrange
    let dir = tempdir().expect("tempdir");
    let ws = dir.path().to_str().unwrap().to_owned();

    // Act — Create collection, list, rename, add folders (nested), add/update request, add assertions.
    let created = run_bin(
        &[
            "-w",
            &ws,
            "--format",
            "json",
            "collection",
            "create",
            "Billing",
            "--description",
            "Billing endpoints",
        ],
        &[],
        None,
    );
    assert_eq!(
        created.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&created)
    );
    let created_json: serde_json::Value = serde_json::from_str(&stdout_str(&created)).unwrap();
    assert_eq!(created_json["schema_version"], 1);
    assert_eq!(created_json["data"]["name"], "Billing");

    let listed = run_bin(&["-w", &ws, "collection", "list"], &[], None);
    assert_eq!(listed.status.code(), Some(0));
    assert!(stdout_str(&listed).contains("Billing"));

    let renamed = run_bin(
        &["-w", &ws, "collection", "rename", "Billing", "Billing API"],
        &[],
        None,
    );
    assert_eq!(renamed.status.code(), Some(0));

    let add_root_folder = run_bin(&["-w", &ws, "folder", "add", "Invoices"], &[], None);
    assert_eq!(add_root_folder.status.code(), Some(0));
    let add_sub_folder = run_bin(
        &["-w", &ws, "folder", "add", "V1", "--parent", "Invoices"],
        &[],
        None,
    );
    assert_eq!(add_sub_folder.status.code(), Some(0));
    let rename_folder = run_bin(
        &["-w", &ws, "folder", "rename", "Invoices/V1", "V2"],
        &[],
        None,
    );
    assert_eq!(rename_folder.status.code(), Some(0));

    let add_req = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "add",
            "Create Invoice",
            "-f",
            "Invoices/V2",
            "-X",
            "POST",
            "--url",
            "https://billing.test/invoices",
            "-H",
            "X-Region: eu",
            "--body",
            r#"{"amount":100}"#,
        ],
        &[],
        None,
    );
    assert_eq!(
        add_req.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&add_req)
    );

    let upd_req = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "update",
            "Create Invoice",
            "--url",
            "https://billing.test/v2/invoices",
        ],
        &[],
        None,
    );
    assert_eq!(upd_req.status.code(), Some(0));

    // Regression: `--content-type` alone updates existing text body content-type (exit 0),
    // and exits 2 when targeting a request with no text body.
    let upd_ct = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "update",
            "Create Invoice",
            "--content-type",
            "application/merge-patch+json",
        ],
        &[],
        None,
    );
    assert_eq!(upd_ct.status.code(), Some(0));
    let (cols_after_ct, _) = LocalCollectionStore::new(dir.path())
        .list_resilient()
        .await
        .expect("list");
    let inv_req = &cols_after_ct[0].folders()[0].folders()[0].requests()[0];
    assert!(matches!(
        inv_req.body(),
        hopper_core::RequestBody::Text {
            content_type: Some(ct),
            ..
        } if ct == "application/merge-patch+json"
    ));

    assert_eq!(
        run_bin(
            &[
                "-w",
                &ws,
                "request",
                "add",
                "Bodyless Ping",
                "--url",
                "https://billing.test/ping",
            ],
            &[],
            None,
        )
        .status
        .code(),
        Some(0)
    );
    let ct_on_none = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "update",
            "Bodyless Ping",
            "--content-type",
            "application/json",
        ],
        &[],
        None,
    );
    assert_eq!(ct_on_none.status.code(), Some(2));
    assert_eq!(
        run_bin(
            &["-w", &ws, "request", "delete", "Bodyless Ping"],
            &[],
            None,
        )
        .status
        .code(),
        Some(0)
    );

    // Regression: stray or conflicting path matcher flags on `request assert add` exit 2.
    let stray_matcher = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "assert",
            "add",
            "Create Invoice",
            "--status",
            "200",
            "--equals",
            "200",
        ],
        &[],
        None,
    );
    assert_eq!(stray_matcher.status.code(), Some(2));

    let conflict_matcher = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "assert",
            "add",
            "Create Invoice",
            "--json",
            "$.ok",
            "--equals",
            "true",
            "--contains",
            "tr",
        ],
        &[],
        None,
    );
    assert_eq!(conflict_matcher.status.code(), Some(2));

    let assert_status = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "assert",
            "add",
            "Create Invoice",
            "--status",
            "200..299",
        ],
        &[],
        None,
    );
    assert_eq!(assert_status.status.code(), Some(0));

    let assert_json = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "assert",
            "add",
            "Create Invoice",
            "--json",
            "$.ok",
            "--equals",
            "true",
        ],
        &[],
        None,
    );
    assert_eq!(assert_json.status.code(), Some(0));

    // Add a folder DSL referencing `Create Invoice`, then test safe delete vs --dry-run vs --prune-broken.
    let folder_dsl = "define inv_flow(ctx)\n  use 'Create Invoice'\n  expect { code: 200 }\nend\nwhen inv_flow\n";
    let set_script = run_bin(
        &["-w", &ws, "script", "set", "-f", "Invoices", "--stdin"],
        &[],
        Some(folder_dsl.as_bytes()),
    );
    assert_eq!(
        set_script.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&set_script)
    );

    // Safe delete blocked with exit 1 & MutationImpact report.
    let blocked_del = run_bin(
        &["-w", &ws, "request", "delete", "Create Invoice"],
        &[],
        None,
    );
    assert_eq!(blocked_del.status.code(), Some(1));
    assert!(stdout_str(&blocked_del).contains("Broken test references"));

    // Dry-run succeeds with exit 0 and does not delete.
    let dry_del = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "delete",
            "Create Invoice",
            "--dry-run",
        ],
        &[],
        None,
    );
    assert_eq!(dry_del.status.code(), Some(0));
    assert!(stdout_str(&dry_del).contains("Would delete"));

    // Delete with --prune-broken removes request and prunes the broken folder case cleanly.
    let prune_del = run_bin(
        &[
            "-w",
            &ws,
            "request",
            "delete",
            "Create Invoice",
            "--prune-broken",
        ],
        &[],
        None,
    );
    assert_eq!(prune_del.status.code(), Some(0));
    assert!(stdout_str(&prune_del).contains("Pruned"));

    // Folder delete works cleanly now.
    let del_folder = run_bin(&["-w", &ws, "folder", "delete", "Invoices"], &[], None);
    assert_eq!(del_folder.status.code(), Some(0));

    // LockedReadOnly rejects collection delete / mutations with exit 1.
    let _vault = init_workspace_vault(dir.path(), "crud-master").await;
    let locked_create = run_bin(&["-w", &ws, "collection", "create", "Blocked"], &[], None);
    assert_eq!(locked_create.status.code(), Some(1));

    // Collection delete requires --yes unless --dry-run, then succeeds when unlocked.
    let no_yes = run_bin(
        &["-w", &ws, "collection", "delete", "Billing API"],
        &[("HOPPER_MASTER_KEY", "crud-master")],
        None,
    );
    assert_eq!(no_yes.status.code(), Some(2));

    let del_col = run_bin(
        &["-w", &ws, "collection", "delete", "Billing API", "--yes"],
        &[("HOPPER_MASTER_KEY", "crud-master")],
        None,
    );
    assert_eq!(del_col.status.code(), Some(0));
}

/// Validates `specs/cli/headless-cli.md` (CLI-008).
#[tokio::test]
async fn cli_008_env_management_supports_scopes_and_secret_safe_stdin_encryption() {
    // Arrange
    let dir = tempdir().expect("tempdir");
    let ws = dir.path().to_str().unwrap().to_owned();

    assert_eq!(
        run_bin(&["-w", &ws, "collection", "create", "EnvTest"], &[], None)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(&["-w", &ws, "folder", "add", "Payments"], &[], None)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(&["-w", &ws, "env", "create", "Staging"], &[], None)
            .status
            .code(),
        Some(0)
    );

    // Setting a secret in NoVault fails with exit 1.
    let no_vault_sec = run_bin(
        &[
            "-w",
            &ws,
            "env",
            "set",
            "api_key",
            "--secret",
            "--value-stdin",
        ],
        &[],
        Some(b"secret-tok\n"),
    );
    assert_eq!(no_vault_sec.status.code(), Some(1));

    // Passing --secret with --value in argv is rejected with exit 2.
    let argv_sec = run_bin(
        &[
            "-w", &ws, "env", "set", "api_key", "--secret", "--value", "nope",
        ],
        &[],
        None,
    );
    assert_eq!(argv_sec.status.code(), Some(2));

    // Regression: conflicting `--value` + `--value-stdin` and `--ask-value` without `--secret` exit 2.
    let val_conflict = run_bin(
        &[
            "-w",
            &ws,
            "env",
            "set",
            "foo",
            "--value",
            "bar",
            "--value-stdin",
        ],
        &[],
        Some(b"baz\n"),
    );
    assert_eq!(val_conflict.status.code(), Some(2));

    let plain_ask = run_bin(&["-w", &ws, "env", "set", "foo", "--ask-value"], &[], None);
    assert_eq!(plain_ask.status.code(), Some(2));

    // Initialize vault, then test LockedReadOnly, stdin conflict, and Unlocked writes.
    let _vault = init_workspace_vault(dir.path(), "env-master").await;

    let locked_set = run_bin(
        &[
            "-w",
            &ws,
            "env",
            "set",
            "base_url",
            "--value",
            "https://a.test",
        ],
        &[],
        None,
    );
    assert_eq!(locked_set.status.code(), Some(1));

    let stdin_conflict = run_bin(
        &[
            "-w",
            &ws,
            "--master-key-stdin",
            "env",
            "set",
            "api_key",
            "--secret",
            "--value-stdin",
        ],
        &[],
        Some(b"env-master\n"),
    );
    assert_eq!(stdin_conflict.status.code(), Some(2));

    // Unlocked: set plain Base var, Named Staging var, Folder override, encrypted secret, default env.
    let env_auth = [("HOPPER_MASTER_KEY", "env-master")];
    assert_eq!(
        run_bin(
            &[
                "-w",
                &ws,
                "env",
                "set",
                "base_url",
                "--value",
                "https://base.test"
            ],
            &env_auth,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &[
                "-w",
                &ws,
                "env",
                "set",
                "base_url",
                "-e",
                "Staging",
                "--value",
                "https://staging.test",
            ],
            &env_auth,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &[
                "-w", &ws, "env", "set", "route", "-f", "Payments", "--value", "/pay",
            ],
            &env_auth,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    let set_secret = run_bin(
        &[
            "-w",
            &ws,
            "env",
            "set",
            "api_key",
            "--secret",
            "--value-stdin",
        ],
        &env_auth,
        Some(b"ultra-hidden-env-secret-88\n"),
    );
    assert_eq!(
        set_secret.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&set_secret)
    );
    assert!(!stdout_str(&set_secret).contains("ultra-hidden-env-secret-88"));

    assert_eq!(
        run_bin(&["-w", &ws, "env", "default", "Staging"], &env_auth, None)
            .status
            .code(),
        Some(0)
    );

    // Verify `env list` masks secret as `[SECRET]` and zero plaintext exists on disk.
    let listed = run_bin(&["-w", &ws, "--format", "json", "env", "list"], &[], None);
    assert_eq!(listed.status.code(), Some(0));
    let listed_str = stdout_str(&listed);
    assert!(listed_str.contains("[SECRET]"));
    assert!(!listed_str.contains("ultra-hidden-env-secret-88"));
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("json") {
            let raw = std::fs::read_to_string(&p).unwrap();
            assert!(!raw.contains("ultra-hidden-env-secret-88"));
        }
    }

    // Unset base_url cleanly.
    let unset_out = run_bin(&["-w", &ws, "env", "unset", "base_url"], &env_auth, None);
    assert_eq!(unset_out.status.code(), Some(0));
}

/// Validates `specs/cli/headless-cli.md` (CLI-009).
#[tokio::test]
async fn cli_009_script_commands_compile_validate_format_guard_parents_and_print_dsl_help() {
    // Arrange
    let dir = tempdir().expect("tempdir");
    let ws = dir.path().to_str().unwrap().to_owned();

    assert_eq!(
        run_bin(&["-w", &ws, "collection", "create", "Scripted"], &[], None)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(&["-w", &ws, "folder", "add", "Accounts"], &[], None)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &[
                "-w",
                &ws,
                "request",
                "add",
                "Create Account",
                "-f",
                "Accounts",
                "-X",
                "POST",
                "--url",
                "https://api.test/accounts",
            ],
            &[],
            None,
        )
        .status
        .code(),
        Some(0)
    );

    // Act — set Request helper via --stdin and Folder workflow via --file.
    let req_dsl = "define create_acc(ctx)\n  expect { code: 200 }\nend\n";
    let set_req = run_bin(
        &[
            "-w",
            &ws,
            "script",
            "set",
            "-r",
            "Create Account",
            "--stdin",
        ],
        &[],
        Some(req_dsl.as_bytes()),
    );
    assert_eq!(
        set_req.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&set_req)
    );

    let folder_file = dir.path().join("accounts.hopper");
    std::fs::write(
        &folder_file,
        "define flow(ctx)\n  when create_acc\nend\nwhen flow\n",
    )
    .expect("write dsl");
    let set_folder = run_bin(
        &[
            "-w",
            &ws,
            "script",
            "set",
            "-f",
            "Accounts",
            "--file",
            folder_file.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_eq!(
        set_folder.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&set_folder)
    );

    // `script get`, `script check`, `script format`
    let get_out = run_bin(&["-w", &ws, "script", "get", "-f", "Accounts"], &[], None);
    assert_eq!(get_out.status.code(), Some(0));
    assert!(stdout_str(&get_out).contains("when create_acc"));

    let check_out = run_bin(&["-w", &ws, "script", "check", "-f", "Accounts"], &[], None);
    assert_eq!(check_out.status.code(), Some(0));

    let fmt_out = run_bin(
        &["-w", &ws, "script", "format", "-f", "Accounts"],
        &[],
        None,
    );
    assert_eq!(fmt_out.status.code(), Some(0));
    assert!(stdout_str(&fmt_out).contains("define flow(ctx)"));

    // Invalid DSL syntax exits 2 with line/column span.
    let bad_dsl = run_bin(
        &["-w", &ws, "script", "set", "-f", "Accounts", "--stdin"],
        &[],
        Some(b"define broken(ctx)\n  expect { code: }\nend\n"),
    );
    assert_eq!(bad_dsl.status.code(), Some(2));

    // Renaming `create_acc` on the Request while Folder `Accounts` references it fails pre-save (exit 1).
    let orphan_edit = run_bin(
        &[
            "-w",
            &ws,
            "script",
            "set",
            "-r",
            "Create Account",
            "--stdin",
        ],
        &[],
        Some(b"define renamed_acc(ctx)\n  expect { code: 200 }\nend\n"),
    );
    assert_eq!(orphan_edit.status.code(), Some(1));
    assert!(stderr_str(&orphan_edit).contains("would break"));

    // Regression: `script format --stdin --write` also enforces the upward parent-reference guard.
    let orphan_fmt_write = run_bin(
        &[
            "-w",
            &ws,
            "script",
            "format",
            "-r",
            "Create Account",
            "--stdin",
            "--write",
        ],
        &[],
        Some(b"define renamed_acc(ctx)\n  expect { code: 200 }\nend\n"),
    );
    assert_eq!(orphan_fmt_write.status.code(), Some(1));
    assert!(stderr_str(&orphan_fmt_write).contains("would break"));

    // Regression: `script check -f Accounts` stays green even if an unrelated sibling folder has
    // a Force-broken reference.
    assert_eq!(
        run_bin(&["-w", &ws, "folder", "add", "BrokenSibling"], &[], None)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &[
                "-w",
                &ws,
                "request",
                "add",
                "Temp Req",
                "-f",
                "BrokenSibling",
                "--url",
                "https://api.test/temp",
            ],
            &[],
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &["-w", &ws, "script", "set", "-f", "BrokenSibling", "--stdin"],
            &[],
            Some(b"define brok(ctx)\n  use 'Temp Req'\n  expect { code: 200 }\nend\nwhen brok\n"),
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &["-w", &ws, "request", "delete", "Temp Req", "--force"],
            &[],
            None,
        )
        .status
        .code(),
        Some(0)
    );
    let scoped_check_ok = run_bin(&["-w", &ws, "script", "check", "-f", "Accounts"], &[], None);
    assert_eq!(
        scoped_check_ok.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&scoped_check_ok)
    );

    // `dsl-help` in text & JSON modes (verifying raw-byte `size:` & `[200, 201]` status syntax).
    let help_text = run_bin(&["dsl-help"], &[], None);
    assert_eq!(help_text.status.code(), Some(0));
    let help_str = stdout_str(&help_text);
    assert!(help_str.contains("Hopper Declarative Test DSL"));
    assert!(help_str.contains("[200, 201]"));
    assert!(help_str.contains("< 65536"));
    assert!(!help_str.contains("64KB"));

    let check_size_and_list = run_bin(
        &[
            "-w",
            &ws,
            "script",
            "check",
            "-r",
            "Create Account",
            "--stdin",
        ],
        &[],
        Some(b"define create_acc(ctx)\n  expect { code: [200, 201], size: < 65536 }\nend\n"),
    );
    assert_eq!(
        check_size_and_list.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&check_size_and_list)
    );

    let help_json = run_bin(&["--format", "json", "dsl-help"], &[], None);
    assert_eq!(help_json.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_str(&help_json)).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["command"], "dsl-help");
}

/// Validates `specs/cli/headless-cli.md` (CLI-010).
#[tokio::test]
async fn cli_010_tree_move_impact_analysis_force_and_prune_work_across_collections() {
    // Arrange
    let dir = tempdir().expect("tempdir");
    let ws = dir.path().to_str().unwrap().to_owned();
    let _vault = init_workspace_vault(dir.path(), "tree-master").await;
    let env_auth = [("HOPPER_MASTER_KEY", "tree-master")];

    assert_eq!(
        run_bin(
            &["-w", &ws, "collection", "create", "Source"],
            &env_auth,
            None
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &["-w", &ws, "collection", "create", "Target"],
            &env_auth,
            None
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &["-w", &ws, "folder", "add", "Origin", "-c", "Source"],
            &env_auth,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &["-w", &ws, "folder", "add", "Archive", "-c", "Target"],
            &env_auth,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &[
                "-w",
                &ws,
                "request",
                "add",
                "Movable Req",
                "-c",
                "Source",
                "-f",
                "Origin",
                "--url",
                "https://src.test/move",
            ],
            &env_auth,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    let dsl = "define origin_flow(ctx)\n  use 'Movable Req'\n  expect { code: 200 }\nend\nwhen origin_flow\n";
    assert_eq!(
        run_bin(
            &[
                "-w", &ws, "script", "set", "-c", "Source", "-f", "Origin", "--stdin"
            ],
            &env_auth,
            Some(dsl.as_bytes()),
        )
        .status
        .code(),
        Some(0)
    );

    // Act 1: --dry-run reports broken ref impact without writing disk.
    let dry_move = run_bin(
        &[
            "-w",
            &ws,
            "--format",
            "json",
            "tree",
            "move",
            "-c",
            "Source",
            "-r",
            "Movable Req",
            "--to-collection",
            "Target",
            "--to-folder",
            "Archive",
            "--dry-run",
        ],
        &env_auth,
        None,
    );
    assert_eq!(dry_move.status.code(), Some(0));
    let dry_json: serde_json::Value = serde_json::from_str(&stdout_str(&dry_move)).unwrap();
    assert_eq!(dry_json["data"]["dry_run"], true);
    assert_eq!(
        dry_json["data"]["impact"]["broken_test_refs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Act 2: Unforced move fails with exit 1 without mutating disk.
    let blocked_move = run_bin(
        &[
            "-w",
            &ws,
            "tree",
            "move",
            "-c",
            "Source",
            "-r",
            "Movable Req",
            "--to-collection",
            "Target",
            "--to-folder",
            "Archive",
        ],
        &env_auth,
        None,
    );
    assert_eq!(blocked_move.status.code(), Some(1));

    // Act 3: --force commits cross-collection move leaving Source's parent test broken.
    let forced_move = run_bin(
        &[
            "-w",
            &ws,
            "tree",
            "move",
            "-c",
            "Source",
            "-r",
            "Movable Req",
            "--to-collection",
            "Target",
            "--to-folder",
            "Archive",
            "--force",
        ],
        &env_auth,
        None,
    );
    assert_eq!(
        forced_move.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&forced_move)
    );

    // `validate` detects the broken reference (exit 1) and suggests `tree prune --dry-run`.
    let val_broken = run_bin(&["-w", &ws, "validate"], &[], None);
    assert_eq!(val_broken.status.code(), Some(1));
    assert!(stdout_str(&val_broken).contains("broken_test_ref"));

    // Act 4: `tree prune --dry-run` previews without mutating, then `tree prune` cleans it up!
    let dry_prune = run_bin(&["-w", &ws, "tree", "prune", "--dry-run"], &env_auth, None);
    assert_eq!(dry_prune.status.code(), Some(0));
    assert!(stdout_str(&dry_prune).contains("Would prune"));
    assert_eq!(
        run_bin(&["-w", &ws, "validate"], &[], None).status.code(),
        Some(1)
    );

    let apply_prune = run_bin(&["-w", &ws, "tree", "prune"], &env_auth, None);
    assert_eq!(apply_prune.status.code(), Some(0));
    assert!(stdout_str(&apply_prune).contains("Pruned"));

    // Workspace is completely clean now (`validate` exits 0)!
    let val_clean = run_bin(&["-w", &ws, "validate"], &[], None);
    assert_eq!(
        val_clean.status.code(),
        Some(0),
        "stdout: {}",
        stdout_str(&val_clean)
    );
}

/// Validates `specs/cli/headless-cli.md` (CLI-011).
#[tokio::test]
async fn cli_011_vault_status_init_orphan_guard_and_verify() {
    // Arrange — empty workspace (`no_vault`)
    let dir = tempdir().expect("tempdir");
    let ws = dir.path().to_str().unwrap().to_owned();

    let status_empty = run_bin(
        &["-w", &ws, "--format", "json", "vault", "status"],
        &[],
        None,
    );
    assert_eq!(status_empty.status.code(), Some(0));
    let st_json: serde_json::Value = serde_json::from_str(&stdout_str(&status_empty)).unwrap();
    assert_eq!(st_json["data"]["status"], "no_vault");

    // Initialize vault via --master-key-stdin.
    let init_ok = run_bin(
        &["-w", &ws, "--master-key-stdin", "vault", "init"],
        &[],
        Some(b"vault-cmd-secret\n"),
    );
    assert_eq!(
        init_ok.status.code(),
        Some(0),
        "stderr: {}",
        stderr_str(&init_ok)
    );

    // Refuses to overwrite existing vault.json!
    let init_again = run_bin(
        &["-w", &ws, "--master-key-stdin", "vault", "init"],
        &[],
        Some(b"other-key\n"),
    );
    assert_eq!(init_again.status.code(), Some(1));
    assert!(stderr_str(&init_again).contains("refusing to overwrite"));

    // `vault status` reports `locked_read_only` without key, `unlocked` with key.
    let st_locked = run_bin(
        &["-w", &ws, "--format", "json", "vault", "status"],
        &[],
        None,
    );
    let st_locked_json: serde_json::Value = serde_json::from_str(&stdout_str(&st_locked)).unwrap();
    assert_eq!(st_locked_json["data"]["status"], "locked_read_only");

    // `vault verify` fails on wrong key, succeeds on valid key without echoing key.
    let verify_bad = run_bin(
        &["-w", &ws, "--master-key-stdin", "vault", "verify"],
        &[],
        Some(b"wrong-key\n"),
    );
    assert_eq!(verify_bad.status.code(), Some(1));

    let key_file = dir.path().join("mk.txt");
    std::fs::write(&key_file, "vault-cmd-secret\n").expect("write key");
    let verify_ok = run_bin(
        &[
            "-w",
            &ws,
            "--master-key-file",
            key_file.to_str().unwrap(),
            "vault",
            "verify",
        ],
        &[],
        None,
    );
    assert_eq!(verify_ok.status.code(), Some(0));
    assert!(!stdout_str(&verify_ok).contains("vault-cmd-secret"));

    // Orphan-secret guard (`UI-015` parity): store an encrypted secret, delete vault.json,
    // verify `vault init` refuses to create a new vault over orphaned ciphertexts!
    assert_eq!(
        run_bin(
            &["-w", &ws, "collection", "create", "OrphanCheck"],
            &[("HOPPER_MASTER_KEY", "vault-cmd-secret")],
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_bin(
            &["-w", &ws, "env", "set", "tok", "--secret", "--value-stdin"],
            &[("HOPPER_MASTER_KEY", "vault-cmd-secret")],
            Some(b"secret-payload\n"),
        )
        .status
        .code(),
        Some(0)
    );
    std::fs::remove_file(dir.path().join("vault.json")).expect("remove vault.json");

    let orphan_init = run_bin(
        &["-w", &ws, "--master-key-stdin", "vault", "init"],
        &[],
        Some(b"brand-new-key\n"),
    );
    assert_eq!(orphan_init.status.code(), Some(1));
    assert!(stderr_str(&orphan_init).contains("encrypted secret"));

    // Regression: `vault init` also refuses when an unreadable/corrupt `<uuid>.json` file exists
    // (which could itself contain encrypted secrets).
    let corrupt_dir = tempdir().expect("corrupt dir");
    let corrupt_ws = corrupt_dir.path().to_str().unwrap().to_owned();
    std::fs::write(
        corrupt_dir
            .path()
            .join(format!("{}.json", uuid::Uuid::new_v4())),
        "{not valid json",
    )
    .expect("write corrupt");
    let corrupt_init = run_bin(
        &["-w", &corrupt_ws, "--master-key-stdin", "vault", "init"],
        &[],
        Some(b"brand-new-key\n"),
    );
    assert_eq!(corrupt_init.status.code(), Some(1));
    assert!(stderr_str(&corrupt_init).contains("failed to load"));
}
