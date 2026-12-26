use hopper_core::env::{Environment, EnvironmentEntry, resolve_environment_for_collection};
use hopper_core::model::Collection;
use hopper_core::secrets::InMemorySecretVault;

use hopper_core::*;

/// Validates `specs/requests/request-execution.md` (REQ-002).
#[tokio::test]
async fn req_002_chained_variables_resolve_and_cycles_are_detected() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let mut collection = Collection::new("Chain Test").expect("valid collection");

    let mut ok_env = Environment::new("Chained").expect("valid env");
    ok_env.upsert_entry(
        EnvironmentEntry::plain("host", Some("api.example.com".to_owned())).expect("valid key"),
    );
    ok_env.upsert_entry(
        EnvironmentEntry::plain("origin", Some("https://{{host}}".to_owned())).expect("valid key"),
    );
    ok_env.upsert_entry(
        EnvironmentEntry::plain("endpoint", Some("{{origin}}/v1".to_owned())).expect("valid key"),
    );
    let ok_env_id = ok_env.id();
    collection.add_environment(ok_env);

    let mut cyclic_env = Environment::new("Cyclic").expect("valid env");
    cyclic_env
        .upsert_entry(EnvironmentEntry::plain("a", Some("{{b}}".to_owned())).expect("valid key"));
    cyclic_env
        .upsert_entry(EnvironmentEntry::plain("b", Some("{{a}}".to_owned())).expect("valid key"));
    let cyclic_env_id = cyclic_env.id();
    collection.add_environment(cyclic_env);

    let resolved_ok = resolve_environment_for_collection(&collection, Some(ok_env_id), &vault)
        .await
        .expect("resolve chained env");
    let resolved_cycle =
        resolve_environment_for_collection(&collection, Some(cyclic_env_id), &vault)
            .await
            .expect("resolve cyclic env");

    // Act
    let mut ok_issues = Vec::new();
    let expanded = expand_template("{{endpoint}}/users", "url", &resolved_ok, &mut ok_issues);

    let mut cycle_issues = Vec::new();
    let _ = expand_template("{{a}}", "url", &resolved_cycle, &mut cycle_issues);

    // Assert
    assert!(ok_issues.is_empty());
    assert_eq!(expanded.value, "https://api.example.com/v1/users");
    assert!(!expanded.contains_secret);
    assert_eq!(
        cycle_issues,
        vec![ValidationIssue::CyclicVariableReference {
            field: "url".to_owned(),
            chain: vec!["a".to_owned(), "b".to_owned(), "a".to_owned()],
        }]
    );
}
