use hopper_core::*;

/// Validates `specs/requests/request-execution.md` (REQ-012).
#[test]
fn req_012_xml_validation_and_pretty_formatting() {
    // Arrange
    let compact =
        r#"<?xml version="1.0"?><order id="42"><item sku="A1">Widget</item><empty/></order>"#;
    let with_doctype = r#"<!DOCTYPE order [ <!ENTITY brand "Hopper"> ]><order id="1"/>"#;
    let broken = "<order><item>Widget</order>";
    let bad_attr = "<order =bad/>";
    let bad_comment = "<!--><order/>";
    let bad_pi = "<?><order/>";

    // Act
    let valid = validate_xml(compact);
    let doctype_valid = validate_xml(with_doctype);
    let formatted = format_xml_pretty(compact).expect("format valid xml");
    let invalid_err = validate_xml(broken).unwrap_err();
    let bad_attr_err = validate_xml(bad_attr).unwrap_err();
    let bad_comment_err = validate_xml(bad_comment).unwrap_err();
    let bad_pi_err = validate_xml(bad_pi).unwrap_err();

    // Assert
    assert!(valid.is_ok());
    assert!(doctype_valid.is_ok());
    assert_eq!(
        formatted,
        "<?xml version=\"1.0\"?>\n<order id=\"42\">\n  <item sku=\"A1\">Widget</item>\n  <empty/>\n</order>"
    );
    assert!(invalid_err.contains("mismatched closing tag"));
    assert!(bad_attr_err.contains("invalid XML attribute"));
    assert!(bad_comment_err.contains("unclosed XML comment"));
    assert!(bad_pi_err.contains("unclosed XML processing instruction"));
}
