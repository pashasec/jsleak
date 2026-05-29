"""Unit tests for the pure-function extractor."""

from jsleak.extractor import extract


def test_aws_access_key_detected():
    js = "var cfg = { key: 'AKIAZ4RM6DEADBEEFXYZ' };"
    findings = extract(js, "https://x/y.js")
    names = {f.name for f in findings}
    assert "aws_access_key_id" in names


def test_aws_docs_example_suppressed():
    # The canonical AWS docs example must NOT trigger.
    js = "var key = 'AKIAIOSFODNN7EXAMPLE';"
    findings = extract(js, "https://x/y.js")
    assert all(f.name != "aws_access_key_id" for f in findings)


def test_slack_webhook_detected():
    js = 'var hook = "https://hooks.slack.com/services/T01ABCDEF/B01GHIJKL/abcdefghij1234567890";'
    findings = extract(js, "https://x/y.js")
    assert any(f.name == "slack_webhook" and f.severity == "HIGH" for f in findings)


def test_stripe_test_key_suppressed():
    js = "var k = 'pk_test_abcdefghijklmnopqrstuvwx';"
    findings = extract(js, "https://x/y.js")
    assert all(f.name != "stripe_publishable" for f in findings)


def test_jwt_detected():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    findings = extract(f"x = '{jwt}'", "https://x/y.js")
    assert any(f.name == "jwt" for f in findings)


def test_private_key_pem():
    js = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
    findings = extract(js, "https://x/y.js")
    assert any(f.name == "private_key_pem" and f.severity == "HIGH" for f in findings)


def test_endpoint_discovery():
    js = 'fetch("/api/v2/users/me"); fetch("/internal/admin/flush");'
    findings = extract(js, "https://x/y.js")
    paths = {f.value for f in findings if f.name == "api_path"}
    assert "/api/v2/users/me" in paths
    assert "/internal/admin/flush" in paths


def test_dedup():
    js = "AKIAZ4RM6DEADBEEFXYZ AKIAZ4RM6DEADBEEFXYZ"
    findings = extract(js, "https://x/y.js")
    hits = [f for f in findings if f.name == "aws_access_key_id"]
    assert len(hits) == 1


def test_severity_sort():
    js = (
        'fetch("/api/v1/x"); '
        'AKIAZ4RM6DEADBEEFXYZ; '
        'var hook = "https://hooks.slack.com/services/T01ABCDEF/B01GHIJKL/abcdefghij1234567890";'
    )
    findings = extract(js, "https://x/y.js")
    severities = [f.severity for f in findings]
    # HIGH must come before INFO
    if "HIGH" in severities and "INFO" in severities:
        assert severities.index("HIGH") < severities.index("INFO")


def test_low_entropy_aws_secret_suppressed():
    # 40 chars but very low entropy - should NOT be flagged.
    js = "aws_secret = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'"
    findings = extract(js, "https://x/y.js")
    assert all(f.name != "aws_secret_access_key" for f in findings)
