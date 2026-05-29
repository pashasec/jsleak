"""
Secret detection patterns.

Each pattern has:
  name:        short identifier
  regex:       compiled regex (use ASCII-only, raw strings)
  severity:    HIGH | MEDIUM | LOW | INFO
  description: what this is and why it matters
  needs_entropy: if True, the match must also pass an entropy check
  public_ok:    set of regex strings that mark this match as intentionally public
                (e.g. Stripe publishable keys pk_live_*)

Severity guide:
  HIGH   - direct credential, immediate exploitability (AWS secret, Slack webhook, Stripe live secret)
  MEDIUM - credential to a service with limited blast radius, or needs pairing
  LOW    - identifier, often public but worth surfacing (Firebase apiKey, Mapbox token)
  INFO   - endpoint / path / bucket name - not a secret, useful for the next recon step
"""

import re

# ---------------------------------------------------------------------------
# HIGH severity - real, hardcoded credentials. Hits here are usually bugs.
# ---------------------------------------------------------------------------

HIGH_PATTERNS = [
    {
        "name": "aws_access_key_id",
        "regex": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "severity": "HIGH",
        "description": "AWS Access Key ID. Pair with a secret access key for full access.",
    },
    {
        "name": "aws_secret_access_key",
        "regex": re.compile(
            r"""(?i)aws(.{0,20})?['"\s:=]+([A-Za-z0-9/+=]{40})\b"""
        ),
        "severity": "HIGH",
        "description": "Likely AWS Secret Access Key (40-char base64-ish near 'aws').",
        "group": 2,
        "needs_entropy": True,
    },
    {
        "name": "slack_token",
        "regex": re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,72}\b"),
        "severity": "HIGH",
        "description": "Slack token. Bot/user/workspace access depending on prefix.",
    },
    {
        "name": "slack_webhook",
        "regex": re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"
        ),
        "severity": "HIGH",
        "description": "Slack incoming webhook. Anyone can post into the target channel.",
    },
    {
        "name": "stripe_live_secret",
        "regex": re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
        "severity": "HIGH",
        "description": "Stripe LIVE secret key. Full payment account access.",
    },
    {
        "name": "stripe_restricted_live",
        "regex": re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b"),
        "severity": "HIGH",
        "description": "Stripe restricted live key. Scoped but still production.",
    },
    {
        "name": "github_token",
        "regex": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
        "severity": "HIGH",
        "description": "GitHub personal access / OAuth / refresh / server token.",
    },
    {
        "name": "github_fine_grained",
        "regex": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
        "severity": "HIGH",
        "description": "GitHub fine-grained PAT.",
    },
    {
        "name": "google_api_key",
        "regex": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "severity": "MEDIUM",
        "description": "Google API key. Severity depends on which APIs are enabled "
        "and whether HTTP referrer restrictions are set.",
    },
    {
        "name": "google_oauth_secret",
        "regex": re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{28}\b"),
        "severity": "HIGH",
        "description": "Google OAuth client secret.",
    },
    {
        "name": "sendgrid_api_key",
        "regex": re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
        "severity": "HIGH",
        "description": "SendGrid API key. Send mail as the target's domain.",
    },
    {
        "name": "twilio_api_key",
        "regex": re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
        "severity": "HIGH",
        "description": "Twilio API key SID.",
    },
    {
        "name": "twilio_account_sid",
        "regex": re.compile(r"\bAC[0-9a-fA-F]{32}\b"),
        "severity": "MEDIUM",
        "description": "Twilio Account SID. Identifier, not a secret on its own, but pair with auth token.",
    },
    {
        "name": "mailgun_api_key",
        "regex": re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"),
        "severity": "HIGH",
        "description": "Mailgun API key.",
    },
    {
        "name": "mailchimp_api_key",
        "regex": re.compile(r"\b[0-9a-f]{32}-us[0-9]{1,2}\b"),
        "severity": "HIGH",
        "description": "Mailchimp API key.",
    },
    {
        "name": "square_access_token",
        "regex": re.compile(r"\b(EAAA|sq0atp-)[A-Za-z0-9_-]{22,60}\b"),
        "severity": "HIGH",
        "description": "Square production access token.",
    },
    {
        "name": "paypal_braintree_token",
        "regex": re.compile(
            r"\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b"
        ),
        "severity": "HIGH",
        "description": "PayPal Braintree production access token.",
    },
    {
        "name": "private_key_pem",
        "regex": re.compile(
            r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |)PRIVATE KEY( BLOCK)?-----"
        ),
        "severity": "HIGH",
        "description": "Embedded PEM private key. Should never be in client JS.",
    },
    {
        "name": "heroku_api_key",
        "regex": re.compile(
            r"(?i)heroku[_-]?(api[_-]?key|token)['\"\s:=]+[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        ),
        "severity": "HIGH",
        "description": "Heroku API key (UUID near 'heroku').",
    },
    {
        "name": "npm_token",
        "regex": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        "severity": "HIGH",
        "description": "NPM publish token.",
    },
    {
        "name": "openai_api_key",
        "regex": re.compile(r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"),
        "severity": "HIGH",
        "description": "OpenAI API key.",
    },
    {
        "name": "openai_project_key",
        "regex": re.compile(r"\bsk-proj-[A-Za-z0-9_-]{40,}\b"),
        "severity": "HIGH",
        "description": "OpenAI project-scoped key.",
    },
    {
        "name": "anthropic_api_key",
        "regex": re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{90,100}\b"),
        "severity": "HIGH",
        "description": "Anthropic API key.",
    },
    {
        "name": "discord_bot_token",
        "regex": re.compile(r"\b[MN][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b"),
        "severity": "HIGH",
        "description": "Discord bot token.",
    },
    {
        "name": "discord_webhook",
        "regex": re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"
        ),
        "severity": "MEDIUM",
        "description": "Discord webhook URL. Send messages to the linked channel.",
    },
]

# ---------------------------------------------------------------------------
# MEDIUM / LOW - identifiers, often public, but interesting in context
# ---------------------------------------------------------------------------

MEDIUM_PATTERNS = [
    {
        "name": "stripe_publishable",
        "regex": re.compile(r"\bpk_live_[0-9a-zA-Z]{24,}\b"),
        "severity": "LOW",
        "description": "Stripe publishable key. Public by design but useful context.",
    },
    {
        "name": "mapbox_token",
        "regex": re.compile(r"\bpk\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
        "severity": "MEDIUM",
        "description": "Mapbox public token. Often abusable for billing if unscoped.",
    },
    {
        "name": "firebase_url",
        "regex": re.compile(
            r"\bhttps://[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)\b"
        ),
        "severity": "MEDIUM",
        "description": "Firebase Realtime DB URL. Check /.json for open read/write.",
    },
    {
        "name": "jwt",
        "regex": re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
        "severity": "MEDIUM",
        "description": "JSON Web Token. May leak claims or be a forgotten session token.",
    },
    {
        "name": "basic_auth_url",
        "regex": re.compile(r"\bhttps?://[A-Za-z0-9._%-]+:[^@\s/'\"<>]+@[A-Za-z0-9.-]+"),
        "severity": "HIGH",
        "description": "URL with embedded basic-auth credentials.",
    },
]

# ---------------------------------------------------------------------------
# Endpoint / asset discovery (INFO)
# ---------------------------------------------------------------------------

ENDPOINT_PATTERNS = [
    {
        "name": "api_path",
        "regex": re.compile(r"""['"`](/(?:api|v[0-9]+|internal|admin|graphql|gql)[A-Za-z0-9_./?&=:%-]*)['"`]"""),
        "severity": "INFO",
        "description": "Internal API path.",
        "group": 1,
    },
    {
        "name": "s3_bucket_url",
        "regex": re.compile(
            r"\bhttps?://[a-z0-9.-]+\.s3[.-][a-z0-9-]*\.?amazonaws\.com[/A-Za-z0-9._-]*"
        ),
        "severity": "INFO",
        "description": "S3 bucket URL. Test for public listing and unauthenticated PUT.",
    },
    {
        "name": "s3_virtual_host",
        "regex": re.compile(r"\bhttps?://s3[.-][a-z0-9-]*\.amazonaws\.com/[A-Za-z0-9._-]+"),
        "severity": "INFO",
        "description": "S3 path-style URL.",
    },
    {
        "name": "gcs_bucket",
        "regex": re.compile(r"\bhttps?://(?:storage\.googleapis\.com/|[a-z0-9-]+\.storage\.googleapis\.com)[/A-Za-z0-9._-]*"),
        "severity": "INFO",
        "description": "Google Cloud Storage bucket.",
    },
    {
        "name": "azure_blob",
        "regex": re.compile(r"\bhttps?://[a-z0-9]+\.blob\.core\.windows\.net[/A-Za-z0-9._-]*"),
        "severity": "INFO",
        "description": "Azure Blob Storage URL.",
    },
    {
        "name": "websocket",
        "regex": re.compile(r"\bwss?://[A-Za-z0-9.-]+(?::[0-9]+)?[/A-Za-z0-9._?&=:%-]*"),
        "severity": "INFO",
        "description": "WebSocket endpoint.",
    },
    {
        "name": "graphql_endpoint",
        "regex": re.compile(r"""['"`]([/A-Za-z0-9._-]*/graphql[/A-Za-z0-9._-]*)['"`]"""),
        "severity": "INFO",
        "description": "GraphQL endpoint. Test for introspection.",
        "group": 1,
    },
]

# ---------------------------------------------------------------------------
# Webpack / sourcemap discovery helpers (not secrets, used by the crawler)
# ---------------------------------------------------------------------------

WEBPACK_CHUNK = re.compile(
    r"""['"]([A-Za-z0-9_/.-]*?(?:chunk|main|runtime|vendors?)[A-Za-z0-9_./~-]*\.js)['"]"""
)
SOURCE_MAP_DIRECTIVE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)
INLINE_SCRIPT = re.compile(
    r"<script(?![^>]*\bsrc\b)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL
)

# ---------------------------------------------------------------------------
# Known-noise filters
# ---------------------------------------------------------------------------

# Substrings that mark a candidate as documentation / example / placeholder.
NOISE_SUBSTRINGS = (
    "EXAMPLE",
    "example",
    "YOUR_",
    "your-",
    "XXXXXX",
    "xxxxxx",
    "PLACEHOLDER",
    "placeholder",
    "REPLACE_",
    "ChangeMe",
    "changeme",
    "AKIAIOSFODNN7EXAMPLE",  # the canonical AWS docs example
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
)

# Stripe test publishable / secret prefixes - intentionally public test data.
TEST_KEY_PREFIXES = ("pk_test_", "sk_test_", "rk_test_")


def is_noise(value: str) -> bool:
    """Return True if the candidate looks like a documented example or test key."""
    if not value:
        return True
    for sub in NOISE_SUBSTRINGS:
        if sub in value:
            return True
    for prefix in TEST_KEY_PREFIXES:
        if value.startswith(prefix):
            return True
    return False


ALL_SECRET_PATTERNS = HIGH_PATTERNS + MEDIUM_PATTERNS
ALL_PATTERNS = ALL_SECRET_PATTERNS + ENDPOINT_PATTERNS
