"""What a leaked key looks like, per service, and where to kill it."""
import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Detector:
    id: str
    service: str
    pattern: re.Pattern
    rotate_url: str
    danger: str  # plain-English: what someone could do with it
    hints: tuple  # fast substring pre-check: skip the regex if none appear
    bounded: bool = False  # reject matches glued to other word characters


def _d(id, service, regex, rotate_url, danger, hints, bounded=False):
    return Detector(id, service, re.compile(regex), rotate_url, danger, tuple(hints), bounded)


# Order matters: more specific prefixes first, so "sk-ant-" isn't reported as OpenAI.
DETECTORS = [
    _d("anthropic", "Anthropic (Claude)", r"sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,120}",
       "https://console.anthropic.com/settings/keys",
       "Run Claude on your bill until your credit or limit is gone.", ["sk-ant-"]),
    _d("openrouter", "OpenRouter", r"sk-or-v1-[a-f0-9]{64}",
       "https://openrouter.ai/settings/keys",
       "Spend your OpenRouter credit on any model.", ["sk-or-v1-"]),
    _d("openai", "OpenAI", r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,200}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
       "https://platform.openai.com/api-keys",
       "Run GPT models on your bill; admin keys can manage your whole org.", ["sk-"]),
    _d("deepseek", "DeepSeek (or another sk- key)", r"sk-[a-f0-9]{32}",
       "https://platform.deepseek.com/api_keys",
       "Spend your API credit.", ["sk-"], bounded=True),
    _d("groq", "Groq", r"gsk_[A-Za-z0-9]{52}",
       "https://console.groq.com/keys", "Use your Groq quota.", ["gsk_"]),
    _d("xai", "xAI (Grok)", r"xai-[A-Za-z0-9]{80}",
       "https://console.x.ai", "Run Grok on your bill.", ["xai-"]),
    _d("google", "Google / Gemini API", r"AIza[0-9A-Za-z_\-]{35}",
       "https://console.cloud.google.com/apis/credentials",
       "Call Gemini or other Google APIs billed to your project.", ["AIza"]),
    _d("huggingface", "Hugging Face", r"hf_[A-Za-z0-9]{34,40}",
       "https://huggingface.co/settings/tokens",
       "Read or write your models, datasets and Spaces.", ["hf_"]),
    _d("github", "GitHub", r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82}",
       "https://github.com/settings/tokens",
       "Read your private code, push to your repos, or delete them.", ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
    _d("stripe", "Stripe (LIVE money)", r"(?:sk|rk)_live_[A-Za-z0-9]{24,99}",
       "https://dashboard.stripe.com/apikeys",
       "Issue refunds, read customer data, move real money.", ["k_live_"]),
    _d("aws", "AWS", r"(?:AKIA|ASIA)[A-Z0-9]{16}",
       "https://console.aws.amazon.com/iam/home#/security_credentials",
       "Spin up servers on your bill. Bills of thousands per day happen.", ["AKIA", "ASIA"], bounded=True),
    _d("slack", "Slack", r"xox[abposr]-[A-Za-z0-9\-]{10,250}",
       "https://api.slack.com/apps", "Read and post messages in your workspace.", ["xox"]),
    _d("telegram", "Telegram bot", r"\d{8,10}:AA[A-Za-z0-9_\-]{33}",
       "https://t.me/BotFather (send /revoke)", "Take over your bot.", [":AA"]),
    _d("sendgrid", "SendGrid", r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
       "https://app.sendgrid.com/settings/api_keys", "Send email as you (spam, phishing).", ["SG."]),
    _d("twilio", "Twilio", r"SK[a-f0-9]{32}",
       "https://console.twilio.com", "Send texts and make calls on your bill.", ["SK"], bounded=True),
    _d("supabase", "Supabase service key", r"sb_secret_[A-Za-z0-9_\-]{20,}",
       "https://supabase.com/dashboard/project/_/settings/api-keys",
       "Bypass all your database security rules.", ["sb_secret_"]),
    _d("privatekey", "Private key (SSH / TLS)", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----",
       "Regenerate the key pair and remove the old public key wherever it is trusted",
       "Log in to your servers or impersonate you.", ["PRIVATE KEY"]),
]


def _entropy(s):
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


# Obvious placeholders people paste into docs and examples.
_FAKE = re.compile(r"(x{6,}|\*{4,}|0{8,}|1234567|abcdef0|your[_-]?key|example|dummy|placeholder|redacted)", re.I)


def looks_real(value):
    if _FAKE.search(value):
        return False
    if value.startswith("-----BEGIN"):
        return True
    return _entropy(value) >= 3.2


_WORD = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


def _glued(text, i):
    return 0 <= i < len(text) and text[i] in _WORD


def find_secrets(text):
    """Yield (detector, value, start, end) for every real-looking secret in text."""
    taken = []
    for det in DETECTORS:
        if not any(h in text for h in det.hints):
            continue
        for m in det.pattern.finditer(text):
            s, e = m.span()
            if det.bounded and (_glued(text, s - 1) or _glued(text, e)):
                continue
            if any(s < te and e > ts for ts, te in taken):
                continue  # already claimed by a more specific detector
            value = m.group(0)
            if looks_real(value):
                taken.append((s, e))
                yield det, value, s, e


def mask(value):
    if value.startswith("-----BEGIN"):
        return value
    if len(value) <= 12:
        return value[:3] + "…"
    return f"{value[:7]}…{value[-4:]}"
