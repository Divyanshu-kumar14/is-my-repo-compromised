"""Groq LLM triage: turns *confirmed* findings into plain-English explanations.

Phase 5: a single Groq chat-completions call explains and prioritizes the
merged, confirmed hits only (curated IOC + OSV). The LLM never generates
claims — the prompt forbids inventing anything not present in the input,
severity is taken from the input data verbatim, and fix diffs are computed
deterministically in ``app/fix_diff.py``, never here.

Defensive parsing is mandatory, not optional: if Groq is unreachable,
returns a non-200, or produces malformed JSON, the scan must still complete
with structured data. ``triage()`` therefore never raises — it returns a
``TriageResult`` with ``used_fallback`` set, and explanations default to the
campaign/OSV summary string.
"""

import json
import re
from dataclasses import dataclass

import httpx

from app.config import GROQ_API_KEY
from app.ioc_check import Finding

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_MODEL = "llama-3.3-70b-versatile"
TIMEOUT_SECONDS = 30.0

# Verbatim from the PRD. Do not weaken: no invention, severity from input,
# safe version from input-derived data only.
SYSTEM_PROMPT = """You are a security triage assistant. You will be given a list of confirmed
vulnerability or compromise matches for a project's dependencies, sourced
from OSV.dev and known active-campaign indicators of compromise.

Do not invent, assume, or add any vulnerability, package, or detail not
present in the input data. Only work with what you are given.

For each entry, write:
- A one-sentence plain-English explanation of what happens if exploited
- The severity, using the value given in the input, do not re-assess it
- The recommended safe version to upgrade to, using the data given

Return valid JSON matching this exact schema:
{ "findings": [ { "package": str, "explanation": str, "severity": str, "safe_version": str } ] }

Sort by severity: critical, high, medium, low.
"""

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)

# Junk placeholders models emit when the input data has no fixed version.
_JUNK_SAFE_VERSIONS = frozenset({
    "not provided",
    "n/a",
    "none",
    "unknown",
    "tbd",
    "-",
})


@dataclass(frozen=True)
class TriageEntry:
    """One finding enriched with LLM prose (or structured fallback defaults)."""

    package: str
    installed_version: str
    source: str
    severity: str
    campaign: str | None
    explanation: str
    safe_version: str
    advisory_id: str = ""

@dataclass(frozen=True)
class TriageResult:
    """Output of the Groq step. ``used_fallback`` is True when the LLM
    response was unusable and structured defaults were substituted."""

    entries: list[TriageEntry]
    used_fallback: bool


def _finding_payload(finding: Finding) -> dict:
    """The confirmed facts sent to the LLM — only what it may rephrase."""
    return {
        "package": finding.package,
        "installed_version": finding.installed_version,
        "source": finding.source,
        "severity": finding.severity,
        "campaign": finding.campaign or "",
        "advisory_ids": list(finding.advisory_ids),
        "known_fixed_versions": list(finding.known_fixed_versions),
    }


def _extract_json_object(content: str) -> dict | None:
    """Parse JSON from an LLM reply, tolerating markdown fences and prose.

    Tries the raw content first, then the first fenced ```json``` block,
    then the outermost ``{...}`` span. Returns None when nothing parses.
    """
    candidates = [content.strip()]
    for match in _JSON_FENCE_RE.finditer(content):
        candidates.append(match.group(1).strip())
    start, end = content.find("{"), content.rfind("}")
    if start != -1 and end > start:
        candidates.append(content[start : end + 1])
    for candidate in candidates:
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _clean_safe_version(value: object) -> str:
    """Normalize a safe_version from the LLM; junk placeholders become empty.

    Models answer ``"Not Provided"`` / ``"N/A"`` when the input data has
    no fixed version. Empty output is the contract for "no safe version" so
    callers omit ``fix_diff`` instead of emitting a broken diff.
    """
    if value is None:
        return ""
    text = str(value).strip()
    if text.casefold() in _JUNK_SAFE_VERSIONS:
        return ""
    return text
def _parse_content(data: object) -> list[dict] | None:
    """Extract the LLM's ``findings`` list from the chat-completions body.

    Returns a list of ``{"package", "explanation", "safe_version"}`` dicts,
    or None when the shape is unusable (caller falls back to structured
    data). Invalid entries are skipped; an empty result is treated as a
    parse failure.
    """
    if not isinstance(data, dict):
        return None
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    message = choices[0].get("message")
    if not isinstance(message, dict):
        return None
    content = message.get("content")
    if not isinstance(content, str):
        return None
    parsed = _extract_json_object(content)
    if parsed is None:
        return None
    raw_findings = parsed.get("findings")
    if not isinstance(raw_findings, list):
        return None

    findings: list[dict] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        package = item.get("package")
        if not isinstance(package, str) or not package:
            continue
        explanation = item.get("explanation")
        safe_version = item.get("safe_version")
        findings.append(
            {
                "package": package,
                "explanation": str(explanation) if explanation is not None else "",
                "safe_version": _clean_safe_version(safe_version),
            }
        )
    return findings or None


def _fallback_result(findings: list[Finding]) -> TriageResult:
    """Structured fallback: no LLM prose, explanations default to the
    campaign/OSV summary. ``safe_version`` stays empty so callers omit
    ``fix_diff`` rather than emitting a broken diff."""
    entries = [
        TriageEntry(
            package=finding.package,
            installed_version=finding.installed_version,
            source=finding.source,
            severity=finding.severity,
            campaign=finding.campaign,
            explanation=(
                finding.campaign
                if finding.campaign
                else "No advisory summary available from the source."
            ),
            safe_version="",
            advisory_id=finding.advisory_ids[0] if finding.advisory_ids else "",
        )
        for finding in findings
    ]
    return TriageResult(entries=entries, used_fallback=True)


def _map_result(findings: list[Finding], llm_findings: list[dict]) -> TriageResult:
    """Merge LLM prose back onto the input findings, in input order.

    Match is by package name (case-insensitive); severity always comes from
    the input data, never re-assessed by the LLM. Input findings missing
    from the LLM output keep empty prose defaults.
    """
    by_name = {item["package"].casefold(): item for item in llm_findings}
    entries: list[TriageEntry] = []
    for finding in findings:
        llm = by_name.get(finding.package.casefold())
        entries.append(
            TriageEntry(
                package=finding.package,
                installed_version=finding.installed_version,
                source=finding.source,
                severity=finding.severity,
                campaign=finding.campaign,
                explanation=llm["explanation"] if llm else "",
                safe_version=llm["safe_version"] if llm else "",
                advisory_id=finding.advisory_ids[0] if finding.advisory_ids else "",
            )
        )
    return TriageResult(entries=entries, used_fallback=False)


class GroqTriageClient:
    """Async Groq chat-completions client. Injectable transport for tests,
    same pattern as ``GithubClient`` / ``OsvClient``."""

    def __init__(
        self,
        api_key: str = GROQ_API_KEY,
        model: str = DEFAULT_MODEL,
        timeout: float = TIMEOUT_SECONDS,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key
        self._model = model
        self._client = httpx.AsyncClient(timeout=timeout, transport=transport)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "GroqTriageClient":
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def triage(self, findings: list[Finding]) -> TriageResult:
        """Explain a list of confirmed findings via one Groq call.

        Never raises and never blocks the scan: any failure (timeout, 5xx,
        malformed JSON) falls back to structured data.
        """
        if not findings:
            return TriageResult(entries=[], used_fallback=False)

        payload = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps(
                        [_finding_payload(finding) for finding in findings]
                    ),
                },
            ],
        }
        try:
            response = await self._client.post(
                GROQ_API_URL,
                headers={"Authorization": f"Bearer {self._api_key}"},
                json=payload,
            )
        except httpx.HTTPError:
            return _fallback_result(findings)
        if response.status_code != 200:
            return _fallback_result(findings)
        try:
            data = response.json()
        except ValueError:
            return _fallback_result(findings)

        llm_findings = _parse_content(data)
        if llm_findings is None:
            return _fallback_result(findings)
        return _map_result(findings, llm_findings)
