"""Fixed workflow stages and validation of OCI's bounded URL choices."""
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.core import origin, validate_url
from app.mcp_tools import AssessmentError


@dataclass(frozen=True)
class Action:
    name: str
    reason: str


PLAN = [
    Action("browse", "Visit the supplied pages so ZAP can observe their HTTP traffic."),
    Action("wait_passive", "Wait for ZAP to finish analysing the captured traffic."),
    Action("collect", "Read findings and HTTP evidence belonging to this assessment."),
]


def next_action(completed):
    return PLAN[len(completed)] if len(completed) < len(PLAN) else None


def validate_action(action, completed):
    expected = next_action(completed)
    if expected is None or action.name != expected.name:
        raise ValueError("The proposed action is not allowed at this stage.")


def candidate_urls(urls, target, visited):
    """Only discovered or user-supplied URLs can become model choices."""
    candidates = []
    for url in urls:
        try:
            parts = urlsplit(url)
            query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                     if k not in {"test_run", "run"}]
            clean = validate_url(urlunsplit(parts._replace(query=urlencode(query), fragment="")))
            if origin(clean) == origin(target) and clean not in visited and clean not in candidates:
                candidates.append(clean)
        except (ValueError, TypeError):
            continue
        if len(candidates) == 10:
            break
    return candidates


def validate_choice(choice, candidates):
    if not isinstance(choice, dict) or choice.get("action") not in {"visit", "finish"}:
        raise AssessmentError("OCI proposed an unsupported action.")
    reason = choice.get("reason")
    if not isinstance(reason, str) or not 0 < len(reason) <= 500:
        raise AssessmentError("OCI must provide a brief action reason.")
    if choice["action"] == "finish":
        if set(choice) != {"action", "reason"}:
            raise AssessmentError("OCI finish action contains unexpected fields.")
        return None
    index = choice.get("candidate")
    if (set(choice) != {"action", "candidate", "reason"} or type(index) is not int
            or not 0 <= index < len(candidates)):
        raise AssessmentError("OCI chose an invalid URL candidate. No visit was executed.")
    return candidates[index]
