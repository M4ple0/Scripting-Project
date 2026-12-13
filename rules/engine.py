"""Discovers the rule scripts and runs them against code."""
from __future__ import annotations

import importlib
import pkgutil
import re
import warnings
from functools import lru_cache
from pathlib import Path

from core.models import SEVERITY_RANK, CodeInput, Finding
from rules.base import Rule

# Names of modules in this package that are infrastructure, not rule scripts.
_NOT_RULE_SCRIPTS = {"base", "engine"}


def _valid_rule(rule) -> bool:
    """Validate metadata consumed by listing, matching and reporting."""
    if not isinstance(rule, Rule):
        return False
    if not all(isinstance(getattr(rule, field), str) for field in (
        "id", "title", "severity", "cwe", "pattern", "message", "recommendation", "exclude"
    )):
        return False
    if not rule.id or not rule.title or rule.severity not in SEVERITY_RANK:
        return False
    if not isinstance(rule.languages, (tuple, list)) or not rule.languages or not all(
        isinstance(language, str) and language for language in rule.languages
    ):
        return False
    if not isinstance(rule.flags, int):
        return False
    try:
        re.compile(rule.pattern, rule.flags)
        if rule.exclude:
            re.compile(rule.exclude, rule.flags)
    except (re.error, ValueError, TypeError, OverflowError):
        return False
    return True


# Module discovery: import every rule script once and cache the result.
# Structured completeness: discovery and per-rule failures are tracked as a
# boolean (not warning-text matching) so a gated scan can fail closed when
# analysis was partial. ``_discover()`` is the single cached source of truth;
# ``load_rules()`` preserves its historical API (tuple only).
@lru_cache(maxsize=None)
def _discover() -> tuple[tuple, bool]:
    """Import rule scripts; return (modules, incomplete).

    ``incomplete`` is True when any script could not be imported or fails the
    contract (missing NAME/DESCRIPTION/RULES/check, unusable RULES/check).
    Skipped scripts keep their historical ``warnings.warn`` so no-gate runs
    preserve warning/report behaviour; gated callers use the boolean.
    No exception escapes: import problems become warnings + incomplete.
    """
    modules = []
    incomplete = False
    try:
        infos = list(pkgutil.iter_modules([str(Path(__file__).parent)]))
    except Exception as exc:  # listing the package itself failed
        warnings.warn(f"rule discovery failed: {exc}")
        return tuple(modules), True
    # Scan the directory holding this file for importable rule scripts.
    for info in infos:
        # skip helpers: base holds shared types, engine is this file
        if info.name.startswith("_") or info.name in _NOT_RULE_SCRIPTS:
            continue
        try:
            module = importlib.import_module(f"{__package__}.{info.name}")
        except Exception as exc:  # a broken import must not stop the scan
            warnings.warn(f"rule script {info.name!r} failed to import: {exc}")
            incomplete = True
            continue
        # Contract check: a script missing these attributes is ignored with a warning.
        missing = [a for a in ("NAME", "DESCRIPTION", "RULES", "check") if not hasattr(module, a)]
        malformed = False
        if not missing:
            # RULES must be iterable and check must be callable; otherwise the
            # script cannot run reliably, so treat it as contract-invalid.
            try:
                rules_ok = (isinstance(module.RULES, (list, tuple))
                            and all(_valid_rule(rule) for rule in module.RULES))
            except Exception:
                rules_ok = False
            if not rules_ok or not callable(getattr(module, "check", None)):
                malformed = True
        if missing or malformed:
            detail = (
                f"missing: {', '.join(missing)}" if missing else "malformed RULES/check"
            )
            warnings.warn(f"rule script {info.name!r} ignored, {detail}")
            incomplete = True
            continue
        modules.append(module)
    return tuple(modules), incomplete


def load_rules_with_status() -> tuple[tuple, bool]:
    """(modules, incomplete) from the cached discovery."""
    return _discover()


def discovery_incomplete() -> bool:
    """True when cached discovery skipped a script (import/contract)."""
    _, incomplete = _discover()
    return incomplete


def load_rules() -> tuple:
    """Import every rule script in this package and check it follows the contract."""
    modules, _ = _discover()
    return modules


# Preserve introspection helpers historically available on the cached loader.
load_rules.cache_clear = _discover.cache_clear  # type: ignore[attr-defined]
load_rules.cache_info = _discover.cache_info  # type: ignore[attr-defined]


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per line and weakness type; keep the most severe one."""
    best: dict[tuple, Finding] = {}
    for finding in findings:
        # Group by file, line and weakness so duplicates land in one slot.
        key = (finding.file, finding.line, finding.cwe or finding.rule_id)
        current = best.get(key)
        # Keep whichever of the two findings has the higher severity rank.
        if current is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[current.severity]:
            best[key] = finding
    return list(best.values())


def analyze_with_status(code: CodeInput, modules=None) -> tuple[list[Finding], bool]:
    """Run all rule scripts on one input; return (findings, incomplete).

    ``incomplete`` is True when discovery skipped a script or any ``check``
    raised. Failures keep their historical ``warnings.warn`` so no-gate runs
    preserve warning/report behaviour; gated callers fail closed on the
    boolean. No exception escapes.
    """
    findings: list[Finding] = []
    incomplete = False
    if modules is None:
        modules, discovery_bad = load_rules_with_status()
        incomplete = incomplete or bool(discovery_bad)
    # Run each rule script in turn, falling back to warnings if one breaks.
    for module in modules:
        try:
            findings.extend(module.check(code))
        except Exception as exc:  # a broken rule script must not stop the whole scan
            warnings.warn(f"rule script {module.__name__} failed on {code.name}: {exc}")
            incomplete = True
    # Deduplication: collapse repeated hits for the same line and weakness.
    findings = _dedupe(findings)
    # line order first, then worst severity, then rule id for a stable listing
    findings.sort(key=lambda f: (f.line, -SEVERITY_RANK[f.severity], f.rule_id))
    return findings, incomplete


def analyze(code: CodeInput, modules=None) -> list[Finding]:
    """Run all rule scripts on one input and return its findings, ordered by line."""
    findings, _ = analyze_with_status(code, modules=modules or None)
    return findings


# Scans a batch of inputs and returns every finding they produced.
def analyze_many_with_status(
    inputs: list[CodeInput], modules=None
) -> tuple[list[Finding], bool]:
    """Scan inputs; return (all findings, incomplete).

    ``modules`` injection is for tests; None uses cached discovery (whose
    contract/import skips count as incomplete). No exception escapes.
    """
    results: list[Finding] = []
    incomplete = False
    resolved = modules
    if resolved is None:
        resolved, discovery_bad = load_rules_with_status()
        incomplete = incomplete or bool(discovery_bad)
    for code in inputs:
        try:
            findings, bad = analyze_with_status(code, modules=resolved)
        except Exception as exc:  # never let analysis break the caller
            warnings.warn(f"analysis failed on {getattr(code, 'name', code)!r}: {exc}")
            incomplete = True
            continue
        results.extend(findings)
        incomplete = incomplete or bad
    return results, incomplete


def analyze_many(inputs: list[CodeInput], modules=None) -> list[Finding]:
    """Scan a batch of inputs and return every finding they produced."""
    results, _ = analyze_many_with_status(inputs, modules=modules)
    return results


# Builds the rows shown by --list-rules from every discovered rule script.
def list_rules() -> list[tuple]:
    """(script name, description, Rule) for every rule, for ``--list-rules``."""
    rows = []
    for module in load_rules():
        for rule in module.RULES:
            rows.append((module.NAME, module.DESCRIPTION, rule))
    return rows
