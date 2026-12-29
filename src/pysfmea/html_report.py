"""Portable, dependency-free HTML reporting for SFMEA analyses."""

from __future__ import annotations

import base64
import copy
import hashlib
import html
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .architecture import architecture_graph
from .assurance import (
    assurance_progress,
    assurance_work_queue,
    ensure_assurance_register,
)
from .cross_reference import build_cross_reference_index
from .diagnostics import analysis_diagnostics
from .diagrams import (
    DEFAULT_PROPAGATION_DEPTH,
    DEFAULT_PROPAGATION_PATH_LIMIT,
    DEFAULT_PROPAGATION_RECORD_LIMIT,
    build_diagram_models,
    load_diagram_files,
    normalize_propagation_finding_ids,
)
from .enhancements import enhancement_workbench
from .file_publication import atomic_publish_text
from .guidance import guidance_traceability
from .integrity import verify_run_manifest_integrity
from .model import calculate_rpn, utc_now
from .report import analysis_state_sha256
from .repository_inventory import (
    repository_inventory_summary_projection,
)
from .sfta import build_sfta
from .validation import validate_analysis
from .version import __version__
from .visuals import coverage_metrics, sequence_model

MAX_REPORT_RECORDS = 50_000
MAX_NOTES_BYTES = 2_000_000
MAX_REPORT_ASSURANCE_OBLIGATIONS = 250
MAX_REPORT_ASSURANCE_EXECUTIONS = 100
MAX_REPORT_SFTA_GAPS_PER_CLASS = 250
MAX_REPORT_SFTA_FINDING_LINKS = 250
MAX_REPORT_ANALYSIS_RECORD_PROFILES = 1_000
HTML_REPORT_FORMAT = "pysfmea-html-report-1"
HTML_REPORT_VERIFICATION_FORMAT = "pysfmea-html-report-verification-1"
MAX_HTML_REPORT_VERIFY_BYTES = 256 * 1024 * 1024
DOCUMENT_INTEGRITY_REQUIRED_VERSION = (0, 33, 0)


def _active_items(analysis: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        item
        for item in analysis.get("items", [])
        if item.get("source_status", "active") == "active"
    ]


def _text_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(entry) for entry in value if entry not in (None, "")]


def _report_citation_link(value: dict[str, Any]) -> dict[str, Any]:
    """Keep per-finding links navigable without repeating catalog provenance."""

    fields = (
        "citation_id",
        "source_id",
        "relationship",
        "strength",
        "applicability",
        "mapping_id",
    )
    return {field: value.get(field, "") for field in fields}


def _report_repository_inventory(analysis: dict[str, Any]) -> dict[str, Any]:
    """Project inventory data without trusting an unreconciled derived summary."""

    inventory = analysis.get("repository_inventory", {})
    if not isinstance(inventory, dict):
        inventory = {}
    entries = inventory.get("entries", [])
    if not isinstance(entries, list):
        entries = []
    projection = repository_inventory_summary_projection(inventory)
    return {
        **inventory,
        "summary": projection["summary"],
        "summary_reconciliation": {
            key: value for key, value in projection.items() if key != "summary"
        },
        "entries": entries[:5000],
        "entries_truncated_for_report": len(entries) > 5000,
    }


def _requirement_ids(item: dict[str, Any]) -> list[str]:
    configured = _text_list(item.get("component", {}).get("requirement_ids", []))
    reviewed = [
        part.strip()
        for line in str(item.get("review", {}).get("requirement", "")).splitlines()
        for part in line.split(",")
        if part.strip()
    ]
    return list(dict.fromkeys([*configured, *reviewed]))


def _component_groups(
    component: dict[str, Any], source: dict[str, Any] | None = None
) -> list[str]:
    explicit = _text_list(component.get("subsystems", []))
    if explicit:
        return explicit
    path = str((source or component.get("source", {})).get("path", ""))
    parts = [part for part in path.replace("\\", "/").split("/") if part]
    return [
        "/".join(parts[:2]) if len(parts) > 1 else (parts[0] if parts else "Unassigned")
    ]


def _report_record(
    item: dict[str, Any],
    validation_rules: list[str],
    obligations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    scanner = item.get("scanner", {})
    review = item.get("review", {})
    component = item.get("component", {})
    source = item.get("source", {})
    return {
        "id": item.get("id", ""),
        "component_id": item.get("component_id", ""),
        "source_status": item.get("source_status", "active"),
        "source_change": item.get("source_change", ""),
        "change_reasons": _text_list(item.get("change_reasons", [])),
        "path": source.get("path", ""),
        "line": source.get("line", ""),
        "end_line": source.get("end_line", ""),
        "component": component.get("qualname", ""),
        "signature": component.get("signature", ""),
        "kind": component.get("kind", ""),
        "subsystems": _component_groups(component, source),
        "requirements": _requirement_ids(item),
        "interfaces": _text_list(component.get("interface_ids", [])),
        "failure_class": scanner.get("failure_class", "unclassified"),
        "rule_id": scanner.get("rule_id", ""),
        "guideword": scanner.get("guideword", ""),
        "failure_mode": review.get("failure_mode") or scanner.get("failure_mode", ""),
        "trigger": review.get("trigger") or scanner.get("trigger", ""),
        "operational_mode": review.get("operational_mode", ""),
        "operational_state": review.get("operational_state", ""),
        "required_safe_state": review.get("required_safe_state", ""),
        "degraded_behavior": review.get("degraded_behavior", ""),
        "recovery_behavior": review.get("recovery_behavior", ""),
        "priority": scanner.get("screening_priority", "unrated"),
        "confidence": scanner.get("confidence", ""),
        "screening_reasons": _text_list(scanner.get("screening_reasons", [])),
        "evidence": [
            *_text_list(scanner.get("evidence", [])),
            *(
                "Guidance citation: "
                f"{link.get('citation_id', '')} [{link.get('relationship', '')}; "
                f"{link.get('applicability', '')}]"
                for link in scanner.get("citations", [])
                if isinstance(link, dict)
            ),
        ],
        "function": review.get("function", ""),
        "causes": _text_list(review.get("causes", [])),
        "local_effect": review.get("local_effect", ""),
        "next_higher_effect": review.get("next_higher_effect", ""),
        "end_effect": review.get("end_effect", ""),
        "severity": review.get("severity"),
        "severity_category": review.get("severity_category", ""),
        "severity_rationale": review.get("severity_rationale", ""),
        "occurrence": review.get("occurrence"),
        "occurrence_rationale": review.get("occurrence_rationale", ""),
        "detection": review.get("detection"),
        "detection_rationale": review.get("detection_rationale", ""),
        "rpn": calculate_rpn(item),
        "prevention_controls": _text_list(review.get("prevention_controls", [])),
        "detection_controls": _text_list(review.get("detection_controls", [])),
        "recommended_actions": _text_list(review.get("recommended_actions", [])),
        "actions_taken": _text_list(review.get("actions_taken", [])),
        "verification_evidence": _text_list(review.get("verification_evidence", [])),
        "post_action_rpn": calculate_rpn(item, post_action=True),
        "residual_risk": review.get("residual_risk", ""),
        "linked_hazards": _text_list(review.get("linked_hazards", [])),
        "disposition": review.get("disposition", "unreviewed"),
        "disposition_rationale": review.get("disposition_rationale", ""),
        "status": review.get("status", "draft"),
        "owner": review.get("owner", ""),
        "target_date": review.get("target_date", ""),
        "reviewer": review.get("reviewer", ""),
        "approved_by": review.get("approved_by", ""),
        "approval_date": review.get("approval_date", ""),
        "revalidation_required": bool(review.get("revalidation_required", False)),
        "notes": review.get("notes", ""),
        "validation_rules": validation_rules,
        "citations": [
            _report_citation_link(link)
            for link in scanner.get("citations", [])
            if isinstance(link, dict)
        ],
        "assurance_obligations": [
            {
                "id": value.get("id", ""),
                "method": value.get("verification_method", ""),
                "status": value.get("assurance_status", ""),
                "evidence_status": value.get("evidence_status", ""),
            }
            for value in (obligations or [])
        ],
    }


def _subsystem_summary(
    analysis: dict[str, Any], active: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    component_groups: dict[str, set[str]] = defaultdict(set)
    mapped_requirements: dict[str, set[str]] = defaultdict(set)
    item_counts: Counter[str] = Counter()
    high_counts: Counter[str] = Counter()

    component_lookup = {
        component.get("id", ""): component
        for component in analysis.get("components", [])
    }
    for component in component_lookup.values():
        for group in _component_groups(component):
            component_groups[group].add(str(component.get("id", "")))
            mapped_requirements[group].update(
                _text_list(component.get("requirement_ids", []))
            )
    for item in active:
        component = component_lookup.get(
            item.get("component_id", ""), item.get("component", {})
        )
        for group in _component_groups(component, item.get("source", {})):
            item_counts[group] += 1
            if item.get("scanner", {}).get("screening_priority") == "high":
                high_counts[group] += 1
    return [
        {
            "name": name,
            "components": len(component_groups[name]),
            "candidates": item_counts[name],
            "high_priority": high_counts[name],
            "requirements": sorted(mapped_requirements[name]),
        }
        for name in sorted(
            component_groups,
            key=lambda value: (-item_counts[value], value.casefold()),
        )
    ]


def _catalog_summary(
    analysis: dict[str, Any], active: list[dict[str, Any]]
) -> dict[str, Any]:
    context = analysis.get("context", {})
    items_by_requirement: Counter[str] = Counter()
    items_by_hazard: Counter[str] = Counter()
    components_by_requirement: dict[str, set[str]] = defaultdict(set)
    for component in analysis.get("components", []):
        for requirement_id in _text_list(component.get("requirement_ids", [])):
            components_by_requirement[requirement_id].add(str(component.get("id", "")))
    for item in active:
        for requirement_id in _requirement_ids(item):
            items_by_requirement[requirement_id] += 1
        for hazard_id in _text_list(item.get("review", {}).get("linked_hazards", [])):
            items_by_hazard[hazard_id] += 1
    requirements = []
    for requirement in context.get("requirements", []):
        requirement_id = str(requirement.get("id", ""))
        requirements.append(
            {
                "id": requirement_id,
                "text": requirement.get("text", ""),
                "source": requirement.get("source", ""),
                "hazards": _text_list(requirement.get("hazards", [])),
                "components": len(components_by_requirement[requirement_id]),
                "candidates": items_by_requirement[requirement_id],
            }
        )
    hazards = [
        {
            "id": hazard.get("id", ""),
            "description": hazard.get("description", ""),
            "end_effect": hazard.get("end_effect", ""),
            "severity": hazard.get("severity", ""),
            "candidates": items_by_hazard[str(hazard.get("id", ""))],
        }
        for hazard in context.get("hazards", [])
    ]
    return {"requirements": requirements, "hazards": hazards}


def _sequence_summaries(
    analysis: dict[str, Any], limit: int = 6
) -> list[dict[str, Any]]:
    candidates = [
        component
        for component in analysis.get("components", [])
        if component.get("kind") not in {"environment", "common_cause", "contract"}
    ]
    candidates.sort(
        key=lambda component: (
            -bool(component.get("entrypoint_types")),
            -int(component.get("screening", {}).get("score", 0) or 0),
            -int(component.get("fan_in", 0) or 0),
            str(component.get("source", {}).get("path", "")),
            str(component.get("qualname", "")),
        )
    )
    selected: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for component in candidates:
        path = str(component.get("source", {}).get("path", ""))
        if path in seen_paths and len(selected) < max(2, limit // 2):
            continue
        try:
            model = sequence_model(
                analysis,
                str(component.get("id", "")),
                max_depth=5,
                max_interactions=40,
            )
        except ValueError:
            continue
        if not model.get("interactions"):
            continue
        model["title"] = component.get("qualname", "")
        model["path"] = path
        selected.append(model)
        seen_paths.add(path)
        if len(selected) >= limit:
            break
    return selected


def _bounded_projection(values: Any, limit: int) -> tuple[list[Any], dict[str, Any]]:
    """Return a list projection with truthful total and truncation metadata."""

    source = values if isinstance(values, list) else []
    embedded = source[:limit]
    return embedded, {
        "embedded": len(embedded),
        "total": len(source),
        "truncated": len(embedded) < len(source),
    }


def _generated_test_governance_projection(
    obligations: list[dict[str, Any]],
    executions: list[dict[str, Any]],
    baseline_id: str,
) -> dict[str, Any]:
    """Expose LLM-origin execution/effectiveness state without inventing proposal evidence."""

    records: list[dict[str, Any]] = []
    for obligation in obligations:
        automation = obligation.get("automation", {})
        if automation.get("implementation_origin") != "llm_generated":
            continue
        exact_executions = [
            execution
            for execution in executions
            if execution.get("obligation_id") == obligation.get("id")
            and execution.get("baseline_id") == baseline_id
            and execution.get("test", {}).get("sha256") == automation.get("test_sha256")
        ]
        passing = [
            value for value in exact_executions if value.get("status") == "passed"
        ]
        stimulated = [
            value for value in passing if value.get("stimulus_observed") is True
        ]
        criteria_complete = [
            value
            for value in stimulated
            if value.get("acceptance_criteria")
            and all(
                isinstance(criterion, dict) and criterion.get("result") == "pass"
                for criterion in value.get("acceptance_criteria", [])
            )
        ]
        independently_reviewed = [
            value
            for value in criteria_complete
            if any(
                isinstance(review, dict)
                and review.get("decision") == "sufficient"
                and review.get("artifact_integrity_valid") is True
                and review.get("baseline_current") is True
                and str(review.get("reviewer", "")).strip()
                and str(review.get("reviewer", "")).strip()
                != str(value.get("initiated_by", "")).strip()
                for review in value.get("reviews", [])
            )
        ]
        gates = {
            "exact_llm_registration": bool(
                automation.get("implementation_status") == "implemented"
                and automation.get("implemented_test_path")
                and automation.get("test_sha256")
            ),
            "restricted_execution_passed": bool(passing),
            "failure_stimulus_observed": bool(stimulated),
            "acceptance_criteria_passed": bool(criteria_complete),
            "independent_evidence_review": bool(independently_reviewed),
        }
        records.append(
            {
                "obligation_id": obligation.get("id", ""),
                "finding_id": obligation.get("finding_id", ""),
                "test_path": automation.get("implemented_test_path", ""),
                "test_sha256": automation.get("test_sha256", ""),
                "gates": gates,
                "passed_internal_gates": sum(gates.values()),
                "required_internal_gates": len(gates),
                "execution_ids": [value.get("id", "") for value in exact_executions],
                "proposal_and_publication_receipt": "external_artifacts_required",
                "status": "evidence_ready" if all(gates.values()) else "blocked",
            }
        )
    embedded, projection = _bounded_projection(records, 250)
    return {
        "summary": {
            "llm_generated_tests": len(records),
            "evidence_ready": sum(
                value["status"] == "evidence_ready" for value in records
            ),
            "blocked": sum(value["status"] == "blocked" for value in records),
        },
        "records": embedded,
        "projection": projection,
        "notice": (
            "The report shows analysis-resident registration and evidence gates. Exact proposal "
            "and human publication receipts remain separately verified external artifacts."
        ),
    }


def _report_sfta_projection(model: dict[str, Any]) -> dict[str, Any]:
    """Project complete SFTA reconciliation into a bounded interactive view."""

    reconciliation = model.get("reconciliation", {})
    finding_links, finding_link_projection = _bounded_projection(
        reconciliation.get("finding_to_events", []),
        MAX_REPORT_SFTA_FINDING_LINKS,
    )
    projected_reconciliation: dict[str, Any] = {
        "summary": dict(reconciliation.get("summary", {})),
        "finding_to_events": finding_links,
    }
    projections: dict[str, dict[str, Any]] = {
        "finding_to_events": finding_link_projection
    }
    for key in (
        "top_down_uncovered_events",
        "bottom_up_unmapped_findings",
        "hazard_link_mismatches",
    ):
        embedded, projection = _bounded_projection(
            reconciliation.get(key, []),
            MAX_REPORT_SFTA_GAPS_PER_CLASS,
        )
        projected_reconciliation[key] = embedded
        projections[key] = projection
    return {
        "schema_version": model.get("schema_version", ""),
        "generated_at": model.get("generated_at", ""),
        "baseline_id": model.get("baseline_id", ""),
        "notice": model.get("notice", ""),
        "trees": model.get("trees", []),
        "reconciliation": projected_reconciliation,
        "report_projection": {
            "scope": "bounded_interactive_view",
            "collections": projections,
            "truncated": any(value["truncated"] for value in projections.values()),
            "complete_source": "sfta.json in the portable review package",
        },
    }


def _report_enhancement_projection(workbench: dict[str, Any]) -> dict[str, Any]:
    """Keep the workbench navigable without embedding every complete queue."""

    interfaces = workbench.get("interface_disposition_queue", {})
    surfaces = workbench.get("surface_models", {})
    surface_projection = {
        category: {
            "count": len(values) if isinstance(values, list) else 0,
            "records": values[:50] if isinstance(values, list) else [],
            "truncated": isinstance(values, list) and len(values) > 50,
        }
        for category, values in sorted(surfaces.items())
    }
    clusters = workbench.get("review_clusters", [])
    portfolio = workbench.get("evidence_portfolio", [])
    client_queue = interfaces.get("clients", [])
    server_queue = interfaces.get("servers", [])
    return {
        "format": workbench.get("format", ""),
        "content_sha256": workbench.get("content_sha256", ""),
        "summary": workbench.get("summary", {}),
        "capability_register": workbench.get("capability_register", []),
        "hardening_register": workbench.get("hardening_register", []),
        "post_hardening_register": workbench.get("post_hardening_register", []),
        "next_generation_register": workbench.get("next_generation_register", []),
        "product_outcome_register": workbench.get("product_outcome_register", []),
        "capability_attestations": workbench.get("capability_attestations", {}),
        "resolution_attestations": workbench.get("resolution_attestations", {}),
        "product_outcome_attestations": workbench.get(
            "product_outcome_attestations", {}
        ),
        "artifact_freshness": workbench.get("artifact_freshness", {}),
        "artifact_health": workbench.get("artifact_health", {}),
        "scope_patch": workbench.get("scope_patch", {}),
        "scope_preview": workbench.get("scope_preview", {}),
        "evidence_preflight": workbench.get("evidence_preflight", {}),
        "calibration_campaign": workbench.get("calibration_campaign", {}),
        "review_campaign": workbench.get("review_campaign", {}),
        "finding_consolidation_program": workbench.get(
            "finding_consolidation_program", {}
        ),
        "evidence_onboarding": workbench.get("evidence_onboarding", {}),
        "precision_program": workbench.get("precision_program", {}),
        "architecture_program": workbench.get("architecture_program", {}),
        "interface_program": workbench.get("interface_program", {}),
        "temporal_resilience_program": workbench.get("temporal_resilience_program", {}),
        "guidance_specificity_program": workbench.get(
            "guidance_specificity_program", {}
        ),
        "performance_ratchet": workbench.get("performance_ratchet", {}),
        "report_delivery_program": workbench.get("report_delivery_program", {}),
        "llm_governance_program": workbench.get("llm_governance_program", {}),
        "qualification_program": workbench.get("qualification_program", {}),
        "analysis_fidelity_program": workbench.get("analysis_fidelity_program", {}),
        "sequence_sfta_program": workbench.get("sequence_sfta_program", {}),
        "assurance_automation_program": workbench.get(
            "assurance_automation_program", {}
        ),
        "architecture_interface_program": workbench.get(
            "architecture_interface_program", {}
        ),
        "product_outcome_scorecard": workbench.get("product_outcome_scorecard", {}),
        "activation_progress": workbench.get("activation_progress", {}),
        "metric_provenance": workbench.get("metric_provenance", {}),
        "report_scale": workbench.get("report_scale", {}),
        "precision_risks": workbench.get("precision_risks", {}),
        "acceptance_targets": workbench.get("acceptance_targets", {}),
        "evidence_acquisition": workbench.get("evidence_acquisition", {}),
        "review_clusters": clusters[:100],
        "evidence_portfolio": portfolio[:100],
        "architecture_mapping_queue": {
            **workbench.get("architecture_mapping_queue", {}),
            "proposals": workbench.get("architecture_mapping_queue", {}).get(
                "proposals", []
            )[:100],
        },
        "interface_disposition_queue": {
            "clients": client_queue[:100],
            "servers": server_queue[:100],
            "authority": interfaces.get("authority", ""),
        },
        "surface_models": surface_projection,
        "guardrails": workbench.get("guardrails", []),
        "report_projection": {
            "scope": "bounded_interactive_view",
            "clusters": {"total": len(clusters), "embedded": min(len(clusters), 100)},
            "portfolio": {
                "total": len(portfolio),
                "embedded": min(len(portfolio), 100),
            },
            "client_dispositions": {
                "total": len(client_queue),
                "embedded": min(len(client_queue), 100),
            },
            "server_dispositions": {
                "total": len(server_queue),
                "embedded": min(len(server_queue), 100),
            },
            "hardening_items": {
                "total": len(workbench.get("hardening_register", [])),
                "embedded": len(workbench.get("hardening_register", [])),
            },
            "post_hardening_items": {
                "total": len(workbench.get("post_hardening_register", [])),
                "embedded": len(workbench.get("post_hardening_register", [])),
            },
            "next_generation_items": {
                "total": len(workbench.get("next_generation_register", [])),
                "embedded": len(workbench.get("next_generation_register", [])),
            },
            "product_outcome_items": {
                "total": len(workbench.get("product_outcome_register", [])),
                "embedded": len(workbench.get("product_outcome_register", [])),
            },
            "complete_source": "sfmea enhance ANALYSIS -o enhancement-workbench.json",
        },
    }


def build_html_report_data(
    analysis: dict[str, Any],
    *,
    max_records: int = 10_000,
    profile: str = "engineering",
    notes_text: str = "",
    custom_diagrams: list[dict[str, Any]] | None = None,
    propagation_record_limit: int = DEFAULT_PROPAGATION_RECORD_LIMIT,
    propagation_path_limit: int = DEFAULT_PROPAGATION_PATH_LIMIT,
    propagation_depth: int = DEFAULT_PROPAGATION_DEPTH,
    propagation_include_finding_ids: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Build the bounded JSON model embedded into a standalone report."""

    if profile not in {"engineering", "compact", "management"}:
        raise ValueError("profile must be engineering, compact, or management")
    profile_limit = {"engineering": max_records, "compact": 500, "management": 250}[
        profile
    ]
    max_records = min(max_records, profile_limit)
    if not 1 <= max_records <= MAX_REPORT_RECORDS:
        raise ValueError(f"max_records must be from 1 through {MAX_REPORT_RECORDS}")
    active = _active_items(analysis)
    validation = validate_analysis(analysis)
    rules_by_item: dict[str, list[str]] = defaultdict(list)
    rule_counts: Counter[str] = Counter()
    project_findings: list[dict[str, Any]] = []
    for finding in validation.get("findings", []):
        rule_id = str(finding.get("rule_id", ""))
        rule_counts[rule_id] += 1
        item_id = str(finding.get("item_id", ""))
        if item_id:
            rules_by_item[item_id].append(rule_id)
        elif len(project_findings) < 100:
            project_findings.append(
                {
                    "level": finding.get("level", "information"),
                    "rule_id": rule_id,
                    "message": finding.get("message", ""),
                }
            )

    priority_order = {"high": 0, "medium": 1, "low": 2}
    ordered = sorted(
        analysis.get("items", []),
        key=lambda item: (
            item.get("source_status", "active") != "active",
            priority_order.get(
                item.get("scanner", {}).get("screening_priority", ""), 3
            ),
            item.get("review", {}).get("disposition", "unreviewed") != "unreviewed",
            str(item.get("source", {}).get("path", "")),
            int(item.get("source", {}).get("line", 0) or 0),
            str(item.get("id", "")),
        ),
    )
    included_finding_ids = normalize_propagation_finding_ids(
        propagation_include_finding_ids
    )
    if len(included_finding_ids) > max_records:
        raise ValueError(
            "propagation include-finding count exceeds the report record limit"
        )
    active_by_id = {str(item.get("id", "")): item for item in active}
    unknown_finding_ids = [
        value for value in included_finding_ids if value not in active_by_id
    ]
    if unknown_finding_ids:
        raise ValueError(
            "propagation include finding IDs must identify active findings: "
            + ", ".join(unknown_finding_ids)
        )
    included_id_set = set(included_finding_ids)
    selected = [
        *(active_by_id[value] for value in included_finding_ids),
        *(item for item in ordered if str(item.get("id", "")) not in included_id_set),
    ][:max_records]
    graph = architecture_graph(analysis)
    edge_counts = Counter(
        str(edge.get("kind", "unknown")) for edge in graph.get("edges", [])
    )
    context = analysis.get("context", {})
    methodology = analysis.get("methodology", {})
    coverage = coverage_metrics(analysis)
    guidance_trace = guidance_traceability(analysis)
    assurance = ensure_assurance_register(analysis)
    sfta_model = build_sfta(analysis)
    cross_reference = build_cross_reference_index(
        analysis,
        assurance_register=assurance,
        guidance_trace=guidance_trace,
        sfta_model=sfta_model,
        architecture=graph,
        validation_report=validation,
    )
    assurance_queue = assurance_work_queue(analysis)
    work_by_obligation = {
        str(value.get("obligation_id", "")): value
        for value in assurance_queue["items"]
        if value.get("obligation_id")
    }
    sfta = _report_sfta_projection(sfta_model)
    authoring_history = (
        analysis.get("sfta_authoring", {}).get("history", [])
        if isinstance(analysis.get("sfta_authoring"), dict)
        else []
    )
    if not isinstance(authoring_history, list):
        authoring_history = []
    sfta["authoring"] = {
        "history": authoring_history[-25:],
        "total_applies": len(authoring_history),
        "truncated": len(authoring_history) > 25,
        "workflow": [
            "sfmea sfta-authoring-init ANALYSIS",
            "sfmea sfta-authoring-seal DRAFT --analysis ANALYSIS",
            "sfmea sfta-authoring-verify SEALED --analysis ANALYSIS",
            "sfmea sfta-authoring-apply ANALYSIS SEALED",
        ],
        "notice": (
            "Fault-tree replacements require a named reviewer, rationale, exact "
            "analysis binding, and an approved sealed input."
        ),
    }
    obligations_by_finding: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for obligation in assurance.get("obligations", []):
        if isinstance(obligation, dict):
            obligations_by_finding[str(obligation.get("finding_id", ""))].append(
                obligation
            )
    selected_obligations = [
        {
            **obligation,
            "work": work_by_obligation.get(str(obligation.get("id", "")), {}),
        }
        for item in selected
        for obligation in obligations_by_finding[str(item.get("id", ""))]
        if obligation.get("source_status", "active") == "active"
    ]
    selected_obligation_ids = {
        obligation.get("id") for obligation in selected_obligations
    }
    embedded_obligations, obligation_projection = _bounded_projection(
        selected_obligations,
        MAX_REPORT_ASSURANCE_OBLIGATIONS,
    )
    selected_executions = [
        execution
        for execution in assurance.get("executions", [])
        if execution.get("obligation_id") in selected_obligation_ids
    ]
    embedded_executions, execution_projection = _bounded_projection(
        selected_executions[-MAX_REPORT_ASSURANCE_EXECUTIONS:],
        MAX_REPORT_ASSURANCE_EXECUTIONS,
    )
    # The total must describe the pre-slice collection, including historical runs.
    execution_projection["total"] = len(selected_executions)
    execution_projection["truncated"] = len(embedded_executions) < len(
        selected_executions
    )
    generated_test_governance = _generated_test_governance_projection(
        selected_obligations,
        assurance.get("executions", []),
        str(analysis.get("project", {}).get("baseline", {}).get("id", "")),
    )
    diagrams = [
        *build_diagram_models(
            analysis,
            propagation_record_limit=propagation_record_limit,
            propagation_path_limit=propagation_path_limit,
            propagation_depth=propagation_depth,
            propagation_include_finding_ids=included_finding_ids,
            cross_reference_index=cross_reference,
        ),
        *(custom_diagrams or []),
    ]
    diagram_ids = [diagram.get("id", "") for diagram in diagrams]
    if len(diagram_ids) != len(set(diagram_ids)):
        raise ValueError("generated and imported diagram IDs must be unique")
    runtime_imports = analysis.get("runtime_evidence", {}).get("imports", [])
    instrumentation_statuses = Counter(
        str(value.get("instrumentation", {}).get("status", "undeclared"))
        for value in runtime_imports
        if isinstance(value, dict)
    )
    diagnostic_model = analysis_diagnostics(analysis)
    enhancement_model = _report_enhancement_projection(
        enhancement_workbench(analysis, diagnostics=diagnostic_model)
    )
    activation_state = analysis.get("activation", {})
    if not isinstance(activation_state, dict):
        activation_state = {}
    activation_history = activation_state.get("decision_history", [])
    if not isinstance(activation_history, list):
        activation_history = []
    consolidation_state = analysis.get("finding_consolidation", {})
    if not isinstance(consolidation_state, dict):
        consolidation_state = {}
    consolidation_records = consolidation_state.get("records", [])
    if not isinstance(consolidation_records, list):
        consolidation_records = []
    analysis_projection_coverage = cross_reference["analysis_projection_coverage"]
    all_analysis_record_profiles = analysis_projection_coverage["record_profiles"]
    embedded_analysis_record_profiles = sorted(
        all_analysis_record_profiles,
        key=lambda value: (
            value.get("coverage_status") != "unresolved_projection",
            str(value.get("section", "")),
            str(value.get("locator", "")),
        ),
    )[:MAX_REPORT_ANALYSIS_RECORD_PROFILES]
    report_analysis_projection_coverage = {
        **analysis_projection_coverage,
        "record_profiles": embedded_analysis_record_profiles,
        "record_profiles_embedded_count": len(embedded_analysis_record_profiles),
        "record_profiles_truncated_for_report": len(embedded_analysis_record_profiles)
        < len(all_analysis_record_profiles),
        "complete_record_profile_source": (
            "cross-reference.json in the portable review package"
        ),
    }
    return {
        "report": {
            "generated_at": utc_now(),
            "generator": f"PySFMEA {__version__}",
            "embedded_records": len(selected),
            "total_records": len(ordered),
            "records_truncated": len(selected) < len(ordered),
            "profile": profile,
            "notes": notes_text,
            "diagram_configuration": {
                "failure_propagation": {
                    "record_limit": propagation_record_limit,
                    "paths_per_component": propagation_path_limit,
                    "depth": propagation_depth,
                    "include_finding_ids": included_finding_ids,
                }
            },
        },
        "project": {
            "name": analysis.get("project", {}).get("name", "Python project"),
            "root": analysis.get("project", {}).get("root", ""),
            "scanned_at": analysis.get("project", {}).get("scanned_at", ""),
            "baseline": analysis.get("project", {}).get("baseline", {}),
            "purpose": context.get("project", {}).get("purpose", ""),
            "boundary": context.get("project", {}).get("boundary", ""),
            "operating_context": context.get("project", {}).get(
                "operating_context", ""
            ),
            "phase": context.get("analysis", {}).get("phase", ""),
            "revision": context.get("analysis", {}).get("revision", ""),
            "ground_rules": _text_list(
                context.get("analysis", {}).get("ground_rules", [])
            ),
            "assumptions": [
                *_text_list(context.get("project", {}).get("assumptions", [])),
                *_text_list(
                    context.get("analysis", {}).get("fault_tolerance_assumptions", [])
                ),
            ],
        },
        "summary": analysis.get("summary", {}),
        "coverage": coverage,
        "validation": {
            "counts": validation.get("counts", {}),
            "top_rules": [
                {"rule_id": rule_id, "count": count}
                for rule_id, count in rule_counts.most_common(12)
            ],
            "project_findings": project_findings,
        },
        "diagnostics": diagnostic_model,
        "enhancement_workbench": enhancement_model,
        "activation": {
            "last_workspace_sha256": activation_state.get("last_workspace_sha256", ""),
            "last_applied_at": activation_state.get("last_applied_at", ""),
            "decision_history": activation_history[-500:],
            "decision_history_total": len(activation_history),
            "authority": activation_state.get("authority", ""),
            "finding_consolidation": {
                "format": consolidation_state.get("format", ""),
                "summary": consolidation_state.get("summary", {}),
                "records": consolidation_records[-100:],
                "records_total": len(consolidation_records),
                "records_truncated": len(consolidation_records) > 100,
                "authority": consolidation_state.get("authority", ""),
            },
        },
        "distributions": {
            "failure_classes": dict(
                Counter(
                    str(item.get("scanner", {}).get("failure_class", "unclassified"))
                    for item in active
                )
            ),
            "priorities": dict(
                Counter(
                    str(item.get("scanner", {}).get("screening_priority", "unrated"))
                    for item in active
                )
            ),
            "dispositions": dict(
                Counter(
                    str(item.get("review", {}).get("disposition", "unreviewed"))
                    for item in active
                )
            ),
            "statuses": dict(
                Counter(
                    str(item.get("review", {}).get("status", "draft"))
                    for item in active
                )
            ),
        },
        "records": [
            _report_record(
                item,
                sorted(set(rules_by_item[str(item.get("id", ""))])),
                obligations_by_finding[str(item.get("id", ""))],
            )
            for item in selected
        ],
        "assurance": {
            "schema_version": assurance.get("schema_version", ""),
            "planner_version": assurance.get("planner_version", ""),
            "work_queue_format": assurance_queue["format"],
            "notice": assurance.get("notice", ""),
            "summary": assurance.get("summary", {}),
            "progress": assurance_progress(analysis),
            "obligations": embedded_obligations,
            "executions": embedded_executions,
            "generated_test_governance": generated_test_governance,
            "report_projection": {
                "scope": "bounded_interactive_view",
                "obligations": obligation_projection,
                "executions": execution_projection,
                "truncated": obligation_projection["truncated"]
                or execution_projection["truncated"],
                "complete_source": (
                    "assurance-register.json in the portable review package"
                ),
            },
        },
        "cross_reference": {
            "format": cross_reference["format"],
            "analysis_state_sha256": cross_reference["analysis_state_sha256"],
            "content_sha256": cross_reference["content_sha256"],
            "authority": cross_reference["authority"],
            "summary": cross_reference["summary"],
            "component_relationship_fusions": cross_reference[
                "component_relationship_fusions"
            ][:500],
            "semantic_profiles": cross_reference["semantic_profiles"][:500],
            "verification_readiness_profiles": cross_reference[
                "verification_readiness_profiles"
            ][:500],
            "quality_gate_projection": cross_reference["quality_gate_projection"],
            "analysis_projection_coverage": report_analysis_projection_coverage,
            "review_governance_profiles": cross_reference["review_governance_profiles"][
                :500
            ],
            "adapter_provenance": {
                "run_manifest_entity_id": cross_reference["adapter_provenance"][
                    "run_manifest_entity_id"
                ],
                "adapter_ledger_entity_id": cross_reference["adapter_provenance"][
                    "adapter_ledger_entity_id"
                ],
                "adapter_run_profiles": [
                    {
                        "id": value["id"],
                        "adapter_id": value["adapter_id"],
                        "status": value["status"],
                        "linked_contribution_count": len(
                            value["linked_contribution_entity_ids"]
                        ),
                        "unlinked_contribution_count": len(
                            value["unlinked_contribution_entity_ids"]
                        ),
                    }
                    for value in cross_reference["adapter_provenance"][
                        "adapter_run_profiles"
                    ]
                ],
                "notice": cross_reference["adapter_provenance"]["notice"],
            },
            "repository_provenance": {
                "repository_inventory_entity_id": cross_reference[
                    "repository_provenance"
                ]["repository_inventory_entity_id"],
                "configuration_input_entity_id": cross_reference[
                    "repository_provenance"
                ]["configuration_input_entity_id"],
                "repository_artifact_count": len(
                    cross_reference["repository_provenance"][
                        "repository_artifact_entity_ids"
                    ]
                ),
                "repository_region_count": len(
                    cross_reference["repository_provenance"][
                        "repository_region_entity_ids"
                    ]
                ),
                "dependency_entity_count": len(
                    cross_reference["repository_provenance"]["dependency_entity_ids"]
                ),
                "contract_entity_count": len(
                    cross_reference["repository_provenance"]["contract_entity_ids"]
                ),
                "opaque_repository_artifact_count": len(
                    cross_reference["repository_provenance"][
                        "opaque_repository_artifact_entity_ids"
                    ]
                ),
                "unaccounted_component_ids": cross_reference["repository_provenance"][
                    "unaccounted_component_ids"
                ],
                "unaccounted_finding_ids": cross_reference["repository_provenance"][
                    "unaccounted_finding_ids"
                ],
                "configured_component_ids": cross_reference["repository_provenance"][
                    "configured_component_ids"
                ],
                "configured_finding_ids": cross_reference["repository_provenance"][
                    "configured_finding_ids"
                ],
                "inventory_truncated": cross_reference["repository_provenance"][
                    "inventory_truncated"
                ],
                "notice": cross_reference["repository_provenance"]["notice"],
            },
            "machine_assistance_provenance": {
                "suggestion_profiles": cross_reference["machine_assistance_provenance"][
                    "suggestion_profiles"
                ][:500],
                "summary_profiles": cross_reference["machine_assistance_provenance"][
                    "summary_profiles"
                ][:500],
                "claim_relationship_count": len(
                    cross_reference["machine_assistance_provenance"][
                        "claim_relationship_ids"
                    ]
                ),
                "unresolved_evidence_references": cross_reference[
                    "machine_assistance_provenance"
                ]["unresolved_evidence_references"][:500],
                "unresolved_citation_references": cross_reference[
                    "machine_assistance_provenance"
                ]["unresolved_citation_references"][:500],
                "stale_summary_entity_ids": cross_reference[
                    "machine_assistance_provenance"
                ]["stale_summary_entity_ids"][:500],
                "lexical_analysis": cross_reference["machine_assistance_provenance"][
                    "lexical_analysis"
                ],
                "notice": cross_reference["machine_assistance_provenance"]["notice"],
            },
            "guidance_provenance": {
                "methodology_entity_id": cross_reference["guidance_provenance"][
                    "methodology_entity_id"
                ],
                "methodology_sha256": cross_reference["guidance_provenance"][
                    "methodology_sha256"
                ],
                "source_profiles": cross_reference["guidance_provenance"][
                    "source_profiles"
                ],
                "citation_profiles": cross_reference["guidance_provenance"][
                    "citation_profiles"
                ][:500],
                "review_check_profiles": cross_reference["guidance_provenance"][
                    "review_check_profiles"
                ],
                "unresolved_methodology_source_ids": cross_reference[
                    "guidance_provenance"
                ]["unresolved_methodology_source_ids"],
                "mismatched_methodology_source_ids": cross_reference[
                    "guidance_provenance"
                ]["mismatched_methodology_source_ids"],
                "unresolved_citation_source_ids": cross_reference[
                    "guidance_provenance"
                ]["unresolved_citation_source_ids"],
                "notice": cross_reference["guidance_provenance"]["notice"],
            },
            "system_context_provenance": {
                "system_context_entity_id": cross_reference[
                    "system_context_provenance"
                ]["system_context_entity_id"],
                "status": cross_reference["system_context_provenance"]["status"],
                "completeness_percent": cross_reference["system_context_provenance"][
                    "completeness_percent"
                ],
                "field_profiles": cross_reference["system_context_provenance"][
                    "field_profiles"
                ],
                "finding_claim_profiles": cross_reference["system_context_provenance"][
                    "finding_claim_profiles"
                ][:500],
                "outside_catalog_claim_entity_ids": cross_reference[
                    "system_context_provenance"
                ]["outside_catalog_claim_entity_ids"][:500],
                "unresolved_catalog_claim_entity_ids": cross_reference[
                    "system_context_provenance"
                ]["unresolved_catalog_claim_entity_ids"][:500],
                "uncataloged_claim_entity_ids": cross_reference[
                    "system_context_provenance"
                ]["uncataloged_claim_entity_ids"][:500],
                "notice": cross_reference["system_context_provenance"]["notice"],
            },
            "lifecycle_provenance": {
                "analysis_event_profiles": cross_reference["lifecycle_provenance"][
                    "analysis_event_profiles"
                ][:500],
                "finding_review_event_profiles": cross_reference[
                    "lifecycle_provenance"
                ]["finding_review_event_profiles"][:500],
                "subject_event_profiles": cross_reference["lifecycle_provenance"][
                    "subject_event_profiles"
                ][:500],
                "unresolved_subject_references": cross_reference[
                    "lifecycle_provenance"
                ]["unresolved_subject_references"][:500],
                "notice": cross_reference["lifecycle_provenance"]["notice"],
            },
            "finding_chains": cross_reference["finding_chains"][:500],
            "review_leads": cross_reference["review_leads"][:500],
            "limitations": cross_reference["limitations"],
            "report_projection": {
                "record_limit_per_collection": 500,
                "complete_source": "sfmea cross-reference ANALYSIS --format json",
            },
        },
        "exception_analysis": {
            "summary": copy.deepcopy(
                analysis.get("exception_propagation", {}).get("summary", {})
            ),
            "limitations": copy.deepcopy(
                analysis.get("exception_propagation", {}).get("limitations", [])
            ),
            "finalizers": copy.deepcopy(
                analysis.get("exception_propagation", {}).get("finalizers", [])[:500]
            ),
            "edges": copy.deepcopy(
                analysis.get("exception_propagation", {}).get("edges", [])[:500]
            ),
            "report_projection": {
                "edge_limit": 500,
                "complete_source": "exception_propagation in the JSON analysis",
            },
        },
        "static_control_flow_analysis": {
            "summary": copy.deepcopy(
                analysis.get("static_control_flow_model", {}).get("summary", {})
            ),
            "limitations": copy.deepcopy(
                analysis.get("static_control_flow_model", {}).get("limitations", [])
            ),
            "decisions": copy.deepcopy(
                analysis.get("static_control_flow_model", {}).get("decisions", [])[:500]
            ),
            "report_projection": {
                "decision_limit": 500,
                "complete_source": "static_control_flow_model in the JSON analysis",
            },
        },
        "sfta": sfta,
        "configuration_review": {
            "component_mappings": len(context.get("component_mappings", [])),
            "guidance_rule_mappings": len(context.get("guidance_rule_mappings", [])),
            "interface_dispositions": len(context.get("interface_dispositions", [])),
            "next_command": (
                "sfmea config-authoring-init ANALYSIS --config sfmea.toml"
            ),
            "authority": (
                "named_project_configuration_not_runtime_evidence_independent_approval_or_compliance"
            ),
        },
        "run_manifest": analysis.get("run_manifest", {}),
        "run_manifest_integrity": verify_run_manifest_integrity(analysis),
        "system_context": analysis.get("system_context", {}),
        "repository_inventory": _report_repository_inventory(analysis),
        "interface_reconciliation": {
            **analysis.get("interface_reconciliation", {}),
            "server_routes": analysis.get("interface_reconciliation", {}).get(
                "server_routes", []
            )[:1000],
            "client_endpoints": analysis.get("interface_reconciliation", {}).get(
                "client_endpoints", []
            )[:1000],
            "matches": analysis.get("interface_reconciliation", {}).get("matches", [])[
                :1000
            ],
            "compatibility_findings": analysis.get("interface_reconciliation", {}).get(
                "compatibility_findings", []
            )[:1000],
            "sequences": analysis.get("interface_reconciliation", {}).get(
                "sequences", []
            )[:1000],
            "report_projection": {
                "record_limit_per_collection": 1000,
                "complete_source": "interface_reconciliation in the JSON analysis",
            },
        },
        "subsystems": _subsystem_summary(analysis, active),
        "catalog": _catalog_summary(analysis, active),
        "interfaces": [
            {
                "id": interface.get("id", ""),
                "source": interface.get("source", ""),
                "target": interface.get("target", ""),
                "description": interface.get("description", ""),
                "data": _text_list(interface.get("data", [])),
                "assumptions": _text_list(interface.get("assumptions", [])),
            }
            for interface in context.get("system_interfaces", [])
        ],
        "architecture": {
            "nodes": len(graph.get("nodes", [])),
            "edges": len(graph.get("edges", [])),
            "edge_counts": dict(edge_counts),
            "runtime_imports": len(runtime_imports),
            "runtime_instrumentation_statuses": dict(instrumentation_statuses),
            "deployment_topology": {
                "summary": analysis.get("deployment_topology", {}).get("summary", {}),
                "nodes": analysis.get("deployment_topology", {}).get("nodes", [])[:100],
                "edges": analysis.get("deployment_topology", {}).get("edges", [])[:100],
                "limitations": analysis.get("deployment_topology", {}).get(
                    "limitations", []
                ),
            },
            "shared_fate": {
                "summary": analysis.get("shared_fate_analysis", {}).get("summary", {}),
                "regions": analysis.get("shared_fate_analysis", {}).get("regions", [])[
                    :100
                ],
                "limitations": analysis.get("shared_fate_analysis", {}).get(
                    "limitations", []
                ),
            },
            "hierarchy": {
                "summary": analysis.get("architecture_hierarchy", {}).get(
                    "summary", {}
                ),
                "nodes": analysis.get("architecture_hierarchy", {}).get("nodes", [])[
                    :100
                ],
                "limitations": analysis.get("architecture_hierarchy", {}).get(
                    "inheritance_rules", []
                ),
            },
            "graphify_reconciliation": {
                "summary": analysis.get("graphify_reconciliation", {}).get(
                    "summary", {}
                ),
                "source": analysis.get("graphify_reconciliation", {}).get("source", {}),
                "authority": analysis.get("graphify_reconciliation", {}).get(
                    "authority", ""
                ),
                "edges": analysis.get("graphify_reconciliation", {}).get("edges", [])[
                    :100
                ],
            },
            "report_projection": {
                "record_limit_per_collection": 100,
                "complete_source": "deployment_topology, shared_fate_analysis, and architecture_hierarchy in the JSON analysis",
            },
        },
        "sequences": _sequence_summaries(analysis),
        "diagrams": diagrams,
        "guidance": {
            "schema_version": guidance_trace["schema_version"],
            "catalog_version": guidance_trace["catalog_version"],
            "catalog_sha256": guidance_trace["catalog_sha256"],
            "retrieved_at": guidance_trace["retrieved_at"],
            "profiles": guidance_trace.get("profiles", []),
            "active_profiles": guidance_trace.get("active_profiles", []),
            "selection_sha256": guidance_trace.get("selection_sha256", ""),
            "sources": guidance_trace["sources"],
            "citations": guidance_trace["citations"],
            "rule_mappings": guidance_trace["rule_mappings"],
            "mapping_governance": guidance_trace.get("mapping_governance", {}),
            "applicability_decisions": analysis.get("guidance", {}).get(
                "applicability_decisions", []
            ),
            "applicability_summary": analysis.get("guidance", {}).get(
                "applicability_summary", {}
            ),
            "coverage": guidance_trace["coverage"],
            "notice": guidance_trace["notice"],
        },
        "methodology": {
            "notice": methodology.get("notice", ""),
            "basis": methodology.get("basis", []),
            "limitations": [
                *coverage.get("limitations", []),
                *analysis.get("system_context", {}).get("limitations", []),
                "Scanner candidates are prompts for engineering review, not confirmed defects or accepted risks.",
                "Static call and sequence evidence is conservative and can omit dynamic dispatch, generated code, runtime wiring, and unobserved paths.",
            ],
        },
    }


def _safe_json(data: dict[str, Any]) -> str:
    return (
        json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _read_bounded_report_notes(source: str | Path) -> str:
    """Read one regular UTF-8 notes file with a consumption-time byte bound."""

    candidate = Path(source).expanduser()
    if candidate.is_symlink():
        raise ValueError(f"report notes file must not be a symbolic link: {candidate}")
    path = candidate.resolve()
    if not path.is_file():
        raise ValueError(f"report notes file must be a regular file: {path}")
    try:
        with path.open("rb") as notes_file:
            raw = notes_file.read(MAX_NOTES_BYTES + 1)
        if len(raw) > MAX_NOTES_BYTES:
            raise ValueError(f"report notes file exceeds {MAX_NOTES_BYTES} bytes")
        return raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"report notes file is not valid UTF-8: {path}: {exc}"
        ) from exc


def export_html_report(
    analysis: dict[str, Any],
    destination: str | Path,
    *,
    title: str | None = None,
    notes: str | Path | None = None,
    max_records: int = 10_000,
    profile: str = "engineering",
    diagrams: Iterable[str | Path] | None = None,
    propagation_record_limit: int = DEFAULT_PROPAGATION_RECORD_LIMIT,
    propagation_path_limit: int = DEFAULT_PROPAGATION_PATH_LIMIT,
    propagation_depth: int = DEFAULT_PROPAGATION_DEPTH,
    propagation_include_finding_ids: Iterable[str] | None = None,
    max_output_bytes: int = MAX_HTML_REPORT_VERIFY_BYTES,
) -> Path:
    """Write an atomic, self-contained, interactive SFMEA HTML report."""

    if (
        not isinstance(max_output_bytes, int)
        or isinstance(max_output_bytes, bool)
        or not 1 <= max_output_bytes <= MAX_HTML_REPORT_VERIFY_BYTES
    ):
        raise ValueError(
            f"max_output_bytes must be between 1 and {MAX_HTML_REPORT_VERIFY_BYTES}"
        )

    notes_text = ""
    if notes:
        notes_text = _read_bounded_report_notes(notes)
    custom_diagrams = load_diagram_files(diagrams or [])
    data = build_html_report_data(
        analysis,
        max_records=max_records,
        profile=profile,
        notes_text=notes_text,
        custom_diagrams=custom_diagrams,
        propagation_record_limit=propagation_record_limit,
        propagation_path_limit=propagation_path_limit,
        propagation_depth=propagation_depth,
        propagation_include_finding_ids=propagation_include_finding_ids,
    )
    binding = {
        "format": HTML_REPORT_FORMAT,
        "baseline_id": str(
            analysis.get("project", {}).get("baseline", {}).get("id", "")
        ),
        "analysis_schema_version": str(analysis.get("schema_version", "")),
        "analysis_state_sha256": analysis_state_sha256(analysis),
    }
    data["report"]["binding"] = binding
    safe_data = _safe_json(data)
    report_data_sha256 = hashlib.sha256(safe_data.encode("utf-8")).hexdigest()
    report_title = title or f"Software FMEA - {data['project']['name']}"
    document = (
        _REPORT_TEMPLATE.replace(
            "__REPORT_TITLE__", html.escape(report_title, quote=True)
        )
        .replace("__REPORT_FORMAT__", binding["format"])
        .replace("__REPORT_BASELINE__", html.escape(binding["baseline_id"], quote=True))
        .replace(
            "__REPORT_SCHEMA__",
            html.escape(binding["analysis_schema_version"], quote=True),
        )
        .replace("__REPORT_ANALYSIS_SHA256__", binding["analysis_state_sha256"])
        .replace("__REPORT_DATA_SHA256__", report_data_sha256)
        .replace("__REPORT_DATA__", safe_data)
    )
    document_sha256 = hashlib.sha256(
        document.replace("__REPORT_DOCUMENT_SHA256__", "").encode("utf-8")
    ).hexdigest()
    document = document.replace("__REPORT_DOCUMENT_SHA256__", document_sha256)
    return atomic_publish_text(
        destination,
        document,
        max_bytes=max_output_bytes,
        label="HTML report",
    )


def _html_report_meta(document: str, name: str) -> str:
    match = re.search(rf'<meta name="{re.escape(name)}" content="([^"]*)">', document)
    return match.group(1) if match else ""


def _report_requires_document_integrity(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    generator = str(payload.get("report", {}).get("generator", ""))
    match = re.match(r"^PySFMEA (\d+)\.(\d+)\.(\d+)", generator)
    if not match:
        return False
    return tuple(int(value) for value in match.groups()) >= (
        DOCUMENT_INTEGRITY_REQUIRED_VERSION
    )


def verify_html_report_file(
    source: str | Path, *, analysis: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Verify standalone report content and optionally its exact analysis binding."""

    candidate = Path(source).expanduser()
    if candidate.is_symlink():
        raise ValueError(f"HTML report must not be a symbolic link: {candidate}")
    path = candidate.resolve()
    if not path.is_file():
        raise ValueError(f"HTML report must be a regular file: {path}")
    try:
        with path.open("rb") as source_file:
            raw = source_file.read(MAX_HTML_REPORT_VERIFY_BYTES + 1)
        if len(raw) > MAX_HTML_REPORT_VERIFY_BYTES:
            raise ValueError(
                "HTML report exceeds the "
                f"{MAX_HTML_REPORT_VERIFY_BYTES}-byte verification limit"
            )
        size = len(raw)
        document = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"HTML report is not valid UTF-8: {path}: {exc}") from exc

    declared = {
        "format": _html_report_meta(document, "pysfmea-report-format"),
        "baseline_id": _html_report_meta(document, "pysfmea-analysis-baseline"),
        "analysis_schema_version": _html_report_meta(
            document, "pysfmea-analysis-schema"
        ),
        "analysis_state_sha256": _html_report_meta(
            document, "pysfmea-analysis-state-sha256"
        ),
        "report_data_sha256": _html_report_meta(document, "pysfmea-report-data-sha256"),
        "document_sha256": _html_report_meta(document, "pysfmea-document-sha256"),
    }
    payload_match = re.search(
        r'<script id="report-data" type="application/json">(.*?)</script>',
        document,
        re.DOTALL,
    )
    payload_text = payload_match.group(1) if payload_match else ""
    payload: Any = None
    payload_json_valid = False
    if payload_match:
        try:
            payload = json.loads(payload_text)
            payload_json_valid = isinstance(payload, dict)
        except json.JSONDecodeError:
            pass
    requires_document_integrity = _report_requires_document_integrity(payload)
    hex_digest = re.compile(r"^[0-9a-fA-F]{64}$")
    payload_digest = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()
    declared_payload_digest = declared["report_data_sha256"].lower()
    document_digest = ""
    if declared["document_sha256"]:
        marker = (
            '<meta name="pysfmea-document-sha256" content="'
            + declared["document_sha256"]
            + '">'
        )
        normalized = document.replace(
            marker, '<meta name="pysfmea-document-sha256" content="">', 1
        )
        document_digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    embedded_binding = (
        payload.get("report", {}).get("binding", {})
        if isinstance(payload, dict)
        else {}
    )
    binding_consistent = isinstance(embedded_binding, dict) and all(
        str(embedded_binding.get(key, "")) == declared[key]
        for key in (
            "format",
            "baseline_id",
            "analysis_schema_version",
            "analysis_state_sha256",
        )
    )
    document_check: bool | None
    if declared["document_sha256"]:
        document_check = bool(
            hex_digest.fullmatch(declared["document_sha256"])
            and document_digest == declared["document_sha256"].lower()
        )
    else:
        document_check = False if requires_document_integrity else None
    checks: dict[str, bool | None] = {
        "metadata_complete": all(
            declared[key]
            for key in (
                "format",
                "baseline_id",
                "analysis_schema_version",
                "analysis_state_sha256",
                "report_data_sha256",
            )
        ),
        "report_format": declared["format"] == HTML_REPORT_FORMAT,
        "payload_present": payload_match is not None,
        "payload_json": payload_json_valid,
        "payload_integrity": bool(
            hex_digest.fullmatch(declared["analysis_state_sha256"])
            and hex_digest.fullmatch(declared["report_data_sha256"])
            and payload_match
            and payload_digest == declared_payload_digest
        ),
        "payload_binding": binding_consistent,
        "document_integrity": document_check,
        "baseline": None,
        "schema": None,
        "analysis_state": None,
    }
    required_internal = (
        "metadata_complete",
        "report_format",
        "payload_present",
        "payload_json",
        "payload_integrity",
        "payload_binding",
    )
    internal_valid = all(checks[key] is True for key in required_internal) and (
        checks["document_integrity"] is not False
    )
    current: dict[str, str] = {}
    binding_matches: bool | None = None
    if analysis is not None:
        current = {
            "baseline_id": str(
                analysis.get("project", {}).get("baseline", {}).get("id", "")
            ),
            "analysis_schema_version": str(analysis.get("schema_version", "")),
            "analysis_state_sha256": analysis_state_sha256(analysis),
        }
        checks["baseline"] = current["baseline_id"] == declared["baseline_id"]
        checks["schema"] = (
            current["analysis_schema_version"] == declared["analysis_schema_version"]
        )
        checks["analysis_state"] = (
            current["analysis_state_sha256"]
            == declared["analysis_state_sha256"].lower()
        )
        binding_matches = all(
            checks[key] is True for key in ("baseline", "schema", "analysis_state")
        )
    valid = internal_valid and binding_matches is not False
    status = (
        "invalid"
        if not internal_valid
        else "mismatched"
        if binding_matches is False
        else "matched"
        if binding_matches is True
        else "valid_binding_not_checked"
    )
    failed_checks = sorted(key for key, value in checks.items() if value is False)
    unchecked_checks = sorted(key for key, value in checks.items() if value is None)
    return {
        "format": HTML_REPORT_VERIFICATION_FORMAT,
        "verifier": {"name": "PySFMEA", "version": __version__},
        "path": str(path),
        "bytes": size,
        "valid": valid,
        "status": status,
        "integrity_scope": (
            "invalid"
            if not internal_valid
            else "document_and_payload"
            if checks["document_integrity"] is True
            else "payload_only_legacy"
            if checks["document_integrity"] is None
            else "invalid"
        ),
        "checks": checks,
        "declared": declared,
        "current": current,
        "binding_requested": analysis is not None,
        "binding_checked": analysis is not None,
        "failed_checks": failed_checks,
        "unchecked_checks": unchecked_checks,
        "errors": [],
        "payload": {
            "generator": (
                payload.get("report", {}).get("generator", "")
                if isinstance(payload, dict)
                else ""
            ),
            "project": (
                payload.get("project", {}).get("name", "")
                if isinstance(payload, dict)
                else ""
            ),
            "embedded_records": (
                payload.get("report", {}).get("embedded_records", 0)
                if isinstance(payload, dict)
                else 0
            ),
        },
        "notice": (
            "Integrity and binding checks detect unreconciled changes and staleness; "
            "they do not authenticate an author, approve the analysis, or accept risk."
        ),
    }


_REPORT_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="pysfmea-report-format" content="__REPORT_FORMAT__">
<meta name="pysfmea-analysis-baseline" content="__REPORT_BASELINE__">
<meta name="pysfmea-analysis-schema" content="__REPORT_SCHEMA__">
<meta name="pysfmea-analysis-state-sha256" content="__REPORT_ANALYSIS_SHA256__">
<meta name="pysfmea-report-data-sha256" content="__REPORT_DATA_SHA256__">
<meta name="pysfmea-document-sha256" content="__REPORT_DOCUMENT_SHA256__">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src __REPORT_SCRIPT_CSP__; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<title>__REPORT_TITLE__</title>
<style>
:root{--ink:#172033;--muted:#647089;--paper:#f5f7fb;--card:#fff;--line:#dce2ec;--brand:#2457d6;--brand2:#163a91;--cyan:#0d8d96;--amber:#a65f00;--red:#b52d3b;--green:#14734a;--violet:#7047b8;--shadow:0 12px 30px rgba(28,42,75,.08);--radius:16px;--mono:ui-monospace,SFMono-Regular,Consolas,monospace;--sans:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
[data-theme="dark"]{--ink:#e8edf8;--muted:#a9b5cb;--paper:#0d1423;--card:#141e31;--line:#2d3a52;--brand:#82a8ff;--brand2:#b7cbff;--cyan:#64d1d2;--amber:#f2b35c;--red:#ff8d9b;--green:#68d3a2;--violet:#c1a3ff;--shadow:0 12px 34px rgba(0,0,0,.25)}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.5 var(--sans)}button,input,select{font:inherit;color:inherit}button{cursor:pointer}:focus-visible{outline:3px solid color-mix(in srgb,var(--brand) 58%,transparent);outline-offset:2px}.sr-only{position:absolute!important;width:1px!important;height:1px!important;padding:0!important;margin:-1px!important;overflow:hidden!important;clip:rect(0,0,0,0)!important;white-space:nowrap!important;border:0!important}.shell{min-height:100vh;display:grid;grid-template-columns:250px minmax(0,1fr)}.sidebar{position:sticky;top:0;height:100vh;padding:24px 16px;background:var(--card);border-right:1px solid var(--line);overflow:auto;z-index:4}.brand{padding:0 10px 22px}.brand-mark{display:inline-grid;place-items:center;width:38px;height:38px;border-radius:12px;color:#fff;background:linear-gradient(135deg,#183f9c,#0c929a);font-weight:900;letter-spacing:-.5px;box-shadow:var(--shadow)}.brand h1{font-size:17px;margin:12px 0 2px;line-height:1.2}.brand p{margin:0;color:var(--muted);font-size:12px}.nav{display:grid;gap:4px}.nav button{border:0;background:transparent;text-align:left;padding:10px 12px;border-radius:10px;color:var(--muted);display:flex;gap:10px;align-items:center}.nav button:hover,.nav button:focus-visible{background:color-mix(in srgb,var(--brand) 8%,transparent);color:var(--ink)}.nav button.active{background:color-mix(in srgb,var(--brand) 13%,transparent);color:var(--brand2);font-weight:700}.nav .icon{width:20px;text-align:center}.side-foot{margin-top:24px;padding:14px 10px;border-top:1px solid var(--line);color:var(--muted);font-size:11px}.main{min-width:0}.topbar{position:sticky;top:0;z-index:3;display:flex;justify-content:space-between;align-items:center;gap:14px;padding:12px 28px;background:color-mix(in srgb,var(--paper) 86%,transparent);backdrop-filter:blur(14px);border-bottom:1px solid color-mix(in srgb,var(--line) 75%,transparent)}.crumb{min-width:0}.crumb strong{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.crumb span{font-size:12px;color:var(--muted)}.actions{display:flex;gap:8px}.btn{border:1px solid var(--line);background:var(--card);border-radius:10px;padding:8px 11px;font-weight:650}.btn:hover,.btn:focus-visible{border-color:var(--brand);box-shadow:0 0 0 3px color-mix(in srgb,var(--brand) 15%,transparent)}.btn.primary{background:var(--brand2);color:#fff;border-color:transparent}.content{max-width:1520px;margin:auto;padding:26px 30px 70px}.view[hidden]{display:none}.hero{position:relative;overflow:hidden;padding:34px;border-radius:22px;background:linear-gradient(125deg,#102d70 0%,#2457d6 52%,#0a858f 100%);color:#fff;box-shadow:var(--shadow)}.hero:after{content:"";position:absolute;width:380px;height:380px;border:70px solid rgba(255,255,255,.06);border-radius:50%;right:-130px;top:-180px}.eyebrow{text-transform:uppercase;letter-spacing:.13em;font-weight:800;font-size:11px;opacity:.76}.hero h2{font-size:clamp(27px,3.2vw,47px);line-height:1.05;letter-spacing:-.035em;max-width:900px;margin:8px 0 12px}.hero p{max-width:900px;font-size:15px;opacity:.88;margin:0}.hero-meta{display:flex;flex-wrap:wrap;gap:8px;margin-top:22px}.hero-meta span{padding:6px 9px;background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.2);border-radius:8px;font-size:12px}.notice{margin:18px 0;padding:14px 16px;border:1px solid color-mix(in srgb,var(--amber) 40%,var(--line));border-left:4px solid var(--amber);background:color-mix(in srgb,var(--amber) 8%,var(--card));border-radius:10px}.notice strong{color:var(--amber)}.metrics{display:grid;grid-template-columns:repeat(6,minmax(125px,1fr));gap:12px;margin:18px 0}.metric{padding:17px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow)}.metric b{display:block;font-size:27px;line-height:1.1;letter-spacing:-.04em}.metric span{display:block;color:var(--muted);font-size:12px;margin-top:5px}.metric.danger b{color:var(--red)}.metric.good b{color:var(--green)}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-top:16px}.grid.three{grid-template-columns:repeat(3,minmax(0,1fr))}.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:20px;box-shadow:var(--shadow);min-width:0}.card h3,.section-head h2{margin:0;letter-spacing:-.02em}.card h3{font-size:16px}.card-head{display:flex;justify-content:space-between;align-items:start;gap:12px;margin-bottom:15px}.card-head p,.section-head p{color:var(--muted);margin:4px 0 0}.section-head{display:flex;justify-content:space-between;align-items:end;gap:18px;margin:2px 0 20px}.section-head h2{font-size:29px}.section-head p{max-width:760px}.bars{display:grid;gap:11px}.bar-row{display:grid;grid-template-columns:minmax(90px,1fr) 4fr 52px;gap:10px;align-items:center}.bar-label{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted);font-size:12px}.bar-track{height:9px;border-radius:9px;background:color-mix(in srgb,var(--line) 65%,transparent);overflow:hidden}.bar-fill{height:100%;min-width:2px;border-radius:9px;background:linear-gradient(90deg,var(--brand),var(--cyan))}.bar-value{text-align:right;font-variant-numeric:tabular-nums;font-weight:750}.coverage-row{display:grid;grid-template-columns:130px 1fr 65px;gap:12px;align-items:center;margin:12px 0}.coverage-track{height:13px;background:color-mix(in srgb,var(--line) 70%,transparent);border-radius:9px;overflow:hidden}.coverage-fill{height:100%;background:var(--green)}.coverage-value{text-align:right;font-weight:750}.finding{padding:11px 0;border-bottom:1px solid var(--line)}.finding:last-child{border-bottom:0}.finding code,.mono{font-family:var(--mono);font-size:12px}.tag{display:inline-flex;align-items:center;gap:4px;border-radius:999px;padding:3px 8px;font-size:11px;font-weight:760;background:color-mix(in srgb,var(--muted) 12%,transparent);color:var(--muted);white-space:nowrap}.tag.high,.tag.error{color:var(--red);background:color-mix(in srgb,var(--red) 12%,transparent)}.tag.medium,.tag.warning{color:var(--amber);background:color-mix(in srgb,var(--amber) 13%,transparent)}.tag.accepted,.tag.closed,.tag.pass{color:var(--green);background:color-mix(in srgb,var(--green) 12%,transparent)}.tag.info{color:var(--brand);background:color-mix(in srgb,var(--brand) 12%,transparent)}.filter-panel{display:grid;grid-template-columns:minmax(230px,2fr) repeat(7,minmax(105px,1fr));gap:10px;padding:14px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);margin-bottom:10px}.saved-view-panel{display:grid;grid-template-columns:minmax(180px,1fr) minmax(180px,1fr) repeat(3,auto);gap:10px;align-items:end;padding:12px 14px;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);margin-bottom:14px}.saved-view-panel .btn{height:39px}.saved-view-status{grid-column:1/-1;min-height:18px;color:var(--muted);font-size:12px}.field label{display:block;color:var(--muted);font-size:11px;font-weight:750;margin:0 0 5px}.field input,.field select{width:100%;border:1px solid var(--line);background:var(--paper);border-radius:9px;padding:9px 10px;outline:0}.field input:focus,.field select:focus{border-color:var(--brand);box-shadow:0 0 0 3px color-mix(in srgb,var(--brand) 13%,transparent)}.filter-action{align-self:end}.filter-action .btn{width:100%;height:39px}.table-wrap{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);overflow:auto;box-shadow:var(--shadow)}table{width:100%;border-collapse:collapse;min-width:1000px}th{position:sticky;top:0;z-index:1;background:var(--card);text-align:left;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.05em;padding:12px;border-bottom:1px solid var(--line)}td{padding:12px;border-bottom:1px solid var(--line);vertical-align:top}tbody tr{cursor:pointer}tbody tr:hover,tbody tr:focus-within{background:color-mix(in srgb,var(--brand) 5%,transparent)}td.failure{max-width:430px}.small{font-size:12px;color:var(--muted)}.table-foot{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:12px 4px}.pager{display:flex;gap:7px}.empty{padding:35px;text-align:center;color:var(--muted)}.flow-list{display:grid;gap:12px}.flow{display:grid;grid-template-columns:minmax(120px,1fr) 50px minmax(120px,1fr) 2fr;gap:12px;align-items:center;padding:14px;border:1px solid var(--line);border-radius:12px}.flow-node{padding:10px;border-radius:9px;background:color-mix(in srgb,var(--brand) 9%,var(--paper));font-weight:720;text-align:center}.flow-arrow{font-size:22px;color:var(--cyan);text-align:center}.flow p{margin:0;color:var(--muted)}.subsystem-grid,.catalog-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.subsystem,.catalog-card{border:1px solid var(--line);border-radius:13px;padding:15px;background:var(--card)}.subsystem h3,.catalog-card h3{font-size:14px;margin:0 0 10px;overflow-wrap:anywhere}.compact-metrics{display:flex;gap:14px;flex-wrap:wrap}.compact-metrics b{font-size:20px;display:block}.compact-metrics span{color:var(--muted);font-size:11px}.sequence-select{max-width:620px;width:100%;padding:10px;border:1px solid var(--line);background:var(--card);border-radius:10px}.sequence-meta{margin:14px 0;color:var(--muted)}.sequence-diagram{position:relative;display:grid;gap:8px}.interaction{display:grid;grid-template-columns:42px minmax(150px,1fr) 80px minmax(150px,1fr) 2fr;gap:12px;align-items:center;padding:14px;border:1px solid var(--line);border-radius:12px}.flow-node{padding:10px;border-radius:9px;background:color-mix(in srgb,var(--brand) 9%,var(--paper));font-weight:720;text-align:center}.flow-arrow{font-size:22px;color:var(--cyan);text-align:center}.flow p{margin:0;color:var(--muted)}.subsystem-grid,.catalog-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.subsystem,.catalog-card{border:1px solid var(--line);border-radius:13px;padding:15px;background:var(--card)}.subsystem h3,.catalog-card h3{font-size:14px;margin:0 0 10px;overflow-wrap:anywhere}.compact-metrics{display:flex;gap:14px;flex-wrap:wrap}.compact-metrics b{font-size:20px;display:block}.compact-metrics span{color:var(--muted);font-size:11px}.sequence-select{max-width:620px;width:100%;padding:10px;border:1px solid var(--line);background:var(--card);border-radius:10px}.sequence-meta{margin:14px 0;color:var(--muted)}.sequence-diagram{position:relative;display:grid;gap:8px}.interaction{display:grid;grid-template-columns:42px minmax(150px,1fr) 80px minmax(150px,1fr) 115px;gap:10px;align-items:center;padding:9px 11px;border:1px solid var(--line);border-radius:11px;background:var(--card)}.step{display:grid;place-items:center;width:28px;height:28px;border-radius:50%;background:var(--brand2);color:#fff;font-weight:800}.actor{font-family:var(--mono);font-size:12px;overflow-wrap:anywhere}.arrow{text-align:center;color:var(--cyan);font-weight:800}.evidence-kind{text-align:right}.trace-row{display:grid;grid-template-columns:minmax(240px,1.25fr) 70px minmax(220px,1fr);gap:12px;align-items:center;padding:13px;border-bottom:1px solid var(--line)}.trace-row:last-child{border-bottom:0}.trace-arrow{text-align:center;color:var(--violet);font-size:20px}.hazard-chips{display:flex;flex-wrap:wrap;gap:6px}.prose{max-width:1000px}.prose h3{margin:24px 0 7px}.prose p{color:var(--muted)}.prose li{margin:6px 0}.notes-content>*:first-child{margin-top:0}.notes-content pre{white-space:pre-wrap;font-family:var(--sans)}dialog{width:min(900px,calc(100vw - 30px));max-height:90vh;padding:0;border:1px solid var(--line);border-radius:18px;background:var(--card);color:var(--ink);box-shadow:0 30px 90px rgba(0,0,0,.35)}dialog::backdrop{background:rgba(8,14,27,.65);backdrop-filter:blur(4px)}.dialog-head{position:sticky;top:0;display:flex;justify-content:space-between;gap:15px;padding:19px 22px;background:var(--card);border-bottom:1px solid var(--line);z-index:1}.dialog-head h2{font-size:20px;margin:0}.dialog-body{padding:22px}.detail-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.detail{padding:13px;border:1px solid var(--line);border-radius:11px}.detail.wide{grid-column:1/-1}.detail h3{margin:0 0 6px;font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}.detail p{margin:0;white-space:pre-wrap}.detail ul{margin:0;padding-left:18px}.close{border:0;background:transparent;font-size:24px;line-height:1}.muted{color:var(--muted)}.mobile-menu{display:none}
.diagram-toolbar{display:grid;grid-template-columns:minmax(260px,2fr) minmax(160px,1fr) minmax(180px,1fr) auto;gap:10px;align-items:end;margin-bottom:14px}.diagram-workspace{display:grid;grid-template-columns:minmax(0,1fr) 290px;gap:14px;align-items:start}.diagram-stage{position:relative;min-height:570px;overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow)}.diagram-stage svg{display:block;max-width:none}.diagram-node{cursor:pointer;outline:none;transition:opacity .15s}.diagram-node rect{fill:color-mix(in srgb,var(--brand) 9%,var(--card));stroke:color-mix(in srgb,var(--brand) 48%,var(--line));stroke-width:1.5}.diagram-node[data-kind="hazard"] rect,.diagram-node[data-kind="failure_mode"] rect,.diagram-node[data-kind="end_effect"] rect{fill:color-mix(in srgb,var(--red) 10%,var(--card));stroke:color-mix(in srgb,var(--red) 52%,var(--line))}.diagram-node[data-kind="requirement"] rect,.diagram-node[data-kind="prevention_control"] rect,.diagram-node[data-kind="detection_control"] rect,.diagram-node[data-kind="verification_evidence"] rect{fill:color-mix(in srgb,var(--green) 10%,var(--card));stroke:color-mix(in srgb,var(--green) 48%,var(--line))}.diagram-node[data-kind="boundary"] rect,.diagram-node[data-kind="participant"] rect{fill:color-mix(in srgb,var(--cyan) 10%,var(--card));stroke:color-mix(in srgb,var(--cyan) 48%,var(--line))}.diagram-node[data-kind="recommended_action"] rect,.diagram-node[data-kind="next_higher_effect"] rect{fill:color-mix(in srgb,var(--amber) 11%,var(--card));stroke:color-mix(in srgb,var(--amber) 52%,var(--line))}.diagram-node:hover rect,.diagram-node:focus rect,.diagram-node.selected rect{stroke:var(--brand);stroke-width:3}.diagram-node.dim,.diagram-edge.dim{opacity:.12}.diagram-node text{fill:var(--ink);font-family:var(--sans);font-size:12px;font-weight:650;pointer-events:none}.diagram-edge{color:color-mix(in srgb,var(--muted) 75%,transparent);transition:opacity .15s}.diagram-edge path{fill:none;stroke:currentColor;stroke-width:1.5}.diagram-edge.runtime{color:var(--green)}.diagram-edge text{fill:var(--muted);font:11px var(--sans);paint-order:stroke;stroke:var(--card);stroke-width:5px;stroke-linejoin:round}.diagram-lifeline{stroke:var(--line);stroke-width:1;stroke-dasharray:5 5}.diagram-inspector{position:sticky;top:75px;min-height:260px}.diagram-inspector h3{margin:0 0 6px;font-size:16px}.diagram-inspector dl{display:grid;grid-template-columns:78px 1fr;gap:7px 10px;margin:14px 0}.diagram-inspector dt{color:var(--muted);font-size:11px;font-weight:750}.diagram-inspector dd{margin:0;overflow-wrap:anywhere}.diagram-inspector ul{padding-left:18px}.diagram-legend{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}.diagram-status{display:flex;flex-wrap:wrap;gap:12px;color:var(--muted);font-size:12px;margin:8px 0 14px}.projection-recipe{display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 12px;align-items:center;margin:-4px 0 16px;padding:12px 14px;border:1px solid var(--line);border-radius:10px;background:var(--card)}.projection-recipe code{overflow-wrap:anywhere;color:var(--brand2)}.projection-recipe .small{grid-column:2}.diagram-zoom{display:flex;gap:5px}.diagram-empty{display:grid;place-items:center;min-height:500px;color:var(--muted);padding:30px;text-align:center}
.diagram-node[data-kind="breaker_state"] rect{fill:color-mix(in srgb,var(--violet) 11%,var(--card));stroke:color-mix(in srgb,var(--violet) 52%,var(--line))}.diagram-node[data-kind="unconfirmed_state"] rect{fill:color-mix(in srgb,var(--violet) 5%,var(--card));stroke:color-mix(in srgb,var(--violet) 48%,var(--line));stroke-dasharray:7 4}.diagram-node[data-kind="degraded_output"] rect{fill:color-mix(in srgb,var(--amber) 11%,var(--card));stroke:color-mix(in srgb,var(--amber) 52%,var(--line))}.diagram-node[data-kind="review_gap"] rect{fill:color-mix(in srgb,var(--red) 8%,var(--card));stroke:color-mix(in srgb,var(--red) 52%,var(--line));stroke-dasharray:4 3}
.diagram-node[data-kind="containment_boundary"] rect{fill:color-mix(in srgb,var(--green) 10%,var(--card));stroke:color-mix(in srgb,var(--green) 52%,var(--line));stroke-width:2}.diagram-node[data-kind="timing_boundary"] rect{fill:color-mix(in srgb,var(--amber) 10%,var(--card));stroke:color-mix(in srgb,var(--amber) 52%,var(--line))}.diagram-node[data-kind="cascade_component"] rect{fill:color-mix(in srgb,var(--cyan) 8%,var(--card));stroke:color-mix(in srgb,var(--cyan) 48%,var(--line))}
.diagram-node[data-kind="cascade_origin"] rect{fill:color-mix(in srgb,var(--cyan) 13%,var(--card));stroke:color-mix(in srgb,var(--cyan) 62%,var(--line));stroke-width:2}
.citation-card a,.citation-list a,.prose a{color:var(--brand);font-weight:700;text-decoration:none}.citation-card a:hover,.citation-list a:hover,.prose a:hover{text-decoration:underline}.citation-card p{margin:8px 0;color:var(--muted)}.citation-list{display:grid;gap:10px}.citation-entry{padding:12px;border:1px solid var(--line);border-radius:10px;background:var(--paper)}.citation-entry p{margin:5px 0}.citation-meta{display:flex;flex-wrap:wrap;gap:6px;margin-top:7px}
@media(max-width:1100px){.metrics{grid-template-columns:repeat(3,1fr)}.filter-panel{grid-template-columns:repeat(3,1fr)}.field.search{grid-column:span 3}.subsystem-grid,.catalog-grid{grid-template-columns:repeat(2,1fr)}.diagram-workspace{grid-template-columns:1fr}.diagram-inspector{position:static}.diagram-toolbar{grid-template-columns:1fr 1fr}.diagram-toolbar .diagram-picker{grid-column:1/-1}}
@media(max-width:760px){.shell{display:block}.sidebar{position:fixed;left:-270px;width:250px;transition:left .2s;box-shadow:var(--shadow)}body.menu-open .sidebar{left:0}.mobile-menu{display:inline-block}.topbar{padding:10px 14px}.content{padding:18px 14px 60px}.hero{padding:25px}.metrics,.grid,.grid.three{grid-template-columns:1fr 1fr}.filter-panel{grid-template-columns:1fr 1fr}.field.search{grid-column:1/-1}.subsystem-grid,.catalog-grid{grid-template-columns:1fr}.flow{grid-template-columns:1fr 35px 1fr}.flow p{grid-column:1/-1}.interaction{grid-template-columns:35px 1fr 45px 1fr}.evidence-kind{grid-column:2/-1;text-align:left}.trace-row{grid-template-columns:1fr}.trace-arrow{text-align:left;transform:rotate(90deg)}.detail-grid{grid-template-columns:1fr}.detail.wide{grid-column:auto}.diagram-toolbar{grid-template-columns:1fr}.diagram-toolbar .diagram-picker{grid-column:auto}.diagram-stage{min-height:470px}}
@media(max-width:480px){.metrics,.grid,.grid.three{grid-template-columns:1fr}.filter-panel{grid-template-columns:1fr}.field.search{grid-column:auto}.actions .label{display:none}}
@media(max-width:760px){.saved-view-panel{grid-template-columns:1fr 1fr}.saved-view-panel .field{grid-column:1/-1}}
@media(max-width:480px){.saved-view-panel{grid-template-columns:1fr}.saved-view-panel .field{grid-column:auto}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}.sidebar,.diagram-node,.diagram-edge{transition:none!important}}
.skip-link{position:fixed;left:12px;top:8px;z-index:100;transform:translateY(-160%);padding:10px 14px;border-radius:8px;background:var(--brand2);color:#fff;font-weight:750}.skip-link:focus{transform:none}
@media print{body{background:#fff;color:#111;font-size:10pt}.shell{display:block}.sidebar,.topbar,.filter-panel,.table-foot,.no-print{display:none!important}.content{max-width:none;padding:0}.view[hidden]{display:block!important;break-before:page}.hero{color:#111;background:#fff;border:1px solid #bbb;box-shadow:none}.hero:after{display:none}.hero-meta span{border-color:#bbb;background:#fff}.card,.metric,.table-wrap{box-shadow:none}.citation-list{display:block}.citation-entry{margin-bottom:10px}.metric,.citation-entry,.catalog-card,.finding,.flow,.trace-row{break-inside:avoid;page-break-inside:avoid}[data-view="run-manifest"] .grid{grid-template-columns:1fr}.section-head{margin-top:24px}dialog{display:none}.table-wrap{overflow:visible}table{min-width:0;font-size:8pt}}
details.column-controls{position:relative}details.column-controls summary{list-style:none}details.column-controls summary::-webkit-details-marker{display:none}.column-menu{position:absolute;right:0;top:42px;z-index:5;min-width:230px;padding:12px;background:var(--card);border:1px solid var(--line);border-radius:12px;box-shadow:var(--shadow)}.column-menu label{display:block;padding:5px;white-space:nowrap}
.dialog-head>div:first-child{min-width:0;flex:1}.dialog-actions{display:flex;flex:0 0 auto;align-items:center;justify-content:flex-end;gap:7px;flex-wrap:wrap}.dialog-actions .btn{padding:6px 9px}.dialog-position{min-width:72px;text-align:center;color:var(--muted);font-size:11px;font-variant-numeric:tabular-nums}.copy-confirmed{color:var(--green);border-color:var(--green)}.trace-actions{display:flex;flex-wrap:wrap;gap:7px;margin:12px 0}.trace-target{outline:3px solid color-mix(in srgb,var(--brand) 55%,transparent);outline-offset:3px}
@media(max-width:760px){.dialog-head{display:block}.dialog-actions{justify-content:flex-start;margin-top:12px}.dialog-head h2{font-size:17px}.dialog-position{min-width:60px}}
@media(max-width:480px){.section-head{display:block}.section-head>.actions{margin-top:12px}.section-head>.actions .btn,.section-head>.actions details{flex:1}.section-head>.actions summary{text-align:center}}
.actions{align-items:center}.render-status{max-width:280px;overflow:hidden;text-overflow:ellipsis}@media(max-width:900px){.render-status{display:none}}
</style>
</head>
<body>
<a class="skip-link" href="#mainContent">Skip to report content</a>
<div class="shell">
<aside class="sidebar" aria-label="Report navigation">
  <div class="brand"><span class="brand-mark">SF</span><h1 id="sideProject">Software FMEA</h1><p>Interactive analysis report</p></div>
  <nav class="nav" id="nav" aria-label="Report sections">
    <button data-view="run-manifest"><span class="icon">R</span>Run manifest</button>
    <button data-view="sfta"><span class="icon">T</span>Hazards and SFTA</button>
    <button data-view="overview" class="active"><span class="icon">◫</span>Overview</button>
    <button data-view="coverage"><span class="icon">C</span>Context and coverage</button>
    <button data-view="findings"><span class="icon">◎</span>Review findings</button>
    <button data-view="failure-modes"><span class="icon">≡</span>Failure modes</button>
    <button data-view="assurance"><span class="icon">✓</span>Assurance checklist</button>
    <button data-view="architecture"><span class="icon">◇</span>Architecture</button>
    <button data-view="cross-reference"><span class="icon">⌁</span>Evidence fabric</button>
    <button data-view="traceability"><span class="icon">↔</span>Traceability</button>
    <button data-view="sequences"><span class="icon">⇢</span>Sequences</button>
    <button data-view="diagrams"><span class="icon">⌘</span>Diagram explorer</button>
    <button data-view="guidance"><span class="icon">§</span>Guidance citations</button>
    <button data-view="enhancements"><span class="icon">+</span>Enhancement workbench</button>
    <button data-view="methodology"><span class="icon">i</span>Methodology</button>
  </nav>
  <div class="side-foot"><div id="sideVersion"></div><div id="sideGenerated"></div><div id="sideRecords"></div><div>Offline · self-contained</div></div>
</aside>
<main class="main" id="mainContent" tabindex="-1">
  <header class="topbar"><button class="btn mobile-menu" id="menuButton" aria-label="Open navigation">☰</button><div class="crumb"><strong id="topTitle"></strong><span id="topSubtitle"></span></div><div class="actions"><span class="tag info render-status" id="renderStatus" role="status" aria-live="polite">Preparing overview…</span><button class="btn" id="themeButton" aria-label="Toggle color theme">◐ <span class="label">Theme</span></button><button class="btn primary" id="printButton">Print / PDF</button></div></header>
  <div class="content">
    <section class="view" data-view="overview">
      <div class="hero"><div class="eyebrow">Software failure mode and effects analysis</div><h2 id="heroTitle"></h2><p id="heroPurpose"></p><div class="hero-meta" id="heroMeta"></div></div>
      <div class="notice"><strong>Review status:</strong> <span id="methodNotice"></span></div>
      <div class="metrics" id="metrics"></div>
      <div class="grid"><div class="card"><div class="card-head"><div><h3>Review coverage</h3><p>Completion and catalog linkage, not analytical sufficiency.</p></div></div><div id="coverageBars"></div></div><div class="card"><div class="card-head"><div><h3>Candidate priority</h3><p>Automated screening order for engineering review.</p></div></div><div class="bars" id="priorityBars"></div></div></div>
      <div class="grid"><div class="card"><div class="card-head"><div><h3>Failure classes</h3><p>Distribution of active candidate prompts.</p></div></div><div class="bars" id="classBars"></div></div><div class="card"><div class="card-head"><div><h3>Quality-gate findings</h3><p>Most frequent validation rules.</p></div></div><div class="bars" id="validationBars"></div></div></div>
    </section>
    <section class="view" data-view="coverage" hidden><div class="section-head"><div><h2>System context and analysis coverage</h2><p>Resolved engineering context plus explicit accounting for analyzed, indexed, excluded, unresolved, and opaque repository material.</p></div></div><div class="notice"><strong>Coverage boundary:</strong> <span id="coverageNotice"></span></div><div class="metrics" id="contextMetrics"></div><div class="card"><div class="card-head"><div><h3>Diagnostic readiness scorecard</h3><p>Measured discovery, evidence, traceability, interface, guidance, provenance, and review-scale diagnostics. This is not tool qualification or regulatory approval.</p></div></div><div class="metrics" id="diagnosticQualification"></div><div class="grid"><div><h3>Prioritized actions</h3><div class="citation-list" id="diagnosticActions"></div></div><div><h3>Review calibration</h3><div class="citation-list" id="reviewCalibration"></div></div></div></div><div class="grid"><div class="card"><div class="card-head"><div><h3>Context completeness</h3><p>Missing fields remain visible as unresolved questions; an incomplete context does not silently stop discovery.</p></div></div><div class="citation-list" id="contextFields"></div></div><div class="card"><div class="card-head"><div><h3>Repository artifact disposition</h3><p>Artifact accounting is separate from semantic behavior coverage.</p></div></div><div class="notice" id="inventorySummaryReconciliation"></div><div class="bars" id="inventoryStatusBars"></div><h3 style="margin-top:22px">Snapshot provenance</h3><p class="muted">Reused evidence snapshots keep semantic analysis and repository accounting bound to the same bytes. Inventory snapshots were read independently; none means content was not safely consumed.</p><div class="bars" id="inventorySnapshotBars"></div><h3 style="margin-top:22px">Artifact types</h3><div class="bars" id="inventoryKindBars"></div></div></div><div class="grid"><div class="card"><div class="card-head"><div><h3>Unresolved context questions</h3><p>These questions constrain effect, hazard, safe-state, and residual-risk analysis.</p></div></div><ul id="contextQuestions"></ul></div><div class="card"><div class="card-head"><div><h3>Excluded, opaque, and unresolved regions</h3><p>Representative records are shown here; the JSON analysis retains the complete bounded inventory.</p></div></div><div class="citation-list" id="coverageGaps"></div></div></div><div class="card"><div class="card-head"><div><h3>Cross-stack interface reconciliation</h3><p>Exact normalized path relationships between Python route declarations and bounded JavaScript/TypeScript endpoint literals. Unmatched candidates are review leads, not confirmed defects.</p></div></div><div class="notice" id="interfaceReconciliationNotice"></div><div class="citation-list" id="interfaceReconciliation"></div></div></section>
    <section class="view" data-view="findings" hidden><div class="section-head"><div><h2>Review findings</h2><p>Project-level quality gates and optional engineering notes supplied with this report.</p></div></div><div class="grid"><div class="card"><div class="card-head"><h3>Project quality gates</h3></div><div id="projectFindings"></div></div><div class="card"><div class="card-head"><h3>Validation distribution</h3></div><div class="bars" id="findingRuleBars"></div></div></div><div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Engineering review notes</h3><p>These notes may contain preliminary leads; confirm each against source and system context.</p></div></div><div class="prose notes-content" id="notesContent"></div></div></section>
    <section class="view" data-view="failure-modes" hidden><div class="section-head"><div><h2>Failure-mode explorer</h2><p>Search, filter, sort, and open any embedded candidate to inspect its evidence, effects, controls, actions, and review state.</p></div><div class="actions no-print"><details class="column-controls"><summary class="btn">Columns</summary><div class="column-menu" id="columnControls"></div></details><button class="btn" id="csvButton">Export filtered CSV</button></div></div><div class="filter-panel no-print"><div class="field search"><label for="search">Search</label><input id="search" type="search" maxlength="200" placeholder="ID, component, path, failure mode, effect…"></div><div class="field"><label for="priorityFilter">Priority</label><select id="priorityFilter"></select></div><div class="field"><label for="classFilter">Failure class</label><select id="classFilter"></select></div><div class="field"><label for="dispositionFilter">Disposition</label><select id="dispositionFilter"></select></div><div class="field"><label for="hazardFilter">Hazard</label><select id="hazardFilter"></select></div><div class="field"><label for="subsystemFilter">Subsystem</label><select id="subsystemFilter"></select></div><div class="field"><label for="sortFilter">Sort</label><select id="sortFilter"><option value="review">Review order</option><option value="priority">Priority</option><option value="rpn_desc">RPN, highest first</option><option value="severity_desc">Severity, highest first</option><option value="source">Source path</option><option value="component">Component</option><option value="disposition">Disposition</option></select></div><div class="field filter-action"><button class="btn" id="resetFilters" type="button">Reset view</button></div></div><div class="saved-view-panel no-print"><div class="field"><label for="savedViewSelect">Saved view</label><select id="savedViewSelect"><option value="">Choose a saved view</option></select></div><div class="field"><label for="savedViewName">View name</label><input id="savedViewName" maxlength="60" placeholder="e.g. High-priority interface review"></div><button class="btn" id="saveView" type="button">Save current</button><button class="btn" id="deleteView" type="button" disabled>Delete</button><button class="btn" id="shareView" type="button">Copy share link</button><span class="saved-view-status" id="savedViewStatus" role="status" aria-live="polite">Saved views stay in this browser; shared links contain only the current bounded filter state.</span></div><div class="table-wrap"><table id="failureTable"><caption class="sr-only">Failure modes matching the current filters</caption><thead><tr><th scope="col">Priority</th><th scope="col">ID / state</th><th scope="col">Component / source</th><th scope="col">Failure mode</th><th scope="col">Class</th><th scope="col">Review</th><th scope="col">S/O/D · RPN</th></tr></thead><tbody id="recordRows"></tbody></table><div class="empty" id="recordEmpty" hidden>No records match the current filters.</div></div><div class="table-foot"><span id="recordCount" aria-live="polite"></span><div class="pager" aria-label="Failure-mode result pages"><button class="btn" id="prevPage">Previous</button><button class="btn" id="nextPage">Next</button></div></div></section>
    <section class="view" data-view="assurance" hidden><div class="section-head"><div><h2>Executable assurance checklist</h2><p>Failure-mode verification obligations with explicit stimuli, oracles, acceptance criteria, sandbox commands, and evidence requirements.</p></div></div><div class="notice"><strong>Evidence boundary:</strong> <span id="assuranceNotice"></span></div><div class="metrics" id="assuranceMetrics"></div><div class="card"><div class="card-head"><div><h3>LLM-generated test governance</h3><p id="generatedTestNotice"></p></div></div><div class="metrics" id="generatedTestMetrics"></div><div class="citation-list" id="generatedTestRows"></div></div><div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Verification obligation register</h3><p id="assuranceCount"></p></div></div><div class="citation-list" id="assuranceRows"></div></div><div class="card" style="margin-top:16px"><div class="card-head"><div><h3>As-run evidence</h3><p>Sandbox and imported executions remain unreviewed until every original acceptance criterion is adjudicated independently.</p></div></div><div class="citation-list" id="assuranceExecutions"></div></div></section>
    <section class="view" data-view="architecture" hidden><div class="section-head"><div><h2>Architecture and boundaries</h2><p>Configured interfaces, declared deployment topology, shared-fate candidates, and inherited subsystem traceability.</p></div></div><div class="metrics" id="architectureMetrics"></div><div class="grid three"><div class="card"><div class="card-head"><div><h3>Declared deployment</h3><p>Repository-backed entities and relationships; candidate placements require review.</p></div><button class="btn no-print" data-open-diagram="declared-deployment-topology">Open diagram</button></div><div class="citation-list" id="deploymentTopology"></div></div><div class="card"><div class="card-head"><div><h3>Shared-fate regions</h3><p>Conservative common-cause leads from shared deployment, subsystem, or dependency membership.</p></div><button class="btn no-print" data-open-diagram="shared-fate-regions">Open diagram</button></div><div class="citation-list" id="sharedFateRegions"></div></div><div class="card"><div class="card-head"><div><h3>Inherited hierarchy</h3><p>Nested subsystem and source-package trace aggregation without invented links.</p></div><button class="btn no-print" data-open-diagram="architecture-hierarchy">Open diagram</button></div><div class="citation-list" id="architectureHierarchy"></div></div></div><div class="card" style="margin-top:16px"><div class="card-head"><div><h3>System-interface flow</h3><p>Configured boundary statements. Arrow direction follows the supplied source and target.</p></div></div><div class="flow-list" id="interfaceFlows"></div></div><div class="section-head" style="margin-top:28px"><div><h2>Subsystem inventory</h2><p>Explicit subsystem mappings are used where present; otherwise the report groups components by source path.</p></div></div><div class="subsystem-grid" id="subsystemGrid"></div></section>
    <section class="view" data-view="cross-reference" hidden><div class="section-head"><div><h2>Cross-reference evidence fabric</h2><p>One deterministic chain across scanner relationships, runtime observations, semantic analyzers, guidance, SFTA, findings, quality diagnostics, verification obligations, test candidates, coverage, executions, and evidence.</p></div><button class="btn no-print" data-open-diagram="cross-reference-evidence-fabric">Open evidence diagram</button></div><div class="notice"><strong>Interpretation boundary:</strong> Populated links, model intersections, and multi-source agreement improve review leverage; quality diagnostics are workflow evidence, test references and coverage are not verification evidence, and no link establishes reachability, causality, completeness, compliance, verification success, or risk acceptance.</div><div class="metrics" id="crossReferenceMetrics"></div><div class="grid"><div class="card"><div class="card-head"><div><h3>Relationship consensus</h3><p>Independent channels fused by directed component pair.</p></div></div><div class="bars" id="crossReferenceConsensus"></div></div><div class="card"><div class="card-head"><div><h3>Semantic exposure coverage</h3><p>Components linked to exact bounded analyzer records.</p></div></div><div class="bars" id="crossReferenceSemanticCoverage"></div></div><div class="card"><div class="card-head"><div><h3>Compound model intersections</h3><p>Failure-mode chains where independently derived semantic models co-occur.</p></div></div><div class="bars" id="crossReferenceCompoundExposure"></div></div><div class="card"><div class="card-head"><div><h3>Review governance</h3><p>Finding-local diagnostics, change state, revalidation, and governed next action.</p></div></div><div class="bars" id="crossReferenceReviewGovernance"></div></div><div class="card"><div class="card-head"><div><h3>Quality diagnostics</h3><p>All workflow diagnostics by level; analysis-scope findings remain separately counted.</p></div></div><div class="bars" id="crossReferenceQualityDiagnostics"></div></div><div class="card"><div class="card-head"><div><h3>Source-change state</h3><p>Change classification retained alongside review and assurance state.</p></div></div><div class="bars" id="crossReferenceSourceChanges"></div></div><div class="card"><div class="card-head"><div><h3>Verification lifecycle</h3><p>Governed next-step state without implying approval or authorization to execute.</p></div></div><div class="bars" id="crossReferenceVerificationLifecycle"></div></div><div class="card"><div class="card-head"><div><h3>Verification evidence posture</h3><p>Candidate links, observations, implementations, executions, and reviewed evidence remain distinct.</p></div></div><div class="bars" id="crossReferenceEvidencePosture"></div></div><div class="card"><div class="card-head"><div><h3>Verification readiness gaps</h3><p>Accepted findings requiring ownership, implementation, execution, review, or revalidation work.</p></div></div><div class="bars" id="crossReferenceReadinessGaps"></div></div><div class="card"><div class="card-head"><div><h3>Prioritized discrepancies and intersections</h3><p>Scanner disagreement, quality blockers, semantic intersections, and assurance-readiness gaps that deserve review.</p></div></div><div class="citation-list" id="crossReferenceLeads"></div></div></div><div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Finding-to-evidence chains</h3><p>Lowest linkage-completeness chains are shown first. Completeness is relationship accounting only.</p></div></div><div class="citation-list" id="crossReferenceChains"></div></div><div class="card" style="margin-top:16px"><div class="card-head"><h3>Authority and limits</h3></div><ul id="crossReferenceLimits"></ul><p class="small mono" id="crossReferenceBinding"></p></div></section>
    <section class="view" data-view="traceability" hidden><div class="section-head"><div><h2>Requirement and hazard traceability</h2><p>Configured requirement-to-hazard relationships with mapped component and candidate counts.</p></div></div><div class="card"><div id="traceRows"></div></div><div class="section-head" style="margin-top:28px"><div><h2>Hazard catalog</h2><p>Candidate counts reflect current record links, not confirmation that a failure contributes to a hazard.</p></div></div><div class="catalog-grid" id="hazardGrid"></div></section>
    <section class="view" data-view="sequences" hidden><div class="section-head"><div><h2>Sequence explorer</h2><p>Bounded, automatically selected call sequences. Static order is approximate; observed edges represent captured execution only.</p></div></div><select class="sequence-select" id="sequenceSelect" aria-label="Select sequence"></select><div class="sequence-meta" id="sequenceMeta"></div><div class="sequence-diagram" id="sequenceDiagram"></div></section>
    <section class="view" data-view="diagrams" hidden><div class="section-head"><div><h2>General diagram explorer</h2><p>Renderer-neutral architecture, interface, traceability, propagation, control, sequence, state, and custom diagram models rendered as local inline SVG.</p></div><div class="actions no-print"><button class="btn" id="diagramCopyRecipe" disabled>Copy projection command</button><button class="btn" id="diagramDownload">Download SVG</button></div></div><div class="diagram-toolbar no-print"><div class="field diagram-picker"><label for="diagramSelect">Diagram</label><select id="diagramSelect"></select></div><div class="field"><label for="diagramKindFilter">Element type</label><select id="diagramKindFilter"></select></div><div class="field"><label for="diagramSearch">Find an element</label><input id="diagramSearch" type="search" placeholder="Label, ID, source, or tag"></div><div class="diagram-zoom"><button class="btn" id="diagramZoomOut" aria-label="Zoom out">−</button><button class="btn" id="diagramZoomFit">Fit</button><button class="btn" id="diagramZoomIn" aria-label="Zoom in">+</button></div></div><div class="diagram-status" id="diagramStatus"></div><div class="notice" id="diagramNotice"></div><div class="projection-recipe" id="diagramRecipe" hidden><strong>Reproduce this projection</strong><code id="diagramRecipeText"></code><span class="small mono" id="diagramRecipeBinding"></span></div><div class="diagram-workspace"><div class="diagram-stage" id="diagramStage" aria-live="polite"></div><aside class="card diagram-inspector" id="diagramInspector"><h3>Diagram details</h3><p class="muted">Select a node to inspect its evidence and relationships.</p><div class="diagram-legend" id="diagramLegend"></div></aside></div></section>
    <section class="view" data-view="guidance" hidden><div class="section-head"><div><h2>Guidance-to-finding traceability</h2><p>Versioned authoritative sources and exact locators connected through curated rules to candidate findings.</p></div></div><div class="notice"><strong>Interpretation:</strong> <span id="guidanceNotice"></span></div><div class="metrics" id="guidanceMetrics"></div><div class="section-head" style="margin-top:28px"><div><h2>Selected applicability profiles</h2><p>Only selected profiles contribute citations to findings. A citation is an analysis aid, not a compliance determination.</p></div></div><div class="catalog-grid" id="guidanceProfiles"></div><div class="section-head" style="margin-top:28px"><div><h2>Source catalog</h2><p>Status, integrity, and applicability are explicit. Legacy or domain-specific material is never presented as universal compliance.</p></div></div><div class="catalog-grid" id="guidanceSources"></div><div class="section-head" style="margin-top:28px"><div><h2>Used citation locators</h2><p>Each locator is curated and versioned; usage counts show how many active findings inherit the relationship.</p></div></div><div class="card"><div class="citation-list" id="guidanceCitations"></div></div></section>
    <section class="view" data-view="enhancements" hidden>
      <div class="section-head"><div><h2>Enhancement and evidence activation workbench</h2><p>Prioritized acquisition recipes, root-cause clusters, verification portfolios, static surface models, and governed disposition queues.</p></div></div>
      <div class="notice"><strong>Authority boundary:</strong> Recipes are inert until explicitly executed in an approved sandbox. Static candidates, representative clusters, mappings, evidence, and decisions retain their separate review authority.</div>
      <div class="metrics" id="enhancementMetrics"></div>
      <div class="grid"><div class="card"><div class="card-head"><div><h3>Artifact freshness</h3><p>Exact baseline and state bindings; freshness is not evidence sufficiency.</p></div></div><div class="citation-list" id="enhancementFreshness"></div></div><div class="card"><div class="card-head"><div><h3>Acceptance targets</h3><p>Proposed measurable product targets requiring representative evidence.</p></div></div><div class="citation-list" id="enhancementTargets"></div></div></div>
      <div class="grid"><div class="card"><div class="card-head"><div><h3>Evidence-scope patch</h3><p>Review-only configuration preview; the report never writes project configuration.</p></div></div><div class="citation-list" id="enhancementScopePatch"></div></div><div class="card"><div class="card-head"><div><h3>Calibration campaign</h3><p>Bounded sampling workload, not statistical validation.</p></div></div><div class="citation-list" id="enhancementCalibration"></div></div></div>
      <div class="grid"><div class="card"><div class="card-head"><div><h3>Evidence acquisition</h3><p>Repository-specific argv recipes; no repository code was executed to create them.</p></div></div><div class="citation-list" id="enhancementEvidence"></div></div><div class="card"><div class="card-head"><div><h3>Static surface coverage</h3><p>Review-lead counts, not runtime reachability or control effectiveness.</p></div></div><div class="bars" id="enhancementSurfaces"></div></div></div>
      <div class="grid"><div class="card"><div class="card-head"><div><h3>Highest-value review clusters</h3><p>Representatives accelerate triage but never apply a decision to every member.</p></div></div><div class="citation-list" id="enhancementClusters"></div></div><div class="card"><div class="card-head"><div><h3>Verification portfolio</h3><p>Shared high-priority obligation groups for efficient hardening.</p></div></div><div class="citation-list" id="enhancementPortfolio"></div></div></div>
      <div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Precision risks</h3><p>High-volume rules and unresolved reconciliation areas requiring calibration evidence.</p></div></div><div class="citation-list" id="enhancementPrecision"></div></div>
      <div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Real-repository hardening register</h3><p>All 76 audit items have a concrete product resolution, measurable acceptance criterion, and explicit authority boundary.</p></div></div><div class="citation-list" id="enhancementHardening"></div></div>
      <div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Post-hardening resolution register</h3><p>All 82 follow-on findings are projected through a versioned product, evidence, or human-authority path.</p></div></div><div class="citation-list" id="enhancementPostHardening"></div></div>
      <div class="grid" style="margin-top:16px"><div class="card"><div class="card-head"><div><h3>Operational resolution programs</h3><p>Review, evidence, precision, architecture, interface, timing, guidance, performance, reporting, LLM, and qualification activation state.</p></div></div><div class="citation-list" id="enhancementOperations"></div></div><div class="card"><div class="card-head"><div><h3>Review campaign</h3><p>Deterministic root-cause representatives and stratified calibration samples. No disposition is applied automatically.</p></div></div><div class="citation-list" id="enhancementReviewCampaign"></div></div></div>
      <div class="grid" style="margin-top:16px"><div class="card"><div class="card-head"><div><h3>Closed-loop activation</h3><p>Integrity-bound evidence onboarding and named decisions applied to this analysis.</p></div></div><div class="citation-list" id="enhancementActivation"></div></div><div class="card"><div class="card-head"><div><h3>Product outcome register</h3><p>The complete E001-E095 outcome classification with evidence and authority boundaries.</p></div></div><div class="citation-list" id="enhancementOutcomes"></div></div></div>
      <div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Real-run resolution register</h3><p>All 102 recommendations have an implemented product capability, executable project-evidence gate, or named human-authority gate.</p></div></div><div class="citation-list" id="enhancementResolution"></div></div>
      <div class="card" style="margin-top:16px"><div class="card-head"><div><h3>Complete capability register</h3><p>Product capabilities stay distinct from missing project evidence and named human authority.</p></div></div><div class="citation-list" id="enhancementCapabilities"></div></div>
    </section>
    <section class="view" data-view="methodology" hidden><div class="section-head"><div><h2>Methodology and limitations</h2><p>How to interpret this report and what must remain a human engineering decision.</p></div></div><div class="grid"><div class="card prose"><h3>System boundary</h3><p id="boundaryText"></p><h3>Operating context</h3><p id="operatingText"></p><h3>Ground rules</h3><ul id="groundRules"></ul></div><div class="card prose"><h3>Assumptions</h3><ul id="assumptions"></ul><h3>Limitations</h3><ul id="limitations"></ul></div></div><div class="card prose" style="margin-top:16px"><h3>Guidance basis</h3><div id="guidanceBasis"></div></div></section>
    <section class="view" data-view="sfta" hidden><div class="section-head"><div><h2>Hazard and Software Fault Tree explorer</h2><p>Explicit top-down logical models correlated with bottom-up SFMEA candidates. Placeholder trees expose missing decomposition without inventing causality.</p></div></div><div class="notice"><strong>Interpretation boundary:</strong> <span id="sftaNotice"></span></div><div class="metrics" id="sftaMetrics"></div><div class="grid"><div class="card"><div class="card-head"><div><h3>Fault trees</h3><p>Gate logic is shown only when supplied through governed configuration or the authoring workflow.</p></div></div><div class="citation-list" id="sftaTrees"></div></div><div class="card"><div class="card-head"><div><h3>Bidirectional reconciliation gaps</h3><p id="sftaGapCount">Top-down events without findings and hazard-linked findings without tree events.</p></div></div><div class="citation-list" id="sftaGaps"></div></div><div class="card"><div class="card-head"><div><h3>Governed authoring history</h3><p>Named approvals and exact-analysis-bound replacements applied through the closed loop.</p></div></div><div class="citation-list" id="sftaAuthoring"></div></div></div></section>
    <section class="view" data-view="run-manifest" hidden><div class="section-head"><div><h2>Resolved run manifest</h2><p>Immutable scan inputs, environment, adapter capabilities, health, isolation, and execution provenance.</p></div></div><div class="notice"><strong>Audit boundary:</strong> <span id="runManifestNotice"></span></div><div class="metrics" id="runManifestMetrics"></div><div class="grid"><div class="card prose"><h3>Resolved inputs</h3><div id="resolvedInputs"></div><h3>Repository and environment</h3><div id="runEnvironment"></div></div><div class="card"><div class="card-head"><div><h3>Adapter registry</h3><p>Capabilities unavailable or not invoked remain visible rather than disappearing from coverage claims.</p></div></div><div class="citation-list" id="adapterRegistry"></div></div></div></section>
  </div>
</main>
</div>
<dialog id="detailDialog" aria-labelledby="detailTitle" aria-describedby="detailEyebrow"><div class="dialog-head"><div><div class="eyebrow" id="detailEyebrow"></div><h2 id="detailTitle"></h2></div><div class="dialog-actions"><button class="btn" id="detailPropagation">Show propagation</button><button class="btn" id="detailAssurance">Show checklist</button><button class="btn" id="detailPrevious" aria-label="Open previous finding" title="Previous finding (Alt+Left)">← Previous</button><span class="dialog-position" id="detailPosition" aria-live="polite"></span><button class="btn" id="detailNext" aria-label="Open next finding" title="Next finding (Alt+Right)">Next →</button><button class="btn" id="detailCopy" aria-label="Copy finding link">Copy link</button><button class="close" id="detailClose" aria-label="Close details">×</button></div></div><div class="dialog-body" id="detailBody"></div></dialog>
<script id="report-data" type="application/json">__REPORT_DATA__</script>
<script>
"use strict";
const data=JSON.parse(document.getElementById("report-data").textContent);
const $=id=>document.getElementById(id);
const text=(tag,value,cls="")=>{const node=document.createElement(tag);if(cls)node.className=cls;node.textContent=value==null||value===""?"—":String(value);return node};
const clear=node=>{while(node.firstChild)node.removeChild(node.firstChild)};
const fmt=n=>new Intl.NumberFormat().format(Number(n||0));
const pct=value=>value==null?"n/a":`${value}%`;
const list=(values,empty="Not recorded")=>{const ul=document.createElement("ul");const entries=(values||[]).filter(Boolean);if(!entries.length)ul.append(text("li",empty,"muted"));else entries.forEach(value=>ul.append(text("li",value)));return ul};
const tag=(value,kind="")=>text("span",value||"unrated",`tag ${kind||String(value||"").toLowerCase()}`);
function metric(value,label,kind=""){const node=document.createElement("div");node.className=`metric ${kind}`;node.append(text("b",value),text("span",label));return node}
function renderBars(target,values,limit=12){const root=$(target);clear(root);const entries=Object.entries(values||{}).sort((a,b)=>b[1]-a[1]).slice(0,limit),max=Math.max(1,...entries.map(x=>x[1]));if(!entries.length){root.append(text("p","No data available.","muted"));return}entries.forEach(([label,value])=>{const row=document.createElement("div");row.className="bar-row";const track=document.createElement("div");track.className="bar-track";const fill=document.createElement("div");fill.className="bar-fill";fill.style.width=`${Math.max(1,value/max*100)}%`;track.append(fill);row.append(text("span",label.replaceAll("_"," "),"bar-label"),track,text("span",fmt(value),"bar-value"));root.append(row)})}
function initHeader(){const p=data.project,r=data.report,b=p.baseline||{};$("sideProject").textContent=p.name;$("sideVersion").textContent=r.generator;$("sideGenerated").textContent=`Generated ${r.generated_at}`;$("topTitle").textContent=p.name;$("topSubtitle").textContent=`${p.phase||"phase not configured"} · ${p.revision||"revision not configured"}`;$("heroTitle").textContent=`${p.name} analysis`;$("heroPurpose").textContent=p.purpose||"No project purpose was configured.";[["Baseline",b.id||"not recorded"],["Scanned",p.scanned_at||"not recorded"],["Lifecycle",p.phase||"not configured"],["Revision",p.revision||"not configured"]].forEach(([a,v])=>$("heroMeta").append(text("span",`${a}: ${v}`)));$("methodNotice").textContent=data.methodology.notice||data.methodology.limitations[0];}
function renderOverview(){const s=data.summary||{},v=data.validation.counts||{},c=data.coverage.failure_modes||{},active=c.active??s.candidate_failure_modes??0;const metrics=$("metrics");metrics.append(metric(fmt(s.components),"components"),metric(fmt(active),"active candidates"),metric(pct(c.review_percent),"review coverage",c.review_percent===100?"good":""),metric(fmt(v.error),"gate errors",v.error?"danger":"good"),metric(fmt(data.catalog.requirements.length),"requirements"),metric(fmt(data.catalog.hazards.length),"hazards"));const rows=[["Failure-mode review",data.coverage.failure_modes.review_percent],["Requirements",data.coverage.requirements.coverage_percent],["Hazards",data.coverage.hazards.coverage_percent],["Interfaces",data.coverage.interfaces.coverage_percent]];rows.forEach(([label,value])=>{const row=document.createElement("div");row.className="coverage-row";const track=document.createElement("div");track.className="coverage-track";const fill=document.createElement("div");fill.className="coverage-fill";fill.style.width=value==null?"0%":`${value}%`;track.append(fill);row.append(text("span",label),track,text("span",pct(value),"coverage-value"));$("coverageBars").append(row)});renderBars("priorityBars",data.distributions.priorities);renderBars("classBars",data.distributions.failure_classes);renderBars("validationBars",Object.fromEntries(data.validation.top_rules.map(x=>[x.rule_id,x.count])))}
function renderCoverage(){const c=data.system_context||{},i=data.repository_inventory||{},s=i.summary||{},status=s.by_status||{},reconciliation=i.summary_reconciliation||{};$("coverageNotice").textContent=i.notice||"Repository coverage accounting is unavailable for this analysis.";$("inventorySummaryReconciliation").textContent=reconciliation.notice||"Inventory summary reconciliation was not reported.";$("contextMetrics").append(metric(pct(c.completeness_percent),"context completeness",c.status==="complete"?"good":"danger"),metric(c.status||"unknown","context status",c.status==="complete"?"good":"danger"),metric(fmt(s.files),"inventoried files"),metric(fmt(status.analyzed),"semantically analyzed",status.analyzed?"good":""),metric(fmt(status.excluded_region),"excluded files / regions",status.excluded_region?"warning":"good"),metric(fmt(s.opaque_or_unresolved),"opaque / unresolved",s.opaque_or_unresolved?"danger":"good"));const fields=$("contextFields");(c.fields||[]).forEach(v=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",v.label),text("p",v.provenance,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(v.status,v.status==="provided"?"accepted":"warning"),tag(v.required?"required":"recommended","info"));entry.append(meta);fields.append(entry)});if(!fields.children.length)fields.append(text("p","No resolved context manifest is available.","muted"));renderBars("inventoryStatusBars",status);renderBars("inventorySnapshotBars",s.by_snapshot_source||{});renderBars("inventoryKindBars",s.by_kind||{});const questions=$("contextQuestions");questions.append(...((c.unresolved_questions||[]).length?c.unresolved_questions:["No unresolved context questions were recorded."]).map(v=>text("li",v)));const gaps=$("coverageGaps"),values=[...(i.regions||[]),...(i.entries||[]).filter(v=>["opaque","unresolved","excluded_region"].includes(v.status))].slice(0,300);values.forEach(v=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",v.path),text("p",v.reason||"No reason recorded."));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(v.status,v.status==="unresolved"||v.status==="opaque"?"warning":"info"));if(v.kind)meta.append(tag(v.kind,"info"));if(v.analysis_depth)meta.append(tag(v.analysis_depth,"info"));if(v.snapshot_source&&v.snapshot_source!=="none")meta.append(tag(v.snapshot_source,"info"));entry.append(meta);gaps.append(entry)});if(!values.length)gaps.append(text("p","No excluded, opaque, or unresolved repository records were reported.","muted"));if(i.entries_truncated_for_report)gaps.prepend(text("p","This view is bounded to the first 5,000 inventory entries; use the JSON analysis for the complete inventory.","notice"))}
function renderFindings(){const root=$("projectFindings");const findings=data.validation.project_findings||[];if(!findings.length)root.append(text("p","No project-level findings were recorded.","muted"));findings.forEach(f=>{const node=document.createElement("div");node.className="finding";node.append(tag(f.level,f.level),text("code",` ${f.rule_id}`),text("div",f.message));root.append(node)});renderBars("findingRuleBars",Object.fromEntries(data.validation.top_rules.map(x=>[x.rule_id,x.count])));renderNotes(data.report.notes)}
function renderNotes(source){const root=$("notesContent");clear(root);if(!source){root.append(text("p","No supplemental engineering notes were included.","muted"));return}let ul=null;source.split(/\r?\n/).forEach(raw=>{const line=raw.trimEnd();if(!line.trim()){ul=null;return}const heading=line.match(/^(#{1,4})\s+(.+)$/);if(heading){ul=null;root.append(text(`h${Math.min(4,heading[1].length+1)}`,heading[2]));return}const bullet=line.match(/^\s*[-*]\s+(.+)$/);if(bullet){if(!ul){ul=document.createElement("ul");root.append(ul)}ul.append(text("li",bullet[1]));return}ul=null;root.append(text("p",line))})}
const filterDefaults={page:1,pageSize:100,search:"",priority:"",failureClass:"",disposition:"",hazard:"",subsystem:"",sort:"review"};
const filterState={...filterDefaults};let filtered=[];
const filterKeys=["search","priority","failureClass","disposition","hazard","subsystem","sort"];
const filterControls={search:"search",priority:"priorityFilter",failureClass:"classFilter",disposition:"dispositionFilter",hazard:"hazardFilter",subsystem:"subsystemFilter",sort:"sortFilter"};
const filterQueryKeys={search:"q",priority:"p",failureClass:"c",disposition:"d",hazard:"h",subsystem:"s",sort:"o"};
const savedViewStorageKey=`pysfmea.saved-views.${document.querySelector('meta[name="pysfmea-analysis-baseline"]')?.content||"unbound"}`;
let savedViews=[];
function currentDetailRecord(){const id=$("detailEyebrow").textContent.split(" · ",1)[0];return data.records.find(value=>value.id===id)||null}
const columnState=[true,true,true,true,true,true,true];
function applyColumnVisibility(){document.querySelectorAll("#failureTable tr").forEach(row=>[...row.children].forEach((cell,index)=>cell.hidden=!columnState[index]))}
function initColumnControls(){const labels=["Priority","ID / state","Component / source","Failure mode","Class","Review","S/O/D · RPN"],root=$("columnControls");labels.forEach((label,index)=>{const wrapper=document.createElement("label"),control=document.createElement("input");control.type="checkbox";control.checked=true;control.addEventListener("change",()=>{columnState[index]=control.checked;applyColumnVisibility()});wrapper.append(control,document.createTextNode(` ${label}`));root.append(wrapper)})}
function optionize(id,values,label="All"){const select=$(id);select.append(new Option(label,""));[...new Set(values.filter(Boolean))].sort((a,b)=>String(a).localeCompare(String(b))).forEach(value=>select.append(new Option(String(value).replaceAll("_"," "),value)))}
function searchable(r){return [r.id,r.component,r.path,r.failure_mode,r.trigger,r.operational_mode,r.operational_state,r.local_effect,r.next_higher_effect,r.end_effect,r.required_safe_state,r.degraded_behavior,r.recovery_behavior,r.residual_risk,r.rule_id,...r.requirements,...r.linked_hazards,...r.subsystems,...(r.citations||[]).flatMap(c=>[c.citation_id,c.source_id,c.relationship,c.applicability])].join(" ").toLowerCase()}
const priorityRank={high:0,medium:1,low:2};
const dispositionRank={unreviewed:0,accepted:1,rejected:2};
function compareText(a,b){return String(a||"").localeCompare(String(b||""),undefined,{numeric:true,sensitivity:"base"})}
function compareNumberDescending(a,b){const left=Number(a),right=Number(b),leftMissing=a==null||!Number.isFinite(left),rightMissing=b==null||!Number.isFinite(right);if(leftMissing!==rightMissing)return leftMissing?1:-1;return right-left}
function compareRecords(a,b){let result=0;if(filterState.sort==="priority")result=(priorityRank[a.priority]??9)-(priorityRank[b.priority]??9);else if(filterState.sort==="rpn_desc")result=compareNumberDescending(a.rpn,b.rpn);else if(filterState.sort==="severity_desc")result=compareNumberDescending(a.severity,b.severity);else if(filterState.sort==="source")result=compareText(a.path,b.path)||Number(a.line||0)-Number(b.line||0);else if(filterState.sort==="component")result=compareText(a.component,b.component)||compareText(a.path,b.path);else if(filterState.sort==="disposition")result=(dispositionRank[a.disposition]??9)-(dispositionRank[b.disposition]??9);return result||compareText(a.id,b.id)}
function activeFilterCount(){return [filterState.search,filterState.priority,filterState.failureClass,filterState.disposition,filterState.hazard,filterState.subsystem].filter(Boolean).length}
function savedViewStatus(message){$("savedViewStatus").textContent=message}
function boundedFilterState(candidate={}){const clean={...filterDefaults};filterKeys.forEach(key=>{const value=typeof candidate[key]==="string"?candidate[key].slice(0,key==="search"?200:120):"";if(key==="search")clean[key]=value;else{const control=$(filterControls[key]);clean[key]=[...control.options].some(option=>option.value===value)?value:filterDefaults[key]}});return clean}
function syncFilterControls(){filterKeys.forEach(key=>{$(filterControls[key]).value=filterState[key]})}
function applyFilterState(candidate){Object.assign(filterState,boundedFilterState(candidate),{page:1});syncFilterControls();applyFilters()}
function sharedFilterState(){return Object.fromEntries(filterKeys.filter(key=>filterState[key]!==filterDefaults[key]).map(key=>[filterQueryKeys[key],filterState[key]]))}
function sharedFilterHash(){const params=new URLSearchParams(sharedFilterState());return `#failure-modes${params.size?`?${params.toString()}`:""}`}
function filterStateFromHash(){const marker=location.hash.indexOf("?");if(marker<0)return null;const params=new URLSearchParams(location.hash.slice(marker+1)),candidate={};filterKeys.forEach(key=>{const value=params.get(filterQueryKeys[key]);if(value!==null)candidate[key]=value});return candidate}
function loadSavedViews(){try{const parsed=JSON.parse(localStorage.getItem(savedViewStorageKey)||"[]");savedViews=Array.isArray(parsed)?parsed.filter(value=>value&&typeof value.name==="string"&&value.state&&typeof value.state==="object").slice(0,20).map(value=>({name:value.name.slice(0,60),state:boundedFilterState(value.state)})):[]}catch{savedViews=[];savedViewStatus("Browser storage is unavailable; share links remain available.")}renderSavedViews()}
function persistSavedViews(){try{localStorage.setItem(savedViewStorageKey,JSON.stringify(savedViews.slice(0,20)));return true}catch{savedViewStatus("This browser did not allow the saved view to be stored.");return false}}
function renderSavedViews(selected=""){const select=$("savedViewSelect"),current=selected||select.value;select.replaceChildren(new Option("Choose a saved view",""));savedViews.forEach((value,index)=>select.append(new Option(value.name,String(index))));select.value=savedViews[Number(current)]?String(Number(current)):"";$("deleteView").disabled=!select.value}
function saveCurrentView(){const name=$("savedViewName").value.trim().replace(/\s+/g," ").slice(0,60);if(!name){savedViewStatus("Enter a name before saving this view.");$("savedViewName").focus();return}const existing=savedViews.findIndex(value=>value.name.toLowerCase()===name.toLowerCase()),entry={name,state:boundedFilterState(filterState)};if(existing>=0)savedViews[existing]=entry;else{savedViews.unshift(entry);if(savedViews.length>20)savedViews.length=20}if(persistSavedViews()){renderSavedViews(String(existing>=0?existing:0));savedViewStatus(`Saved “${name}” for this analysis baseline.`)}}
function deleteCurrentView(){const index=Number($("savedViewSelect").value);if(!Number.isInteger(index)||!savedViews[index])return;const name=savedViews[index].name;savedViews.splice(index,1);if(persistSavedViews()){renderSavedViews();$("savedViewName").value="";savedViewStatus(`Deleted “${name}”.`)}}
async function copyShareLink(){const url=`${location.href.split("#")[0]}${sharedFilterHash()}`;history.replaceState(null,"",sharedFilterHash());try{await navigator.clipboard.writeText(url);savedViewStatus("Share link copied. It contains filter values only; saved-view names stay local.")}catch{const helper=document.createElement("textarea");helper.value=url;helper.setAttribute("readonly","");helper.className="sr-only";document.body.append(helper);helper.select();const copied=document.execCommand("copy");helper.remove();savedViewStatus(copied?"Share link copied.":`Copy this share link: ${url}`)}}
function applyFilters(){const q=filterState.search.toLowerCase().trim();filtered=data.records.filter(r=>(!q||searchable(r).includes(q))&&(!filterState.priority||r.priority===filterState.priority)&&(!filterState.failureClass||r.failure_class===filterState.failureClass)&&(!filterState.disposition||r.disposition===filterState.disposition)&&(!filterState.hazard||r.linked_hazards.includes(filterState.hazard))&&(!filterState.subsystem||r.subsystems.includes(filterState.subsystem)));if(filterState.sort!=="review")filtered.sort(compareRecords);const pages=Math.max(1,Math.ceil(filtered.length/filterState.pageSize));filterState.page=Math.min(filterState.page,pages);$("resetFilters").disabled=activeFilterCount()===0&&filterState.sort==="review";renderTable()}
function resetFailureModeView(){applyFilterState(filterDefaults);$("savedViewSelect").value="";$("deleteView").disabled=true;savedViewStatus("Filters reset to the default review order.");$("search").focus()}
function initTable(){initColumnControls();optionize("priorityFilter",data.records.map(r=>r.priority),"All priorities");optionize("classFilter",data.records.map(r=>r.failure_class),"All classes");optionize("dispositionFilter",data.records.map(r=>r.disposition),"All dispositions");optionize("hazardFilter",data.catalog.hazards.map(h=>h.id),"All hazards");optionize("subsystemFilter",data.records.flatMap(r=>r.subsystems),"All subsystems");[["priorityFilter","priority"],["classFilter","failureClass"],["dispositionFilter","disposition"],["hazardFilter","hazard"],["subsystemFilter","subsystem"],["sortFilter","sort"]].forEach(([id,key])=>$(id).addEventListener("change",e=>{filterState[key]=e.target.value;filterState.page=1;applyFilters()}));$("search").addEventListener("input",e=>{filterState.search=e.target.value.slice(0,200);filterState.page=1;applyFilters()});$("resetFilters").addEventListener("click",resetFailureModeView);$("saveView").addEventListener("click",saveCurrentView);$("deleteView").addEventListener("click",deleteCurrentView);$("shareView").addEventListener("click",copyShareLink);$("savedViewSelect").addEventListener("change",e=>{const entry=savedViews[Number(e.target.value)];$("deleteView").disabled=!entry;if(entry){$("savedViewName").value=entry.name;applyFilterState(entry.state);savedViewStatus(`Loaded “${entry.name}”.`)}});$("prevPage").addEventListener("click",()=>{if(filterState.page>1){filterState.page--;renderTable()}});$("nextPage").addEventListener("click",()=>{if(filterState.page*filterState.pageSize<filtered.length){filterState.page++;renderTable()}});loadSavedViews();const shared=filterStateFromHash();if(shared){applyFilterState(shared);savedViewStatus("Applied the bounded filter state from this share link.")}else applyFilters()}
function renderTable(){const body=$("recordRows");clear(body);const start=(filterState.page-1)*filterState.pageSize,records=filtered.slice(start,start+filterState.pageSize);records.forEach(r=>{const row=document.createElement("tr");row.tabIndex=0;row.setAttribute("aria-label",`Open ${r.id}`);row.addEventListener("click",()=>openRecord(r));row.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();openRecord(r)}});const priority=document.createElement("td");priority.append(tag(r.priority));const identity=document.createElement("td");identity.append(text("div",r.id,"mono"),tag(r.source_change||r.source_status,r.source_change==="changed"?"warning":""));const component=document.createElement("td");component.append(text("div",r.component),text("div",`${r.path}:${r.line}`,"small mono"));const failure=document.createElement("td");failure.className="failure";failure.append(text("div",r.failure_mode),text("div",r.guideword,"small"));const klass=document.createElement("td");klass.append(tag(r.failure_class,"info"));const review=document.createElement("td");review.append(tag(r.disposition),text("div",r.status,"small"));const rating=document.createElement("td");rating.append(text("div",`${r.severity??"–"}/${r.occurrence??"–"}/${r.detection??"–"}`),text("div",`RPN ${r.rpn??"–"}`,"small"));row.append(priority,identity,component,failure,klass,review,rating);body.append(row)});applyColumnVisibility();$("recordEmpty").hidden=records.length!==0;const totalPages=Math.max(1,Math.ceil(filtered.length/filterState.pageSize));$("recordCount").textContent=`Showing ${records.length?start+1:0}–${Math.min(start+records.length,filtered.length)} of ${fmt(filtered.length)} embedded records · page ${filterState.page} of ${totalPages}`;$("prevPage").disabled=filterState.page<=1;$("nextPage").disabled=filterState.page>=totalPages}
function detail(root,label,value,wide=false){const box=document.createElement("div");box.className=`detail ${wide?"wide":""}`;box.append(text("h3",label));if(Array.isArray(value))box.append(list(value));else box.append(text("p",value));root.append(box)}
function openRecord(r,updateHash=true){$("detailEyebrow").textContent=`${r.id} · ${r.priority} priority · ${r.failure_class}`;$("detailTitle").textContent=r.failure_mode;const root=$("detailBody");clear(root);const grid=document.createElement("div");grid.className="detail-grid";detail(grid,"Component",`${r.component}\n${r.signature}\n${r.path}:${r.line}-${r.end_line}`);detail(grid,"Review state",`Disposition: ${r.disposition}\nStatus: ${r.status}\nReviewer: ${r.reviewer||"not assigned"}\nOwner: ${r.owner||"not assigned"}`);detail(grid,"Function",r.function,true);detail(grid,"Operational mode / state",`Mode: ${r.operational_mode||"not recorded"}\nState: ${r.operational_state||"not recorded"}`);detail(grid,"Trigger",r.trigger,true);detail(grid,"Causes",r.causes,true);detail(grid,"Local effect",r.local_effect);detail(grid,"Next-higher effect",r.next_higher_effect);detail(grid,"End effect",r.end_effect,true);detail(grid,"Required safe state",r.required_safe_state);detail(grid,"Permitted degraded behavior",r.degraded_behavior);detail(grid,"Recovery behavior",r.recovery_behavior,true);detail(grid,"Initial risk",`Severity: ${r.severity??"not rated"} ${r.severity_category||""}\nOccurrence: ${r.occurrence??"not rated"}\nDetection: ${r.detection??"not rated"}\nRPN: ${r.rpn??"not calculated"}`);detail(grid,"Rating rationale",`Severity: ${r.severity_rationale||"not recorded"}\nOccurrence: ${r.occurrence_rationale||"not recorded"}\nDetection: ${r.detection_rationale||"not recorded"}`);detail(grid,"Prevention controls",r.prevention_controls);detail(grid,"Detection controls",r.detection_controls);detail(grid,"Recommended actions",r.recommended_actions,true);detail(grid,"Actions taken",r.actions_taken);detail(grid,"Verification evidence",r.verification_evidence);detail(grid,"Residual risk",r.residual_risk,true);detail(grid,"Assurance obligations",(r.assurance_obligations||[]).map(v=>`${v.id}: ${v.method} · ${v.status} · evidence ${v.evidence_status}`),true);detail(grid,"Trace links",[`Requirements: ${r.requirements.join(", ")||"none"}`,`Hazards: ${r.linked_hazards.join(", ")||"none"}`,`Interfaces: ${r.interfaces.join(", ")||"none"}`],true);const chain=(data.cross_reference?.finding_chains||[]).find(value=>value.finding_id===r.id);if(chain)detail(grid,"Evidence fabric linkage",[`Completeness: ${pct(chain.linkage_completeness_percent)}`,`Dimensions: ${Object.entries(chain.dimensions||{}).map(([name,present])=>`${name}=${present?"linked":"open"}`).join(", ")}`,`Citations: ${(chain.citation_ids||[]).join(", ")||"none"}`,`Guidance source lineage: ${chain.guidance_lineage_status||"not recorded"}`,`Guidance sources: ${(chain.guidance_source_entity_ids||[]).join(", ")||"none"}`,`Obligations: ${(chain.obligation_ids||[]).join(", ")||"none"}`,`Evidence: ${(chain.evidence_artifact_ids||[]).join(", ")||"none"}`,`Cascade components: ${(chain.cascade_component_ids||[]).join(", ")||"none"}`,`Resilience models: ${(chain.resilience_entity_ids||[]).join(", ")||"none"}`,`Timing relations: ${(chain.timing_relationship_ids||[]).join(", ")||"none"}`,`Relationship fusions: ${[...(chain.inbound_fusion_ids||[]),...(chain.outbound_fusion_ids||[])].join(", ")||"none"}`,`Machine-assisted claims / summaries: ${(chain.machine_assistance_entity_ids||[]).join(", ")||"none"}`,`Context alignment: ${(chain.system_context_alignment_statuses||[]).join(", ")||"no explicit finding context"}`,`Context claims / matched values: ${[...(chain.system_context_claim_entity_ids||[]),...(chain.system_context_value_entity_ids||[])].join(", ")||"none"}`,`Review-history events: ${(chain.lifecycle_event_entity_ids||[]).join(", ")||"none"}`],true);detail(grid,"Scanner rationale",r.screening_reasons,true);detail(grid,"Scanner evidence",r.evidence,true);detail(grid,"Quality-gate rules",r.validation_rules,true);detail(grid,"Review notes",r.notes,true);root.append(grid);if(updateHash)history.replaceState(null,"",`#failure-modes/${encodeURIComponent(r.id)}`);const dialog=$("detailDialog");if(dialog.showModal)dialog.showModal();else dialog.setAttribute("open","")}
function exportCsv(){const fields=["id","priority","failure_class","disposition","status","component","path","line","failure_mode","operational_mode","operational_state","end_effect","required_safe_state","degraded_behavior","recovery_behavior","severity","occurrence","detection","rpn","residual_risk","linked_hazards","requirements","owner","target_date"];const quote=value=>`"${String(Array.isArray(value)?value.join(" | "):(value??"")).replaceAll('"','""')}"`;const csv=[fields.join(","),...filtered.map(r=>fields.map(f=>quote(r[f])).join(","))].join("\r\n");const blob=new Blob(["\ufeff",csv],{type:"text/csv;charset=utf-8"}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download=`${data.project.name.replace(/[^a-z0-9]+/gi,"-").toLowerCase()}-sfmea-filtered.csv`;a.click();setTimeout(()=>URL.revokeObjectURL(url),0)}
function renderArchitecture(){const a=data.architecture,m=$("architectureMetrics"),instrumentation=a.runtime_instrumentation_statuses||{};m.append(metric(fmt(a.nodes),"graph nodes"),metric(fmt(a.edges),"graph edges"),metric(fmt(a.edge_counts.internal_call),"static calls"),metric(fmt(a.edge_counts.system_interface),"system interfaces"),metric(fmt(a.edge_counts.observed_runtime),"observed edges"),metric(fmt(a.runtime_imports),"runtime imports"),metric(fmt(instrumentation.complete_declared_and_observed),"complete declared trace scopes",instrumentation.complete_declared_and_observed?"good":""),metric(fmt(instrumentation.incomplete),"incomplete declared trace scopes",instrumentation.incomplete?"warning":"good"),metric(fmt(instrumentation.undeclared),"trace scopes undeclared",instrumentation.undeclared?"warning":"good"));const flows=$("interfaceFlows");if(!data.interfaces.length)flows.append(text("p","No system interfaces were configured.","muted"));data.interfaces.forEach(i=>{const row=document.createElement("div");row.className="flow";row.append(text("div",i.source,"flow-node"),text("div","→","flow-arrow"),text("div",i.target,"flow-node"));const desc=document.createElement("div");desc.append(text("strong",i.id),text("p",i.description));row.append(desc);flows.append(row)});const grid=$("subsystemGrid");data.subsystems.forEach(s=>{const card=document.createElement("article");card.className="subsystem";card.append(text("h3",s.name));const values=document.createElement("div");values.className="compact-metrics";[[s.components,"components"],[s.candidates,"candidates"],[s.high_priority,"high priority"]].forEach(([value,label])=>{const node=document.createElement("div");node.append(text("b",fmt(value)),text("span",label));values.append(node)});card.append(values);if(s.requirements.length)card.append(text("p",`Requirements: ${s.requirements.join(", ")}`,"small"));grid.append(card)})}
function renderCrossReference(){
  const x=data.cross_reference||{},s=x.summary||{},projection=x.analysis_projection_coverage||{},exceptionSummary=data.exception_analysis?.summary||{},controlFlowSummary=data.static_control_flow_analysis?.summary||{},exceptionDispositions=exceptionSummary.edge_dispositions||{},handlerCertainties=exceptionSummary.handler_outcome_certainties||{},metrics=$("crossReferenceMetrics"),leads=$("crossReferenceLeads"),chains=$("crossReferenceChains");
  metrics.append(
    metric(fmt(s.entities),"typed entities","info"),
    metric(fmt(s.relationships),"cross-model relationships","good"),
    metric(fmt(s.component_relationship_fusions),"component edge fusions"),
    metric(fmt(s.semantic_profiles),"semantic profiles","info"),
    metric(fmt(controlFlowSummary.decisions_discovered),"static control-flow decisions","info"),
    metric(fmt(controlFlowSummary.pruned_statements),"unreachable statements pruned","good"),
    metric(fmt(controlFlowSummary.pruned_operands),"short-circuit operands pruned","good"),
    metric(fmt(exceptionSummary.project_exception_types_indexed),"project exception types","info"),
    metric(fmt(exceptionSummary.unconditional_terminal_finalizers),"terminal finally overrides",exceptionSummary.unconditional_terminal_finalizers?"warning":"good"),
    metric(fmt(handlerCertainties.conditional),"conditional handler outcomes",handlerCertainties.conditional?"warning":"good"),
    metric(fmt(exceptionSummary.handlers_may_reraise_original),"handlers that may rethrow original",exceptionSummary.handlers_may_reraise_original?"warning":"good"),
    metric(fmt(exceptionDispositions.caught_with_conditional_reraise),"conditional rethrow edges",exceptionDispositions.caught_with_conditional_reraise?"warning":"good"),
    metric(fmt(exceptionDispositions.caught_with_conditional_translation),"conditional translation edges",exceptionDispositions.caught_with_conditional_translation?"warning":"good"),
    metric(fmt(exceptionDispositions.suppressed_by_finally_control_flow),"exceptions suppressed by finally",exceptionDispositions.suppressed_by_finally_control_flow?"warning":"good"),
    metric(fmt(exceptionDispositions.replaced_by_finally_exception),"exceptions replaced by finally",exceptionDispositions.replaced_by_finally_exception?"warning":"good"),
    metric(fmt(exceptionDispositions.caught_and_translates),"translated exception edges",exceptionDispositions.caught_and_translates?"warning":"good"),
    metric(fmt(exceptionDispositions.indeterminate_handler_match),"indeterminate exception matches",exceptionDispositions.indeterminate_handler_match?"warning":"good"),
    metric(fmt(s.verification_readiness_profiles),"readiness profiles","info"),
    metric(fmt(s.review_governance_profiles),"review governance profiles","info"),
    metric(pct(s.analysis_projection_coverage_percent),"declared analysis-output coverage",s.unmapped_analysis_sections?"danger":"good"),
    metric(pct(s.analysis_material_projection_coverage_percent),"material analysis-output coverage",(s.unmapped_analysis_sections||s.registered_without_projection_analysis_sections)?"warning":"good"),
    metric(pct(s.analysis_record_projection_coverage_percent),"nested record witness coverage",s.unresolved_analysis_records?"danger":"good"),
    metric(fmt(s.analysis_records),"projectable nested records","info"),
    metric(fmt(s.unresolved_analysis_records),"records without semantic witness",s.unresolved_analysis_records?"danger":"good"),
    metric(fmt(projection.record_profiles_embedded_count),"record profiles embedded in report",projection.record_profiles_truncated_for_report?"warning":"info"),
    metric(fmt(s.analysis_sections),"bound analysis sections","info"),
    metric(fmt(s.unmapped_analysis_sections),"unmapped analysis sections",s.unmapped_analysis_sections?"danger":"good"),
    metric(fmt(s.registered_without_projection_analysis_sections),"registered outputs without material projection",s.registered_without_projection_analysis_sections?"warning":"good"),
    metric(fmt(s.quality_gate_diagnostics),"quality diagnostics",s.quality_gate_diagnostics?"warning":"good"),
    metric(fmt(s.global_quality_gate_diagnostics),"analysis-scope diagnostics",s.global_quality_gate_diagnostics?"warning":"good"),
    metric(fmt(s.adapter_runs),"adapter runs","info"),
    metric(fmt(s.findings_with_tool_provenance),"findings with tool provenance",s.findings_with_tool_provenance?"good":"warning"),
    metric(fmt(s.unlinked_adapter_contributions),"unlinked adapter contributions",s.unlinked_adapter_contributions?"warning":"good"),
    metric(fmt(s.repository_artifacts),"inventoried repository artifacts","info"),
    metric(fmt(s.findings_with_source_provenance),"findings with source provenance",s.findings_with_source_provenance===s.finding_chains?"good":"warning"),
    metric(fmt(s.configured_source_findings),"configuration-sourced findings","info"),
    metric(fmt(s.opaque_repository_artifacts),"opaque repository artifacts",s.opaque_repository_artifacts?"warning":"good"),
    metric(fmt(s.dependency_entities),"dependency records","info"),
    metric(fmt(s.machine_suggestions),"machine suggestions",s.proposed_machine_suggestions?"warning":"info"),
    metric(fmt(s.machine_summaries),"machine summaries",s.stale_machine_summaries?"warning":"info"),
    metric(fmt(s.machine_claim_relationships),"machine claim comparisons",s.machine_claim_relationships?"warning":"good"),
    metric(fmt(s.findings_with_machine_assistance),"findings with machine-assistance links","info"),
    metric(fmt((s.machine_assistance_unresolved_evidence_references||0)+(s.machine_assistance_unresolved_citation_references||0)),"unresolved machine references",(s.machine_assistance_unresolved_evidence_references||s.machine_assistance_unresolved_citation_references)?"danger":"good"),
    metric(fmt(s.guidance_sources),"versioned guidance sources","info"),
    metric(fmt(s.guidance_citations_with_source_lineage),"citations with source lineage",s.guidance_citations_with_source_lineage===s.guidance_citations?"good":"warning"),
    metric(fmt(s.findings_with_complete_guidance_lineage),"findings with complete guidance lineage",s.findings_with_complete_guidance_lineage===s.findings_with_guidance_citations?"good":"warning"),
    metric(fmt(s.unresolved_guidance_source_references),"unresolved guidance source references",s.unresolved_guidance_source_references?"danger":"good"),
    metric(fmt(s.finding_context_claims),"finding context claims","info"),
    metric(fmt(s.matched_finding_context_claims),"exact context matches",s.matched_finding_context_claims?"good":"info"),
    metric(fmt(s.unmatched_finding_context_claims),"context alignment review leads",s.unmatched_finding_context_claims?"warning":"good"),
    metric(fmt(s.findings_with_explicit_system_context),"findings with explicit context","info"),
    metric(fmt((s.analysis_lifecycle_events||0)+(s.finding_review_events||0)+(s.subject_lifecycle_events||0)),"digest-bound lifecycle events","info"),
    metric(fmt(s.unresolved_lifecycle_subject_references),"unresolved lifecycle subjects",s.unresolved_lifecycle_subject_references?"warning":"good"),
    metric(fmt(s.verification_profiles_with_signals),"profiles with evidence signals",s.verification_profiles_with_signals?"good":"warning"),
    metric(fmt(s.compound_exposure_chains),"compound exposure chains",s.compound_exposure_chains?"warning":"good"),
    metric(fmt(s.multi_source_fusions),"multi-source edges",s.multi_source_fusions?"good":""),
    metric(fmt(s.runtime_observed_fusions),"runtime-observed edges",s.runtime_observed_fusions?"info":""),
    metric(fmt(s.finding_chains),"finding chains"),
    metric(fmt(s.review_leads),"review leads",s.review_leads?"warning":"good")
  );
  renderBars("crossReferenceConsensus",s.classifications||{});
  renderBars("crossReferenceSemanticCoverage",s.semantic_dimensions||{});
  renderBars("crossReferenceCompoundExposure",s.compound_exposures_by_kind||{});
  renderBars("crossReferenceReviewGovernance",s.review_governance_states||{});
  renderBars("crossReferenceQualityDiagnostics",s.quality_diagnostics_by_level||{});
  renderBars("crossReferenceSourceChanges",s.source_change_states||{});
  renderBars("crossReferenceVerificationLifecycle",s.verification_lifecycle_states||{});
  renderBars("crossReferenceEvidencePosture",s.verification_evidence_postures||{});
  renderBars("crossReferenceReadinessGaps",s.verification_readiness_gaps||{});
  (projection.section_profiles||[]).forEach(value=>{
    const entry=document.createElement("article");entry.className="citation-entry";
    entry.append(text("h3",`Output coverage: ${value.section}`),text("p",value.rationale||"Projection rationale not recorded."));
    const meta=document.createElement("div");meta.className="citation-meta";
    meta.append(tag((value.coverage_status||"unknown").replaceAll("_"," "),value.coverage_status==="unmapped"?"error":value.coverage_status==="registered_without_projection"?"warning":value.coverage_status==="empty"?"info":"accepted"),tag(`records ${(value.record_coverage_status||"not_applicable").replaceAll("_"," ")}`,value.unresolved_record_count?"warning":"accepted"),tag(`${fmt(value.source_record_count)} source records`,"info"),tag(`${fmt(value.semantically_projected_record_count)} witnessed`,"info"),tag(`${fmt(value.unresolved_record_count)} unresolved`,value.unresolved_record_count?"error":"accepted"),tag(`${fmt(value.projected_entity_count)} entities`,"info"),tag(`${fmt(value.projected_relationship_count)} relationships`,"info"));
    entry.append(meta,text("p",`Section SHA-256 ${value.source_sha256||"not recorded"}`,"small mono"));leads.append(entry)
  });
  (projection.record_profiles||[]).filter(value=>value.coverage_status==="unresolved_projection").slice(0,50).forEach(value=>{
    const entry=document.createElement("article");entry.className="citation-entry";
    entry.append(text("h3",`Unresolved record: ${value.section} ${value.locator}`),text("p","No declared semantic entity or relationship shares a bounded identity token with this projectable source record."));
    const meta=document.createElement("div");meta.className="citation-meta";
    meta.append(tag("unresolved projection","error"),tag(`${fmt((value.identity_tokens||[]).length)} identity tokens`,"info"));
    entry.append(meta,text("p",(value.identity_tokens||[]).slice(0,8).join(" · ")||"No identity token was available.","small mono"));leads.append(entry)
  });
  (x.review_leads||[]).slice(0,100).forEach(value=>{
    const entry=document.createElement("article");entry.className="citation-entry";
    entry.append(text("h3",value.kind.replaceAll("_"," ")),text("p",value.description||"Review required."));
    const meta=document.createElement("div");meta.className="citation-meta";
    meta.append(tag(value.priority||"unrated",value.priority==="high"?"error":"warning"));
    (value.subject_ids||[]).slice(0,4).forEach(subject=>meta.append(tag(subject,"info")));
    entry.append(meta);leads.append(entry)
  });
  if(!leads.children.length)leads.append(text("p","No cross-source discrepancies, compound semantic exposures, or readiness gaps were projected.","muted"));
  [...(x.finding_chains||[])].sort((a,b)=>a.linkage_completeness_percent-b.linkage_completeness_percent||a.finding_id.localeCompare(b.finding_id)).slice(0,100).forEach(value=>{
    const entry=document.createElement("article");entry.className="citation-entry";
    entry.append(text("h3",value.finding_id),text("p",`${value.component_id||"component unresolved"} · ${pct(value.linkage_completeness_percent)} linkage completeness`));
    const meta=document.createElement("div");meta.className="citation-meta";
    Object.entries(value.dimensions||{}).forEach(([label,present])=>meta.append(tag(`${label}: ${present?"linked":"open"}`,present?"accepted":"warning")));
    if(value.review_governance_state)meta.append(tag(`review: ${value.review_governance_state.replaceAll("_"," ")}`,value.review_governance_state.includes("blocked")||value.review_governance_state.includes("revalidation")?"error":"info"));
    if(value.review_next_action_id&&value.review_next_action_id!=="none")meta.append(tag(`review next: ${value.review_next_action_id.replaceAll("_"," ")}`,"info"));
    if(value.source_change)meta.append(tag(`source: ${value.source_change.replaceAll("_"," ")}`,value.source_change==="changed"||value.source_change==="impacted"?"warning":"info"));
    if(value.source_repository_path)meta.append(tag(`file: ${value.source_repository_path}`,value.source_repository_status==="analyzed"?"accepted":"warning"));
    if(value.source_analysis_depth)meta.append(tag(`depth: ${value.source_analysis_depth.replaceAll("_"," ")}`,"info"));
    if(value.revalidation_required)meta.append(tag("revalidation required","error"));
    Object.entries(value.quality_diagnostic_counts||{}).forEach(([level,count])=>meta.append(tag(`${count} ${level} diagnostic${count===1?"":"s"}`,level==="error"?"error":"warning")));
    Object.entries(value.adapter_statuses||{}).forEach(([adapter,status])=>meta.append(tag(`${adapter}: ${status.replaceAll("_"," ")}`,status==="completed"?"accepted":"info")));
    if((value.machine_assistance_entity_ids||[]).length)meta.append(tag(`${value.machine_assistance_entity_ids.length} machine-assisted link${value.machine_assistance_entity_ids.length===1?"":"s"}`,"warning"));
    if(value.guidance_lineage_status&&value.guidance_lineage_status!=="not_applicable")meta.append(tag(`guidance lineage: ${value.guidance_lineage_status}`,value.guidance_lineage_status==="complete"?"accepted":"error"));
    (value.system_context_alignment_statuses||[]).forEach(status=>meta.append(tag(`context: ${status.replaceAll("_"," ")}`,status==="matched"?"accepted":"warning")));
    if((value.lifecycle_event_entity_ids||[]).length)meta.append(tag(`${value.lifecycle_event_entity_ids.length} review-history event${value.lifecycle_event_entity_ids.length===1?"":"s"}`,"info"));
    if(value.verification_lifecycle_state)meta.append(tag(`lifecycle: ${value.verification_lifecycle_state.replaceAll("_"," ")}`,"info"));
    if(value.verification_evidence_posture)meta.append(tag(`evidence: ${value.verification_evidence_posture.replaceAll("_"," ")}`,value.verification_evidence_posture.startsWith("verified_")?"accepted":"warning"));
    if(value.verification_next_action_id&&value.verification_next_action_id!=="none")meta.append(tag(`next: ${value.verification_next_action_id.replaceAll("_"," ")}`,"info"));
    (value.verification_readiness_gaps||[]).forEach(label=>meta.append(tag(label.replaceAll("_"," "),"error")));
    (value.compound_exposure_kinds||[]).forEach(label=>meta.append(tag(label.replaceAll("_"," "),"warning")));
    const action=document.createElement("button");action.className="btn no-print";action.dataset.openFinding=value.finding_id;action.textContent="Open finding";
    entry.append(meta,action);chains.append(entry)
  });
  if(!chains.children.length)chains.append(text("p","No finding chains were available.","muted"));
  $("crossReferenceLimits").append(...[...(x.limitations||[]),...(data.exception_analysis?.limitations||[]),...(data.static_control_flow_analysis?.limitations||[])].map(value=>text("li",value)));
  $("crossReferenceBinding").textContent=`Analysis ${x.analysis_state_sha256||"unbound"} · projection ${x.content_sha256||"unbound"} · complete JSON: ${x.report_projection?.complete_source||"not recorded"}`
}
function renderArchitectureModels(){const architecture=data.architecture||{},deployment=architecture.deployment_topology||{},deploymentSummary=deployment.summary||{},fate=architecture.shared_fate||{},fateSummary=fate.summary||{},hierarchy=architecture.hierarchy||{},hierarchySummary=hierarchy.summary||{},graphify=architecture.graphify_reconciliation||{},graphifySummary=graphify.summary||{},metrics=$("architectureMetrics");metrics.append(metric(fmt(deploymentSummary.nodes_embedded),"declared deployment nodes",deploymentSummary.nodes_embedded?"info":"warning"),metric(fmt(deploymentSummary.placed_components),"candidate placements",deploymentSummary.placed_components?"info":"warning"),metric(fmt(fateSummary.regions),"shared-fate regions",fateSummary.regions?"warning":"good"),metric(fmt(hierarchySummary.nodes),"hierarchy nodes",hierarchySummary.nodes?"good":"warning"),metric(fmt(hierarchySummary.unmapped_to_subsystem),"without subsystem mapping",hierarchySummary.unmapped_to_subsystem?"warning":"good"),metric(fmt(graphifySummary.corroborated_call_edges),"Graphify-correlated calls",graphifySummary.corroborated_call_edges?"info":""),metric(fmt(graphifySummary.graphify_only_call_review_leads),"Graphify call review leads",graphifySummary.graphify_only_call_review_leads?"warning":"good"));const deploymentRoot=$("deploymentTopology");(deployment.nodes||[]).slice(0,12).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",value.name||value.id),text("p",value.artifact_path||"provenance unavailable","small mono"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.kind||"entity","info"));entry.append(meta);deploymentRoot.append(entry)});if(!deploymentRoot.children.length)deploymentRoot.append(text("p","No supported deployment declarations were discovered.","muted"));const fateRoot=$("sharedFateRegions");(fate.regions||[]).slice(0,12).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",value.key||value.id),text("p",`${fmt((value.affected_component_ids||[]).length)} affected components`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.kind||"shared fate","warning"));entry.append(meta);fateRoot.append(entry)});if(!fateRoot.children.length)fateRoot.append(text("p","No multi-component shared-fate candidates were discovered.","muted"));const hierarchyRoot=$("architectureHierarchy");(hierarchy.nodes||[]).slice(0,12).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";const trace=value.effective_trace||{};entry.append(text("h3",value.path||value.name),text("p",`${fmt((value.component_ids||[]).length)} components · ${fmt((trace.requirements||[]).length)} requirements · ${fmt((trace.hazards||[]).length)} hazards`,"small"));hierarchyRoot.append(entry)});if(!hierarchyRoot.children.length)hierarchyRoot.append(text("p","No architecture hierarchy was generated.","muted"));document.querySelectorAll("[data-open-diagram]").forEach(button=>button.addEventListener("click",()=>{const index=(data.diagrams||[]).findIndex(value=>value.id===button.dataset.openDiagram);if(index<0)return;$("diagramSelect").selectedIndex=index;renderGenericDiagram();setView("diagrams")}))}
function renderTraceability(){const rows=$("traceRows");if(!data.catalog.requirements.length)rows.append(text("p","No requirements were configured.","muted"));data.catalog.requirements.forEach(r=>{const row=document.createElement("div");row.className="trace-row";const requirement=document.createElement("div");requirement.append(text("strong",r.id),text("div",r.text),text("div",`${r.components} components · ${r.candidates} candidates`,"small"));row.append(requirement,text("div","mitigates →","trace-arrow"));const hazards=document.createElement("div");hazards.className="hazard-chips";(r.hazards.length?r.hazards:["No hazard link"]).forEach(h=>hazards.append(tag(h,r.hazards.length?"warning":"")));row.append(hazards);rows.append(row)});const grid=$("hazardGrid");data.catalog.hazards.forEach(h=>{const card=document.createElement("article");card.className="catalog-card";card.append(text("h3",h.id),text("p",h.description),text("p",h.end_effect,"small"),tag(`${h.candidates} linked candidates`,"info"));grid.append(card)})}
function participantLabel(sequence,id){return sequence.participants.find(p=>p.id===id)?.label||id}
function renderSequence(){const sequence=data.sequences[$("sequenceSelect").selectedIndex],root=$("sequenceDiagram");clear(root);if(!sequence){$("sequenceMeta").textContent="No bounded sequence could be derived.";return}const r=sequence.reconciliation||{};$("sequenceMeta").textContent=`${sequence.path}:${sequence.title} · ${sequence.participants.length} participants · ${sequence.interactions.length} interactions · ${fmt(r.corroborated_relations)} corroborated · ${fmt(r.runtime_only_relations)} runtime-only · ${pct(r.static_observation_coverage_percent)} static observation coverage${sequence.truncated?` · truncated by ${sequence.truncation_reasons.join(", ")}`:""}`;sequence.interactions.forEach((i,index)=>{const row=document.createElement("div");row.className="interaction";const evidence=i.observation_status==="runtime_corroborated"?"static + observed":i.static_alignment==="runtime_only"?"runtime only":i.evidence;row.append(text("span",index+1,"step"),text("span",participantLabel(sequence,i.source),"actor"),text("span",i.cycle?"↺":"→","arrow"),text("span",participantLabel(sequence,i.target),"actor"),tag(evidence,i.evidence==="observed_runtime"||i.observation_status==="runtime_corroborated"?"accepted":"info"));root.append(row)})}
function renderSequences(){const select=$("sequenceSelect");data.sequences.forEach((s,index)=>select.append(new Option(`${s.path}:${s.title}`,index)));select.addEventListener("change",renderSequence);renderSequence()}
const svgNS="http://www.w3.org/2000/svg";let diagramScale=1,diagramBaseSize={width:900,height:570},activeDiagram=null,selectedDiagramNode="";
function svgElement(name,attributes={}){const node=document.createElementNS(svgNS,name);Object.entries(attributes).forEach(([key,value])=>node.setAttribute(key,String(value)));return node}
function clipped(value,limit=34){const string=String(value||"");return string.length>limit?string.slice(0,limit-1)+"…":string}
function labelLines(value,width=28,maxLines=3){const words=String(value||"").split(/\s+/),lines=[];let current="";words.forEach(word=>{if(lines.length>=maxLines)return;const next=current?`${current} ${word}`:word;if(next.length<=width)current=next;else{if(current)lines.push(current);current=word}});if(current&&lines.length<maxLines)lines.push(current);if(words.join(" ").length>lines.join(" ").length&&lines.length)lines[lines.length-1]=clipped(lines[lines.length-1],width);return lines}
function appendSvgLabel(group,label,x,y,width=28,maxLines=3){const labelNode=svgElement("text",{x,y,"text-anchor":"middle"});labelLines(label,width,maxLines).forEach((line,index)=>{const span=svgElement("tspan",{x,dy:index?17:0});span.textContent=line;labelNode.append(span)});group.append(labelNode)}
function computedGraphLayout(diagram){const nodes=diagram.nodes||[],edges=diagram.edges||[],layers=new Map(nodes.map(node=>[node.id,Number.isInteger(node.layer)?node.layer:0]));if(!nodes.some(node=>Number.isInteger(node.layer))){for(let pass=0;pass<Math.min(nodes.length,10);pass++){let changed=false;edges.forEach(edge=>{if(edge.source===edge.target)return;const next=Math.min(7,(layers.get(edge.source)||0)+1);if(next>(layers.get(edge.target)||0)){layers.set(edge.target,next);changed=true}});if(!changed)break}}const grouped=new Map();nodes.forEach(node=>{const layer=layers.get(node.id)||0;if(!grouped.has(layer))grouped.set(layer,[]);grouped.get(layer).push(node)});const orderedLayers=[...grouped.keys()].sort((a,b)=>a-b),positions=new Map();let xOffset=45,maxRows=1;orderedLayers.forEach(layer=>{const values=grouped.get(layer).sort((a,b)=>(a.order??999999)-(b.order??999999)||a.label.localeCompare(b.label)),columns=Math.max(1,Math.ceil(values.length/10));values.forEach((node,index)=>positions.set(node.id,{x:xOffset+Math.floor(index/10)*230,y:50+(index%10)*100,width:190,height:70}));xOffset+=columns*230+55;maxRows=Math.max(maxRows,Math.min(10,values.length))});return{positions,width:Math.max(900,xOffset+30),height:Math.max(570,100+maxRows*100)}}
function sequenceLayout(diagram){const ordered=[...(diagram.nodes||[])].sort((a,b)=>(a.order??999999)-(b.order??999999)||a.label.localeCompare(b.label)),positions=new Map();ordered.forEach((node,index)=>positions.set(node.id,{x:35+index*190,y:28,width:160,height:58}));return{positions,width:Math.max(900,70+ordered.length*190),height:Math.max(570,145+(diagram.edges||[]).length*58)}}
function makeMarker(svg,diagram){const defs=svgElement("defs"),markerId=`diagram-arrow-${String(diagram.id).replace(/[^A-Za-z0-9]/g,"-")}`,marker=svgElement("marker",{id:markerId,viewBox:"0 0 10 10",refX:9,refY:5,markerWidth:7,markerHeight:7,orient:"auto-start-reverse"}),path=svgElement("path",{d:"M 0 0 L 10 5 L 0 10 z",fill:"var(--muted)"});marker.append(path);defs.append(marker);svg.append(defs);return markerId}
function renderDiagramEdges(svg,diagram,layout,markerId){const edgeLayer=svgElement("g",{"aria-hidden":"true"});const sequence=diagram.type==="sequence";(diagram.edges||[]).forEach((edge,index)=>{const source=layout.positions.get(edge.source),target=layout.positions.get(edge.target);if(!source||!target)return;const group=svgElement("g",{class:`diagram-edge ${String(edge.evidence||"").includes("observed_runtime")?"runtime":""}`});group.dataset.source=edge.source;group.dataset.target=edge.target;let d,labelX,labelY;if(sequence){const y=122+(edge.order??index)*58,sx=source.x+source.width/2,tx=target.x+target.width/2;if(edge.source===edge.target){d=`M ${sx} ${y} C ${sx+75} ${y-22}, ${sx+75} ${y+22}, ${sx} ${y+35}`;labelX=sx+68;labelY=y-5}else{d=`M ${sx} ${y} L ${tx} ${y}`;labelX=(sx+tx)/2;labelY=y-7}}else{const sx=source.x+source.width,sy=source.y+source.height/2,tx=target.x,ty=target.y+target.height/2;if(source.x===target.x){d=`M ${source.x+source.width/2} ${source.y+source.height} C ${source.x+source.width+55} ${sy}, ${target.x+target.width+55} ${ty}, ${target.x+target.width/2} ${target.y}`;labelX=source.x+source.width+42;labelY=(sy+ty)/2}else{const bend=Math.max(35,Math.abs(tx-sx)*.42);d=`M ${sx} ${sy} C ${sx+bend} ${sy}, ${tx-bend} ${ty}, ${tx} ${ty}`;labelX=(sx+tx)/2;labelY=(sy+ty)/2-7}}const path=svgElement("path",{d,"marker-end":`url(#${markerId})`});group.append(path);if(edge.label){const label=svgElement("text",{x:labelX,y:labelY,"text-anchor":"middle"});label.textContent=clipped(edge.label,38);group.append(label)}edgeLayer.append(group)});svg.append(edgeLayer)}
function recordForDiagramNode(node){return data.records.find(value=>value.id===node.source||node.id===`failure:${value.id}`)||null}
function clearTraceTargets(){document.querySelectorAll(".trace-target").forEach(value=>value.classList.remove("trace-target"))}
function markTraceTarget(element){clearTraceTargets();if(!element)return;element.classList.add("trace-target");element.scrollIntoView({block:"center",inline:"nearest"})}
function showDiagramNode(node,updateHash=true){selectedDiagramNode=node.id;document.querySelectorAll("#diagramStage .diagram-node").forEach(element=>element.classList.toggle("selected",element.dataset.id===node.id));const root=$("diagramInspector");clear(root);root.append(text("h3",node.label),tag(node.kind,"info"));const record=recordForDiagramNode(node);if(record){const actions=document.createElement("div"),finding=document.createElement("button"),assurance=document.createElement("button");actions.className="trace-actions";finding.className="btn";finding.textContent="Open finding";finding.addEventListener("click",()=>openFindingFromTrace(record.id));assurance.className="btn";assurance.textContent="Open checklist";assurance.disabled=!(record.assurance_obligations||[]).length;assurance.addEventListener("click",()=>openAssuranceForFinding(record.id));actions.append(finding,assurance);root.append(actions)}if(node.description)root.append(text("p",node.description));const dl=document.createElement("dl"),rows=[["ID",node.id],["Group",node.group],["Source",node.source],["Tags",(node.tags||[]).join(", ")]];rows.forEach(([label,value])=>{if(value){dl.append(text("dt",label),text("dd",value))}});root.append(dl);if(Object.keys(node.metrics||{}).length){root.append(text("h3","Metrics"));const metrics=document.createElement("dl");Object.entries(node.metrics).forEach(([key,value])=>metrics.append(text("dt",key.replaceAll("_"," ")),text("dd",value)));root.append(metrics)}const relations=(activeDiagram.edges||[]).filter(edge=>edge.source===node.id||edge.target===node.id);root.append(text("h3",`Relationships (${relations.length})`));root.append(list(relations.slice(0,20).map(edge=>`${edge.source===node.id?"→":"←"} ${edge.label||edge.kind}: ${edge.source===node.id?edge.target:edge.source}`),"No recorded relationships"));root.append(text("h3","Legend"));const legend=document.createElement("div");legend.className="diagram-legend";[...new Set(activeDiagram.nodes.map(value=>value.kind))].sort().forEach(kind=>legend.append(tag(kind.replaceAll("_"," "),"info")));root.append(legend);if(updateHash&&activeDiagram)history.replaceState(null,"",`#diagrams/${encodeURIComponent(activeDiagram.id)}/${encodeURIComponent(node.id)}`)}
function openFindingFromTrace(findingId){const record=data.records.find(value=>value.id===findingId);if(!record)return;setView("failure-modes");filterState.search=findingId;filterState.page=1;$("search").value=findingId;applyFilters();openRecord(record)}
function openAssuranceForFinding(findingId,updateHash=true){const dialog=$("detailDialog");if(dialog.open)dialog.close();setView("assurance");const values=(data.assurance?.obligations||[]).filter(value=>value.source_status==="active"),index=values.findIndex(value=>value.finding_id===findingId),target=index>=0?$("assuranceRows").children[index]:null,record=data.records.find(value=>value.id===findingId);if(target)markTraceTarget(target);else{const message=record&&!(record.assurance_obligations||[]).length?`No assurance obligation is recorded for ${findingId} in this report.`:`The checklist for ${findingId} is outside this bounded HTML view; use ${data.assurance?.report_projection?.complete_source||"the complete assurance register"}.`;$("assuranceCount").textContent=message+" "+$("assuranceCount").textContent}if(updateHash)history.replaceState(null,"",`#assurance/${encodeURIComponent(findingId)}`)}
function openPropagationForFinding(findingId,updateHash=true){const index=(data.diagrams||[]).findIndex(value=>value.metadata?.category==="failure_propagation"),dialog=$("detailDialog");if(index<0)return;if(dialog.open)dialog.close();setView("diagrams");$("diagramSelect").selectedIndex=index;renderGenericDiagram();const requestedId=`failure:${findingId}`,node=(activeDiagram.nodes||[]).find(value=>value.id===requestedId);if(node){showDiagramNode(node,false);const element=[...document.querySelectorAll("#diagramStage .diagram-node")].find(value=>value.dataset.id===node.id);markTraceTarget(element)}else{$("diagramSearch").value=findingId;updateDiagramHighlights();$("diagramNotice").textContent=`Finding ${findingId} is outside this bounded propagation projection. The complete finding remains available in the governed register. `+$("diagramNotice").textContent;const root=$("diagramInspector");clear(root);root.append(text("h3","Finding outside bounded projection"),text("p",`The propagation view did not embed ${findingId}. Regenerate with --propagation-include-finding ${findingId} to pin it into the projection. Repeat that option for other required findings; increase --propagation-record-limit if necessary, or reduce --propagation-path-limit or --propagation-depth if the combined node budget is exceeded.`,"muted"));const back=document.createElement("button");back.className="btn";back.textContent="Return to finding";back.addEventListener("click",()=>openFindingFromTrace(findingId));root.append(back)}if(updateHash)history.replaceState(null,"",`#diagrams/${encodeURIComponent(activeDiagram.id)}/${encodeURIComponent(requestedId)}`)}
function renderDiagramNodes(svg,diagram,layout){const sequence=diagram.type==="sequence";if(sequence){diagram.nodes.forEach(node=>{const position=layout.positions.get(node.id);if(!position)return;svg.append(svgElement("line",{x1:position.x+position.width/2,y1:position.y+position.height,x2:position.x+position.width/2,y2:layout.height-30,class:"diagram-lifeline"}))})}const nodeLayer=svgElement("g");diagram.nodes.forEach(node=>{const position=layout.positions.get(node.id);if(!position)return;const group=svgElement("g",{class:"diagram-node",transform:`translate(${position.x} ${position.y})`,tabindex:0,role:"button","aria-label":`${node.kind}: ${node.label}`});group.dataset.id=node.id;group.dataset.kind=node.kind;group.dataset.search=[node.id,node.label,node.description,node.source,node.group,...(node.tags||[])].join(" ").toLowerCase();group.append(svgElement("rect",{width:position.width,height:position.height,rx:11,ry:11}));const title=svgElement("title");title.textContent=`${node.kind}: ${node.label}`;group.append(title);appendSvgLabel(group,node.label,position.width/2,sequence?24:24,sequence?22:27,sequence?2:3);group.addEventListener("click",()=>showDiagramNode(node));group.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();showDiagramNode(node)}});nodeLayer.append(group)});svg.append(nodeLayer)}
function updateDiagramHighlights(){const query=$("diagramSearch").value.trim().toLowerCase(),kind=$("diagramKindFilter").value,matched=new Set();document.querySelectorAll("#diagramStage .diagram-node").forEach(node=>{const visible=(!query||node.dataset.search.includes(query))&&(!kind||node.dataset.kind===kind);node.classList.toggle("dim",!visible);if(visible)matched.add(node.dataset.id)});document.querySelectorAll("#diagramStage .diagram-edge").forEach(edge=>edge.classList.toggle("dim",Boolean(query||kind)&&!matched.has(edge.dataset.source)&&!matched.has(edge.dataset.target)))}
function applyDiagramScale(){const svg=$("diagramStage").querySelector("svg");if(!svg)return;svg.style.width=`${Math.round(diagramBaseSize.width*diagramScale)}px`;svg.style.height=`${Math.round(diagramBaseSize.height*diagramScale)}px`}
function projectionStatusLabel(value){return{source_inventory_bounded:"source inventory bounded",bounded_projection:"bounded projection",complete_within_discovered_static_inventory:"complete within discovered static inventory"}[value]||String(value||"projection status unavailable").replaceAll("_"," ")}
function boundedIdList(values,limit=6){const ids=values||[];return ids.length>limit?`${ids.slice(0,limit).join(", ")} +${fmt(ids.length-limit)} more`:ids.join(", ")}
function projectionCommand(diagram){const m=diagram?.metadata||{},parts=["sfmea report sfmea-analysis.json",`--propagation-record-limit ${Number(m.record_limit)}`,`--propagation-path-limit ${Number(m.cascade_paths_per_component)}`,`--propagation-depth ${Number(m.cascade_depth)}`];(m.requested_included_finding_ids||[]).forEach(id=>parts.push(`--propagation-include-finding ${id}`));parts.push("-o sfmea-report.html");return parts.join(" ")}
function renderProjectionRecipe(diagram){const container=$("diagramRecipe"),command=$("diagramRecipeText"),binding=$("diagramRecipeBinding"),button=$("diagramCopyRecipe"),canonical=diagram?.id==="failure-propagation"&&!diagram?.metadata?.imported_from;container.hidden=!canonical;button.disabled=!canonical;button.textContent="Copy projection command";command.textContent=canonical?projectionCommand(diagram):"";binding.textContent=canonical?`Analysis state SHA-256 ${data.report?.binding?.analysis_state_sha256||"not recorded"}`:""}
function renderGenericDiagram(){activeDiagram=data.diagrams[$("diagramSelect").selectedIndex];selectedDiagramNode="";const stage=$("diagramStage"),inspector=$("diagramInspector"),kindSelect=$("diagramKindFilter");clear(stage);clear(inspector);clear(kindSelect);renderProjectionRecipe(activeDiagram);kindSelect.append(new Option("All element types",""));if(!activeDiagram){stage.append(text("div","No diagrams are available.","diagram-empty"));$("diagramStatus").textContent="";$("diagramNotice").textContent="No canonical diagrams were generated or imported.";return}const kinds=[...new Set(activeDiagram.nodes.map(node=>node.kind))].sort();kinds.forEach(kind=>kindSelect.append(new Option(kind.replaceAll("_"," "),kind)));$("diagramSearch").value="";const layout=activeDiagram.type==="sequence"?sequenceLayout(activeDiagram):computedGraphLayout(activeDiagram);diagramBaseSize={width:layout.width,height:layout.height};diagramScale=1;const svg=svgElement("svg",{viewBox:`0 0 ${layout.width} ${layout.height}`,width:layout.width,height:layout.height,role:"img","aria-label":`${activeDiagram.title}: ${activeDiagram.description}`});const title=svgElement("title");title.textContent=activeDiagram.title;const description=svgElement("desc");description.textContent=activeDiagram.description||activeDiagram.notice||"Canonical SFMEA diagram";svg.append(title,description);const markerId=makeMarker(svg,activeDiagram);renderDiagramEdges(svg,activeDiagram,layout,markerId);renderDiagramNodes(svg,activeDiagram,layout);stage.append(svg);stage.scrollTo({left:0,top:0});const projection=[];let diagramNotice=activeDiagram.notice||"Select a node to inspect its evidence and relationships.",projectionMetadata=null;if(activeDiagram.metadata?.category==="failure_propagation"){const m=activeDiagram.metadata,available=m.available_discovered_cascade_paths??m.embedded_cascade_paths,pins=m.requested_included_finding_ids||[];projectionMetadata=m;projection.push(text("span",projectionStatusLabel(m.projection_status)),text("span",`${fmt(m.components_embedded)} of ${fmt(m.total_active_components)} components`),text("span",`${fmt(m.records_embedded)} of ${fmt(m.total_active_records)} findings`),text("span",`${fmt(m.embedded_cascade_paths)} of ${fmt(available)} discovered caller paths`),text("span",`${fmt(m.observed_cascade_edges)} runtime-observed links`),text("span",`${fmt(m.conservative_node_estimate)} of ${fmt(m.projection_node_budget)} node budget (${m.node_budget_utilization_percent}%)`));if(pins.length){projection.push(text("span",`${fmt(m.pinned_findings_embedded)} pinned findings`));diagramNotice+=` Pinned review scope: ${boundedIdList(pins)}.`}if(m.deduplicated_record_path_reuses)projection.push(text("span",`${fmt(m.deduplicated_record_path_reuses)} repeated paths shared`));if(m.cascade_paths_truncated){diagramNotice+=` Projection omissions: ${fmt(m.paths_omitted_by_component_projection)} path(s) from components outside the view, ${fmt(m.paths_omitted_by_path_limit)} path(s) above the per-component limit, and ${fmt(m.segments_omitted_by_depth_limit)} segment(s) above the depth limit. ${fmt(m.source_path_inventory_truncated_components)} component path inventory record(s) were already bounded during static discovery.`}}$("diagramStatus").replaceChildren(text("span",`${activeDiagram.nodes.length} nodes`),text("span",`${activeDiagram.edges.length} relationships`),text("span",activeDiagram.type.replaceAll("_"," ")),text("span",activeDiagram.metadata?.imported_from?`Imported: ${activeDiagram.metadata.imported_from}`:"Generated from analysis"),...projection);$("diagramNotice").textContent=diagramNotice;inspector.append(text("h3",activeDiagram.title),text("p",activeDiagram.description||"No description supplied.","muted"),text("p","Select a node to inspect its evidence and relationships.","muted"));if(projectionMetadata){const m=projectionMetadata,scope=document.createElement("dl"),selection=m.selection_policy==="pinned_then_component_first_then_priority_fill"?"pinned first, then component diversity, then priority":"component diversity, then priority",rows=[["Status",projectionStatusLabel(m.projection_status)],["Selection",selection],["Limits",`${fmt(m.record_limit)} findings · ${fmt(m.cascade_paths_per_component)} paths/component · depth ${fmt(m.cascade_depth)}`],["Pinned",boundedIdList(m.requested_included_finding_ids)||"none"],["Node budget",`${fmt(m.conservative_node_estimate)} / ${fmt(m.projection_node_budget)} (${m.node_budget_utilization_percent}%)`],["Reason codes",(m.projection_reason_codes||[]).join(", ")||"none"]];rows.forEach(([label,value])=>scope.append(text("dt",label),text("dd",value)));inspector.append(text("h3","Projection configuration"),scope)}const legend=document.createElement("div");legend.className="diagram-legend";legend.id="diagramLegend";kinds.forEach(kind=>legend.append(tag(kind.replaceAll("_"," "),"info")));inspector.append(legend);applyDiagramScale()}
function downloadDiagramSvg(){const svg=$("diagramStage").querySelector("svg");if(!svg||!activeDiagram)return;const clone=svg.cloneNode(true);clone.setAttribute("xmlns",svgNS);clone.removeAttribute("style");clone.querySelectorAll(".dim,.selected").forEach(node=>{node.classList.remove("dim");node.classList.remove("selected")});const style=svgElement("style");style.textContent=`:root{--ink:#172033;--muted:#647089;--card:#fff;--line:#dce2ec;--brand:#2457d6;--cyan:#0d8d96;--amber:#a65f00;--red:#b52d3b;--green:#14734a}.diagram-node rect{fill:#eef3ff;stroke:#7996dc;stroke-width:1.5}.diagram-node[data-kind="hazard"] rect,.diagram-node[data-kind="failure_mode"] rect,.diagram-node[data-kind="end_effect"] rect{fill:#fbecee;stroke:#cf7c86}.diagram-node[data-kind="requirement"] rect,.diagram-node[data-kind="prevention_control"] rect,.diagram-node[data-kind="detection_control"] rect,.diagram-node[data-kind="verification_evidence"] rect{fill:#eaf6f0;stroke:#68a88b}.diagram-node[data-kind="boundary"] rect,.diagram-node[data-kind="participant"] rect{fill:#e8f6f7;stroke:#69b5b9}.diagram-node[data-kind="recommended_action"] rect,.diagram-node[data-kind="next_higher_effect"] rect,.diagram-node[data-kind="timing_boundary"] rect{fill:#fff4e4;stroke:#ca9954}.diagram-node[data-kind="breaker_state"] rect,.diagram-node[data-kind="unconfirmed_state"] rect{fill:#f2edfb;stroke:#9475c8}.diagram-node[data-kind="containment_boundary"] rect,.diagram-node[data-kind="verification_evidence"] rect{fill:#eaf6f0;stroke:#68a88b}.diagram-node[data-kind="cascade_component"] rect,.diagram-node[data-kind="cascade_origin"] rect{fill:#e8f6f7;stroke:#69b5b9}.diagram-node[data-kind="review_gap"] rect{fill:#fbecee;stroke:#cf7c86}.diagram-node[data-kind="unconfirmed_state"] rect,.diagram-node[data-kind="review_gap"] rect{stroke-dasharray:7 4}.diagram-node text{fill:var(--ink);font:650 12px system-ui,sans-serif}.diagram-edge{color:var(--muted)}.diagram-edge path{fill:none;stroke:currentColor;stroke-width:1.5}.diagram-edge.runtime{color:var(--green)}.diagram-edge text{fill:var(--muted);font:11px system-ui,sans-serif;paint-order:stroke;stroke:var(--card);stroke-width:5px}.diagram-lifeline{stroke:var(--line);stroke-width:1;stroke-dasharray:5 5}`;clone.insertBefore(style,clone.firstChild);const source=`<?xml version="1.0" encoding="UTF-8"?>\n${new XMLSerializer().serializeToString(clone)}`,blob=new Blob([source],{type:"image/svg+xml;charset=utf-8"}),url=URL.createObjectURL(blob),anchor=document.createElement("a");anchor.href=url;anchor.download=`${activeDiagram.id}.svg`;anchor.click();setTimeout(()=>URL.revokeObjectURL(url),0)}
function initDiagrams(){const select=$("diagramSelect"),copy=$("diagramCopyRecipe");(data.diagrams||[]).forEach((diagram,index)=>select.append(new Option(`${diagram.title} · ${diagram.type.replaceAll("_"," ")}`,index)));select.addEventListener("change",()=>{renderGenericDiagram();if(activeDiagram)history.replaceState(null,"",`#diagrams/${encodeURIComponent(activeDiagram.id)}`)});$("diagramKindFilter").addEventListener("change",updateDiagramHighlights);$("diagramSearch").addEventListener("input",updateDiagramHighlights);$("diagramZoomIn").addEventListener("click",()=>{diagramScale=Math.min(2,diagramScale+.15);applyDiagramScale()});$("diagramZoomOut").addEventListener("click",()=>{diagramScale=Math.max(.35,diagramScale-.15);applyDiagramScale()});$("diagramZoomFit").addEventListener("click",()=>{diagramScale=Math.max(.35,Math.min(1,($("diagramStage").clientWidth-20)/diagramBaseSize.width));applyDiagramScale();$("diagramStage").scrollTo({left:0,top:0})});copy.addEventListener("click",()=>copyText(copy,$("diagramRecipeText").textContent,"Projection command copied","Copy projection command"));$("diagramDownload").addEventListener("click",downloadDiagramSvg);renderGenericDiagram()}
function safeHref(raw){const value=String(raw??"").trim();if(!value||/[\u0000-\u001f\u007f\\]/.test(value)||value.startsWith("//"))return "";if(value.startsWith("#"))return value;if(/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)){if(!/^https?:\/\//i.test(value))return "";try{const parsed=new URL(value);return parsed.protocol==="https:"||parsed.protocol==="http:"?parsed.href:""}catch{return ""}}if(value.startsWith("/")||/^\.{1,2}\//.test(value)||/^[^/?#:]+(?:[/?#]|$)/.test(value)){try{const resolved=new URL(value,"https://pysfmea.invalid/");return resolved.origin==="https://pysfmea.invalid"?value:""}catch{return ""}}return ""}
function externalLink(label,url){const href=safeHref(url);if(!href){return text("span",label)}const anchor=document.createElement("a");anchor.textContent=label;anchor.href=href;anchor.target="_blank";anchor.rel="noopener noreferrer";return anchor}
function renderGuidanceGovernance(){const g=data.guidance||{},governance=g.mapping_governance||{},metrics=$("guidanceMetrics");if(!metrics)return;metrics.append(metric(fmt(governance.active_mappings),"active governed mappings"),metric(fmt(governance.independently_approved_mappings),"independently approved"),metric(fmt(governance.effective_independently_approved_mappings),"effective approvals",governance.effective_independently_approved_mappings?"good":"warning"),metric(fmt(governance.expired_mapping_reviews),"expired mapping reviews",governance.expired_mapping_reviews?"warning":"good"),metric(fmt(governance.rejected_mappings),"independently rejected",governance.rejected_mappings?"warning":"good"),metric(fmt(governance.mapping_integrity_failures),"mapping integrity failures",governance.mapping_integrity_failures?"danger":"good"),metric(fmt(governance.review_integrity_failures),"review integrity failures",governance.review_integrity_failures?"danger":"good"),metric(fmt(governance.unverifiable_legacy_mappings),"legacy mappings without digests",governance.unverifiable_legacy_mappings?"warning":"good"));if(governance.notice)$("guidanceNotice").textContent=`${$("guidanceNotice").textContent} ${governance.notice} Review expiry audited as of ${governance.review_audit_as_of||"the analysis date"}.`}
function renderGuidance(){const g=data.guidance,c=g.coverage||{},metrics=$("guidanceMetrics"),active=new Set(g.active_profiles||[]);$("guidanceNotice").textContent=`${g.notice||""} ${c.specificity_notice||""}`;metrics.append(metric(pct(c.finding_coverage_percent),"any mapped citation",c.finding_coverage_percent===100?"good":""),metric(pct(c.direct_finding_coverage_percent),"direct mapping coverage",c.direct_finding_coverage_percent===100?"good":"warning"),metric(fmt(c.supporting_only_findings),"supporting-only findings"),metric(fmt(c.contextual_only_findings),"contextual-only findings"),metric(fmt(c.used_sources),"used sources"),metric(fmt(c.used_citations),"used locators"),metric(fmt(c.total_citation_uses),"total citation uses"),metric(fmt(c.average_citations_per_finding),"citations per finding"),metric(fmt(c.broadly_reused_citation_count),"broadly reused locators",c.broadly_reused_citation_count?"warning":"good"),metric(fmt(g.rule_mappings.length),"curated mappings"),metric(g.catalog_version,"catalog version"),metric(g.retrieved_at,"retrieved"));const profiles=$("guidanceProfiles");(g.profiles||[]).filter(profile=>active.has(profile.id)).forEach(profile=>{const card=document.createElement("article");card.className="catalog-card citation-card";card.append(text("h3",profile.title),text("p",profile.applicability));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(profile.id,"accepted"),tag(profile.status,"info"),tag(profile.compliance_claim?"compliance claim":"no compliance claim",profile.compliance_claim?"warning":"info"));card.append(meta,text("p",profile.tailoring),text("p",profile.verification_semantics,"small"));profiles.append(card)});const uses=c.uses_by_citation||{},selectedSourceIds=new Set((g.profiles||[]).filter(profile=>active.has(profile.id)).flatMap(profile=>profile.source_ids||[])),sources=$("guidanceSources");g.sources.filter(source=>selectedSourceIds.has(source.id)).forEach(source=>{const card=document.createElement("article");card.className="catalog-card citation-card";card.append(externalLink(source.title,source.url),text("p",`${source.publisher} · version ${source.version||"not recorded"}`));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(source.status,source.status.includes("legacy")?"warning":"accepted"),tag(source.applicability,"info"),tag(source.access,"info"));card.append(meta,text("p",source.use),text("p",`Record SHA-256 ${source.record_sha256||"not recorded"}${source.artifact?.sha256?` · artifact ${source.artifact.sha256}`:""}`,"small"));sources.append(card)});const root=$("guidanceCitations"),citationSource=Object.fromEntries(g.sources.map(s=>[s.id,s]));g.citations.filter(citation=>uses[citation.id]).sort((a,b)=>(uses[b.id]||0)-(uses[a.id]||0)||a.id.localeCompare(b.id)).forEach(citation=>{const source=citationSource[citation.source_id]||{},locator=citation.locator||{},entry=document.createElement("div");entry.className="citation-entry";entry.append(externalLink(`${citation.id} — ${locator.heading||locator.section}`,citation.url||source.url||"#"),text("p",citation.summary),text("p",`${source.title||citation.source_id} · section ${locator.section||"not recorded"}${locator.page?` · page ${locator.page}`:""}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(`${uses[citation.id]} finding uses`,"info"),tag(citation.applicability,"info"));const show=document.createElement("button");show.className="btn";show.textContent="Show findings";show.addEventListener("click",()=>{filterState.search=citation.id;filterState.page=1;$("search").value=citation.id;applyFilters();setView("failure-modes")});meta.append(show);entry.append(meta);root.append(entry)});if(!root.children.length)root.append(text("p","No active finding uses a curated citation.","muted"))}
function renderGeneratedTestGovernance(){const g=data.assurance?.generated_test_governance||{},s=g.summary||{},root=$("generatedTestRows"),metrics=$("generatedTestMetrics");$("generatedTestNotice").textContent=g.notice||"No LLM-generated test lifecycle records are available.";metrics.append(metric(fmt(s.llm_generated_tests),"LLM-generated tests"),metric(fmt(s.evidence_ready),"internal evidence gates ready",s.evidence_ready?"good":""),metric(fmt(s.blocked),"blocked",s.blocked?"warning":"good"));(g.records||[]).forEach(v=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${v.obligation_id} · ${v.status}`),text("p",v.test_path||"Registered test path unavailable"),text("p",`SHA-256 ${v.test_sha256||"unavailable"}`,"small mono"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(`${v.passed_internal_gates}/${v.required_internal_gates} internal gates`,v.status==="evidence_ready"?"accepted":"warning"),tag("proposal + receipt external","info"));Object.entries(v.gates||{}).forEach(([name,passed])=>meta.append(tag(name.replaceAll("_"," "),passed?"accepted":"warning")));entry.append(meta);root.append(entry)});if(!root.children.length)root.append(text("p","No registered LLM-generated tests are present in this bounded report view.","muted"))}
function renderAssurance(){const a=data.assurance||{},s=a.summary||{},projection=a.report_projection||{},obligationProjection=projection.obligations||{},executionProjection=projection.executions||{},root=$("assuranceRows"),metrics=$("assuranceMetrics"),values=(a.obligations||[]).filter(v=>v.source_status==="active"),executions=a.executions||[];$("assuranceNotice").textContent=a.notice||"Generated obligations are planning drafts, not evidence.";metrics.append(metric(fmt(s.active_obligations),"active obligations"),metric(fmt(s.implemented_tests),"implemented tests",s.implemented_tests?"good":""),metric(fmt(s.executions),"recorded executions"),metric(fmt(s.reviewed_executions),"reviewed executions",s.reviewed_executions?"good":""),metric(fmt((s.by_evidence_status||{}).sufficient),"sufficient evidence"),metric(fmt(s.planning_gaps),"planning gaps",s.planning_gaps?"danger":"good"));$("assuranceCount").textContent=`Showing ${fmt(values.length)} of ${fmt(obligationProjection.total??values.length)} obligations in this bounded view${executionProjection.truncated?` and ${fmt(executions.length)} of ${fmt(executionProjection.total)} executions`:""}; use ${projection.complete_source||"the JSON/CSV register"} for the complete machine-readable checklist.`;values.forEach(v=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${v.id} · ${v.component}`),text("p",v.title),text("p",v.stimulus?.description||"Stimulus requires planning.","small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(v.verification_method,"info"),tag(v.assurance_status),tag(`evidence: ${v.evidence_status}`,v.evidence_status==="sufficient"?"accepted":"warning"),tag(v.automation?.implementation_status||"not implemented"));const cascadePaths=v.cascade_context?.static_upstream_paths||[],pathAnalysis=v.cascade_context?.static_path_analysis||{},pathLimitations=pathAnalysis.limitations||[];if(cascadePaths.length)meta.append(tag(`${cascadePaths.length} cascade paths`,"info"));if(pathAnalysis.complete_within_static_call_model===false)meta.append(tag("bounded caller inventory","warning"));entry.append(meta,text("p",`Proposed: ${v.automation?.proposed_test_path||"not assigned"} · ${v.automation?.command_argv?.join(" ")||"no command"}`,"small"));if((v.control_review_questions||[]).length)entry.append(text("h4","Control model review questions"),list(v.control_review_questions));if(cascadePaths.length||pathLimitations.length){entry.append(text("h4","Cascade observation context"));if(cascadePaths.length)entry.append(list(cascadePaths.map(path=>path.join(" → "))));if(pathLimitations.length)entry.append(text("p","Discovery limits:","small"),list(pathLimitations));entry.append(text("p",v.cascade_context?.notice||"Static exposure evidence only.","small"))}entry.append(text("h4","Acceptance criteria"),list(v.acceptance_criteria));const show=document.createElement("button");show.className="btn";show.textContent="Show finding";show.addEventListener("click",()=>{filterState.search=v.finding_id;filterState.page=1;$("search").value=v.finding_id;applyFilters();setView("failure-modes")});entry.append(show);root.append(entry)});if(!values.length)root.append(text("p","No active verification obligations were generated.","muted"));const executionRoot=$("assuranceExecutions");executions.slice().reverse().forEach(v=>{const entry=document.createElement("article");entry.className="citation-entry";const latest=(v.reviews||[]).at(-1),mode=v.execution_mode||"sandbox",source=mode==="external_import"?`external import · ${v.import_trust||"trust not recorded"}`:`sandbox · ${v.sandbox?.image||"image not recorded"} (${v.sandbox?.image_id||"digest unavailable"})`;entry.append(text("h3",`${v.id} · ${v.status}`),text("p",`${v.test?.path||"test not recorded"} · exit ${v.exit_code??"not available"} · ${v.duration_seconds??"n/a"} seconds`),text("p",`Baseline ${v.baseline_id||"not recorded"} · ${source}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(v.status,v.status==="passed"?"accepted":"warning"),tag(mode,"info"),tag(`${(v.artifacts||[]).length} artifacts`,`info`),tag(latest?latest.decision:"unreviewed",latest?.decision==="sufficient"?"accepted":"warning"),tag(v.repository?.allow_dirty?"dirty baseline allowed":"baseline bound",v.repository?.allow_dirty?"warning":"accepted"));entry.append(meta);if(latest)entry.append(text("p",`${latest.reviewer}: ${latest.rationale}`,"small"));executionRoot.append(entry)});if(!executions.length)executionRoot.append(text("p","No execution evidence has been collected.","muted"));renderGeneratedTestGovernance()}
function renderRunManifest(){const m=data.run_manifest||{},integrity=data.run_manifest_integrity||{},registry=m.adapters||{},summary=registry.summary||{},metrics=$("runManifestMetrics");$("runManifestNotice").textContent=`${m.notice||"Run provenance is unavailable."} Integrity: ${integrity.valid?"verified":"INVALID"}.`;metrics.append(metric(integrity.valid?"verified":"invalid","manifest integrity",integrity.valid?"good":"danger"),metric(m.id||"missing","run ID",m.id?"good":"danger"),metric(m.repository?.baseline_id||"missing","baseline",m.repository?.baseline_id?"good":"danger"),metric(fmt(summary.total),"registered adapters"),metric(fmt(summary.available),"available",summary.available?"good":""),metric(fmt(summary.not_configured),"not configured",summary.not_configured?"warning":"good"),metric(fmt(summary.not_invoked),"not invoked",summary.not_invoked?"warning":"good"));const inputRoot=$("resolvedInputs"),inputList=document.createElement("dl");Object.entries(m.resolved_inputs||{}).forEach(([key,value])=>inputList.append(text("dt",key.replaceAll("_"," ")),text("dd",value,"mono")));inputRoot.append(inputList);const environment=$("runEnvironment"),envList=document.createElement("dl"),rows=[["Revision",m.repository?.revision||"not recorded"],["Dirty state",String(m.repository?.dirty??"unknown")],["Python",m.environment?.python||"not recorded"],["Platform",m.environment?.platform||"not recorded"],["Tool",`${m.tool?.name||"PySFMEA"} ${m.tool?.version||"unknown"}`],["Manifest digest",m.manifest_sha256||"missing"]];rows.forEach(([label,value])=>envList.append(text("dt",label),text("dd",value,"mono")));environment.append(envList);const root=$("adapterRegistry");(registry.adapters||[]).forEach(adapter=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",adapter.id),text("p",(adapter.capabilities||[]).join(" · ")||"No capabilities declared."),text("p",`${adapter.input_schema} → ${adapter.output_schema}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";const health=adapter.health?.status||"unknown",run=adapter.last_run||{};meta.append(tag(health,health==="available"?"accepted":"warning"),tag(adapter.category,"info"),tag(adapter.trust_level,"info"),tag(adapter.deterministic?"deterministic":"non-deterministic",adapter.deterministic?"accepted":"warning"),tag(adapter.isolation,"info"));if(run.status)meta.append(tag(`${run.contribution_count||0} contributions`,run.contribution_count?"accepted":"info"));entry.append(meta,text("p",adapter.health?.reason||"Health reason not recorded.","small"));if(run.output_sha256)entry.append(text("p",`Output SHA-256 ${run.output_sha256}`,"small mono"));root.append(entry)})}
function renderSfta(){const s=data.sfta||{},r=s.reconciliation||{},m=r.summary||{},metrics=$("sftaMetrics"),treeRoot=$("sftaTrees"),gapRoot=$("sftaGaps");$("sftaNotice").textContent=s.notice||"Fault-tree logic requires explicit engineering input and review.";metrics.append(metric(fmt(m.hazards),"hazards"),metric(fmt(m.explicit_trees),"explicit trees",m.explicit_trees?"good":""),metric(fmt(m.approved_trees),"exact approved trees",m.approved_trees?"good":"warning"),metric(fmt(m.qualitative_cut_sets),"qualitative cut sets",m.qualitative_cut_sets?"info":""),metric(fmt(m.placeholder_trees),"undeveloped trees",m.placeholder_trees?"danger":"good"),metric(fmt(m.findings_correlated_to_events),"correlated findings"),metric(fmt(m.top_down_uncovered_events),"uncovered events",m.top_down_uncovered_events?"danger":"good"),metric(fmt(m.bottom_up_unmapped_findings),"unmapped findings",m.bottom_up_unmapped_findings?"danger":"good"));(s.trees||[]).forEach(tree=>{const entry=document.createElement("article"),events=(tree.nodes||[]).filter(v=>v.kind==="event"),gates=(tree.nodes||[]).filter(v=>v.kind==="gate"),linked=new Set(events.flatMap(v=>v.linked_finding_ids||[])),cuts=tree.cut_set_analysis||{};entry.className="citation-entry";entry.append(text("h3",`${tree.hazard_id} · ${tree.top_event}`),text("p",tree.description||"No description supplied."));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(tree.source==="explicit_configuration"?"explicit logic":"undeveloped placeholder",tree.source==="explicit_configuration"?"accepted":"warning"),tag(tree.logic_status||"review state unavailable",tree.logic_status==="approved_for_qualitative_cut_sets"?"accepted":"warning"),tag(`${events.length} events`,`info`),tag(`${gates.length} gates`,`info`),tag(`${linked.size} correlated findings`,`info`),tag(`${fmt(cuts.cut_set_count)} cut sets`,cuts.status==="computed"?"info":"warning"));entry.append(meta,text("p",cuts.notice||"Qualitative cut sets are unavailable.","small"));(cuts.cut_sets||[]).slice(0,25).forEach(value=>entry.append(text("p",`${value.id}: ${value.event_ids.join(" + ")}${value.contains_undeveloped?" · includes undeveloped event":""}${value.contains_external?" · includes external event":""}`,"small mono")));if((cuts.cut_set_count||0)>25)entry.append(text("p",`Showing 25 of ${fmt(cuts.cut_set_count)} cut sets; use the machine-readable SFTA output for the complete bounded result.`,"notice"));const index=(data.diagrams||[]).findIndex(v=>v.metadata?.category==="sfta"&&v.metadata?.tree_id===tree.id);if(index>=0){const show=document.createElement("button");show.className="btn";show.textContent="Open fault-tree diagram";show.addEventListener("click",()=>{$("diagramSelect").selectedIndex=index;renderGenericDiagram();setView("diagrams")});entry.append(show)}treeRoot.append(entry)});if(!treeRoot.children.length)treeRoot.append(text("p","No hazards are configured; no fault trees can be developed.","muted"));const groups=[["Top-down event has no bottom-up finding",r.top_down_uncovered_events||[],"warning"],["Hazard-linked finding has no tree event",r.bottom_up_unmapped_findings||[],"warning"],["Tree correlation conflicts with hazard link",r.hazard_link_mismatches||[],"error"]];groups.forEach(([label,values,kind])=>values.slice(0,250).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",label),text("p",value.description||value.failure_mode||value.finding_id||value.event_id||"Gap requires review."));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(kind,kind),tag(value.hazard_id||"hazard not recorded","info"));if(value.tree_id)meta.append(tag(value.tree_id,"info"));if(value.event_id)meta.append(tag(value.event_id,"info"));if(value.finding_id)meta.append(tag(value.finding_id,"info"));entry.append(meta);gapRoot.append(entry)}));if(!gapRoot.children.length)gapRoot.append(text("p","No bidirectional SFTA reconciliation gaps were identified for the configured model.","muted"))}
function renderSftaAuthoring(){const a=data.sfta?.authoring||{},root=$("sftaAuthoring");(a.history||[]).slice().reverse().forEach(value=>{const entry=document.createElement("article"),hazards=value.replacement_hazards||[];entry.className="citation-entry";entry.append(text("h3",`${hazards.length} hazard tree replacement(s)`),text("p",`Applied ${value.applied_at||"at an unrecorded time"}.`));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag("approved and applied","accepted"));(value.reviews||[]).forEach(review=>meta.append(tag(`${review.hazard_id}: ${review.reviewer||"reviewer not recorded"}`,"info")));entry.append(meta,text("p",hazards.join(", ")||"No replacement hazard IDs recorded.","small mono"));root.append(entry)});if(!root.children.length)root.append(text("p","No governed SFTA replacement has been applied to this analysis.","muted"),text("p",(a.workflow||[]).join(" → ")||"Use the SFTA authoring workflow to create a reviewable draft.","small mono"))}
function renderMethodology(){const p=data.project;$("boundaryText").textContent=p.boundary||"Not configured.";$("operatingText").textContent=p.operating_context||"Not configured.";$("groundRules").append(...(p.ground_rules.length?p.ground_rules:["Not configured."]).map(v=>text("li",v)));$("assumptions").append(...(p.assumptions.length?p.assumptions:["Not configured."]).map(v=>text("li",v)));$("limitations").append(...data.methodology.limitations.map(v=>text("li",v)));const root=$("guidanceBasis");if(!data.methodology.basis.length)root.append(text("p","No methodology sources were recorded.","muted"));data.methodology.basis.forEach(source=>{const item=document.createElement("div");item.className="finding";item.append(externalLink(source.title||"Guidance source",source.url),text("p",source.use||source.url||""));root.append(item)})}
function setView(view,updateHash=true){ensureViewRendered(view);document.querySelectorAll(".view").forEach(node=>node.hidden=node.dataset.view!==view);document.querySelectorAll("#nav button").forEach(button=>{const active=button.dataset.view===view;button.classList.toggle("active",active);if(active)button.setAttribute("aria-current","page");else button.removeAttribute("aria-current")});const button=document.querySelector(`#nav button[data-view="${view}"]`),icon=button?.querySelector(".icon")?.textContent||"";$("topSubtitle").textContent=button?button.textContent.replace(icon,"").trim():"Report";if(updateHash)history.replaceState(null,"",`#${view}`);document.body.classList.remove("menu-open");window.scrollTo({top:0,behavior:"smooth"})}
function decodeHashPart(value){try{return decodeURIComponent(value)}catch{return value}}
function initNavigation(){document.querySelectorAll("#nav button").forEach(button=>button.addEventListener("click",()=>setView(button.dataset.view)));const requestedHash=location.hash,route=location.hash.slice(1).split("?",1)[0],parts=route.split("/").map(decodeHashPart),initial=parts[0],reference=parts[1],nodeId=parts[2],hasInitial=Boolean(document.querySelector(`.view[data-view="${initial}"]`));setView(hasInitial?initial:"overview",false);if(hasInitial){if(initial==="failure-modes"&&reference){const record=data.records.find(value=>value.id===reference);if(record)openRecord(record,false)}else if(initial==="assurance"&&reference)openAssuranceForFinding(reference,false);else if(initial==="diagrams"&&reference){const index=(data.diagrams||[]).findIndex(value=>value.id===reference);if(index>=0){$("diagramSelect").selectedIndex=index;renderGenericDiagram();if(nodeId){const node=(activeDiagram.nodes||[]).find(value=>value.id===nodeId);if(node){showDiagramNode(node,false);const element=[...document.querySelectorAll("#diagramStage .diagram-node")].find(value=>value.dataset.id===node.id);markTraceTarget(element)}else if(nodeId.startsWith("failure:"))openPropagationForFinding(nodeId.slice("failure:".length),false)}}}if(requestedHash)history.replaceState(null,"",requestedHash)}$("menuButton").addEventListener("click",()=>document.body.classList.toggle("menu-open"));$("themeButton").addEventListener("click",()=>{const root=document.documentElement;root.dataset.theme=root.dataset.theme==="dark"?"light":"dark"});$("printButton").addEventListener("click",preparePrint);$("detailClose").addEventListener("click",()=>{$("detailDialog").close();history.replaceState(null,"","#failure-modes")});$("csvButton").addEventListener("click",exportCsv)}
function renderProjectionNotices(){const report=data.report||{},projection=data.sfta?.report_projection||{},collections=projection.collections||{},keys=["top_down_uncovered_events","bottom_up_unmapped_findings","hazard_link_mismatches"],embedded=keys.reduce((total,key)=>total+Number(collections[key]?.embedded||0),0),overall=keys.reduce((total,key)=>total+Number(collections[key]?.total||0),0);$("sideRecords").textContent=`${fmt(report.embedded_records)} of ${fmt(report.total_records)} records embedded${report.records_truncated?" · bounded":""}`;$("sftaGapCount").textContent=`Showing ${fmt(embedded)} of ${fmt(overall)} reconciliation gaps in this bounded view; use ${projection.complete_source||"the SFTA JSON export"} for the complete register.`}
function detailNavigationState(){const id=decodeHashPart(location.hash.slice(1).split("/",2)[1]||""),preferred=filtered.length?filtered:data.records;let records=preferred,index=records.findIndex(value=>value.id===id);if(index<0){records=data.records;index=records.findIndex(value=>value.id===id)}return{records,index}}
function refreshDetailNavigation(){const state=detailNavigationState(),total=state.records.length,index=state.index;$("detailPosition").textContent=index>=0?`${fmt(index+1)} of ${fmt(total)}${total!==data.records.length?" filtered":""}`:"Record position unavailable";$("detailPrevious").disabled=index<=0;$("detailNext").disabled=index<0||index>=total-1}
function moveDetailRecord(delta){const state=detailNavigationState(),next=state.index+delta;if(next<0||next>=state.records.length)return;const dialog=$("detailDialog");if(dialog.open)dialog.close();openRecord(state.records[next])}
function fallbackCopy(value){const control=document.createElement("textarea");control.value=value;control.setAttribute("readonly","");control.style.position="fixed";control.style.opacity="0";document.body.append(control);control.select();let copied=false;try{copied=document.execCommand("copy")}catch(error){copied=false}control.remove();return copied}
async function copyText(button,value,successLabel,resetLabel){let copied=false;try{if(value&&navigator.clipboard?.writeText){await navigator.clipboard.writeText(value);copied=true}}catch(error){copied=false}if(!copied&&value)copied=fallbackCopy(value);button.textContent=copied?successLabel:"Copy unavailable";button.classList.toggle("copy-confirmed",copied);setTimeout(()=>{button.textContent=resetLabel;button.classList.remove("copy-confirmed")},1800);return copied}
async function copyDetailLink(){return copyText($("detailCopy"),location.href,"Link copied","Copy link")}
function initDetailNavigation(){const dialog=$("detailDialog");$("detailPropagation").addEventListener("click",()=>{const record=currentDetailRecord();if(record)openPropagationForFinding(record.id)});$("detailAssurance").addEventListener("click",()=>{const record=currentDetailRecord();if(record)openAssuranceForFinding(record.id)});$("detailPrevious").addEventListener("click",()=>moveDetailRecord(-1));$("detailNext").addEventListener("click",()=>moveDetailRecord(1));$("detailCopy").addEventListener("click",copyDetailLink);dialog.addEventListener("cancel",()=>history.replaceState(null,"","#failure-modes"));new MutationObserver(()=>{if(dialog.open)refreshDetailNavigation()}).observe(dialog,{attributes:true,attributeFilter:["open"]});document.addEventListener("keydown",event=>{if(!dialog.open||!event.altKey)return;if(event.key==="ArrowLeft"){event.preventDefault();moveDetailRecord(-1)}else if(event.key==="ArrowRight"){event.preventDefault();moveDetailRecord(1)}});if(dialog.open)refreshDetailNavigation()}
function renderAssuranceProgress(){renderAssurance();const a=data.assurance||{},p=a.progress||{},projection=a.report_projection||{},obligationProjection=projection.obligations||{},executionProjection=projection.executions||{},values=(a.obligations||[]).filter(v=>v.source_status==="active"),executions=a.executions||[],metrics=$("assuranceMetrics");clear(metrics);metrics.append(metric(fmt(p.applicable_findings),"accepted findings"),metric(pct(p.planning_percent),"plan ready",p.gates?.plan_ready?"good":"danger"),metric(fmt(p.implemented_tests),"implemented tests",p.implementation_pending?"":"good"),metric(fmt(p.recorded_executions),"recorded executions"),metric(fmt(p.verified_obligations),"verified / resolved",p.gates?.verification_complete?"good":""),metric(fmt(p.planning_gaps),"planning gaps",p.planning_gaps?"danger":"good"));$("assuranceCount").textContent=`Showing ${fmt(values.length)} of ${fmt(obligationProjection.total??values.length)} obligations in this bounded view; ${fmt(p.excluded_by_finding_disposition)} belong to findings not accepted for assurance implementation${executionProjection.truncated?` and ${fmt(executions.length)} of ${fmt(executionProjection.total)} executions are embedded`:""}. Use ${projection.complete_source||"the JSON/CSV register"} for the complete machine-readable checklist.`}
function renderLanguageBoundaryMetrics(){const summary=data.repository_inventory?.summary||{},boundaries=summary.language_boundaries||{},dimensions=summary.coverage_dimensions||{},metrics=$("contextMetrics");if(!metrics)return;metrics.append(metric(pct(dimensions.python_semantic?.percent),"Python semantic coverage",dimensions.python_semantic?.percent===100?"good":"warning"),metric(pct(dimensions.web_boundary?.percent),"web boundary coverage",dimensions.web_boundary?.percent===100?"info":"warning"),metric(pct(dimensions.accounted?.percent),"repository accounted",dimensions.accounted?.percent===100?"good":"warning"),metric(fmt(boundaries.files),"language-boundary files",boundaries.files?"info":""),metric(fmt(boundaries.imports),"boundary imports"),metric(fmt(boundaries.exports),"boundary exports"),metric(fmt(boundaries.literal_endpoints),"literal endpoints",boundaries.literal_endpoints?"warning":""))}
function renderDiagnostics(){const d=data.diagnostics||{},q=d.qualification||{},metrics=$("diagnosticQualification"),actions=$("diagnosticActions"),calibration=$("reviewCalibration"),review=d.workload?.review_calibration||{};if(!metrics||!actions||!calibration)return;metrics.append(metric(`${q.overall_grade||"?"} · ${pct(q.overall_score)}`,"overall diagnostic readiness",q.overall_score>=90?"good":q.overall_score>=70?"warning":"danger"));(q.domains||[]).forEach(value=>metrics.append(metric(`${value.grade} · ${pct(value.score)}`,value.id.replaceAll("_"," "),value.status==="strong"?"good":value.status==="attention"?"warning":"danger")));(d.recommended_actions||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.priority} · ${value.id}`),text("p",value.reason),text("p",value.command,"small mono"));actions.append(entry)});if(!actions.children.length)actions.append(text("p","No diagnostic actions are currently projected.","muted"));calibration.append(text("p",`${fmt(review.reviewed)} reviewed · ${fmt(review.unreviewed)} unreviewed · ${pct(review.reviewed_percent)} complete`));Object.entries(review.dispositions||{}).sort((a,b)=>b[1]-a[1]).forEach(([label,value])=>calibration.append(text("p",`${label.replaceAll("_"," ")}: ${fmt(value)}`,"small")))}
function renderEnhancementWorkbench(){
  const w=data.enhancement_workbench||{},s=w.summary||{};
  const metrics=$("enhancementMetrics"),evidence=$("enhancementEvidence"),surfaces=$("enhancementSurfaces"),clusters=$("enhancementClusters"),portfolio=$("enhancementPortfolio"),capabilities=$("enhancementCapabilities"),hardening=$("enhancementHardening"),postHardening=$("enhancementPostHardening"),resolution=$("enhancementResolution"),operations=$("enhancementOperations"),reviewCampaign=$("enhancementReviewCampaign"),activation=$("enhancementActivation"),outcomes=$("enhancementOutcomes"),freshness=$("enhancementFreshness"),targets=$("enhancementTargets"),precision=$("enhancementPrecision"),scopePatch=$("enhancementScopePatch"),calibration=$("enhancementCalibration");
  if(!metrics||!evidence||!surfaces||!clusters||!portfolio||!capabilities||!hardening||!postHardening||!resolution||!operations||!reviewCampaign||!activation||!outcomes||!freshness||!targets||!precision||!scopePatch||!calibration)return;
  const maturity=s.product_outcome_maturity||{};
  metrics.append(metric(fmt(s.enhancements),"capabilities accounted","good"),metric(fmt(s.hardening_items),"hardening items accounted"),metric(fmt(s.post_hardening_items),"post-hardening items"),metric(fmt(s.next_generation_items),"real-run recommendations"),metric(fmt(s.product_outcome_items),"outcomes maturity-assessed","info"),metric(fmt(maturity.implemented),"implemented outcomes","good"),metric(fmt(maturity.partial),"partial outcomes",maturity.partial?"warning":"good"),metric(fmt(maturity.planned),"planned outcomes",maturity.planned?"danger":"good"),metric(fmt(maturity.validated),"independently validated",maturity.validated?"good":"warning"),metric(fmt(s.review_clusters),"review clusters"),metric(pct(s.cluster_reduction_percent),"clustering reduction",s.cluster_reduction_percent?"good":""),metric(fmt(s.portfolio_groups),"evidence portfolio groups"),metric(fmt(s.architecture_mapping_candidates),"mapping proposals",s.architecture_mapping_candidates?"warning":"good"),metric(fmt(w.product_outcome_attestations?.product_evidence_gaps),"maturity evidence gaps",w.product_outcome_attestations?.product_evidence_gaps?"danger":"good"),metric(fmt(w.product_outcome_attestations?.overclaim_gaps),"capability overclaims",w.product_outcome_attestations?.overclaim_gaps?"danger":"good"));
  const health=w.artifact_health||{},f=health.freshness||w.artifact_freshness||{};freshness.append(text("h3",`Overall · ${health.overall_status||f.status||"unknown"}`),text("p",`Baseline ${f.baseline_id||"missing"}`,"small mono"),text("p",`Analysis SHA-256 ${f.analysis_state_sha256||"missing"}`,"small mono"),text("p",`Completeness ${fmt(health.completeness?.passed)}/${fmt(health.completeness?.total)} · sufficiency ${pct(health.sufficiency?.percent)}`,"small"));[["run manifest",f.run_manifest],["coverage",f.coverage],["runtime imports",f.runtime_imports],["assurance executions",f.assurance_executions]].forEach(([label,value])=>{const row=document.createElement("div");row.className="citation-meta";row.append(tag(label,"info"),tag(value?.status||"missing",value?.status==="current"||value?.status==="current_scan_input"?"accepted":"warning"));freshness.append(row)});
  const patch=w.scope_patch||{};scopePatch.append(text("h3",patch.status||"not required"),text("pre",patch.toml_preview||"No evidence-scope patch is currently proposed.","small mono"),text("p",patch.authority,"small"));
  const campaign=w.calibration_campaign||{};calibration.append(text("h3",`${fmt(campaign.total_sample_remaining)} reviews remaining`),text("p",campaign.method,"small"));(campaign.campaigns||[]).slice(0,10).forEach(value=>calibration.append(text("p",`${value.rule_id}: ${fmt(value.remaining_sample)} of ${fmt(value.planning_sample_target)} planned samples remain`,"small")));
  const assigned=w.review_campaign||{};reviewCampaign.append(text("h3",`${fmt(assigned.units_projected)} projected review units`),text("p",`${fmt(assigned.cluster_units?.length)} cluster representatives · ${fmt(assigned.calibration_samples?.length)} calibration samples · ${fmt(assigned.batches?.length)} batches`,"small"),text("p",assigned.authority||"","small"));(assigned.batches||[]).slice(0,10).forEach(value=>reviewCampaign.append(text("p",`${value.id}: ${fmt(value.unit_count)} review units`,"small")));
  const applied=data.activation||{},history=applied.decision_history||[],consolidation=applied.finding_consolidation||{},consolidationSummary=consolidation.summary||{};activation.append(text("h3",`${fmt(applied.decision_history_total)} governed decisions retained`),text("p",`${fmt(consolidationSummary.canonical_groups)} canonical review groups · ${fmt(consolidationSummary.grouped_finding_memberships)} preserved finding memberships`,"small"),text("p",applied.last_applied_at?`Last applied ${applied.last_applied_at}`:"No activation workspace has been applied to this analysis.","small"),text("p",applied.last_workspace_sha256?`Workspace ${applied.last_workspace_sha256}`:"Start with: sfmea activate-init ANALYSIS REPOSITORY","small mono"));(consolidation.records||[]).slice(-10).reverse().forEach(value=>activation.append(text("p",`${value.id} / canonical ${value.canonical_finding_id} / ${fmt(value.member_count)} members`,"small mono")));history.slice(-20).reverse().forEach(value=>activation.append(text("p",`${value.kind} / ${value.subject_id} / ${value.decision} / ${value.reviewer}`,"small")));
  (w.product_outcome_register||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.id} / ${value.title}`),text("p",value.product_resolution||""),text("p",value.maturity_basis||"Maturity basis unavailable.","small"),text("p",`Limitation: ${(value.known_limitations||[]).join(" ")||"none recorded"}`,"small"),text("p",`Next: ${value.next_action||"complete the named acceptance criterion"}`,"small"),text("p",`Evidence: ${[...(value.implementation_evidence||[]),...(value.test_evidence||[])].join(", ")||"no implementation evidence claimed"}`,"small mono"));const meta=document.createElement("div");meta.className="citation-meta";const mature=value.product_maturity==="implemented"||value.product_maturity==="validated";meta.append(tag(value.product_maturity||"unassessed",mature?"accepted":value.product_maturity==="planned"?"danger":"warning"),tag(value.resolution_state,"warning"),tag(value.authority||"product","info"));entry.append(meta);outcomes.append(entry)});
  [["Closed-loop activation",w.activation_progress],["Finding consolidation",w.finding_consolidation_program],["Evidence onboarding",w.evidence_onboarding],["Evidence preflight",w.evidence_preflight],["Precision",w.precision_program],["Analysis fidelity",w.analysis_fidelity_program],["Sequences and SFTA",w.sequence_sfta_program],["Assurance automation",w.assurance_automation_program],["Architecture and interfaces",w.architecture_interface_program],["Timing and resilience",w.temporal_resilience_program],["Guidance",w.guidance_specificity_program],["Performance",w.performance_ratchet],["Report delivery",w.report_delivery_program],["LLM governance",w.llm_governance_program],["Qualification",w.qualification_program],["Outcome scorecard",w.product_outcome_scorecard]].forEach(([label,value])=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",label),text("p",value?.format||"projection unavailable","small mono"),text("p",value?.authority||"","small"));if(label==="Assurance automation"&&value?.synthesized_test_designs){const synthesis=value.synthesized_test_designs,meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(`property ${synthesis.property_tests?.status||"unavailable"}`,synthesis.property_tests?.status==="implemented"?"accepted":"warning"),tag(`contract ${synthesis.contract_tests?.status||"unavailable"}`,synthesis.contract_tests?.status==="implemented"?"accepted":"warning"),tag(synthesis.manifest_format||"format unavailable","info"));entry.append(meta,text("p",synthesis.authority||"","small"))}operations.append(entry)});
  (w.acceptance_targets?.targets||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",value.label),text("p",`${value.current??"unmeasured"} ${value.unit} · target ${value.comparison.replaceAll("_"," ")} ${value.target}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.status,value.status==="met"?"accepted":"warning"));entry.append(meta);targets.append(entry)});
  (w.evidence_acquisition?.steps||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.priority} · ${value.id}`),text("p",value.reason),text("p",(value.argv||[]).join(" "),"small mono"),text("p",`Execution: ${value.execution_boundary}`,"small"));evidence.append(entry)});if(!evidence.children.length)evidence.append(text("p","No evidence acquisition steps are projected.","muted"));
  Object.entries(w.surface_models||{}).sort((a,b)=>b[1].count-a[1].count).forEach(([label,value])=>surfaces.append(text("p",`${label.replaceAll("_"," ")}: ${fmt(value.count)}${value.truncated?" · bounded":""}`,"small")));
  (w.review_clusters||[]).slice(0,25).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${fmt(value.finding_count)} findings · ${value.rule_id}`),text("p",`${value.source_area} · ${value.shared_cause}`),text("p",`Representative ${value.representative_finding_id}`,"small mono"));clusters.append(entry)});if(!clusters.children.length)clusters.append(text("p","No active review clusters.","muted"));
  (w.evidence_portfolio||[]).slice(0,25).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.verification_method} · ${fmt(value.finding_count)} findings`),text("p",`${value.rule_id} · ${value.source_area}`),text("p",`Priority score ${fmt(value.priority_score)} · ${value.hazard}`,"small"));portfolio.append(entry)});if(!portfolio.children.length)portfolio.append(text("p","No assurance obligations are available for portfolio planning.","muted"));
  (w.precision_risks?.insufficiently_calibrated_rules||[]).slice(0,25).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.rule_id} · ${fmt(value.findings)} findings`),text("p",`${fmt(value.reviewed)} reviewed · acceptance ${pct(value.acceptance_percent)} · rejection ${pct(value.rejection_percent)}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.status,"warning"));entry.append(meta);precision.append(entry)});if(!precision.children.length)precision.append(text("p","No insufficiently calibrated rule is projected.","muted"));
  (w.hardening_register||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.id} · ${value.title}`),text("p",value.product_resolution),text("p",`Acceptance: ${value.acceptance_criterion}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.priority,"info"),tag(value.domain,"info"),tag(value.resolution_state,value.resolution_state==="resolved_product_capability"?"accepted":"warning"),tag(value.authority,"info"));entry.append(meta);hardening.append(entry)});
  (w.post_hardening_register||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.id} · ${value.title}`),text("p",value.product_resolution),text("p",`Acceptance: ${value.acceptance_criterion}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.priority,"info"),tag(value.resolution_state,value.resolution_state==="resolved_product_projection"?"accepted":"warning"),tag(value.authority,"info"));entry.append(meta);postHardening.append(entry)});
  (w.next_generation_register||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.id} · ${value.title}`),text("p",value.product_resolution),text("p",`Acceptance: ${value.acceptance_criterion}`,"small"));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.priority,"info"),tag(value.resolution_state,value.resolution_state==="resolved_product_capability"?"accepted":"warning"),tag(value.authority,"info"));entry.append(meta);resolution.append(entry)});
  (w.capability_register||[]).forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";entry.append(text("h3",`${value.id} · ${value.title}`),text("p",value.product_resolution));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(value.domain,"info"),tag(value.status,value.status==="available_product_capability"?"accepted":"warning"),tag(value.authority,"info"));entry.append(meta);capabilities.append(entry)});
}
function renderInterfaceReconciliation(){const model=data.interface_reconciliation||{},summary=model.summary||{},root=$("interfaceReconciliation"),notice=$("interfaceReconciliationNotice"),metrics=$("contextMetrics");if(!root||!notice)return;notice.textContent=(model.limitations||[]).join(" ")||"No cross-stack interface reconciliation was produced.";if(metrics)metrics.append(metric(fmt(summary.exact_matches),"cross-stack matches",summary.exact_matches?"good":""),metric(fmt(summary.unmatched_client_endpoints),"unmatched client endpoints",summary.unmatched_client_endpoints?"warning":"good"),metric(fmt(summary.compatibility_findings),"interface review leads",summary.compatibility_findings?"warning":"good"),metric(fmt(summary.static_sequences),"cross-stack sequences",summary.static_sequences?"good":""));const matched=new Set((model.matches||[]).map(value=>value.client_endpoint_id)),findingByClient=new Map((model.compatibility_findings||[]).filter(value=>value.client_endpoint_id).map(value=>[value.client_endpoint_id,value])),clients=(model.client_endpoints||[]).filter(value=>value.classification==="endpoint_candidate"),ordered=[...clients.filter(value=>!matched.has(value.id)),...clients.filter(value=>matched.has(value.id))].slice(0,250);ordered.forEach(value=>{const entry=document.createElement("article");entry.className="citation-entry";const isMatched=matched.has(value.id),gap=findingByClient.get(value.id),paths=[value.normalized_path,...(value.composed_normalized_paths||[])].filter(Boolean);entry.append(text("h3",value.literal||"dynamic endpoint"),text("p",`${value.source_path||"source unavailable"} · candidate paths ${paths.join(", ")||"unresolved"}`));const meta=document.createElement("div");meta.className="citation-meta";meta.append(tag(isMatched?"compatible static route":"review required",isMatched?"accepted":"warning"),tag(value.method||"UNKNOWN","info"),tag(value.confidence||"candidate","info"));if(gap)meta.append(tag(gap.kind||"compatibility gap","warning"));entry.append(meta);if(gap)entry.append(text("p",gap.notice||"Review the client/server interface relationship.","small"));root.append(entry)});if(!ordered.length)root.append(text("p","No web-client endpoint candidates were indexed.","muted"));if(clients.length>ordered.length)root.prepend(text("p",`Showing ${fmt(ordered.length)} of ${fmt(clients.length)} client endpoint candidates; use ${model.report_projection?.complete_source||"the JSON analysis"} for the complete projection.`,"notice"))}
function renderGuidanceApplicability(){const guidance=data.guidance||{},summary=guidance.applicability_summary||{},decisions=guidance.applicability_decisions||[],metrics=$("guidanceMetrics"),notice=$("guidanceNotice"),profiles=$("guidanceProfiles");if(!metrics||!notice||!profiles)return;const active=Number(summary.active_profiles||0),decided=Number(summary.decided_profiles||0),missing=summary.missing_profile_ids||[];metrics.append(metric(`${fmt(decided)}/${fmt(active)}`,"applicability decisions",missing.length?"warning":"good"));if(missing.length)notice.textContent=`${notice.textContent} Applicability decisions are missing for: ${missing.join(", ")}.`;const byProfile=Object.fromEntries(decisions.map(value=>[value.profile_id,value]));[...profiles.querySelectorAll(".catalog-card")].forEach(card=>{const profileId=[...card.querySelectorAll(".tag")].map(value=>value.textContent).find(value=>byProfile[value]);const decision=byProfile[profileId];if(!decision)return;card.append(text("p",`Applicability decision: ${decision.rationale}`,"small"));const meta=card.querySelector(".citation-meta");if(meta)meta.append(tag(`selected by ${decision.selected_by}`,"accepted"),tag(`effective ${decision.effective_date}`,"info"))})}
function renderConfigurationReview(view){const c=data.configuration_review||{},interfaceSummary=data.interface_reconciliation?.summary||{};if(view==="architecture")$("architectureMetrics").append(metric(fmt(c.component_mappings),"governed component mappings",c.component_mappings?"good":"warning"));else if(view==="guidance")$("guidanceMetrics").append(metric(fmt(c.guidance_rule_mappings),"project-reviewed rule mappings",c.guidance_rule_mappings?"good":""));else if(view==="coverage")$("contextMetrics").append(metric(fmt(interfaceSummary.applied_dispositions),"reviewed interface dispositions",interfaceSummary.unmatched_disposition_ids?"warning":interfaceSummary.applied_dispositions?"good":""))}
function renderRunCacheMetrics(){const cache=data.run_manifest?.cache||{},metrics=$("runManifestMetrics");if(!metrics)return;metrics.append(metric(cache.used?"used":"not used","derived fact cache",cache.used?"info":""),metric(fmt(cache.entries_reused),"facts reused"),metric(fmt(cache.entries_recomputed),"facts recomputed"))}
const viewOrder=[...document.querySelectorAll("#nav button[data-view]")].map(button=>button.dataset.view);
const viewRenderers=new Map([
  ["overview",()=>renderOverview()],
  ["coverage",()=>{renderCoverage();renderLanguageBoundaryMetrics();renderDiagnostics();renderInterfaceReconciliation();renderConfigurationReview("coverage")}],
  ["findings",()=>renderFindings()],
  ["failure-modes",()=>initTable()],
  ["assurance",()=>{renderAssuranceProgress();renderAssuranceWorkState()}],
  ["architecture",()=>{renderArchitecture();renderArchitectureModels();renderConfigurationReview("architecture")}],
  ["cross-reference",()=>renderCrossReference()],
  ["traceability",()=>renderTraceability()],
  ["sequences",()=>renderSequences()],
  ["diagrams",()=>initDiagrams()],
  ["guidance",()=>{renderGuidance();renderGuidanceGovernance();renderGuidanceApplicability();renderConfigurationReview("guidance")}],
  ["enhancements",()=>renderEnhancementWorkbench()],
  ["methodology",()=>renderMethodology()],
  ["sfta",()=>{renderSfta();renderSftaAuthoring();ensureViewRendered("diagrams")}],
  ["run-manifest",()=>{renderRunManifest();renderRunCacheMetrics()}],
]);
const renderedViews=new Set(),renderingViews=new Set(),viewRenderSeconds={},reportInitialView=viewOrder.includes(location.hash.slice(1).split("/",1)[0])?location.hash.slice(1).split("/",1)[0]:"overview";
let initialRenderSeconds=null;
function updateRenderingTelemetry(){const samples=viewOrder.filter(view=>Object.hasOwn(viewRenderSeconds,view)).map(view=>({view,state:renderedViews.has(view)?"ready":"error",render_seconds:viewRenderSeconds[view]}));window.__PYSFMEA_RENDERING__={mode:"progressive_on_demand",initial_view:reportInitialView,initial_ready:document.documentElement.dataset.reportReady==="true",rendered_view_count:renderedViews.size,total_view_count:viewOrder.length,all_views_ready:renderedViews.size===viewOrder.length,initial_render_seconds:initialRenderSeconds,maximum_view_render_seconds:samples.length?Math.max(...samples.map(value=>value.render_seconds)):null,samples,limitations:"Render timing uses browser performance.now() and excludes JSON parsing, browser startup, paint completion, native DOM memory, and GPU work."};const status=$("renderStatus");if(status)status.textContent=renderedViews.size===viewOrder.length?`All ${viewOrder.length} sections ready`:`On demand · ${renderedViews.size}/${viewOrder.length} sections ready`}
function ensureViewRendered(view){if(renderedViews.has(view))return true;if(renderingViews.has(view))return false;const renderer=viewRenderers.get(view),section=document.querySelector(`.view[data-view="${view}"]`);if(!renderer||!section)throw new Error(`No report renderer is registered for ${view}`);renderingViews.add(view);section.setAttribute("aria-busy","true");section.dataset.renderState="rendering";$("renderStatus").textContent=`Preparing ${view.replaceAll("-"," ")}…`;const started=performance.now();try{renderer();renderedViews.add(view);section.dataset.renderState="ready";return true}catch(error){section.dataset.renderState="error";const message=text("div",`This section could not be rendered: ${error instanceof Error?error.message:String(error)}`,"notice");message.setAttribute("role","alert");section.prepend(message);console.error(`PySFMEA report renderer failed for ${view}`,error);throw error}finally{const elapsed=Math.round((performance.now()-started)*1000)/1000000;viewRenderSeconds[view]=elapsed;if(initialRenderSeconds===null)initialRenderSeconds=elapsed;renderingViews.delete(view);section.removeAttribute("aria-busy");updateRenderingTelemetry()}}
function renderAllViews(){viewOrder.forEach(view=>ensureViewRendered(view));updateRenderingTelemetry()}
function preparePrint(){renderAllViews();window.print()}
function initCrossViewNavigation(){document.addEventListener("click",event=>{const target=event.target instanceof Element?event.target:null,diagramButton=target?.closest("[data-open-diagram]"),findingButton=target?.closest("[data-open-finding]");if(!diagramButton&&!findingButton)return;event.preventDefault();event.stopImmediatePropagation();if(findingButton){openFindingFromTrace(findingButton.dataset.openFinding);return}const index=(data.diagrams||[]).findIndex(value=>value.id===diagramButton.dataset.openDiagram);if(index<0)return;setView("diagrams");$("diagramSelect").selectedIndex=index;renderGenericDiagram()},true)}
const reportBootStarted=performance.now();
initHeader();renderProjectionNotices();initCrossViewNavigation();initNavigation();initDetailNavigation();
document.documentElement.dataset.reportReady="true";
document.documentElement.dataset.reportRenderMode="progressive-on-demand";
window.__PYSFMEA_REPORT_BOOT_SECONDS__=Math.round((performance.now()-reportBootStarted)*1000)/1000000;
updateRenderingTelemetry();
window.addEventListener("beforeprint",renderAllViews);
function renderAssuranceWorkState(){const values=(data.assurance?.obligations||[]).filter(value=>value.source_status==="active"),cards=[...document.querySelectorAll("#assuranceRows .citation-entry")];cards.forEach((card,index)=>{const work=values[index]?.work||{},meta=card.querySelector(".citation-meta");if(!work.state||!meta)return;meta.prepend(tag(`next: ${work.next_action_id||"none"}`,"info"));meta.prepend(tag(`work: ${work.state}`,work.automation_eligible?"accepted":"warning"));if((work.blockers||[]).length)card.append(text("h4","Work blockers"),list(work.blockers))})}
</script>
</body>
</html>
"""


def _report_script_csp_source(template: str) -> str:
    match = re.search(r"<script>(.*?)</script>", template, re.DOTALL)
    if match is None:
        raise RuntimeError("HTML report template is missing its viewer script")
    digest = base64.b64encode(
        hashlib.sha256(match.group(1).encode("utf-8")).digest()
    ).decode("ascii")
    return f"'sha256-{digest}'"


_REPORT_TEMPLATE = _REPORT_TEMPLATE.replace(
    "__REPORT_SCRIPT_CSP__", _report_script_csp_source(_REPORT_TEMPLATE), 1
)
