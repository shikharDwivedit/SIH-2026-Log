"""Canonical Security Event (CSE) — ULPF schema version 2.

This module defines the complete event contract produced by the Universal Log
Pre-processing Framework after parsing, normalization, and enrichment.

Schema version: ulpf.cse/v2
OCSF alignment: Open Cybersecurity Schema Framework 1.1
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


# ---------------------------------------------------------------------------
# Supporting types
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class ParseError:
    """A structured error record from the parsing or normalization stage."""

    field: str | None
    message: str
    stage: str  # "parse" | "normalize" | "validate" | "enrich"
    raw_fragment: str | None = None


@dataclass(slots=True)
class SourceMeta:
    """Metadata supplied by the collector about the event's origin."""

    source_name: str
    source_ip: str | None = None
    collector_id: str | None = None
    declared_format: str | None = None  # Optional hint; fingerprinter may override


@dataclass(slots=True)
class ParseResult:
    """Output of a ParserPlugin.parse() call."""

    fields: dict[str, Any]
    errors: list[ParseError] = field(default_factory=list)
    detected_format: str = "unknown"
    confidence: float = 0.0


# ---------------------------------------------------------------------------
# Canonical Security Event (CSE v2)
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class CanonicalSecurityEvent:
    """
    The stable normalized event contract produced by ULPF.

    All timestamps are UTC ISO-8601 with timezone offset (+00:00).
    All fields are optional except those in the Identity, Time, and
    Provenance groups, which are populated at ingestion time.

    OCSF alignment:
        https://schema.ocsf.io/1.1.0/
        type_uid = class_uid * 100 + activity_id
    """

    # --- Identity ----------------------------------------------------------
    event_id: str                   # UUID v4; globally unique event identifier
    schema_version: str             # "ulpf.cse/v2"
    correlation_id: str | None = None   # Groups causally related events
    sequence_id: str | None = None      # Ordering within a session or flow

    # --- Time --------------------------------------------------------------
    observed_at: str = ""           # Event-time (UTC ISO-8601, from source)
    ingested_at: str = ""           # ULPF ingestion wall-clock (UTC ISO-8601)
    clock_skew_ms: int | None = None    # observed_at - ingested_at delta in ms

    # --- Source provenance -------------------------------------------------
    source_name: str = ""           # Logical source label (e.g. "prod-fw-01")
    source_ip: str | None = None    # IP address of the device or collector
    collector_id: str | None = None # Collector instance that received the event
    raw_format: str = "unknown"     # Detected format: syslog | cef | json | ...
    parser_id: str | None = None    # e.g. "palo_alto.pan_os.v1"
    parser_version: str | None = None   # Semver of the parser that processed it
    raw_hash: str = ""              # SHA-256 hex digest of the exact raw payload
    raw_ref: str | None = None      # URI to immutable raw payload in object store
    raw: str = ""                   # Inline copy of the original raw payload

    # --- Classification (OCSF-aligned) ------------------------------------
    class_uid: int | None = None    # OCSF class UID (e.g. 4001 = Network Activity)
    class_name: str | None = None   # OCSF class name
    category_uid: int | None = None # OCSF category UID
    category_name: str | None = None
    activity_id: int | None = None  # OCSF activity UID within the class
    activity_name: str | None = None
    type_uid: int | None = None     # class_uid * 100 + activity_id
    severity: str | None = None     # Unknown | Informational | Low | Medium | High | Critical
    severity_id: int | None = None  # 0-6 numeric severity
    src_severity: str | None = None # Original vendor severity string (preserved)
    tags: list[str] = field(default_factory=list)   # Free-form searchable labels
    event_type: str = "unknown"     # Legacy / fallback event type label

    # --- Actor (who performed the action) ---------------------------------
    actor_user: str | None = None   # Username or account name
    actor_uid: str | None = None    # UID / SID / GUID
    actor_type: str | None = None   # user | service | system | api_key
    actor_domain: str | None = None # AD domain or authentication realm
    actor_session: str | None = None    # Session or token ID
    actor_process: str | None = None    # Process name that initiated the action
    actor_pid: int | None = None    # Process ID

    # --- Target (what was acted upon) ------------------------------------
    target_name: str | None = None  # Resource or file name
    target_uid: str | None = None   # Resource identifier
    target_type: str | None = None  # file | process | user | service | host | ...
    target_path: str | None = None  # Full resource path or URL
    action: str | None = None       # login | read | write | delete | connect | ...
    outcome: str | None = None      # success | failure | unknown
    message: str | None = None      # Human-readable event summary

    # --- Network context --------------------------------------------------
    src_ip: str | None = None
    src_port: int | None = None
    src_mac: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    dst_mac: str | None = None
    protocol: str | None = None     # tcp | udp | icmp | dns | http | ...
    direction: str | None = None    # inbound | outbound | lateral | unknown
    bytes_sent: int | None = None
    bytes_received: int | None = None
    packets_sent: int | None = None
    packets_received: int | None = None
    nat_src_ip: str | None = None
    nat_src_port: int | None = None
    nat_dst_ip: str | None = None
    nat_dst_port: int | None = None
    vlan_id: str | None = None
    firewall_rule: str | None = None    # Matched rule name or rule ID
    firewall_action: str | None = None  # allow | deny | drop | reset | ...

    # --- Host / endpoint context -----------------------------------------
    hostname: str | None = None
    asset_id: str | None = None     # CMDB or inventory identifier
    os_name: str | None = None
    os_version: str | None = None
    agent_version: str | None = None    # EDR or collector agent version
    container_id: str | None = None
    pod_name: str | None = None
    namespace: str | None = None

    # --- Cloud context ----------------------------------------------------
    cloud_provider: str | None = None   # aws | azure | gcp | oci | ...
    cloud_account_id: str | None = None
    cloud_region: str | None = None
    cloud_service: str | None = None    # ec2 | s3 | iam | ...
    cloud_resource_id: str | None = None

    # --- Threat intelligence enrichment -----------------------------------
    src_ip_rep: str | None = None   # malicious | suspicious | clean | unknown
    dst_ip_rep: str | None = None
    ioc_matches: list[str] = field(default_factory=list)    # Matching STIX indicator IDs
    mitre_tactics: list[str] = field(default_factory=list)  # e.g. ["TA0001", "TA0006"]
    mitre_techniques: list[str] = field(default_factory=list)  # e.g. ["T1078", "T1190"]

    # --- Geographic enrichment --------------------------------------------
    geo_src_country: str | None = None  # ISO-3166-1 alpha-2
    geo_src_city: str | None = None
    geo_src_lat: float | None = None
    geo_src_lon: float | None = None
    geo_dst_country: str | None = None

    # --- ML / analytics ---------------------------------------------------
    anomaly_score: float | None = None          # 0.0 (normal) to 1.0 (anomalous)
    behavior_cluster: str | None = None         # Label from unsupervised clustering
    feature_vector: list[float] = field(default_factory=list)  # Pre-computed features

    # --- Quality and processing -------------------------------------------
    processing_status: str = "parsed"  # parsed | partial | failed | replay_pending
    parse_errors: list[str] = field(default_factory=list)   # Error messages
    attributes: dict[str, Any] = field(default_factory=dict)    # Unmapped vendor fields
    data_sensitivity: str | None = None     # public | internal | confidential | restricted
    pii_fields_masked: list[str] = field(default_factory=list)  # Masked field names

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    @classmethod
    def create(
        cls,
        *,
        source_name: str,
        raw: str,
        raw_format: str = "unknown",
        source_ip: str | None = None,
        collector_id: str | None = None,
        observed_at: str | None = None,
        **values: Any,
    ) -> "CanonicalSecurityEvent":
        """Create a new CSE with auto-populated identity, time, and hash fields."""
        now = datetime.now(timezone.utc).isoformat()
        raw_hash = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()

        # Compute clock skew when observed_at is available
        clock_skew_ms: int | None = None
        if observed_at:
            try:
                observed_dt = datetime.fromisoformat(observed_at)
                ingested_dt = datetime.fromisoformat(now)
                clock_skew_ms = int(
                    (ingested_dt - observed_dt).total_seconds() * 1000
                )
            except ValueError:
                pass

        return cls(
            event_id=str(uuid.uuid4()),
            schema_version="ulpf.cse/v2",
            observed_at=observed_at or now,
            ingested_at=now,
            clock_skew_ms=clock_skew_ms,
            source_name=source_name,
            source_ip=source_ip,
            collector_id=collector_id,
            raw_format=raw_format,
            raw=raw,
            raw_hash=raw_hash,
            **values,
        )

    # ------------------------------------------------------------------
    # Computed helpers
    # ------------------------------------------------------------------

    def compute_type_uid(self) -> int | None:
        """Compute OCSF type_uid = class_uid * 100 + activity_id."""
        if self.class_uid is not None and self.activity_id is not None:
            return self.class_uid * 100 + self.activity_id
        return None

    @property
    def is_fully_parsed(self) -> bool:
        return self.processing_status == "parsed"

    @property
    def has_errors(self) -> bool:
        return bool(self.parse_errors)

    @property
    def has_threat_intel(self) -> bool:
        return bool(self.ioc_matches or self.mitre_techniques)

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, *, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True, indent=indent)

    def to_ocsf_dict(self) -> dict[str, Any]:
        """
        Return a minimal OCSF-compatible representation.
        Consumers that are OCSF-native should use this projection.
        """
        return {
            "class_uid": self.class_uid,
            "class_name": self.class_name,
            "category_uid": self.category_uid,
            "category_name": self.category_name,
            "activity_id": self.activity_id,
            "activity_name": self.activity_name,
            "type_uid": self.type_uid or self.compute_type_uid(),
            "severity_id": self.severity_id,
            "severity": self.severity,
            "time": self.observed_at,
            "message": self.message,
            "metadata": {
                "uid": self.event_id,
                "version": "1.1.0",
                "product": {
                    "name": "ULPF",
                    "vendor_name": "ULPF Project",
                },
            },
            "src_endpoint": {
                "ip": self.src_ip,
                "port": self.src_port,
                "mac": self.src_mac,
                "hostname": self.hostname,
            },
            "dst_endpoint": {
                "ip": self.dst_ip,
                "port": self.dst_port,
                "mac": self.dst_mac,
            },
            "actor": {
                "user": {
                    "name": self.actor_user,
                    "uid": self.actor_uid,
                    "type": self.actor_type,
                    "domain": self.actor_domain,
                },
            },
            "unmapped": self.attributes,
        }

    def __repr__(self) -> str:
        return (
            f"CanonicalSecurityEvent("
            f"event_id={self.event_id!r}, "
            f"source={self.source_name!r}, "
            f"format={self.raw_format!r}, "
            f"class={self.class_name!r}, "
            f"severity={self.severity!r}, "
            f"status={self.processing_status!r}"
            f")"
        )
