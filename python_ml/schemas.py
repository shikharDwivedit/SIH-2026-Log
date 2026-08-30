from __future__ import annotations
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class CanonicalSecurityEventInput(BaseModel):
    event_id: str
    schema_version: str = "ulpf.cse/v2"
    observed_at: str = ""
    ingested_at: str = ""
    clock_skew_ms: Optional[int] = 0
    source_name: str = ""
    source_ip: Optional[str] = None
    collector_id: Optional[str] = None
    raw_format: str = "unknown"
    raw_hash: str = ""
    raw: str = ""
    severity: Optional[str] = "Unknown"
    severity_id: Optional[int] = 0
    event_type: str = "unknown"
    actor_user: Optional[str] = None
    action: Optional[str] = None
    outcome: Optional[str] = None
    message: Optional[str] = None
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    hostname: Optional[str] = None
    attributes: Dict[str, Any] = Field(default_factory=dict)
    processing_status: str = "parsed"
    parse_errors: List[str] = Field(default_factory=list)
    pii_fields_masked: List[str] = Field(default_factory=list)


class TrainRequest(BaseModel):
    events: List[CanonicalSecurityEventInput]


class BatchAnalyzeRequest(BaseModel):
    events: List[CanonicalSecurityEventInput]


class AnomalyAnalysisResponse(BaseModel):
    event_id: str
    anomaly_score: int
    is_anomaly: bool
    confidence: int
    statistical_score: int
    pattern_score: int
    quality_score: int
    anomaly_reasons: List[str]
    risk_level: str
    features: Dict[str, float]
