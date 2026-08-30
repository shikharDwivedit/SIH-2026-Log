import math
from typing import Dict, Any


class FeatureExtractor:
    """Extracts numerical and categorical features from Canonical Security Events."""

    def calculate_entropy(self, text: str) -> float:
        if not text:
            return 0.0
        probabilities = [float(text.count(c)) / len(text) for c in set(text)]
        return -sum(p * math.log2(p) for p in probabilities)

    def extract_features(self, event: Dict[str, Any]) -> Dict[str, float]:
        raw_payload = event.get("raw") or ""
        msg = event.get("message") or ""
        
        # Severity numerical mapping
        severity_map = {"unknown": 0.0, "informational": 0.1, "low": 0.3, "medium": 0.5, "high": 0.8, "critical": 1.0}
        sev_str = str(event.get("severity") or "unknown").lower()
        severity_numeric = severity_map.get(sev_str, 0.0)

        # Port risk scoring
        src_port = event.get("src_port")
        dst_port = event.get("dst_port")
        sensitive_ports = {22, 23, 3389, 445, 1433, 3306, 5432, 8080}
        port_anomaly = 1.0 if (src_port in sensitive_ports or dst_port in sensitive_ports) else 0.0

        # High port usage
        is_high_port = 1.0 if ((dst_port and dst_port > 1024) or (src_port and src_port > 1024)) else 0.0

        # Ingestion clock skew / lag
        clock_skew = abs(event.get("clock_skew_ms") or 0)
        ingestion_lag_normalized = min(clock_skew / 10000.0, 1.0)

        # Format rarity
        format_str = event.get("raw_format") or "unknown"
        format_common = 1.0 if format_str in ["json", "syslog", "cef"] else 0.0

        # Errors & missing fields
        parse_errors = event.get("parse_errors") or []
        has_parse_errors = 1.0 if len(parse_errors) > 0 else 0.0

        required_fields = ["actor_user", "src_ip", "dst_ip", "hostname", "action"]
        missing_count = sum(1 for f in required_fields if not event.get(f))
        missing_fields_ratio = missing_count / len(required_fields)

        # Text entropy
        payload_entropy = self.calculate_entropy(raw_payload) / 8.0  # normalize

        return {
            "severity_numeric": severity_numeric,
            "port_anomaly": port_anomaly,
            "is_high_port": is_high_port,
            "ingestion_lag": ingestion_lag_normalized,
            "format_common": format_common,
            "parse_error_present": has_parse_errors,
            "missing_fields_ratio": missing_fields_ratio,
            "payload_entropy": min(payload_entropy, 1.0),
        }
