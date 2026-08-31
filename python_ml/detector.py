import json
import os
from pathlib import Path
from typing import Dict, List, Any
import numpy as np

try:
    from joblib import dump as joblib_dump, load as joblib_load
except ImportError:
    joblib_dump = None
    joblib_load = None

try:
    from .extractor import FeatureExtractor
except ImportError:
    from extractor import FeatureExtractor

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False


class AnomalyDetector:
    """Production-grade ML Anomaly Detector using Isolation Forest + Attack Patterns."""

    def __init__(self, threshold: float = 0.65, storage_path: str | None = None):
        self.extractor = FeatureExtractor()
        self.threshold = threshold
        self.storage_path = self._resolve_storage_path(storage_path)
        self.model_path = self.storage_path.with_suffix('.joblib')
        self.is_trained = False
        self.training_count = 0
        self.training_data: List[Dict[str, Any]] = []
        self.model = None

        if SKLEARN_AVAILABLE:
            self.model = IsolationForest(
                n_estimators=100,
                contamination=0.1,
                random_state=42
            )

        self.load_state()

        self.attack_patterns = {
            "bruteForce": {
                "keywords": ["login", "failed", "denied", "authentication", "unauthorized"],
                "weight": 0.35,
            },
            "portScan": {
                "keywords": ["port", "denied", "firewall", "blocked", "scan"],
                "weight": 0.35,
            },
            "dataExfil": {
                "keywords": ["data", "transfer", "upload", "egress", "outbound"],
                "weight": 0.40,
            },
            "privilegeEscalation": {
                "keywords": ["admin", "root", "privilege", "sudo", "escalat"],
                "weight": 0.40,
            },
            "malware": {
                "keywords": ["malware", "virus", "trojan", "suspicious", "exploit"],
                "weight": 0.50,
            },
        }

    def _resolve_storage_path(self, storage_path: str | None) -> Path:
        configured = storage_path or os.environ.get("ML_STORAGE_PATH", "data/ml-model-state.json")
        path = Path(configured)
        if not path.is_absolute():
            repo_root = Path(__file__).resolve().parents[1]
            path = repo_root / path
        return path

    def load_state(self) -> None:
        try:
            if not self.storage_path.exists():
                return

            with self.storage_path.open("r", encoding="utf-8") as handle:
                payload = json.load(handle)

            if isinstance(payload.get("trainingData"), list):
                self.training_data = payload["trainingData"]
                self.training_count = len(self.training_data)

            if isinstance(payload.get("anomalyThreshold"), (int, float)):
                self.threshold = float(payload["anomalyThreshold"])

            if payload.get("isTrained"):
                self.is_trained = True

            if self.is_trained and SKLEARN_AVAILABLE and self.model is not None and self.model_path.exists() and joblib_load is not None:
                self.model = joblib_load(self.model_path)
        except Exception:
            self.training_data = []
            self.training_count = 0
            self.is_trained = False
            self.model = None if not SKLEARN_AVAILABLE else IsolationForest(
                n_estimators=100,
                contamination=0.1,
                random_state=42,
            )

    def save_state(self) -> None:
        try:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)

            if SKLEARN_AVAILABLE and self.model is not None and self.is_trained and joblib_dump is not None:
                joblib_dump(self.model, self.model_path)

            payload = {
                "isTrained": self.is_trained,
                "anomalyThreshold": self.threshold,
                "trainingData": self.training_data[-5000:],
                "savedAt": __import__("datetime").datetime.utcnow().isoformat() + "Z",
            }
            with self.storage_path.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
        except Exception:
            pass

    def train(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not events:
            return {"trained": False, "reason": "No training events provided"}

        merged_events = []
        seen = set()
        for event in self.training_data + events:
            key = str(event.get("event_id") or event.get("raw_hash") or json.dumps(event, sort_keys=True))
            if key not in seen:
                seen.add(key)
                merged_events.append(event)

        self.training_data = merged_events[-5000:]

        features_list = [self.extractor.extractFeatures(e) if hasattr(self.extractor, 'extractFeatures') else self.extractor.extract_features(e) for e in self.training_data]
        feature_matrix = np.array([[v for v in f.values()] for f in features_list])

        if SKLEARN_AVAILABLE and self.model is not None and len(self.training_data) >= 5:
            self.model.fit(feature_matrix)
            self.is_trained = True

        self.training_count = len(self.training_data)
        self.save_state()
        return {
            "trained": True,
            "events_used": len(self.training_data),
            "sklearn_isolation_forest": SKLEARN_AVAILABLE and self.is_trained,
            "features_learned": feature_matrix.shape[1] if feature_matrix.ndim > 1 else 0,
        }

    def analyze_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        features = self.extractor.extract_features(event)
        feature_vector = np.array([list(features.values())])

        # 1. ML Isolation Forest Score
        if SKLEARN_AVAILABLE and self.is_trained and self.model is not None:
            # score_samples returns negative anomaly score (more negative = more anomalous)
            raw_score = self.model.score_samples(feature_vector)[0]
            # Normalize to [0, 1]
            ml_score = float(np.clip(1.0 - (raw_score + 0.5), 0.0, 1.0))
        else:
            # Fallback heuristic statistical score
            ml_score = self._calculate_heuristic_score(features)

        # 2. Pattern Matching Score
        pattern_score = self._detect_attack_patterns(event)

        # 3. Quality Concern Score
        quality_score = self._check_data_quality(event)

        # Combined Weighted Anomaly Score
        combined_score = (ml_score * 0.5) + (pattern_score * 0.3) + (quality_score * 0.2)
        is_anomaly = combined_score >= self.threshold

        reasons = self._explain_anomaly(event, combined_score, ml_score, pattern_score, quality_score)
        risk_level = self._score_to_risk_level(combined_score)

        return {
            "event_id": event.get("event_id", ""),
            "anomaly_score": int(round(combined_score * 100)),
            "is_anomaly": is_anomaly,
            "confidence": int(round(min(combined_score, 1.0) * 100)),
            "statistical_score": int(round(ml_score * 100)),
            "pattern_score": int(round(pattern_score * 100)),
            "quality_score": int(round(quality_score * 100)),
            "anomaly_reasons": reasons,
            "risk_level": risk_level,
            "features": features,
        }

    def _calculate_heuristic_score(self, features: Dict[str, float]) -> float:
        score = 0.0
        score += features.get("port_anomaly", 0.0) * 0.25
        score += features.get("severity_numeric", 0.0) * 0.25
        score += features.get("parse_error_present", 0.0) * 0.20
        score += features.get("missing_fields_ratio", 0.0) * 0.15
        score += features.get("ingestion_lag", 0.0) * 0.15
        return min(score, 1.0)

    def _detect_attack_patterns(self, event: Dict[str, Any]) -> float:
        event_str = json.dumps(event).lower()
        max_score = 0.0
        for pattern_info in self.attack_patterns.values():
            if any(kw in event_str for kw in pattern_info["keywords"]):
                max_score = max(max_score, pattern_info["weight"])
        return max_score

    def _check_data_quality(self, event: Dict[str, Any]) -> float:
        score = 0.0
        if event.get("parse_errors"):
            score += 0.4
        if str(event.get("severity")).lower() == "unknown":
            score += 0.2
        if abs(event.get("clock_skew_ms") or 0) > 5000:
            score += 0.4
        return min(score, 1.0)

    def _explain_anomaly(self, event: Dict[str, Any], combined: float, ml: float, pattern: float, quality: float) -> List[str]:
        reasons = []
        if combined < self.threshold:
            return ["Normal event behavior"]
        if pattern > 0.3:
            reasons.push("Detected known security attack pattern") if hasattr(reasons, 'push') else reasons.append("Detected known security attack pattern")
        if ml > 0.6:
            reasons.append("High Isolation Forest anomaly score")
        if quality > 0.3:
            reasons.append("Data quality issues detected")
        if event.get("parse_errors"):
            reasons.append(f"Parsing errors: {', '.join(event['parse_errors'])}")
        sev = str(event.get("severity")).capitalize()
        if sev in ["Critical", "High"]:
            reasons.append(f"High severity level: {sev}")
        return reasons if reasons else ["Anomaly detected"]

    def _score_to_risk_level(self, score: float) -> str:
        if score < 0.3:
            return "LOW"
        if score < 0.5:
            return "MEDIUM"
        if score < 0.7:
            return "HIGH"
        return "CRITICAL"
