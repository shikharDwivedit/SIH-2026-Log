import os
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

try:
    from .schemas import (
        CanonicalSecurityEventInput,
        TrainRequest,
        BatchAnalyzeRequest,
        AnomalyAnalysisResponse,
    )
    from .detector import AnomalyDetector
except ImportError:
    from schemas import (
        CanonicalSecurityEventInput,
        TrainRequest,
        BatchAnalyzeRequest,
        AnomalyAnalysisResponse,
    )
    from detector import AnomalyDetector

app = FastAPI(
    title="ULPF Python Machine Learning Service",
    description="Dedicated Scikit-Learn Isolation Forest & Pattern Recognition Microservice for ULPF",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

detector = AnomalyDetector(
    threshold=0.65,
    storage_path=os.environ.get("ML_STORAGE_PATH", "data/ml-model-state.json"),
)


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "python_ml"}


@app.post("/v1/ml/train")
def train_model(payload: TrainRequest):
    events_dict = [e.model_dump() for e in payload.events]
    result = detector.train(events_dict)
    return {"status": "training_complete", **result}


@app.post("/v1/ml/analyze/event", response_model=AnomalyAnalysisResponse)
def analyze_event(event: CanonicalSecurityEventInput):
    event_dict = event.model_dump()
    analysis = detector.analyze_event(event_dict)
    return analysis


@app.post("/v1/ml/analyze/batch")
def analyze_batch(payload: BatchAnalyzeRequest):
    events_dict = [e.model_dump() for e in payload.events]
    if not events_dict:
        raise HTTPException(status_code=400, detail="No events provided")

    analyses = [detector.analyze_event(e) for e in events_dict]
    total = len(analyses)
    anomalies = [a for a in analyses if a["is_anomaly"]]

    risk_levels = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for a in analyses:
        risk_levels[a["risk_level"]] += 1

    stats = {
        "total_events": total,
        "anomalies_detected": len(anomalies),
        "anomaly_percentage": f"{(len(anomalies) / total * 100):.2f}" if total > 0 else "0.00",
        "average_anomaly_score": f"{(sum(a['anomaly_score'] for a in analyses) / total):.2f}" if total > 0 else "0.00",
        "risk_distribution": risk_levels,
        "model_trained": detector.is_trained,
    }

    return {"analyses": analyses, "statistics": stats}


@app.get("/v1/ml/status")
def get_status():
    return {
        "model_trained": detector.is_trained,
        "model_type": "Scikit-Learn IsolationForest + Statistical & Signature Engine",
        "training_data_used": detector.training_count,
        "anomaly_threshold": detector.threshold,
        "available_endpoints": [
            "POST /v1/ml/train",
            "POST /v1/ml/analyze/event",
            "POST /v1/ml/analyze/batch",
            "GET /v1/ml/status",
        ],
    }
