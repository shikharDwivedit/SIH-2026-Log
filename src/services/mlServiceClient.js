import AnomalyDetector from "../ml-anomaly.js";
import { config } from "../config/env.js";

export class MlServiceClient {
  constructor(options = {}) {
    this.pythonUrl = options.pythonUrl || config.pythonMlServiceUrl;
    this.fallbackDetector = new AnomalyDetector({
      threshold: options.threshold || config.mlThreshold,
      storagePath: options.storagePath || config.mlStoragePath,
    });
  }

  async isPythonServiceHealthy() {
    try {
      const response = await fetch(`${this.pythonUrl}/health`, { signal: AbortSignal.timeout(1500) });
      return response.ok;
    } catch {
      return false;
    }
  }

  async train(events) {
    const healthy = await this.isPythonServiceHealthy();
    if (healthy) {
      try {
        const response = await fetch(`${this.pythonUrl}/v1/ml/train`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ events }),
        });
        if (response.ok) {
          const data = await response.json();
          return { provider: "python_fastapi", ...data };
        }
      } catch (err) {
        console.warn("Python ML train failed, falling back to JS model:", err.message);
      }
    }
    const trainResult = this.fallbackDetector.train(events);
    return { provider: "embedded_node_js", ...trainResult };
  }

  async analyzeEvent(event) {
    const healthy = await this.isPythonServiceHealthy();
    if (healthy) {
      try {
        const response = await fetch(`${this.pythonUrl}/v1/ml/analyze/event`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(event),
        });
        if (response.ok) {
          const data = await response.json();
          return { provider: "python_fastapi", ...data };
        }
      } catch (err) {
        console.warn("Python ML analyzeEvent failed, falling back to JS model:", err.message);
      }
    }
    const analysis = this.fallbackDetector.analyzeEvent(event);
    return { provider: "embedded_node_js", ...analysis };
  }

  async analyzeBatch(events) {
    const healthy = await this.isPythonServiceHealthy();
    if (healthy) {
      try {
        const response = await fetch(`${this.pythonUrl}/v1/ml/analyze/batch`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ events }),
        });
        if (response.ok) {
          const data = await response.json();
          return { provider: "python_fastapi", ...data };
        }
      } catch (err) {
        console.warn("Python ML analyzeBatch failed, falling back to JS model:", err.message);
      }
    }

    const analyses = this.fallbackDetector.analyzeBatch(events);
    const stats = this.fallbackDetector.getStatistics(analyses);
    return {
      provider: "embedded_node_js",
      analyses,
      statistics: stats,
    };
  }

  async getStatus() {
    const healthy = await this.isPythonServiceHealthy();
    if (healthy) {
      try {
        const response = await fetch(`${this.pythonUrl}/v1/ml/status`);
        if (response.ok) {
          const data = await response.json();
          return { provider: "python_fastapi", service_healthy: true, ...data };
        }
      } catch {}
    }

    return {
      provider: "embedded_node_js",
      service_healthy: false,
      model_trained: this.fallbackDetector.isTrained,
      model_type: "Statistical Anomaly Detection + Pattern Matching (Embedded Fallback)",
      training_data_used: this.fallbackDetector.trainingData.length,
      anomaly_threshold: this.fallbackDetector.anomalyThreshold,
      available_endpoints: [
        "POST /v1/ml/train",
        "POST /v1/ml/analyze/event",
        "POST /v1/ml/analyze/batch",
        "GET /v1/ml/stats",
        "GET /v1/ml/status",
      ],
    };
  }
}
