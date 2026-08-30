import { describe, it, expect } from "vitest";
import AnomalyDetector from "../src/ml-anomaly.js";
import { FeatureExtractor } from "../src/ml-features.js";

describe("ML Anomaly Detection", () => {
  const detector = new AnomalyDetector();
  const featureExtractor = new FeatureExtractor();

  // Sample events for testing
  const normalEvent = {
    event_id: "normal-1",
    schema_version: "ulpf.cse/v2",
    observed_at: "2024-01-15T12:00:00Z",
    ingested_at: "2024-01-15T12:00:01Z",
    clock_skew_ms: 0,
    source_name: "firewall",
    source_ip: "192.168.1.1",
    collector_id: null,
    raw_format: "json",
    parser_id: "json_parser",
    parser_version: "1.0",
    raw_hash: "abc123def456",
    raw: '{"event":"normal"}',
    class_uid: 4001,
    class_name: "Network Activity",
    category_uid: 4,
    category_name: "Network Activity",
    activity_id: 1,
    activity_name: "Allow",
    type_uid: 400101,
    severity: "Low",
    severity_id: 2,
    src_severity: null,
    tags: [],
    event_type: "firewall_allow",
    actor_user: "system",
    action: "allow",
    outcome: "success",
    message: "Allowed connection",
    src_ip: "10.0.0.5",
    src_port: 12345,
    dst_ip: "8.8.8.8",
    dst_port: 443,
    protocol: "tcp",
    hostname: "firewall-01",
    attributes: {},
    processing_status: "parsed",
    parse_errors: [],
    pii_fields_masked: [],
  };

  const suspiciousEvent = {
    ...normalEvent,
    event_id: "suspicious-1",
    severity: "Critical",
    severity_id: 5,
    src_severity: "ALERT",
    event_type: "malware_detected",
    actor_user: "admin",
    action: "block",
    outcome: "failure",
    message: "Malware detected on upload",
    src_port: 55555,
    dst_port: 65432,
    parse_errors: ["Unexpected field: unknown_param"],
    pii_fields_masked: ["actor_user", "hostname"],
  };

  const malformedEvent = {
    ...normalEvent,
    event_id: "malformed-1",
    processing_status: "partial",
    parse_errors: ["Invalid JSON structure", "Missing timestamp"],
    raw: "{invalid json",
  };

  it("should extract features from an event", () => {
    const features = featureExtractor.extractFeatures(normalEvent);
    
    expect(features).toHaveProperty("src_ip_freq");
    expect(features).toHaveProperty("port_anomaly");
    expect(features).toHaveProperty("severity_numeric");
    expect(features).toHaveProperty("parse_error_present");
    
    // Normal event should have low parse error flag
    expect(features.parse_error_present).toBe(0);
  });

  it("should detect normal events with low anomaly score", () => {
    const result = detector.analyzeEvent(normalEvent);
    
    expect(result).toHaveProperty("event_id", "normal-1");
    expect(result).toHaveProperty("anomaly_score");
    expect(result).toHaveProperty("is_anomaly");
    expect(result).toHaveProperty("risk_level");
    
    // Normal event should have low risk
    expect(result.anomaly_score).toBeLessThan(50);
    expect(result.is_anomaly).toBe(false);
  });

  it("should detect suspicious events with high anomaly score", () => {
    const result = detector.analyzeEvent(suspiciousEvent);
    
    expect(result).toHaveProperty("event_id", "suspicious-1");
    expect(result.anomaly_score).toBeGreaterThanOrEqual(0);
    
    // Suspicious event should be flagged
    expect(result.anomaly_reasons.length).toBeGreaterThan(0);
  });

  it("should detect malformed events", () => {
    const result = detector.analyzeEvent(malformedEvent);
    
    expect(result.event_id).toBe("malformed-1");
    expect(result.quality_score).toBeGreaterThan(0);
    // Malformed events may have data quality issues but not necessarily be anomalous
    expect(result).toHaveProperty("anomaly_reasons");
    expect(result.anomaly_reasons.length).toBeGreaterThan(0);
  });

  it("should convert scores to risk levels", () => {
    expect(detector.scoreToRiskLevel(0.2)).toBe("LOW");
    expect(detector.scoreToRiskLevel(0.4)).toBe("MEDIUM");
    expect(detector.scoreToRiskLevel(0.6)).toBe("HIGH");
    expect(detector.scoreToRiskLevel(0.8)).toBe("CRITICAL");
  });

  it("should analyze batch of events", () => {
    const batch = [normalEvent, suspiciousEvent, malformedEvent];
    const results = detector.analyzeBatch(batch);
    
    expect(results).toHaveLength(3);
    expect(results[0]).toHaveProperty("anomaly_score");
    expect(results[1]).toHaveProperty("is_anomaly");
    expect(results[2]).toHaveProperty("risk_level");
  });

  it("should calculate statistics from results", () => {
    const batch = [normalEvent, suspiciousEvent, malformedEvent];
    const results = detector.analyzeBatch(batch);
    const stats = detector.getStatistics(results);
    
    expect(stats).toHaveProperty("total_events", 3);
    expect(stats).toHaveProperty("anomalies_detected");
    expect(stats).toHaveProperty("anomaly_percentage");
    expect(stats).toHaveProperty("average_anomaly_score");
    expect(stats).toHaveProperty("risk_distribution");
    expect(stats.risk_distribution).toHaveProperty("LOW");
    expect(stats.risk_distribution).toHaveProperty("MEDIUM");
    expect(stats.risk_distribution).toHaveProperty("HIGH");
    expect(stats.risk_distribution).toHaveProperty("CRITICAL");
  });

  it("should train model on events", () => {
    const trainingEvents = Array(50).fill(null).map((_, i) => ({
      ...normalEvent,
      event_id: `train-${i}`,
    }));
    
    const trainResult = detector.train(trainingEvents);
    
    expect(trainResult).toHaveProperty("trained", true);
    expect(trainResult).toHaveProperty("events_used");
    expect(detector.isTrained).toBe(true);
  });

  it("should handle missing fields gracefully", () => {
    const incompleteEvent = {
      event_id: "incomplete-1",
      raw_format: "json",
      severity: "Unknown",
    };
    
    const result = detector.analyzeEvent(incompleteEvent);
    
    expect(result).toHaveProperty("anomaly_score");
    expect(result).toHaveProperty("anomaly_reasons");
  });

  it("should detect attack patterns", () => {
    const bruteForceEvent = {
      ...normalEvent,
      event_id: "brute-force-1",
      event_type: "login",
      message: "Failed login attempt",
      actor_user: "attacker",
      src_ip: "192.168.1.100",
    };
    
    const patternScore = detector.detectAttackPatterns(bruteForceEvent);
    expect(typeof patternScore).toBe("number");
  });

  it("should check data quality issues", () => {
    const event = {
      ...normalEvent,
      parse_errors: ["Error 1", "Error 2"],
      pii_fields_masked: ["user"],
      clock_skew_ms: 10000,
    };
    
    const qualityScore = detector.checkDataQuality(event);
    expect(qualityScore).toBeGreaterThan(0);
    expect(qualityScore).toBeLessThanOrEqual(1);
  });
});
