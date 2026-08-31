/**
 * Anomaly Detection Engine for ULPF
 * Uses Isolation Forest-inspired statistical methods + pattern matching
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FeatureExtractor } from './ml-features.js';

function normalizeStoragePath(storagePath) {
  const rawPath = String(storagePath || 'data/ml-model-state.json');

  if (rawPath.startsWith('file:')) {
    return fileURLToPath(rawPath);
  }

  if (rawPath.startsWith('/')) {
    const drivePath = rawPath.match(/^\/([A-Za-z]:)/);
    if (drivePath) {
      return drivePath[1] + rawPath.slice(3);
    }
  }

  if (/^[A-Za-z]:[\\/]/.test(rawPath)) {
    return rawPath;
  }

  return resolve(process.cwd(), rawPath);
}

export class AnomalyDetector {
  constructor(options = {}) {
    this.featureExtractor = new FeatureExtractor();
    this.anomalyThreshold = options.threshold || 0.65; // 0-1 scale
    this.storagePath = normalizeStoragePath(options.storagePath || 'data/ml-model-state.json');
    this.trainingData = [];
    this.featureMeans = null;
    this.featureStdDevs = null;
    this.isTrained = false;
    this.windowSize = options.windowSize || 500;
    this.loadPersistedState();

    // Known attack patterns (simple signature-based detection)
    this.attackPatterns = {
      bruteForce: {
        keywords: ['login', 'failed', 'denied', 'authentication'],
        requiredFields: ['actor_user', 'src_ip'],
        weight: 0.3,
      },
      portScan: {
        keywords: ['port', 'denied', 'firewall'],
        requiredFields: ['src_ip', 'dst_port'],
        weight: 0.35,
      },
      dataExfil: {
        keywords: ['data', 'transfer', 'upload', 'egress'],
        requiredFields: ['bytes_sent', 'dst_ip'],
        weight: 0.4,
      },
      privilegeEscalation: {
        keywords: ['admin', 'root', 'privilege', 'sudo'],
        requiredFields: ['actor_user', 'action'],
        weight: 0.35,
      },
      malware: {
        keywords: ['malware', 'virus', 'trojan', 'suspicious', 'exploit'],
        requiredFields: ['hostname', 'action'],
        weight: 0.5,
      },
    };
  }

  /**
   * Analyze a single event for anomalies
   * @param {Object} event - CSE event to analyze
   * @returns {Object} Anomaly result with score and details
   */
  analyzeEvent(event) {
    // Extract features
    const features = this.featureExtractor.extractFeatures(event);
    
    // Calculate statistical anomaly score
    const statisticalScore = this.calculateStatisticalScore(features);
    
    // Check for known attack patterns
    const patternScore = this.detectAttackPatterns(event);
    
    // Check for data quality issues
    const qualityScore = this.checkDataQuality(event);
    
    // Combine scores (weighted)
    const combinedScore = (
      statisticalScore * 0.5 +
      patternScore * 0.3 +
      qualityScore * 0.2
    );

    const isAnomaly = combinedScore >= this.anomalyThreshold;
    
    return {
      event_id: event.event_id,
      anomaly_score: Math.round(combinedScore * 100),
      is_anomaly: isAnomaly,
      confidence: Math.round(Math.min(combinedScore, 1.0) * 100),
      statistical_score: Math.round(statisticalScore * 100),
      pattern_score: Math.round(patternScore * 100),
      quality_score: Math.round(qualityScore * 100),
      anomaly_reasons: this.explainAnomaly(event, combinedScore, statisticalScore, patternScore, qualityScore),
      risk_level: this.scoreToRiskLevel(combinedScore),
      features: features,
    };
  }

  /**
   * Calculate statistical anomaly score using Z-score and IQR methods
   */
  calculateStatisticalScore(features) {
    if (!this.isTrained) {
      // If not trained, use simple heuristics
      return this.calculateSimpleScore(features);
    }

    let anomalyScore = 0;
    let count = 0;

    for (const [key, value] of Object.entries(features)) {
      if (typeof value === 'number') {
        const mean = this.featureMeans[key] || 0.5;
        const stdDev = this.featureStdDevs[key] || 0.2;
        
        // Z-score
        const zScore = Math.abs((value - mean) / (stdDev + 0.01));
        // Normalize to 0-1
        const normalized = Math.min(zScore / 3, 1.0);
        anomalyScore += normalized;
        count++;
      }
    }

    return count > 0 ? anomalyScore / count : 0.5;
  }

  /**
   * Calculate simple anomaly score based on feature ranges
   */
  calculateSimpleScore(features) {
    let anomalyScore = 0;
    
    // IP frequency anomalies
    anomalyScore += Math.abs(features.src_ip_freq - 0.5) * 0.1;
    anomalyScore += Math.abs(features.dst_ip_freq - 0.5) * 0.1;
    
    // Port anomalies
    anomalyScore += features.port_anomaly * 0.15;
    
    // Protocol consistency
    anomalyScore += features.protocol_match * 0.1;
    
    // Severity spike
    if (features.severity_numeric > 0.6) {
      anomalyScore += features.severity_numeric * 0.15;
    }
    
    // Time lag
    if (features.ingestion_lag_ms > 5) {
      anomalyScore += Math.min(features.ingestion_lag_ms / 100, 0.1);
    }
    
    // Parse errors
    anomalyScore += features.parse_error_present * 0.15;
    
    // Missing fields
    anomalyScore += features.missing_fields_count * 0.1;

    return Math.min(anomalyScore, 1.0);
  }

  /**
   * Detect known attack patterns
   */
  detectAttackPatterns(event) {
    let maxPatternScore = 0;
    const detectedPatterns = [];

    for (const [patternName, pattern] of Object.entries(this.attackPatterns)) {
      const hasKeywords = pattern.keywords.some(keyword =>
        JSON.stringify(event).toLowerCase().includes(keyword.toLowerCase())
      );

      const hasFields = pattern.requiredFields.every(field => {
        const value = this.getNestedValue(event, field);
        return value && value !== 'unknown' && value !== null;
      });

      if (hasKeywords && hasFields) {
        detectedPatterns.push(patternName);
        maxPatternScore = Math.max(maxPatternScore, pattern.weight);
      }
    }

    return maxPatternScore;
  }

  /**
   * Check for data quality issues
   */
  checkDataQuality(event) {
    let qualityScore = 0;

    // Parse errors indicate potential issues
    if (event.parse_errors && event.parse_errors.length > 0) {
      qualityScore += 0.3;
    }

    // PII masking might indicate sensitive content
    if (event.pii_fields_masked && event.pii_fields_masked.length > 0) {
      qualityScore += 0.1;
    }

    // Unknown severity
    if (event.severity === 'Unknown') {
      qualityScore += 0.15;
    }

    // Clock skew indicates time synchronization issues
    if (Math.abs(event.clock_skew_ms) > 5000) {
      qualityScore += 0.2;
    }

    return Math.min(qualityScore, 1.0);
  }

  /**
   * Generate human-readable anomaly explanations
   */
  explainAnomaly(event, combinedScore, statScore, patternScore, qualityScore) {
    const reasons = [];

    if (combinedScore < this.anomalyThreshold) {
      return ['Normal event behavior'];
    }

    if (patternScore > 0.3) {
      reasons.push('Detected known attack pattern');
    }

    if (statScore > 0.6) {
      reasons.push('Unusual network/event characteristics');
    }

    if (qualityScore > 0.3) {
      reasons.push('Data quality concerns detected');
    }

    if (!this.featureExtractor.isCommonFormat(event.raw_format)) {
      reasons.push('Uncommon log format');
    }

    if (event.parse_errors && event.parse_errors.length > 0) {
      reasons.push(`Parsing errors: ${event.parse_errors.join(', ')}`);
    }

    if (event.severity === 'Critical' || event.severity === 'High') {
      reasons.push(`High severity event: ${event.severity}`);
    }

    return reasons.length > 0 ? reasons : ['Anomaly detected'];
  }

  /**
   * Convert anomaly score to risk level
   */
  scoreToRiskLevel(score) {
    if (score < 0.3) return 'LOW';
    if (score < 0.5) return 'MEDIUM';
    if (score < 0.7) return 'HIGH';
    return 'CRITICAL';
  }

  saveState() {
    try {
      const storageDir = dirname(this.storagePath);
      if (storageDir && storageDir !== '.') {
        mkdirSync(storageDir, { recursive: true });
      }

      const payload = {
        isTrained: this.isTrained,
        anomalyThreshold: this.anomalyThreshold,
        featureMeans: this.featureMeans,
        featureStdDevs: this.featureStdDevs,
        trainingData: this.trainingData.slice(-5000),
        savedAt: new Date().toISOString(),
      };

      writeFileSync(this.storagePath, JSON.stringify(payload, null, 2));
    } catch (error) {
      console.warn('ML state persistence failed:', error.message);
    }
  }

  loadPersistedState() {
    try {
      if (!existsSync(this.storagePath)) {
        return;
      }

      const persisted = JSON.parse(readFileSync(this.storagePath, 'utf8'));
      if (Array.isArray(persisted.trainingData) && persisted.trainingData.length > 0) {
        this.trainingData = persisted.trainingData;
      }

      if (persisted.featureMeans) {
        this.featureMeans = persisted.featureMeans;
      }

      if (persisted.featureStdDevs) {
        this.featureStdDevs = persisted.featureStdDevs;
      }

      if (typeof persisted.anomalyThreshold === 'number') {
        this.anomalyThreshold = persisted.anomalyThreshold;
      }

      this.isTrained = Boolean(persisted.isTrained) || this.trainingData.length > 0;
    } catch (error) {
      console.warn('ML state restore failed, starting fresh:', error.message);
      this.trainingData = [];
      this.featureMeans = null;
      this.featureStdDevs = null;
      this.isTrained = false;
    }
  }

  /**
   * Train the detector on historical data
   */
  train(events) {
    const incoming = Array.isArray(events) ? events : [];
    const seen = new Map();

    for (const event of this.trainingData) {
      const key = event?.event_id || event?.raw_hash || JSON.stringify(event);
      if (key) seen.set(key, event);
    }

    for (const event of incoming) {
      const key = event?.event_id || event?.raw_hash || JSON.stringify(event);
      if (key) seen.set(key, event);
    }

    this.trainingData = Array.from(seen.values()).slice(-5000);

    // Calculate feature statistics
    const allFeatures = this.trainingData.map(e => 
      this.featureExtractor.extractFeatures(e)
    );

    this.featureMeans = {};
    this.featureStdDevs = {};

    // Get all feature keys
    const featureKeys = allFeatures.length > 0 
      ? Object.keys(allFeatures[0]) 
      : [];

    for (const key of featureKeys) {
      const values = allFeatures.map(f => f[key]).filter(v => typeof v === 'number');
      
      if (values.length > 0) {
        const mean = values.reduce((a, b) => a + b, 0) / values.length;
        const variance = values.reduce((sum, v) => sum + Math.pow(v - mean, 2), 0) / values.length;
        const stdDev = Math.sqrt(variance);

        this.featureMeans[key] = mean;
        this.featureStdDevs[key] = stdDev || 0.1;
      }
    }

    this.isTrained = true;
    this.saveState();
    console.log(`✅ ML Model trained on ${this.trainingData.length} events`);
    return {
      trained: true,
      events_used: this.trainingData.length,
      features_learned: featureKeys.length,
    };
  }

  /**
   * Analyze batch of events
   */
  analyzeBatch(events) {
    return events.map(event => this.analyzeEvent(event));
  }

  /**
   * Get anomaly statistics
   */
  getStatistics(results) {
    const total = results.length;
    const anomalies = results.filter(r => r.is_anomaly).length;
    const avgScore = results.reduce((sum, r) => sum + r.anomaly_score, 0) / total;
    
    const riskLevels = {
      LOW: 0,
      MEDIUM: 0,
      HIGH: 0,
      CRITICAL: 0,
    };

    results.forEach(r => {
      riskLevels[r.risk_level]++;
    });

    return {
      total_events: total,
      anomalies_detected: anomalies,
      anomaly_percentage: (anomalies / total * 100).toFixed(2),
      average_anomaly_score: avgScore.toFixed(2),
      risk_distribution: riskLevels,
      model_trained: this.isTrained,
    };
  }

  /**
   * Helper to access nested object values
   */
  getNestedValue(obj, path) {
    return path.split('.').reduce((current, prop) => current?.[prop], obj);
  }
}

export default AnomalyDetector;
