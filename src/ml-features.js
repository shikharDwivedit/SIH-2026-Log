/**
 * Feature Extraction for ML-based Anomaly Detection
 * Extracts relevant features from CSE events for ML analysis
 */

export class FeatureExtractor {
  constructor() {
    this.ipCache = new Map();
    this.portCache = new Map();
    this.protocolCache = new Map();
    this.actorCache = new Map();
    this.eventTypeCache = new Map();
  }

  /**
   * Extract features from a CSE event
   * @param {Object} event - Canonical Security Event
   * @returns {Object} Feature vector for ML
   */
  extractFeatures(event) {
    const features = {
      // Network features
      src_ip_freq: this.getIpFrequency(event.src_ip),
      dst_ip_freq: this.getIpFrequency(event.dst_ip),
      port_anomaly: this.portAnomalyScore(event.src_port, event.dst_port, event.protocol),
      protocol_match: this.protocolConsistency(event.protocol),

      // Time features
      ingestion_lag_ms: this.calculateIngestionLag(event.observed_at, event.ingested_at),
      clock_skew_normalized: Math.abs(event.clock_skew_ms) / 1000,

      // Severity features
      severity_numeric: this.severityToNumeric(event.severity),
      src_severity_present: event.src_severity ? 1 : 0,

      // Actor features
      actor_user_freq: this.getActorFrequency(event.actor_user),
      actor_type_encoded: this.encodeActorType(event.actor_type),

      // Event features
      event_type_freq: this.getEventTypeFrequency(event.type_uid),
      category_uid_freq: this.getCategoryFrequency(event.category_uid),
      parse_error_present: event.parse_errors?.length > 0 ? 1 : 0,

      // Source features
      raw_format_common: this.isCommonFormat(event.raw_format) ? 0 : 1,
      raw_size: Math.log(event.raw?.length || 1),

      // Data quality
      missing_fields_count: this.countMissingFields(event),
      attribute_count: Object.keys(event.attributes || {}).length,
    };

    return features;
  }

  /**
   * Get frequency of an IP address (0-1 scale)
   * Higher = more common = less anomalous
   */
  getIpFrequency(ip) {
    if (!ip) return 0.5; // Unknown
    const count = (this.ipCache.get(ip) || 0) + 1;
    this.ipCache.set(ip, count);
    // Normalize to 0-1 (cap at 100 occurrences)
    return Math.min(count / 100, 1.0);
  }

  /**
   * Port anomaly score
   * Flags unusual port combinations
   */
  portAnomalyScore(srcPort, dstPort, protocol) {
    if (!srcPort || !dstPort) return 0.5;

    // Common protocol-port mappings
    const commonPorts = {
      tcp: [80, 443, 22, 23, 3306, 5432, 8080, 8443, 25, 587, 53],
      udp: [53, 123, 161, 162, 67, 68, 5353],
    };

    const proto = (protocol || 'tcp').toLowerCase();
    const commonList = commonPorts[proto] || commonPorts.tcp;

    // If both ports are common, low anomaly
    const srcCommon = commonList.includes(Number(srcPort));
    const dstCommon = commonList.includes(Number(dstPort));

    if (srcCommon && dstCommon) return 0.1;
    if (!srcCommon && !dstCommon) return 0.8; // Both unusual = suspicious
    return 0.4;
  }

  /**
   * Protocol consistency
   * Checks if protocol matches typical patterns
   */
  protocolConsistency(protocol) {
    const validProtocols = ['tcp', 'udp', 'icmp', 'https', 'http', 'ssh', 'dns'];
    if (!protocol) return 0.5;
    return validProtocols.includes(protocol.toLowerCase()) ? 0.2 : 0.8;
  }

  /**
   * Calculate time lag between observed and ingested
   */
  calculateIngestionLag(observedAt, ingestedAt) {
    try {
      const observed = new Date(observedAt).getTime();
      const ingested = new Date(ingestedAt).getTime();
      return Math.abs(ingested - observed) / 1000; // In seconds
    } catch {
      return 0;
    }
  }

  /**
   * Map severity string to numeric score
   */
  severityToNumeric(severity) {
    const severityMap = {
      'Unknown': 0,
      'Informational': 1,
      'Low': 2,
      'Medium': 3,
      'High': 4,
      'Critical': 5,
    };
    return (severityMap[severity] || 0) / 5; // Normalize to 0-1
  }

  /**
   * Get actor frequency
   */
  getActorFrequency(actor) {
    if (!actor) return 0.5;
    const count = (this.actorCache.get(actor) || 0) + 1;
    this.actorCache.set(actor, count);
    return Math.min(count / 50, 1.0);
  }

  /**
   * Encode actor type
   */
  encodeActorType(actorType) {
    const types = { 'user': 0.2, 'process': 0.4, 'service': 0.1, 'unknown': 0.8 };
    return types[actorType] || 0.6;
  }

  /**
   * Get event type frequency
   */
  getEventTypeFrequency(typeUid) {
    if (!typeUid) return 0.5;
    const count = (this.eventTypeCache.get(typeUid) || 0) + 1;
    this.eventTypeCache.set(typeUid, count);
    return Math.min(count / 100, 1.0);
  }

  /**
   * Get category frequency
   */
  getCategoryFrequency(categoryUid) {
    if (!categoryUid) return 0.5;
    // Simplified: common categories are less suspicious
    const commonCategories = [1001, 1007, 3002, 4001, 4003]; // File, Process, Auth, Network, DNS
    return commonCategories.includes(categoryUid) ? 0.1 : 0.6;
  }

  /**
   * Check if format is common
   */
  isCommonFormat(rawFormat) {
    const commonFormats = ['json', 'syslog', 'cef', 'text'];
    return commonFormats.includes((rawFormat || '').toLowerCase());
  }

  /**
   * Count missing critical fields
   */
  countMissingFields(event) {
    const criticalFields = ['event_id', 'observed_at', 'source_name', 'raw'];
    let missing = 0;
    for (const field of criticalFields) {
      if (!event[field]) missing++;
    }
    return missing / criticalFields.length;
  }

  /**
   * Reset feature cache periodically (sliding window)
   */
  resetCache(windowSize = 1000) {
    if (this.ipCache.size > windowSize) {
      // Keep only top 50% by frequency
      const sorted = Array.from(this.ipCache.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, windowSize / 2);
      this.ipCache = new Map(sorted);
    }
    // Similar for other caches
    if (this.actorCache.size > windowSize) {
      const sorted = Array.from(this.actorCache.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, windowSize / 2);
      this.actorCache = new Map(sorted);
    }
  }
}

export default FeatureExtractor;
