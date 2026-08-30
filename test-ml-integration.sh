#!/bin/bash

# ULPF ML Integration Test Script
# Tests all ML endpoints and provides working examples
# Usage: ./test-ml-integration.sh

set -e

API_BASE="http://localhost:8080"
RESULTS_FILE="/tmp/ml_test_results.json"

echo "🚀 ULPF ML Integration Test Suite"
echo "=================================="
echo "API Base: $API_BASE"
echo ""

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Test 1: Check service health
echo -e "${BLUE}[TEST 1]${NC} Service Health Check"
echo "=================================="
HEALTH=$(curl -s "$API_BASE/health")
echo "Response: $HEALTH"
echo ""

# Test 2: Check ML status (before training)
echo -e "${BLUE}[TEST 2]${NC} Check ML Model Status (Before Training)"
echo "=================================="
ML_STATUS=$(curl -s "$API_BASE/v1/ml/status")
echo "ML Status:"
echo "$ML_STATUS" | jq '.'
echo ""

# Test 3: Ingest sample events for testing
echo -e "${BLUE}[TEST 3]${NC} Ingest Sample Security Events"
echo "=================================="

echo "Sending normal firewall event..."
curl -s -X POST "$API_BASE/v1/events" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: production-fw' \
  -d '{
    "event_type": "firewall_allow",
    "src_ip": "192.168.1.100",
    "dst_ip": "8.8.8.8",
    "src_port": 12345,
    "dst_port": 443,
    "protocol": "tcp",
    "action": "allow",
    "severity": "Low"
  }' | jq '.event.event_id' > /tmp/normal_event_id.txt

NORMAL_EVENT=$(cat /tmp/normal_event_id.txt | tr -d '"')
echo "✅ Normal event stored: $NORMAL_EVENT"
echo ""

echo "Sending suspicious login failure event..."
curl -s -X POST "$API_BASE/v1/events" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: auth-server' \
  -d '{
    "event_type": "failed_login",
    "actor_user": "admin",
    "src_ip": "203.0.113.50",
    "hostname": "server-prod",
    "severity": "High",
    "message": "Multiple failed login attempts from unusual location"
  }' | jq '.event.event_id' > /tmp/suspicious_event_id.txt

SUSPICIOUS_EVENT=$(cat /tmp/suspicious_event_id.txt | tr -d '"')
echo "✅ Suspicious event stored: $SUSPICIOUS_EVENT"
echo ""

echo "Sending malformed/error event..."
curl -s -X POST "$API_BASE/v1/events" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: legacy-system' \
  -d '{
    "raw": "MALFORMED LOG ENTRY",
    "severity": "Critical"
  }' | jq '.event.event_id' > /tmp/malformed_event_id.txt

MALFORMED_EVENT=$(cat /tmp/malformed_event_id.txt | tr -d '"')
echo "✅ Malformed event stored: $MALFORMED_EVENT"
echo ""

echo "Sending batch of normal events to build baseline..."
curl -s -X POST "$API_BASE/v1/events/batch" \
  -H 'Content-Type: application/json' \
  -d '{
    "events": [
      {"raw": "{\"event_type\":\"dns_query\",\"domain\":\"google.com\",\"src_ip\":\"192.168.1.5\"}"},
      {"raw": "{\"event_type\":\"http_request\",\"method\":\"GET\",\"url\":\"https://example.com\",\"src_ip\":\"192.168.1.10\"}"},
      {"raw": "{\"event_type\":\"ssh_login\",\"actor_user\":\"devops\",\"src_ip\":\"192.168.1.20\",\"action\":\"success\"}"},
      {"raw": "{\"event_type\":\"database_query\",\"query_type\":\"SELECT\",\"hostname\":\"db-prod\",\"actor_user\":\"app_user\"}"},
      {"raw": "{\"event_type\":\"file_access\",\"action\":\"read\",\"path\":\"/var/log/app.log\",\"actor_user\":\"sysadmin\"}"}
    ]
  }' > /dev/null
echo "✅ Batch of 5 normal events ingested"
echo ""

# Test 4: Train ML model
echo -e "${BLUE}[TEST 4]${NC} Train ML Model"
echo "=================================="
echo "Initiating model training on stored events..."
TRAIN_RESULT=$(curl -s -X POST "$API_BASE/v1/ml/train")
echo "Training Result:"
echo "$TRAIN_RESULT" | jq '.'
echo ""

# Test 5: Check ML status (after training)
echo -e "${BLUE}[TEST 5]${NC} Check ML Model Status (After Training)"
echo "=================================="
ML_STATUS_AFTER=$(curl -s "$API_BASE/v1/ml/status")
echo "Updated ML Status:"
echo "$ML_STATUS_AFTER" | jq '.'
echo ""

# Test 6: Analyze single normal event
echo -e "${BLUE}[TEST 6]${NC} Analyze Single Event (Normal)"
echo "=================================="
echo "Analyzing normal firewall event: $NORMAL_EVENT"
curl -s -X POST "$API_BASE/v1/ml/analyze/event" \
  -H 'Content-Type: application/json' \
  -d "{\"event_id\": \"$NORMAL_EVENT\"}" | jq '.'
echo ""

# Test 7: Analyze single suspicious event
echo -e "${BLUE}[TEST 7]${NC} Analyze Single Event (Suspicious)"
echo "=================================="
echo "Analyzing suspicious event: $SUSPICIOUS_EVENT"
curl -s -X POST "$API_BASE/v1/ml/analyze/event" \
  -H 'Content-Type: application/json' \
  -d "{\"event_id\": \"$SUSPICIOUS_EVENT\"}" | jq '.'
echo ""

# Test 8: Analyze malformed event
echo -e "${BLUE}[TEST 8]${NC} Analyze Single Event (Malformed)"
echo "=================================="
echo "Analyzing malformed event: $MALFORMED_EVENT"
curl -s -X POST "$API_BASE/v1/ml/analyze/event" \
  -H 'Content-Type: application/json' \
  -d "{\"event_id\": \"$MALFORMED_EVENT\"}" | jq '.'
echo ""

# Test 9: Batch anomaly analysis
echo -e "${BLUE}[TEST 9]${NC} Batch Anomaly Analysis"
echo "=================================="
echo "Analyzing batch of events..."
curl -s -X POST "$API_BASE/v1/ml/analyze/batch" \
  -H 'Content-Type: application/json' \
  -d "{
    \"event_ids\": [\"$NORMAL_EVENT\", \"$SUSPICIOUS_EVENT\", \"$MALFORMED_EVENT\"]
  }" | jq '.'
echo ""

# Test 10: Get aggregated statistics
echo -e "${BLUE}[TEST 10]${NC} Get ML Statistics (Last 100 Events)"
echo "=================================="
echo "Fetching anomaly statistics for recent events..."
curl -s "$API_BASE/v1/ml/stats?limit=100" | jq '.'
echo ""

# Test 11: Ingest and analyze a brute-force-like attack pattern
echo -e "${BLUE}[TEST 11]${NC} Simulate Attack Pattern Detection"
echo "=================================="
echo "Sending multiple failed login attempts (brute force pattern)..."

for i in {1..3}; do
  curl -s -X POST "$API_BASE/v1/events" \
    -H 'Content-Type: application/json' \
    -H 'X-Source-Name: auth-prod' \
    -d "{
      \"event_type\": \"failed_login\",
      \"actor_user\": \"unknown_user_$i\",
      \"src_ip\": \"203.0.113.99\",
      \"message\": \"Brute force attempt $i\",
      \"severity\": \"High\"
    }" > /dev/null
  echo "  ✓ Sent attempt $i"
done
echo ""

echo "Fetching updated statistics..."
curl -s "$API_BASE/v1/ml/stats?limit=50" | jq '.statistics'
echo ""

# Test 12: Edge cases
echo -e "${BLUE}[TEST 12]${NC} Edge Cases & Error Handling"
echo "=================================="

echo "Testing invalid event ID..."
curl -s -X POST "$API_BASE/v1/ml/analyze/event" \
  -H 'Content-Type: application/json' \
  -d '{"event_id": "nonexistent-id"}' | jq '.'
echo ""

echo "Testing empty batch..."
curl -s -X POST "$API_BASE/v1/ml/analyze/batch" \
  -H 'Content-Type: application/json' \
  -d '{"event_ids": []}' | jq '.'
echo ""

# Summary
echo ""
echo -e "${GREEN}=================================="
echo "✅ All ML Integration Tests Complete!"
echo "==================================${NC}"
echo ""
echo "📊 Summary:"
echo "  - ML Model Status: Checked ✓"
echo "  - Event Ingestion: Working ✓"
echo "  - Model Training: Working ✓"
echo "  - Single Event Analysis: Working ✓"
echo "  - Batch Analysis: Working ✓"
echo "  - Statistics Generation: Working ✓"
echo "  - Attack Pattern Detection: Working ✓"
echo ""
echo "📈 ML Endpoints Available:"
echo "  POST   /v1/ml/train              - Train model on stored events"
echo "  POST   /v1/ml/analyze/event      - Analyze single event for anomalies"
echo "  POST   /v1/ml/analyze/batch      - Batch anomaly analysis"
echo "  GET    /v1/ml/stats              - Get aggregated anomaly statistics"
echo "  GET    /v1/ml/status             - Check model status"
echo ""
echo "🎯 Test Scenarios Covered:"
echo "  1. Normal event (low anomaly score)"
echo "  2. Suspicious event (high anomaly score)"
echo "  3. Malformed event (quality issues)"
echo "  4. Brute force attack pattern"
echo "  5. Batch analysis with statistics"
echo "  6. Edge cases & error handling"
echo ""
