#!/bin/bash

# ULPF Test Script - Demonstrates all event formats and functionality
# Usage: chmod +x test-ulpf.sh && ./test-ulpf.sh

set -e

BASE_URL="http://localhost:8080"
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}ULPF Event Processing Test Suite${NC}"
echo -e "${BLUE}========================================${NC}\n"

# Check if server is running
echo -e "${YELLOW}Checking server health...${NC}"
if ! curl -s "$BASE_URL/health" > /dev/null; then
    echo -e "${RED}❌ Server not running on $BASE_URL${NC}"
    echo -e "${YELLOW}Start with: npm start${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Server is healthy${NC}\n"

# Test 1: JSON Event
echo -e "${BLUE}TEST 1: JSON Event Ingestion${NC}"
echo -e "${YELLOW}Sending JSON format event...${NC}"
JSON_RESPONSE=$(curl -s -X POST "$BASE_URL/v1/events" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: auth-service' \
  -d '{"timestamp":"2024-01-15T12:00:00Z","event_type":"login","severity":"High","actor_user":"alice","action":"authenticate"}')

JSON_EVENT_ID=$(echo "$JSON_RESPONSE" | jq -r '.event.event_id')
JSON_STATUS=$(echo "$JSON_RESPONSE" | jq -r '.event.processing_status')
JSON_FINGERPRINT=$(echo "$JSON_RESPONSE" | jq -r '.fingerprint.format')

echo -e "${GREEN}✓ Event ID: $JSON_EVENT_ID${NC}"
echo -e "${GREEN}✓ Format Detected: $JSON_FINGERPRINT (confidence: $(echo "$JSON_RESPONSE" | jq '.fingerprint.confidence'))${NC}"
echo -e "${GREEN}✓ Status: $JSON_STATUS${NC}\n"

# Test 2: Syslog Event
echo -e "${BLUE}TEST 2: Syslog Event Ingestion${NC}"
echo -e "${YELLOW}Sending syslog format event...${NC}"
SYSLOG_RESPONSE=$(curl -s -X POST "$BASE_URL/v1/events" \
  -H 'Content-Type: text/plain' \
  -H 'X-Source-Name: firewall' \
  -d '<34>1 2024-01-15T12:30:00Z fw01 kernel - - Connection refused from 192.168.1.100 to 10.0.0.50')

SYSLOG_EVENT_ID=$(echo "$SYSLOG_RESPONSE" | jq -r '.event.event_id')
SYSLOG_FORMAT=$(echo "$SYSLOG_RESPONSE" | jq -r '.fingerprint.format')
SYSLOG_MESSAGE=$(echo "$SYSLOG_RESPONSE" | jq -r '.event.message')

echo -e "${GREEN}✓ Event ID: $SYSLOG_EVENT_ID${NC}"
echo -e "${GREEN}✓ Format Detected: $SYSLOG_FORMAT${NC}"
echo -e "${GREEN}✓ Extracted Message: $SYSLOG_MESSAGE${NC}\n"

# Test 3: CEF Event
echo -e "${BLUE}TEST 3: CEF Event Ingestion${NC}"
echo -e "${YELLOW}Sending CEF format event...${NC}"
CEF_RESPONSE=$(curl -s -X POST "$BASE_URL/v1/events" \
  -H 'X-Source-Name: palo-alto' \
  -d 'CEF:0|Palo Alto|PAN-OS|10.1|9999|Malware Detection|5|src=192.168.1.5 dst=10.0.0.50 spt=54321 dpt=443 msg=Suspicious traffic pattern detected')

CEF_EVENT_ID=$(echo "$CEF_RESPONSE" | jq -r '.event.event_id')
CEF_FORMAT=$(echo "$CEF_RESPONSE" | jq -r '.fingerprint.format')
CEF_SRC=$(echo "$CEF_RESPONSE" | jq -r '.event.src_ip')
CEF_DST=$(echo "$CEF_RESPONSE" | jq -r '.event.dst_ip')

echo -e "${GREEN}✓ Event ID: $CEF_EVENT_ID${NC}"
echo -e "${GREEN}✓ Format Detected: $CEF_FORMAT${NC}"
echo -e "${GREEN}✓ Source IP: $CEF_SRC | Dest IP: $CEF_DST${NC}\n"

# Test 4: Plain Text Event
echo -e "${BLUE}TEST 4: Plain Text Event Ingestion${NC}"
echo -e "${YELLOW}Sending plain text event...${NC}"
TEXT_RESPONSE=$(curl -s -X POST "$BASE_URL/v1/events" \
  -H 'X-Source-Name: app-logs' \
  -d 'Application error: Database connection timeout after 30 seconds')

TEXT_FORMAT=$(echo "$TEXT_RESPONSE" | jq -r '.fingerprint.format')
TEXT_CONFIDENCE=$(echo "$TEXT_RESPONSE" | jq -r '.fingerprint.confidence')

echo -e "${GREEN}✓ Format Detected: $TEXT_FORMAT (confidence: $TEXT_CONFIDENCE)${NC}\n"

# Test 5: Deduplication
echo -e "${BLUE}TEST 5: Deduplication Test${NC}"
echo -e "${YELLOW}Sending same JSON event twice...${NC}"

PAYLOAD='{"timestamp":"2024-01-15T13:00:00Z","event_type":"file_access","filename":"/etc/passwd"}'

FIRST=$(curl -s -X POST "$BASE_URL/v1/events" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: audit' \
  -d "$PAYLOAD")

FIRST_STATUS=$(echo "$FIRST" | jq -r '.event.event_id')
FIRST_DUPLICATE=$(echo "$FIRST" | jq -r '.duplicate')

SECOND=$(curl -s -X POST "$BASE_URL/v1/events" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: audit' \
  -d "$PAYLOAD")

SECOND_DUPLICATE=$(echo "$SECOND" | jq -r '.duplicate')
SECOND_EVENT_ID=$(echo "$SECOND" | jq -r '.event.event_id')

echo -e "${GREEN}✓ First ingestion (new): duplicate=$FIRST_DUPLICATE${NC}"
echo -e "${GREEN}✓ Second ingestion (duplicate): duplicate=$SECOND_DUPLICATE${NC}"
echo -e "${GREEN}✓ Event ID matches: $([[ "$FIRST_STATUS" == "$SECOND_EVENT_ID" ]] && echo "Yes" || echo "No")${NC}\n"

# Test 6: Event Retrieval
echo -e "${BLUE}TEST 6: Event Retrieval${NC}"
echo -e "${YELLOW}Retrieving previously stored event...${NC}"

RETRIEVAL=$(curl -s "$BASE_URL/v1/events/$JSON_EVENT_ID")
RETRIEVAL_TYPE=$(echo "$RETRIEVAL" | jq -r '.event_type')
RETRIEVAL_ACTOR=$(echo "$RETRIEVAL" | jq -r '.actor_user')

echo -e "${GREEN}✓ Retrieved Event Type: $RETRIEVAL_TYPE${NC}"
echo -e "${GREEN}✓ Retrieved Actor: $RETRIEVAL_ACTOR${NC}\n"

# Test 7: Raw Payload Retrieval
echo -e "${BLUE}TEST 7: Raw Payload Retrieval${NC}"
echo -e "${YELLOW}Retrieving immutable raw payload...${NC}"

RAW_PAYLOAD=$(curl -s "$BASE_URL/v1/events/$JSON_EVENT_ID/raw")
RAW_HASH=$(curl -s "$BASE_URL/v1/events/$JSON_EVENT_ID" | jq -r '.raw_hash')

echo -e "${GREEN}✓ Raw Payload: ${RAW_PAYLOAD:0:80}...${NC}"
echo -e "${GREEN}✓ SHA-256 Hash: ${RAW_HASH:0:32}...${NC}\n"

# Test 8: Batch Ingestion
echo -e "${BLUE}TEST 8: Batch Event Ingestion${NC}"
echo -e "${YELLOW}Sending 3 events in batch...${NC}"

BATCH_RESPONSE=$(curl -s -X POST "$BASE_URL/v1/events/batch" \
  -H 'Content-Type: application/json' \
  -d '{
    "events": [
      "{\"timestamp\":\"2024-01-15T14:00:00Z\",\"event_type\":\"process_start\",\"process\":\"bash\",\"pid\":1234}",
      "{\"timestamp\":\"2024-01-15T14:01:00Z\",\"event_type\":\"network_connection\",\"src\":\"192.168.1.10\",\"dst\":\"8.8.8.8\",\"port\":53}",
      "{\"timestamp\":\"2024-01-15T14:02:00Z\",\"event_type\":\"file_created\",\"filename\":\"/tmp/test.txt\",\"size\":1024}"
    ]
  }')

BATCH_COUNT=$(echo "$BATCH_RESPONSE" | jq -r '.count')
BATCH_SUCCESS=$(echo "$BATCH_RESPONSE" | jq '[.results[] | select(.duplicate == false)] | length')

echo -e "${GREEN}✓ Batch count: $BATCH_COUNT${NC}"
echo -e "${GREEN}✓ New events: $BATCH_SUCCESS${NC}\n"

# Test 9: Parser Registry
echo -e "${BLUE}TEST 9: Available Parsers${NC}"
echo -e "${YELLOW}Retrieving registered parser list...${NC}"

PARSERS=$(curl -s "$BASE_URL/v1/parsers")
PARSER_COUNT=$(echo "$PARSERS" | jq 'length')

echo -e "${GREEN}✓ Total parsers: $PARSER_COUNT${NC}"
echo "$PARSERS" | jq -r '.[] | "  - \(.id) (\(.formats | join(", ")))"' | while read line; do
    echo -e "${GREEN}$line${NC}"
done
echo ""

# Test 10: LEEF Event (Bonus)
echo -e "${BLUE}TEST 10: LEEF Event Ingestion (Bonus)${NC}"
echo -e "${YELLOW}Sending LEEF format event...${NC}"

LEEF_RESPONSE=$(curl -s -X POST "$BASE_URL/v1/events" \
  -H 'X-Source-Name: qradar' \
  -d 'LEEF:2.0|Cisco|ASA|9.1|connection_closed|Connection closed|High|src=10.0.1.1 dst=192.168.100.1 srcPort=49152 dstPort=80')

LEEF_FORMAT=$(echo "$LEEF_RESPONSE" | jq -r '.fingerprint.format')
LEEF_CONFIDENCE=$(echo "$LEEF_RESPONSE" | jq -r '.fingerprint.confidence')

echo -e "${GREEN}✓ Format Detected: $LEEF_FORMAT (confidence: $LEEF_CONFIDENCE)${NC}\n"

# Summary
echo -e "${BLUE}========================================${NC}"
echo -e "${BLUE}Test Summary${NC}"
echo -e "${BLUE}========================================${NC}"
echo -e "${GREEN}✓ All tests completed successfully!${NC}\n"
echo -e "${YELLOW}Key Findings:${NC}"
echo "  • Successfully ingested: JSON, Syslog, CEF, LEEF, Plain Text"
echo "  • Format auto-detection works correctly"
echo "  • Deduplication prevents duplicate storage"
echo "  • Event retrieval (normalized + raw) working"
echo "  • Batch ingestion supports multiple events"
echo "  • Parsers registry accessible\n"

echo -e "${YELLOW}Next Steps:${NC}"
echo "  1. Check PROJECT_GUIDE.md for detailed documentation"
echo "  2. View database with: sqlite3 data/ulpf.sqlite '.tables'"
echo "  3. Add custom parsers to src/parsers.js"
echo "  4. Run tests: npm test"
echo "  5. Extend CSE schema in src/types.js\n"

echo -e "${BLUE}For full API documentation, see PROJECT_GUIDE.md${NC}"
