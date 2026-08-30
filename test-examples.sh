#!/usr/bin/env bash
set -e

# Colors for terminal output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m' # No Color

BASE_URL="http://localhost:8080"
PYTHON_URL="http://localhost:5000"
DELAY=0.5

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_ML_DIR="$PROJECT_DIR/python_ml"

PYTHON_PID=""
NODE_PID=""

# Cleanup function to kill background processes if started by this script
cleanup() {
  if [ -n "$NODE_PID" ] || [ -n "$PYTHON_PID" ]; then
    echo ""
    echo -e "${YELLOW}🛑 Shutting down background services...${NC}"
    [ -n "$NODE_PID" ] && kill "$NODE_PID" 2>/dev/null || true
    [ -n "$PYTHON_PID" ] && kill "$PYTHON_PID" 2>/dev/null || true
    echo -e "${GREEN}✅ Services stopped cleanly.${NC}"
  fi
}

trap cleanup SIGINT SIGTERM

echo -e "${BLUE}============================================================${NC}"
echo -e "${BLUE}🧪 ULPF Dashboard Live Event Streamer & Test Suite${NC}"
echo -e "${BLUE}============================================================${NC}\n"

# 1. Check if services are already running; start them if not
echo -e "${YELLOW}🔍 Checking server availability...${NC}"

if ! curl -s "$BASE_URL/health" > /dev/null 2>&1; then
  echo -e "${YELLOW}⚠️ Server not running at $BASE_URL. Starting microservices...${NC}"
  
  if [ ! -d "$PROJECT_DIR/node_modules" ] || [ ! -d "$PYTHON_ML_DIR/venv" ]; then
    echo -e "${RED}❌ Missing dependencies. Please run ./install.sh first.${NC}"
    exit 1
  fi

  # Start Python ML Microservice
  cd "$PYTHON_ML_DIR"
  source venv/bin/activate
  python3 run.py > "$PROJECT_DIR/python_ml.log" 2>&1 &
  PYTHON_PID=$!

  # Start Node.js Server
  cd "$PROJECT_DIR"
  node src/server.js > "$PROJECT_DIR/node_server.log" 2>&1 &
  NODE_PID=$!

  echo "   Waiting for health readiness on $BASE_URL..."
  MAX_RETRIES=15
  COUNTER=0
  until curl -s "$BASE_URL/health" > /dev/null 2>&1 || [ $COUNTER -eq $MAX_RETRIES ]; do
    sleep 1
    COUNTER=$((COUNTER + 1))
  done

  if ! curl -s "$BASE_URL/health" > /dev/null 2>&1; then
    echo -e "${RED}❌ Failed to start server. Check logs.${NC}"
    exit 1
  fi
fi

echo -e "${GREEN}✓ Backend service is live at $BASE_URL${NC}"
echo -e "${CYAN}📊 Open Dashboard in your browser: ${YELLOW}$BASE_URL/${NC}\n"

echo -e "${BLUE}============================================================${NC}"
echo -e "${BLUE}🚀 Streaming All 8 Log Format Examples to Frontend Dashboard${NC}"
echo -e "${BLUE}============================================================${NC}\n"

send_event() {
  local format_name=$1
  local header_type=$2
  local payload=$3
  local source_name=$4

  echo -e "${CYAN}📨 [$format_name] Sending to Dashboard...${NC}"
  
  if [ "$header_type" = "json" ]; then
    curl -s -X POST "$BASE_URL/v1/events" \
      -H "Content-Type: application/json" \
      -H "X-Source-Name: $source_name" \
      -d "$payload" > /dev/null
  else
    curl -s -X POST "$BASE_URL/v1/events" \
      -H "Content-Type: text/plain" \
      -H "X-Source-Name: $source_name" \
      -d "$payload" > /dev/null
  fi

  echo -e "${GREEN}   ✓ Sent $format_name event!${NC}"
  sleep $DELAY
}

# 1. JSON
send_event "1/8 JSON" "json" \
  '{"timestamp":"'$(date -u +%Y-%m-%dT%H:%M:%SZ)'","event_type":"login","severity":"High","actor_user":"alice","action":"authenticate","message":"User alice authenticated successfully"}' \
  "auth-service"

# 2. Syslog
send_event "2/8 Syslog" "text" \
  '<34>1 '$(date -u +%Y-%m-%dT%H:%M:%SZ)' fw01 kernel - - Connection refused from 192.168.1.100 to 10.0.0.50' \
  "firewall-primary"

# 3. CEF
send_event "3/8 CEF" "text" \
  'CEF:0|Palo Alto|PAN-OS|10.1|9999|Malware Detection|5|src=192.168.1.5 dst=10.0.0.50 spt=54321 dpt=443 msg=Suspicious traffic pattern detected' \
  "palo-alto-01"

# 4. LEEF
send_event "4/8 LEEF" "text" \
  'LEEF:2.0|Cisco|ASA|9.1|connection_closed|devTime='$(date -u +%Y-%m-%dT%H:%M:%SZ)' src=10.0.1.1 dst=192.168.100.1 srcPort=49152 dstPort=80 msg=Connection closed' \
  "cisco-asa"

# 5. XML
send_event "5/8 XML" "text" \
  '<Event><TimeCreated>'$(date -u +%Y-%m-%dT%H:%M:%SZ)'</TimeCreated><EventID>4624</EventID><TargetUserName>admin</TargetUserName><Message>Successful User Login</Message></Event>' \
  "windows-audit"

# 6. CSV
send_event "6/8 CSV" "text" \
  ''$(date -u +%Y-%m-%dT%H:%M:%SZ)',auth-service,user_login,192.168.1.100,SUCCESS,alice' \
  "csv-importer"

# 7. Key-Value
send_event "7/8 Key-Value" "text" \
  'timestamp="'$(date -u +%Y-%m-%dT%H:%M:%SZ)'" user=bob src_ip=192.168.1.25 dst_ip=10.0.0.1 action=password_change severity=medium' \
  "app-kv-exporter"

# 8. Plain Text
send_event "8/8 Plain Text" "text" \
  ''$(date -u +%Y-%m-%dT%H:%M:%SZ)' [CRITICAL] Database connection error for user=charlie from 192.168.1.200' \
  "db-console"

echo -e "\n${YELLOW}📦 Sending Batch & Duplicate Test Events...${NC}"
curl -s -X POST "$BASE_URL/v1/events/batch" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: batch-ingestion' \
  -d '{
    "events": [
      "{\"timestamp\":\"'$(date -u +%Y-%m-%dT%H:%M:%SZ)'\",\"event_type\":\"process_start\",\"process\":\"bash\",\"pid\":1234}",
      "<34>1 '$(date -u +%Y-%m-%dT%H:%M:%SZ)' webserver httpd - - HTTP 200 OK",
      "CEF:0|Vendor|Product|1.0|100|Application Event|3|src=10.0.0.1 dst=192.168.0.1 msg=Health check"
    ]
  }' > /dev/null
echo -e "${GREEN}   ✓ Batch events streamed!${NC}"
sleep $DELAY

echo -e "\n${YELLOW}🤖 Training ML Model & Triggering Anomaly Detection...${NC}"
curl -s -X POST "$BASE_URL/v1/ml/train" > /dev/null
echo -e "${GREEN}   ✓ ML Model trained on newly streamed events!${NC}\n"

echo -e "${BLUE}============================================================${NC}"
echo -e "${GREEN}🎉 ALL LOG FORMAT EXAMPLES STREAMED TO DASHBOARD!${NC}"
echo -e "${BLUE}============================================================${NC}"
echo -e "${YELLOW}📊 View the Live Dashboard in your browser:${NC}"
echo -e "   👉 ${CYAN}http://localhost:8080/${NC}"
echo -e "${BLUE}============================================================${NC}\n"

if [ -n "$NODE_PID" ]; then
  echo -e "Press ${RED}Ctrl+C${NC} anytime to stop background services."
  wait $NODE_PID
fi
