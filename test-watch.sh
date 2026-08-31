#!/usr/bin/env bash
set -e

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

WATCH_DIR="$(pwd)/watch_dir"
mkdir -p "$WATCH_DIR"

echo -e "${BLUE}============================================================${NC}"
echo -e "${BLUE}🧪 Plug-and-Play Directory Watcher Test Script${NC}"
echo -e "${BLUE}============================================================${NC}\n"

TEST_FILE="$WATCH_DIR/auto_ingest_test.log"

echo -e "${YELLOW}📁 Dropping new log file into: ${CYAN}$TEST_FILE${NC}"

cat << EOF > "$TEST_FILE"
<34>1 $(date -u +%Y-%m-%dT%H:%M:%SZ) firewall01 kernel - - Connection refused from 192.168.1.105
CEF:0|CheckPoint|FW1|R80|1000|Port Scan Detected|7|src=10.0.0.99 dst=192.168.1.1 spt=4444 dpt=80 msg=Port scan warning
{"timestamp":"$(date -u +%Y-%m-%dT%H:%M:%SZ)","event_type":"aws.cloudtrail","eventSource":"s3.amazonaws.com","eventName":"PutObject","userIdentity":{"arn":"arn:aws:iam::123456789012:user/developer"},"sourceIPAddress":"198.51.100.12"}
EOF

echo -e "${GREEN}✓ File dropped into watch directory!${NC}"
echo -e "${CYAN}⏳ Waiting 3 seconds for FileWatcher to pick it up...${NC}"
sleep 3

echo -e "\n${YELLOW}📝 Appending a new event to existing file...${NC}"
echo '{"timestamp":"'$(date -u +%Y-%m-%dT%H:%M:%SZ)'","event_type":"ai.inference.llama3","model_id":"llama3-70b","user_id":"researcher-1","tokens_used":1024,"message":"LLM text generation completed"}' >> "$TEST_FILE"

echo -e "${GREEN}✓ Appended new log line!${NC}"
echo -e "${CYAN}⏳ Waiting 3 seconds...${NC}"
sleep 3

echo -e "\n${BLUE}============================================================${NC}"
echo -e "${GREEN}🎉 DIRECTORY WATCHER TEST COMPLETE!${NC}"
echo -e "${YELLOW}👉 Open your browser at http://localhost:8080/ to see auto-ingested events.${NC}"
echo -e "${BLUE}============================================================${NC}\n"
