#!/bin/bash

# ULPF Dashboard Demo - Populate with sample events
# Usage: bash demo-events.sh

BASE_URL="http://localhost:8080"
DELAY=0.5

echo "🚀 ULPF Dashboard Demo - Populating with sample events"
echo "📊 Open dashboard at: http://localhost:8080/"
echo "⏸️  Ctrl+C to stop\n"

# Function to send event
send_event() {
    local source=$1
    local type=$2
    local method=$3
    local severity=$4
    local description=$5
    
    echo "📨 Sending $type from $source..."
    curl -s -X POST "$BASE_URL/v1/events" \
        -H "X-Source-Name: $source" \
        -H "Content-Type: application/json" \
        -d "{\"timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"event_type\":\"$type\",\"severity\":\"$severity\",\"action\":\"$method\",\"message\":\"$description\"}" > /dev/null
    sleep $DELAY
}

# Function to send syslog
send_syslog() {
    local source=$1
    local facility=$2
    local message=$3
    
    echo "📨 Sending syslog from $source..."
    curl -s -X POST "$BASE_URL/v1/events" \
        -H "X-Source-Name: $source" \
        -d "<$facility>1 $(date -u +%Y-%m-%dT%H:%M:%SZ) host $source - - $message" > /dev/null
    sleep $DELAY
}

# Function to send CEF
send_cef() {
    local source=$1
    local severity=$2
    local src_ip=$3
    local dst_ip=$4
    local message=$5
    
    echo "📨 Sending CEF from $source..."
    curl -s -X POST "$BASE_URL/v1/events" \
        -H "X-Source-Name: $source" \
        -d "CEF:0|ACME|ProductName|2.0|1001|ExampleEvent|$severity|src=$src_ip dst=$dst_ip msg=$message" > /dev/null
    sleep $DELAY
}

# Check if server is running
echo "🔍 Checking server..."
if ! curl -s "$BASE_URL/health" > /dev/null 2>&1; then
    echo "❌ Server not running at $BASE_URL"
    echo "📌 Start with: npm start"
    exit 1
fi
echo "✅ Server is running\n"

# === Security Events ===
echo "─────────────────────────────────"
echo "🔐 SECURITY EVENTS"
echo "─────────────────────────────────\n"

send_event "auth-service" "login" "authenticate" "Informational" "User alice logged in from 192.168.1.100"
send_event "auth-service" "login_failed" "authenticate" "High" "Failed login attempt for admin user"
send_event "auth-service" "login_failed" "authenticate" "High" "Failed login attempt for admin user"
send_event "auth-service" "password_change" "modify" "Informational" "User bob changed password"

# === Firewall Events ===
echo ""
echo "─────────────────────────────────"
echo "🔥 FIREWALL EVENTS"
echo "─────────────────────────────────\n"

send_syslog "fw-primary" "34" "Connection blocked from 10.0.0.1 to 192.168.1.50:443"
send_syslog "fw-primary" "34" "DDoS attack detected - 50000 packets/sec from 203.0.113.0/24"
send_syslog "fw-secondary" "30" "Gateway started - Normal startup"
send_cef "palo-alto-01" "5" "192.168.1.10" "10.0.0.50" "Malware detected in download"
send_cef "palo-alto-01" "4" "10.1.1.1" "8.8.8.8" "DNS query to suspicious domain"

# === Endpoint Events ===
echo ""
echo "─────────────────────────────────"
echo "💻 ENDPOINT EVENTS"
echo "─────────────────────────────────\n"

send_event "edr-endpoint-1" "process_start" "create" "Informational" "Process bash started by alice"
send_event "edr-endpoint-1" "file_write" "modify" "Medium" "Suspicious file write to /tmp"
send_event "edr-endpoint-2" "registry_change" "modify" "High" "Windows registry modification detected"
send_event "edr-endpoint-2" "process_terminate" "terminate" "Critical" "System process svchost terminated abnormally"

# === Database Events ===
echo ""
echo "─────────────────────────────────"
echo "🗄️  DATABASE EVENTS"
echo "─────────────────────────────────\n"

send_event "mysql-prod" "database_connection" "connect" "Informational" "New connection from 192.168.1.25"
send_event "mysql-prod" "database_query" "execute" "Medium" "Large query on production database (10000 rows)"
send_event "postgres-stage" "backup_start" "execute" "Informational" "Daily backup started"
send_event "postgres-stage" "backup_error" "execute" "Critical" "Backup failed - disk space full"

# === Cloud Events ===
echo ""
echo "─────────────────────────────────"
echo "☁️  CLOUD EVENTS"
echo "─────────────────────────────────\n"

send_event "aws-cloudtrail" "iam_user_created" "create" "Medium" "New IAM user created: dev-team"
send_event "aws-cloudtrail" "s3_bucket_accessed" "read" "Informational" "S3 bucket accessed from 203.0.113.1"
send_event "aws-cloudtrail" "ec2_terminated" "delete" "High" "Production EC2 instance terminated unexpectedly"
send_event "gcp-audit" "resource_created" "create" "Informational" "Cloud Storage bucket created"

# === Application Events ===
echo ""
echo "─────────────────────────────────"
echo "📱 APPLICATION EVENTS"
echo "─────────────────────────────────\n"

send_event "web-app-1" "http_request" "execute" "Informational" "HTTP 200 OK - GET /api/users"
send_event "web-app-1" "http_error" "execute" "High" "HTTP 500 - Internal server error on /checkout"
send_event "web-app-2" "deployment_started" "execute" "Informational" "Deployment started for v2.1.0"
send_event "web-app-2" "deployment_error" "execute" "Critical" "Deployment failed - database migration error"

# === Mixed Format Batch ===
echo ""
echo "─────────────────────────────────"
echo "📦 BATCH EVENTS (Mixed Formats)"
echo "─────────────────────────────────\n"

curl -s -X POST "$BASE_URL/v1/events/batch" \
  -H 'Content-Type: application/json' \
  -H 'X-Source-Name: batch-ingestion' \
  -d '{
    "events": [
      "{\"timestamp\":\"'$(date -u +%Y-%m-%dT%H:%M:%SZ)'\",\"event_type\":\"api_call\",\"severity\":\"Informational\",\"message\":\"API rate limit approaching\"}",
      "<86>1 '$(date -u +%Y-%m-%dT%H:%M:%SZ)' webserver httpd - - HTTP request completed successfully",
      "CEF:0|Vendor|Product|1.0|100|Application Event|3|src=10.0.0.1 dst=192.168.0.1 msg=Application health check",
      "{\"timestamp\":\"'$(date -u +%Y-%m-%dT%H:%M:%SZ)'\",\"event_type\":\"alert\",\"severity\":\"Medium\",\"actor_user\":\"monitor\",\"message\":\"CPU usage at 85%\"}"
    ]
  }' > /dev/null

echo "📨 Batch events sent"
sleep $DELAY

echo ""
echo "─────────────────────────────────"
echo "✅ Demo Complete!"
echo "─────────────────────────────────\n"
echo "📊 Dashboard Statistics:"
curl -s "$BASE_URL/ready" | jq '.'
echo ""
echo "📈 Recent Events:"
curl -s "$BASE_URL/v1/events?limit=5" | jq '.events[0:5] | map({source: .source_name, type: .event_type, severity: .severity})'
echo ""
echo "🌐 Open dashboard: http://localhost:8080/"
echo "📚 See DASHBOARD_GUIDE.md for complete documentation"
echo ""
