#!/usr/bin/env bash
set -e

echo "=================================================================="
echo "🛡️  ULPF — Universal Log Pre-processing Framework (SIH 2026)"
echo "=================================================================="
echo ""

# 1. Ensure data & watch directories exist
mkdir -p data watch_dir

# 2. Run automated test suite to ensure code health
echo "🧪 [1/4] Running automated test suite..."
npm test

echo ""
echo "🚀 [2/4] Starting ULPF Node.js Backend Service & Watcher..."
node src/service.js &
NODE_PID=$!
sleep 2

# Check if Python virtual environment exists and start Python ML Service if present
if [ -f "python_ml/.venv/bin/python" ]; path_to_python="python_ml/.venv/bin/python";
elif command -v python3 &>/dev/null; then path_to_python="python3";
else path_to_python=""; fi

if [ -n "$path_to_python" ] && [ -f "python_ml/run.py" ]; then
    echo "🧠 [3/4] Starting Python Isolation Forest ML Service (Port 5000)..."
    $path_to_python python_ml/run.py &
    PYTHON_PID=$!
    sleep 2
else
    echo "⚠️ Python ML service environment not detected. Running with embedded JS statistical ML fallback."
fi

# 3. Stream initial demo event batch
echo ""
echo "⚡ [4/4] Streaming initial multi-format demo logs..."
if [ -f "./demo-events.sh" ]; then
    bash ./demo-events.sh
fi

echo ""
echo "=================================================================="
echo "🎉 ULPF Operations Center is LIVE & Active!"
echo "=================================================================="
echo "🌐 Web Operations Dashboard : http://localhost:8080/"
echo "📡 Ingestion API Endpoint   : http://localhost:8080/v1/events"
echo "🧠 ML Status API Endpoint    : http://localhost:5000/v1/ml/status"
echo "📥 Plug-and-Play Watcher     : Drop log files into ./watch_dir/"
echo "=================================================================="
echo ""
echo "Press Ctrl+C to stop services."

trap "kill $NODE_PID $PYTHON_PID 2>/dev/null || true; exit 0" INT TERM

wait $NODE_PID
