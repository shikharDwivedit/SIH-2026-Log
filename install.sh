#!/usr/bin/env bash
set -e

# Colors for terminal output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_ML_DIR="$PROJECT_DIR/python_ml"

echo -e "${BLUE}============================================================${NC}"
echo -e "${BLUE}📦 ULPF Environment & Dependency Installer${NC}"
echo -e "${BLUE}============================================================${NC}\n"

# 1. Check system prerequisites
echo -e "${YELLOW}🔍 Checking system prerequisites...${NC}"

if ! command -v node &> /dev/null; then
  echo -e "${RED}❌ Node.js is required but not installed.${NC}"
  exit 1
fi
echo -e "${GREEN}✓ Node.js version: $(node -v)${NC}"

if ! command -v npm &> /dev/null; then
  echo -e "${RED}❌ npm is required but not installed.${NC}"
  exit 1
fi
echo -e "${GREEN}✓ npm version: $(npm -v)${NC}"

if ! command -v python3 &> /dev/null; then
  echo -e "${RED}❌ Python 3 is required but not installed.${NC}"
  exit 1
fi
echo -e "${GREEN}✓ Python version: $(python3 --version)${NC}"

# Check optional tools
if command -v curl &> /dev/null; then
  echo -e "${GREEN}✓ curl is available${NC}"
else
  echo -e "${YELLOW}⚠️ curl is missing (recommended for running tests)${NC}"
fi

if command -v jq &> /dev/null; then
  echo -e "${GREEN}✓ jq is available${NC}"
else
  echo -e "${YELLOW}⚠️ jq is missing (recommended for JSON formatting in tests)${NC}"
fi

echo ""

# 2. Setup Node.js dependencies
echo -e "${YELLOW}📦 Installing Node.js packages...${NC}"
cd "$PROJECT_DIR"
npm install
echo -e "${GREEN}✓ Node.js dependencies installed successfully!${NC}\n"

# 3. Setup Python Virtual Environment and packages
echo -e "${YELLOW}🐍 Setting up Python ML virtual environment & dependencies...${NC}"
cd "$PYTHON_ML_DIR"

if [ ! -d "$PYTHON_ML_DIR/venv" ]; then
  echo "Creating virtual environment at $PYTHON_ML_DIR/venv..."
  python3 -m venv "$PYTHON_ML_DIR/venv" || {
    echo -e "${RED}❌ Failed to create virtual environment. Ensure python3-venv is installed.${NC}"
    exit 1
  }
fi

source "$PYTHON_ML_DIR/venv/bin/activate"

echo "Upgrading pip and installing Python packages..."
pip install --upgrade pip --quiet 2>/dev/null || pip install --upgrade pip
pip install -r requirements.txt --quiet 2>/dev/null || pip install -r requirements.txt

echo -e "${GREEN}✓ Python packages installed successfully!${NC}\n"

# 4. Prepare data directory
echo -e "${YELLOW}📁 Creating project data directories...${NC}"
mkdir -p "$PROJECT_DIR/data"
echo -e "${GREEN}✓ Data directory ready at $PROJECT_DIR/data${NC}\n"

# 5. Make shell scripts executable
echo -e "${YELLOW}🔑 Setting execution permissions for scripts...${NC}"
chmod +x "$PROJECT_DIR"/*.sh 2>/dev/null || true

echo -e "${BLUE}============================================================${NC}"
echo -e "${GREEN}🎉 All dependencies and modules installed successfully!${NC}"
echo -e "${BLUE}You can now run the project and tests using:${NC}"
echo -e "${YELLOW}  ./run.sh${NC}"
echo -e "${BLUE}============================================================${NC}"
