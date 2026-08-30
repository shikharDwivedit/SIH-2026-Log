#!/bin/bash

# ULPF Dashboard Quick Start
# This script sets up and launches the ULPF dashboard

set -e

GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${BLUE}╔════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  ULPF Dashboard Quick Start                ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════╝${NC}\n"

# Check Node.js
echo -e "${YELLOW}Checking Node.js...${NC}"
if ! command -v node &> /dev/null; then
    echo -e "${YELLOW}❌ Node.js not found. Please install Node.js 18+${NC}"
    exit 1
fi
NODE_VERSION=$(node -v)
echo -e "${GREEN}✓ $NODE_VERSION${NC}\n"

# Install dependencies
echo -e "${YELLOW}Installing dependencies...${NC}"
if npm install 2>&1 | grep -q "up to date"; then
    echo -e "${GREEN}✓ Dependencies already up to date${NC}"
else
    echo -e "${GREEN}✓ Dependencies installed${NC}"
fi
echo ""

# Start server
echo -e "${YELLOW}Starting ULPF service on port 8080...${NC}"
echo -e "${YELLOW}Press Ctrl+C to stop${NC}\n"

npm start
