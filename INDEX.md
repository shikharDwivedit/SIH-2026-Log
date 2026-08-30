# 📖 ULPF Documentation Index

Welcome to ULPF! This is your complete guide to navigating the project documentation.

## 🚀 Where to Start?

### 👉 **First Time?**
1. Read: **[GETTING_STARTED.md](GETTING_STARTED.md)** (5 min read)
2. Run: `npm install && npm start`
3. Visit: `http://localhost:8080/`
4. Execute: `bash demo-events.sh`

### ⚡ **Quick Start (60 seconds)**
```bash
npm install && npm start
# Open http://localhost:8080/ in browser
# In another terminal: bash demo-events.sh
```

### 📋 **Need a Command?**
See: **[QUICK_REFERENCE.md](QUICK_REFERENCE.md)** - Copy/paste ready commands

### 🤔 **How Does It Work?**
Read: **[PROJECT_GUIDE.md](PROJECT_GUIDE.md)** - Complete architecture

### 🎛️ **How to Use Dashboard?**
Read: **[DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md)** - Features & customization

---

## 📚 Complete Documentation Map

### Entry Point
- **[README.md](README.md)** 
  - Project overview
  - Feature highlights
  - Links to all guides
  - 3-minute read

### Getting Started
- **[GETTING_STARTED.md](GETTING_STARTED.md)** ⭐ START HERE
  - 60-second quick start
  - Prerequisites & installation
  - Dashboard overview
  - 5 test scenarios
  - Troubleshooting
  - Performance tips
  - **Best for**: First-time users

### Reference & Commands
- **[QUICK_REFERENCE.md](QUICK_REFERENCE.md)**
  - Essential commands
  - Curl examples for all formats
  - Database queries
  - API reference table
  - Testing scenarios
  - Monitoring queries
  - **Best for**: Quick lookups, copy/paste

### Architecture & Design
- **[PROJECT_GUIDE.md](PROJECT_GUIDE.md)**
  - Architecture overview
  - File-by-file explanation
  - Processing flow diagram
  - Step-by-step examples
  - All 7 log formats explained
  - 8+ curl test examples
  - API endpoints documented
  - Database schema
  - Common use cases
  - **Best for**: Understanding internals, extending

### Dashboard Guide
- **[DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md)**
  - Dashboard features
  - Statistics explained
  - Charts explained
  - Filters & search
  - Event detail modal
  - Status indicators
  - Performance tuning
  - Customization guide
  - Troubleshooting
  - **Best for**: Learning the UI

### Design Specification
- **[ULPF_DESIGN_v2_nodejs.md](ULPF_DESIGN_v2_nodejs.md)**
  - Original design document
  - Design rationale
  - Concepts and terminology
  - Future roadmap
  - **Best for**: Understanding why things are designed this way

---

## 🧪 Testing & Demo

| Script | Purpose | Run |
|--------|---------|-----|
| **demo-events.sh** | Populate dashboard with 30 realistic events | `bash demo-events.sh` |
| **test-ulpf.sh** | Run 10 comprehensive functionality tests | `bash test-ulpf.sh` |
| **npm test** | Run full test suite (Vitest) | `npm test` |

---

## 🎯 Find What You Need

### "I want to..."

#### ...get started immediately
→ [GETTING_STARTED.md](GETTING_STARTED.md) (5 min)

#### ...see a quick example
→ [README.md](README.md) quick start section (1 min)

#### ...send a test event
→ [QUICK_REFERENCE.md](QUICK_REFERENCE.md) curl examples

#### ...understand the architecture
→ [PROJECT_GUIDE.md](PROJECT_GUIDE.md) (30 min)

#### ...learn the dashboard
→ [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) (15 min)

#### ...find an API endpoint
→ [QUICK_REFERENCE.md](QUICK_REFERENCE.md) API reference table

#### ...query the database
→ [QUICK_REFERENCE.md](QUICK_REFERENCE.md) database queries

#### ...populate demo data
→ `bash demo-events.sh`

#### ...verify everything works
→ `bash test-ulpf.sh` or `npm test`

#### ...run with Docker
→ [GETTING_STARTED.md](GETTING_STARTED.md) Docker section

#### ...understand log formats
→ [PROJECT_GUIDE.md](PROJECT_GUIDE.md) "Log Formats" section

#### ...extend with custom parsers
→ [PROJECT_GUIDE.md](PROJECT_GUIDE.md) "Common Use Cases"

#### ...verify event authenticity
→ [QUICK_REFERENCE.md](QUICK_REFERENCE.md) Forensics section

#### ...customize dashboard appearance
→ [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) Customization section

#### ...change refresh rate
→ [QUICK_REFERENCE.md](QUICK_REFERENCE.md) Configuration section

#### ...understand deduplication
→ [PROJECT_GUIDE.md](PROJECT_GUIDE.md) "Raw Hash Deduplication"

---

## 📊 Dashboard Features Quick Guide

| Feature | How | See Also |
|---------|-----|----------|
| Access dashboard | `http://localhost:8080/` | [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) |
| View statistics | Auto-updates every 5 sec | Statistics cards section |
| Filter events | Dropdown filters | Search & filtering section |
| Search events | Type in search box | Search & filtering section |
| View event details | Click any row | Event modal section |
| See raw payload | Click event → scroll down | Raw payload section |
| Verify authenticity | Check SHA-256 hash | Forensics section |

---

## 🔧 Technical Reference

### APIs & Endpoints
- Full reference in [QUICK_REFERENCE.md](QUICK_REFERENCE.md)
- Detailed docs in [PROJECT_GUIDE.md](PROJECT_GUIDE.md)

### Log Formats Supported
- JSON, Syslog, CEF, LEEF, XML, CSV, Plain Text
- Details in [PROJECT_GUIDE.md](PROJECT_GUIDE.md)

### Database Schema
- SQLite structure in [PROJECT_GUIDE.md](PROJECT_GUIDE.md)
- Query examples in [QUICK_REFERENCE.md](QUICK_REFERENCE.md)

### Configuration Options
- All options in [QUICK_REFERENCE.md](QUICK_REFERENCE.md)
- Environment variables in [GETTING_STARTED.md](GETTING_STARTED.md)

---

## 🆘 Troubleshooting

### Problem Solving Flow

1. **Something not working?**
   - Check [GETTING_STARTED.md](GETTING_STARTED.md) → Troubleshooting section

2. **Dashboard issue?**
   - Check [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) → Troubleshooting section

3. **API not responding?**
   - Run: `curl http://localhost:8080/health`
   - See [QUICK_REFERENCE.md](QUICK_REFERENCE.md) → Essential Commands

4. **Event not parsing?**
   - Check format in [PROJECT_GUIDE.md](PROJECT_GUIDE.md)
   - Verify with [QUICK_REFERENCE.md](QUICK_REFERENCE.md) examples

5. **Performance issues?**
   - See [GETTING_STARTED.md](GETTING_STARTED.md) → Performance Tips
   - See [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) → Performance Tips

---

## 📱 File Structure Reference

```
ulpf/
├── README.md                    ← Project overview
├── GETTING_STARTED.md          ← Quick start guide ⭐
├── QUICK_REFERENCE.md          ← Command reference
├── PROJECT_GUIDE.md            ← Architecture docs
├── DASHBOARD_GUIDE.md          ← Dashboard manual
├── ULPF_DESIGN_v2_nodejs.md   ← Design spec
│
├── public/
│   └── index.html              ← Dashboard UI (2000+ lines)
│
├── src/
│   ├── service.js              ← API server
│   ├── store.js                ← Database layer
│   ├── parsers.js              ← Format parsers
│   ├── fingerprint.js          ← Format detection
│   ├── types.js                ← Validation schemas
│   └── cse.js                  ← Event normalization
│
├── tests/
│   ├── service.test.js         ← API tests
│   └── core.test.js            ← Unit tests
│
├── demo-events.sh              ← Demo script
├── test-ulpf.sh                ← Test script
├── start-dashboard.sh          ← Startup script
│
├── data/
│   └── ulpf.sqlite             ← Database (auto-created)
│
└── package.json, Dockerfile, etc.
```

---

## ✨ Pro Tips

1. **Read GETTING_STARTED.md first** — It's written to help first-timers
2. **Keep QUICK_REFERENCE.md nearby** — For quick command lookups
3. **Run demo-events.sh** — Fastest way to see dashboard in action
4. **Use curl examples** — All examples are tested and work
5. **Check browser console** — Press F12 if dashboard looks weird
6. **Read PROJECT_GUIDE.md** — Best way to understand architecture

---

## 🎓 Learning Path

### Path 1: Just Get It Running (15 min)
1. [GETTING_STARTED.md](GETTING_STARTED.md) → Quick Start
2. Run `npm install && npm start`
3. Run `bash demo-events.sh`
4. Explore dashboard

### Path 2: Quick Operations (30 min)
1. [GETTING_STARTED.md](GETTING_STARTED.md) → Quick Start
2. [QUICK_REFERENCE.md](QUICK_REFERENCE.md) → Commands section
3. Try different curl examples
4. Explore dashboard with real data

### Path 3: Deep Understanding (1-2 hours)
1. [GETTING_STARTED.md](GETTING_STARTED.md) → Full guide
2. [PROJECT_GUIDE.md](PROJECT_GUIDE.md) → Full architecture
3. [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) → Full features
4. Explore code in `src/` directory
5. Try customizations

### Path 4: Production Ready (2+ hours)
1. All of Path 3
2. [ULPF_DESIGN_v2_nodejs.md](ULPF_DESIGN_v2_nodejs.md)
3. Run full test suite: `npm test`
4. Load test with `demo-events.sh`
5. Review security considerations
6. Plan integrations

---

## 📞 Quick Links

| Need | File | Section |
|------|------|---------|
| Quick start | [GETTING_STARTED.md](GETTING_STARTED.md) | 60-Second Quick Start |
| Commands | [QUICK_REFERENCE.md](QUICK_REFERENCE.md) | Essential Commands |
| Dashboard help | [DASHBOARD_GUIDE.md](DASHBOARD_GUIDE.md) | Dashboard Overview |
| How it works | [PROJECT_GUIDE.md](PROJECT_GUIDE.md) | Architecture |
| API reference | [QUICK_REFERENCE.md](QUICK_REFERENCE.md) | API Reference |
| Examples | [QUICK_REFERENCE.md](QUICK_REFERENCE.md) | Event Format Examples |
| Database | [QUICK_REFERENCE.md](QUICK_REFERENCE.md) | Database Queries |
| Design | [ULPF_DESIGN_v2_nodejs.md](ULPF_DESIGN_v2_nodejs.md) | Any section |

---

## 🎉 Summary

You have everything you need:

✅ **Complete documentation** (6 guides)
✅ **Working dashboard** (real-time UI)
✅ **Test automation** (bash scripts)
✅ **API server** (7 endpoints)
✅ **Database** (SQLite)
✅ **Examples** (30+ curl commands)

**Next step: Open [GETTING_STARTED.md](GETTING_STARTED.md) →** 🚀

---

**Happy learning and building!** 📊✨
