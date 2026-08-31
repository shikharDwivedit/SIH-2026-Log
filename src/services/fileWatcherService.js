import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";

export class FileWatcherService {
  constructor(ingestionService, options = {}) {
    this.ingestionService = ingestionService;
    this.watchDir = options.watchDir || process.env.LOG_WATCH_DIR || path.resolve(process.cwd(), "watch_dir");
    this.pollIntervalMs = options.pollIntervalMs || 2000;
    this.fileOffsets = new Map();
    this.isWatching = false;
    this.timer = null;
  }

  start() {
    if (this.isWatching) return;
    this.isWatching = true;

    // Ensure watch directory exists
    if (!fs.existsSync(this.watchDir)) {
      try {
        fs.mkdirSync(this.watchDir, { recursive: true });
        console.log(`[FileWatcher] Created watch directory: ${this.watchDir}`);
      } catch (err) {
        console.error(`[FileWatcher] Failed to create watch dir ${this.watchDir}:`, err.message);
        return;
      }
    }

    console.log(`[FileWatcher] 🚀 Plug-and-Play File Watcher active on: ${this.watchDir}`);
    
    // Initial scan
    this.scanDirectory();

    // Poll periodically for new files or appended log lines
    this.timer = setInterval(() => this.scanDirectory(), this.pollIntervalMs);
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.isWatching = false;
    console.log("[FileWatcher] Stopped watching directory.");
  }

  async scanDirectory() {
    try {
      if (!fs.existsSync(this.watchDir)) return;
      const entries = fs.readdirSync(this.watchDir, { withFileTypes: true });

      for (const entry of entries) {
        if (!entry.isFile()) continue;
        
        // Skip hidden or temp files
        if (entry.name.startsWith(".") || entry.name.endsWith(".tmp") || entry.name.endsWith(".swp")) continue;

        const filePath = path.join(this.watchDir, entry.name);
        await this.processFile(filePath, entry.name);
      }
    } catch (err) {
      console.warn("[FileWatcher] Error scanning directory:", err.message);
    }
  }

  async processFile(filePath, fileName) {
    try {
      const stats = fs.statSync(filePath);
      const prevOffset = this.fileOffsets.get(filePath) || 0;

      // If file hasn't grown, nothing new to ingest
      if (stats.size <= prevOffset) return;

      const stream = fs.createReadStream(filePath, {
        encoding: "utf8",
        start: prevOffset,
        end: stats.size,
      });

      const rl = readline.createInterface({
        input: stream,
        crlfDelay: Infinity,
      });

      let lineCount = 0;
      let buffer = "";

      for await (const line of rl) {
        const trimmed = line.trim();
        if (!trimmed) continue;

        // If JSON array or multi-line block, accumulate or process line-by-line
        try {
          const meta = {
            source_name: `file-watcher:${fileName}`,
            source_ip: "127.0.0.1",
            collector_id: "auto-file-ingester",
          };

          // Check if CloudTrail style JSON batch array
          if (trimmed.startsWith('{"Records":') || trimmed.startsWith('[{"')) {
            try {
              const parsedJson = JSON.parse(trimmed);
              const records = Array.isArray(parsedJson) ? parsedJson : (parsedJson.Records || [parsedJson]);
              for (const rec of records) {
                await this.ingestionService.ingestSingle(JSON.stringify(rec), meta, "application/json");
                lineCount++;
              }
              continue;
            } catch {}
          }

          await this.ingestionService.ingestSingle(trimmed, meta);
          lineCount++;
        } catch (ingestErr) {
          console.warn(`[FileWatcher] Ingest error on line in ${fileName}:`, ingestErr.message);
        }
      }

      // Update stored byte offset
      this.fileOffsets.set(filePath, stats.size);
      if (lineCount > 0) {
        console.log(`[FileWatcher] 📥 Auto-ingested ${lineCount} event(s) from ${fileName}`);
      }
    } catch (err) {
      console.warn(`[FileWatcher] Error processing ${fileName}:`, err.message);
    }
  }
}
