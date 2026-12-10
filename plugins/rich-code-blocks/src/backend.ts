import fs from "node:fs";
import path from "node:path";
import { randomUUID } from "node:crypto";
import type { PluginBackendContext } from "learnharness-plugin-api";
import { DEFAULT_SETTINGS, FAMILIES, INSTRUCTIONS, parseChange, parseSettings, type Settings } from "./contract.ts";

export function activate(ctx: PluginBackendContext): () => void {
  const file = path.join(ctx.dataDirectory, "settings.json");
  let settings: Settings;
  try { settings = parseSettings(JSON.parse(fs.readFileSync(file, "utf8"))); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    settings = { ...DEFAULT_SETTINGS };
  }
  const instructionDisposers: (() => void)[] = [];
  const updateInstructions = () => {
    instructionDisposers.splice(0).forEach(dispose => dispose());
    for (const family of FAMILIES) if (settings[family]) {
      instructionDisposers.push(ctx.registerInstructions({ agents: ["prober", "teacher", "practice"], text: INSTRUCTIONS[family] }));
    }
  };
  // Set when a settings file replaced on disk (a storage sync pull) cannot be read.
  // Writes stop until it can, so this older copy never overwrites the pulled file.
  let unreadable = false;
  const assertActive = () => {
    if (ctx.signal.aborted) throw new Error("Rich code blocks is disabled.");
    if (unreadable) throw new Error("Rich code blocks settings changed on disk and could not be read. Restart LearnHarness.");
  };
  updateInstructions();
  const offDataChanged = ctx.events.on(event => {
    if (ctx.signal.aborted || event.type !== "plugin-data-changed") return;
    if (event.pluginIds && !event.pluginIds.includes("rich-code-blocks")) return;
    try {
      settings = parseSettings(JSON.parse(fs.readFileSync(file, "utf8")));
      unreadable = false;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") { unreadable = true; return; }
      settings = { ...DEFAULT_SETTINGS };
      unreadable = false;
    }
    updateInstructions();
    ctx.events.emit("settings-changed", { ...settings });
  });
  const unregisterGet = ctx.handle("get-settings", () => { assertActive(); return { ...settings }; });
  const nextRevision = () => {
    if (settings.revision === Number.MAX_SAFE_INTEGER) throw new Error("Settings revision limit reached.");
    return settings.revision + 1;
  };
  const commit = (next: Settings, instructionsChanged = false) => {
    fs.mkdirSync(ctx.dataDirectory, { recursive: true });
    const temporary = path.join(ctx.dataDirectory, `.settings-${randomUUID()}.tmp`);
    try {
      fs.writeFileSync(temporary, JSON.stringify(next) + "\n", { flag: "wx", mode: 0o600 });
      fs.renameSync(temporary, file);
    } finally { fs.rmSync(temporary, { force: true }); }
    settings = next;
    if (instructionsChanged) updateInstructions();
    ctx.events.emit("settings-changed", { ...settings });
    return { ...settings };
  };
  const unregisterSave = ctx.handle("set-family", input => {
    assertActive();
    const { family, enabled } = parseChange(input);
    if (settings[family] === enabled) return { ...settings };
    return commit({ ...settings, revision: nextRevision(), [family]: enabled }, true);
  });
  let disposed = false;
  return () => {
    if (disposed) return;
    disposed = true;
    offDataChanged();
    unregisterGet(); unregisterSave();
    instructionDisposers.splice(0).forEach(dispose => dispose());
  };
}
