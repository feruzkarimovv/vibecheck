import type { Language } from "../types.js";
import path from "node:path";

const EXTENSION_MAP: Record<string, Language> = {
  ".py": "python",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".ts": "typescript",
  ".tsx": "typescript",
};

export function detectLanguage(filePath: string): Language | null {
  const ext = path.extname(filePath).toLowerCase();
  return EXTENSION_MAP[ext] ?? null;
}

export function isSourceFile(filePath: string): boolean {
  return detectLanguage(filePath) !== null;
}

export function isDependencyFile(filePath: string): boolean {
  const base = path.basename(filePath);
  return [
    "package.json",
    "requirements.txt",
    "Pipfile",
    "pyproject.toml",
  ].includes(base);
}
