import fg from "fast-glob";
import path from "node:path";
import type { ResolvedConfig, ScannableFile, Language } from "../types.js";
import { detectLanguage, isDependencyFile } from "./language-detect.js";
import { buildFileContext } from "../utils/file-context.js";

const SOURCE_PATTERNS = [
  "**/*.py",
  "**/*.js",
  "**/*.jsx",
  "**/*.ts",
  "**/*.tsx",
  "**/*.mjs",
  "**/*.cjs",
  "**/package.json",
  "**/requirements.txt",
  "**/Pipfile",
  "**/pyproject.toml",
];

const DEFAULT_IGNORE = [
  "**/node_modules/**",
  "**/.git/**",
  "**/dist/**",
  "**/build/**",
  "**/__pycache__/**",
  "**/venv/**",
  "**/.venv/**",
  "**/vendor/**",
  "**/.next/**",
  "**/coverage/**",
];

export async function discoverFiles(
  targetPath: string,
  config: ResolvedConfig
): Promise<ScannableFile[]> {
  const absoluteTarget = path.resolve(targetPath);
  const ignorePatterns = [...DEFAULT_IGNORE, ...config.exclude];

  const files = await fg(SOURCE_PATTERNS, {
    cwd: absoluteTarget,
    ignore: ignorePatterns,
    absolute: true,
    dot: false,
  });

  const scannableFiles: ScannableFile[] = [];

  for (const filePath of files) {
    const relativePath = path.relative(absoluteTarget, filePath);

    if (isDependencyFile(filePath)) {
      scannableFiles.push({
        path: filePath,
        relativePath,
        language: "javascript" as Language,
        context: buildFileContext(relativePath, "javascript"),
      });
      continue;
    }

    const language = detectLanguage(filePath);
    if (language === null) continue;

    if (
      config.languages.length > 0 &&
      !config.languages.includes(language)
    ) {
      continue;
    }

    scannableFiles.push({
      path: filePath,
      relativePath,
      language,
      context: buildFileContext(relativePath, language),
    });
  }

  return scannableFiles;
}
