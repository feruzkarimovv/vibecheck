import type { FileContext, Language } from "../types.js";

const TEST_PATTERNS = [
  /test_[^/]+\.py$/,
  /[^/]+_test\.py$/,
  /[^/]+\.test\.[jt]sx?$/,
  /[^/]+\.spec\.[jt]sx?$/,
  /[^/]+_test\.go$/,
  /__tests__\//,
  /\/tests?\//,
  /\/spec\//,
];

const EXAMPLE_PATTERNS = [
  /\.example(\.|$)/,
  /\.sample(\.|$)/,
  /\/examples?\//,
  /\/fixtures?\//,
  /\/seeds?\//,
  /\/demo\//,
  /\.env\.example$/,
  /\.env\.sample$/,
];

const CONFIG_PATTERNS = [
  /\.config\.[jt]s$/,
  /\.rc$/,
  /\.json$/,
  /\.ya?ml$/,
  /\.toml$/,
  /\.ini$/,
];

export function buildFileContext(
  filePath: string,
  language: Language
): FileContext {
  return {
    filePath,
    isTestFile: TEST_PATTERNS.some((p) => p.test(filePath)),
    isExampleFile: EXAMPLE_PATTERNS.some((p) => p.test(filePath)),
    isConfigFile: CONFIG_PATTERNS.some((p) => p.test(filePath)),
    language,
  };
}

export function isComment(line: string, language: Language): boolean {
  const trimmed = line.trim();

  switch (language) {
    case "python":
      return trimmed.startsWith("#") || trimmed.startsWith('"""') || trimmed.startsWith("'''");
    case "javascript":
    case "typescript":
    case "go":
    case "java":
      return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
    default:
      return false;
  }
}
