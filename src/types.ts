export type Severity = "critical" | "high" | "medium" | "low";
export type Language = "python" | "javascript" | "typescript" | "go" | "java";
export type Stage = "fast-pass" | "ast" | "registry";
export type Confidence = "high" | "medium" | "low";

export interface Finding {
  ruleId: string;
  ruleName: string;
  category: string;

  file: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;

  severity: Severity;
  baseSeverity: Severity;
  cvss: number;
  cwe: string[];

  description: string;
  whyAiProducesThis: string;
  fixSuggestion: string;
  codeSnippet: string;

  language: Language;
  detectionStage: Stage;
  confidence: Confidence;
  autoFixable: boolean;
  relatedPatterns: string[];
}

export interface PatternChain {
  name: string;
  severity: Severity;
  findings: Finding[];
  description: string;
}

export interface ScanResult {
  findings: Finding[];
  chains: PatternChain[];
  summary: {
    filesScanned: number;
    findingsCount: number;
    bySeverity: Record<Severity, number>;
    byCategory: Record<string, number>;
    scanDurationMs: number;
  };
  metadata: {
    version: string;
    timestamp: string;
    config: ResolvedConfig;
  };
}

export interface ResolvedConfig {
  severity: Severity;
  ignore: string[];
  exclude: string[];
  languages: Language[];
  json: boolean;
  ci: boolean;
  quiet: boolean;
  noColor: boolean;
  fix: boolean;
  configPath?: string;
  targetPath: string;
}

export interface FileContext {
  filePath: string;
  isTestFile: boolean;
  isExampleFile: boolean;
  isConfigFile: boolean;
  language: Language;
}

export interface ScannableFile {
  path: string;
  relativePath: string;
  language: Language;
  context: FileContext;
  content?: string;
}

export interface RegexPattern {
  pattern: RegExp;
  language: Language | "all";
  confidence: Confidence;
  extractLine: boolean;
  validateMatch?: (line: string, lines: string[], lineIndex: number) => boolean;
}

export type ASTVisitorFn = (
  tree: unknown,
  filePath: string,
  source: string
) => Finding[];

export interface Dependency {
  name: string;
  version?: string;
  ecosystem: "npm" | "pypi";
  sourceFile: string;
  sourceLine: number;
}

export type RegistryCheckFn = (
  dependencies: Dependency[]
) => Promise<Finding[]>;

export interface Rule {
  id: string;
  name: string;
  category: string;
  severity: Severity;
  cwe: string[];
  cvss: number;
  languages: Language[];
  description: string;
  whyAiProducesThis: string;
  fixSuggestion: string;
  autoFixable: boolean;
  relatedPatterns: string[];

  regexPatterns?: RegexPattern[];
  multilineScan?: (lines: string[], filePath: string, language: Language) => Finding[];
  astVisitor?: ASTVisitorFn;
  registryCheck?: RegistryCheckFn;

  shouldSkip?: (context: FileContext) => boolean;
}

export interface RegistryResult {
  name: string;
  exists: boolean;
  deprecated?: boolean;
  weeklyDownloads?: number;
  createdAt?: string;
  skipped?: boolean;
  isSuspicious?: boolean;
}
