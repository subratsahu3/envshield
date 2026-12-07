export type Severity = "critical" | "high" | "medium" | "low";

export type ReportFormat = "text" | "json" | "sarif";

export interface Finding {
  readonly ruleId: string;
  readonly ruleName: string;
  readonly severity: Severity;
  readonly category: "secret" | "env" | "entropy";
  readonly file: string;
  readonly line: number;
  readonly column: number;
  readonly message: string;
  readonly matchPreview: string;
  readonly remediation: string;
}

export interface ScanOptions {
  readonly rootDir: string;
  readonly stagedOnly?: boolean;
  readonly enableEntropy?: boolean;
  readonly maxFileBytes?: number;
  readonly failOn?: Severity;
  readonly ignorePatterns?: readonly string[];
}

export interface ScanResult {
  readonly scannedFiles: number;
  readonly skippedFiles: number;
  readonly findings: readonly Finding[];
  readonly durationMs: number;
}

export type EnvVarType =
  | "string"
  | "number"
  | "boolean"
  | "url"
  | "email"
  | "port"
  | "enum";

export interface EnvVarRule {
  readonly type?: EnvVarType;
  readonly required?: boolean;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly pattern?: string;
  readonly values?: readonly string[];
  readonly secret?: boolean;
  readonly requireHttps?: boolean;
  readonly description?: string;
}

export interface EnvSchema {
  readonly $schema?: string;
  readonly strict?: boolean;
  readonly variables: Readonly<Record<string, EnvVarRule>>;
}

export interface EnvCheckOptions {
  readonly rootDir: string;
  readonly envFile?: string;
  readonly exampleFile?: string;
  readonly schemaFile?: string;
  readonly strict?: boolean;
}

export interface EnvCheckResult {
  readonly checkedKeys: number;
  readonly findings: readonly Finding[];
}
