import type { Rule } from "../types.js";
import { hardcodedCredsRule } from "./auth/hardcoded-creds.js";
import { missingAuthRule } from "./auth/missing-auth.js";
import { permissiveCorsRule } from "./config/permissive-cors.js";
import { weakRandomRule } from "./crypto/weak-random.js";
import { sqlInjectionRule } from "./injection/sql-injection.js";
import { logInjectionRule } from "./injection/log-injection.js";
import { xssRule } from "./injection/xss.js";
import { hallucinatedPackageRule } from "./supply-chain/hallucinated-pkg.js";

const allRules: Rule[] = [
  hardcodedCredsRule,
  missingAuthRule,
  permissiveCorsRule,
  weakRandomRule,
  sqlInjectionRule,
  logInjectionRule,
  xssRule,
  hallucinatedPackageRule,
];

export function getAllRules(): Rule[] {
  return allRules;
}

export function getRuleById(id: string): Rule | undefined {
  return allRules.find((r) => r.id === id);
}
