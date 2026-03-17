import { parse } from "@babel/parser";
import type { File } from "@babel/types";

export function parseJS(source: string, isTypeScript: boolean): File | null {
  try {
    return parse(source, {
      sourceType: "module",
      allowImportExportEverywhere: true,
      allowReturnOutsideFunction: true,
      allowSuperOutsideMethod: true,
      plugins: [
        "jsx",
        ...(isTypeScript ? ["typescript" as const] : []),
        "decorators-legacy",
        "classProperties",
        "optionalChaining",
        "nullishCoalescingOperator",
        "dynamicImport",
      ],
      errorRecovery: true,
    });
  } catch {
    return null;
  }
}
