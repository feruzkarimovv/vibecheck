import { describe, it, expect } from "vitest";
import { fastPass } from "../../src/stages/fast-pass.js";
import { astPass } from "../../src/stages/ast-pass.js";
import { xssRule } from "../../src/rules/injection/xss.js";
import { buildFileContext } from "../../src/utils/file-context.js";
import type { ScannableFile } from "../../src/types.js";
import path from "node:path";

const FIXTURES_DIR = path.resolve(__dirname, "../fixtures");

function makeFile(relativePath: string, language: "javascript"): ScannableFile {
  return {
    path: path.join(FIXTURES_DIR, relativePath),
    relativePath,
    language,
    context: buildFileContext(relativePath, language),
  };
}

describe("VC-012/015: XSS", () => {
  it("catches dangerouslySetInnerHTML in JSX", async () => {
    const files = [makeFile("javascript/xss/vulnerable-dangerously.jsx", "javascript")];
    const fastFindings = await fastPass(files, [xssRule]);
    const astFindings = await astPass(files, [xssRule], fastFindings);
    const all = [...fastFindings, ...astFindings];
    expect(all.length).toBeGreaterThanOrEqual(2);
  });

  it("catches innerHTML assignment with dynamic content", async () => {
    const files = [makeFile("javascript/xss/vulnerable-innerhtml.js", "javascript")];
    const fastFindings = await fastPass(files, [xssRule]);
    const astFindings = await astPass(files, [xssRule], fastFindings);
    const all = [...fastFindings, ...astFindings];
    expect(all.length).toBeGreaterThanOrEqual(2);
  });

  it("ignores textContent and static innerHTML", async () => {
    const files = [makeFile("javascript/xss/safe-text-content.js", "javascript")];
    const fastFindings = await fastPass(files, [xssRule]);
    const astFindings = await astPass(files, [xssRule], fastFindings);
    expect(fastFindings.length + astFindings.length).toBe(0);
  });
});
