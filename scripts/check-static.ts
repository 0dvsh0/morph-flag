import { existsSync, readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const SOURCE_ROOTS = ["packages", "apps", "scripts"] as const;
const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);
const IGNORED_DIRS = new Set(["node_modules", ".next", "dist", ".git"]);

const THRESHOLD_CHECK_PREFIXES = ["packages/morphflag-sdk/src/", "apps/defense-core/src/"] as const;
const THRESHOLD_ALLOWLIST = new Set(["packages/morphflag-sdk/src/policy-definitions.ts"]);
const WAR_ROOM_SRC_PREFIX = "apps/war-room/src/";

const TRAIT_NAMES = new Set([
  "swarm_score",
  "worm_hop_depth",
  "exfil_slice_entropy",
  "cluster_sync_index",
]);
const ALL_TRAIT_NAMES = new Set([...TRAIT_NAMES, "canary_triggered"]);
const TIER_VALUES = new Set(["production", "mutate", "honeypot", "quarantine"]);
const FORBIDDEN_THRESHOLD_LITERALS = new Set(["0.4", "0.40", "0.72", "0.30"]);

const MARKER_REGEX = new RegExp(
  "(?<![a-zA-Z0-9])(?:" + ["TO" + "DO", "FIX" + "ME", "X" + "XX"].join("|") + ")(?![a-zA-Z0-9])",
  "i",
);

const UNIMPLEMENTED_THROW_REGEX = new RegExp(
  "throw\\s+new\\s+\\w*Error\\s*\\(\\s*[\"'`][^\"'`]*(?:" +
    [
      "not\\s+(?:yet\\s+)?imple" + "mented",
      "unimple" + "mented",
      "place" + "holder",
      "\\bst" + "ub\\b",
    ].join("|") +
    ")[^\"'`]*[\"'`]",
  "i",
);

const UNIMPLEMENTED_COMMENT_REGEX = new RegExp(
  "(?://|/\\*)[^\\n*]*(?:" +
    ["not\\s+(?:yet\\s+)?imple" + "mented", "unimple" + "mented", "place" + "holder\\s+st" + "ub"].join("|") +
    ")",
  "i",
);

export interface StaticFinding {
  check: string;
  file: string;
  line: number;
  column: number;
  message: string;
}

function toPosixRelative(rootDir: string, filePath: string): string {
  return relative(rootDir, filePath).replace(/\\/g, "/");
}

function collectSourceFiles(rootDir: string): string[] {
  const files: string[] = [];

  function walk(dir: string): void {
    const entries = readdirSync(dir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(join(dir, entry.name));
        }
        continue;
      }
      if (entry.isFile() && SOURCE_EXTENSIONS.has(extname(entry.name))) {
        files.push(join(dir, entry.name));
      }
    }
  }

  for (const sub of SOURCE_ROOTS) {
    const absSub = join(rootDir, sub);
    if (existsSync(absSub)) {
      walk(absSub);
    }
  }

  return files;
}

function scriptKindFor(filePath: string): ts.ScriptKind {
  const ext = extname(filePath).toLowerCase();
  if (ext === ".tsx") return ts.ScriptKind.TSX;
  if (ext === ".jsx") return ts.ScriptKind.JSX;
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function lineAndCol(sourceFile: ts.SourceFile, pos: number): { line: number; column: number } {
  const lc = sourceFile.getLineAndCharacterOfPosition(pos);
  return { line: lc.line + 1, column: lc.character + 1 };
}

function scanLinesForMarkersAndStubs(
  relPath: string,
  content: string,
  findings: StaticFinding[],
): void {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i] ?? "";
    const lineNum = i + 1;

    const markerMatch = MARKER_REGEX.exec(lineText);
    if (markerMatch) {
      findings.push({
        check: "markers",
        file: relPath,
        line: lineNum,
        column: markerMatch.index + 1,
        message: `Forbidden marker "${markerMatch[0]}" found`,
      });
    }

    const throwMatch = UNIMPLEMENTED_THROW_REGEX.exec(lineText);
    if (throwMatch) {
      findings.push({
        check: "stubs",
        file: relPath,
        line: lineNum,
        column: throwMatch.index + 1,
        message: `Unimplemented error throw found: ${throwMatch[0]}`,
      });
    }

    const commentMatch = UNIMPLEMENTED_COMMENT_REGEX.exec(lineText);
    if (commentMatch) {
      findings.push({
        check: "stubs",
        file: relPath,
        line: lineNum,
        column: commentMatch.index + 1,
        message: `Unimplemented stub comment found: ${commentMatch[0]}`,
      });
    }
  }
}

function unwrapExpression(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (true) {
    if (ts.isParenthesizedExpression(current)) {
      current = current.expression;
    } else if (ts.isAsExpression(current) || ts.isTypeAssertionExpression(current)) {
      current = current.expression;
    } else if (ts.isNonNullExpression(current)) {
      current = current.expression;
    } else if (ts.isSatisfiesExpression(current)) {
      current = current.expression;
    } else {
      return current;
    }
  }
}

function isComparisonOperator(kind: ts.BinaryOperator): boolean {
  return (
    kind === ts.SyntaxKind.LessThanToken ||
    kind === ts.SyntaxKind.LessThanEqualsToken ||
    kind === ts.SyntaxKind.GreaterThanToken ||
    kind === ts.SyntaxKind.GreaterThanEqualsToken ||
    kind === ts.SyntaxKind.EqualsEqualsToken ||
    kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
    kind === ts.SyntaxKind.ExclamationEqualsToken ||
    kind === ts.SyntaxKind.ExclamationEqualsEqualsToken
  );
}

function directTraitRef(expr: ts.Expression, allowedSet: ReadonlySet<string>): string | undefined {
  const unwrapped = unwrapExpression(expr);
  if (ts.isIdentifier(unwrapped) && allowedSet.has(unwrapped.text)) {
    return unwrapped.text;
  }
  if (ts.isPropertyAccessExpression(unwrapped) && allowedSet.has(unwrapped.name.text)) {
    return unwrapped.name.text;
  }
  if (
    ts.isElementAccessExpression(unwrapped) &&
    ts.isStringLiteral(unwrapped.argumentExpression) &&
    allowedSet.has(unwrapped.argumentExpression.text)
  ) {
    return unwrapped.argumentExpression.text;
  }
  return undefined;
}

function isNumericOrNumericStringLiteral(expr: ts.Expression): string | undefined {
  const unwrapped = unwrapExpression(expr);
  if (ts.isNumericLiteral(unwrapped)) {
    return unwrapped.text;
  }
  if (
    ts.isPrefixUnaryExpression(unwrapped) &&
    (unwrapped.operator === ts.SyntaxKind.MinusToken || unwrapped.operator === ts.SyntaxKind.PlusToken) &&
    ts.isNumericLiteral(unwrapped.operand)
  ) {
    const sign = unwrapped.operator === ts.SyntaxKind.MinusToken ? "-" : "+";
    return `${sign}${unwrapped.operand.text}`;
  }
  if (ts.isStringLiteral(unwrapped) && unwrapped.text.trim() !== "") {
    const parsed = Number(unwrapped.text);
    if (Number.isFinite(parsed)) {
      return unwrapped.text;
    }
  }
  return undefined;
}

function subtreeContainsTraitRef(node: ts.Node, allowedSet: ReadonlySet<string>): string | undefined {
  let found: string | undefined;
  function visit(child: ts.Node): void {
    if (found) return;
    if (ts.isExpression(child)) {
      const ref = directTraitRef(child, allowedSet);
      if (ref) {
        found = ref;
        return;
      }
    }
    ts.forEachChild(child, visit);
  }
  visit(node);
  return found;
}

function subtreeContainsTierSelection(node: ts.Node): string | undefined {
  let found: string | undefined;
  function visit(child: ts.Node): void {
    if (found) return;
    if (ts.isStringLiteral(child) || ts.isNoSubstitutionTemplateLiteral(child)) {
      if (TIER_VALUES.has(child.text)) {
        found = child.text;
        return;
      }
    }
    if (ts.isBinaryExpression(child) && child.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      const left = unwrapExpression(child.left);
      if (
        (ts.isIdentifier(left) && (left.text === "defense_mode" || left.text === "allow_lateral_exec")) ||
        (ts.isPropertyAccessExpression(left) &&
          (left.name.text === "defense_mode" || left.name.text === "allow_lateral_exec"))
      ) {
        found = left.getText();
        return;
      }
    }
    ts.forEachChild(child, visit);
  }
  visit(node);
  return found;
}

function isThresholdContextName(name: string): boolean {
  return /threshold|floor|swarm|score|cutoff|worm/i.test(name);
}

function checkThresholdsAndTierLogic(
  relPath: string,
  sourceFile: ts.SourceFile,
  findings: StaticFinding[],
): void {
  function visit(node: ts.Node): void {
    if (ts.isNumericLiteral(node) || ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      const rawText = ts.isNumericLiteral(node)
        ? node.getText(sourceFile).replace(/_/g, "")
        : node.text;

      if (FORBIDDEN_THRESHOLD_LITERALS.has(rawText)) {
        const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
        findings.push({
          check: "no-hardcoded-thresholds",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Hard-coded policy threshold literal "${rawText}" is forbidden outside policy-definitions.ts`,
        });
      } else if (rawText === "0.3") {
        const parent = node.parent;
        const inThresholdDecl =
          (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name) && isThresholdContextName(parent.name.text)) ||
          (ts.isPropertyAssignment(parent) &&
            (ts.isIdentifier(parent.name) || ts.isStringLiteral(parent.name)) &&
            isThresholdContextName(parent.name.text)) ||
          (ts.isPropertyDeclaration(parent) &&
            (ts.isIdentifier(parent.name) || ts.isStringLiteral(parent.name)) &&
            isThresholdContextName(parent.name.text));
        const inComparison = ts.isBinaryExpression(parent) && isComparisonOperator(parent.operatorToken.kind);
        if (inThresholdDecl || inComparison) {
          const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
          findings.push({
            check: "no-hardcoded-thresholds",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Hard-coded policy threshold literal "0.3" is forbidden outside policy-definitions.ts`,
          });
        }
      }
    }

    if (ts.isBinaryExpression(node) && isComparisonOperator(node.operatorToken.kind)) {
      const leftTrait = directTraitRef(node.left, TRAIT_NAMES);
      const rightTrait = directTraitRef(node.right, TRAIT_NAMES);
      const leftNum = isNumericOrNumericStringLiteral(node.left);
      const rightNum = isNumericOrNumericStringLiteral(node.right);

      if ((leftTrait && rightNum !== undefined) || (rightTrait && leftNum !== undefined)) {
        const trait = leftTrait ?? rightTrait ?? "trait";
        const num = rightNum ?? leftNum ?? "?";
        const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
        findings.push({
          check: "no-hardcoded-thresholds",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Hard-coded numeric comparison (${trait} vs ${num}) is forbidden outside policy-definitions.ts`,
        });
      }
    }

    if (ts.isIfStatement(node)) {
      const traitInCond = subtreeContainsTraitRef(node.expression, ALL_TRAIT_NAMES);
      if (traitInCond) {
        const tierInThen = subtreeContainsTierSelection(node.thenStatement);
        const tierInElse = node.elseStatement ? subtreeContainsTierSelection(node.elseStatement) : undefined;
        const tier = tierInThen ?? tierInElse;
        if (tier) {
          const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
          findings.push({
            check: "no-tier-selection",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Tier-selection logic branching on trait "${traitInCond}" to "${tier}" is forbidden outside Flagsmith`,
          });
        }
      }
    } else if (ts.isConditionalExpression(node)) {
      const traitInCond = subtreeContainsTraitRef(node.condition, ALL_TRAIT_NAMES);
      if (traitInCond) {
        const tier =
          subtreeContainsTierSelection(node.whenTrue) ??
          subtreeContainsTierSelection(node.whenFalse);
        if (tier) {
          const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
          findings.push({
            check: "no-tier-selection",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Tier-selection conditional on trait "${traitInCond}" to "${tier}" is forbidden outside Flagsmith`,
          });
        }
      }
    } else if (ts.isSwitchStatement(node)) {
      const traitInSwitch = subtreeContainsTraitRef(node.expression, ALL_TRAIT_NAMES);
      if (traitInSwitch) {
        const tier = subtreeContainsTierSelection(node.caseBlock);
        if (tier) {
          const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
          findings.push({
            check: "no-tier-selection",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Tier-selection switch on trait "${traitInSwitch}" to "${tier}" is forbidden outside Flagsmith`,
          });
        }
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
}

function isSdkModuleSpecifier(specifier: string): boolean {
  return specifier === "@morphflag/sdk" || specifier.startsWith("@morphflag/sdk/");
}

function checkWarRoomImports(
  relPath: string,
  sourceFile: ts.SourceFile,
  findings: StaticFinding[],
): void {
  function visit(node: ts.Node): void {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      if (isSdkModuleSpecifier(node.moduleSpecifier.text)) {
        const clause = node.importClause;
        const isWholeTypeOnly = clause?.isTypeOnly === true;
        const isNamedAllTypeOnly =
          clause !== undefined &&
          clause.name === undefined &&
          clause.namedBindings !== undefined &&
          ts.isNamedImports(clause.namedBindings) &&
          clause.namedBindings.elements.length > 0 &&
          clause.namedBindings.elements.every((el) => el.isTypeOnly);

        if (!isWholeTypeOnly && !isNamedAllTypeOnly) {
          const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
          findings.push({
            check: "war-room-sdk-isolation",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Runtime import from "${node.moduleSpecifier.text}" is forbidden in apps/war-room/src (use "import type" only)`,
          });
        }
      }
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier) &&
      isSdkModuleSpecifier(node.moduleSpecifier.text)
    ) {
      const isWholeTypeOnly = node.isTypeOnly;
      const isNamedAllTypeOnly =
        node.exportClause !== undefined &&
        ts.isNamedExports(node.exportClause) &&
        node.exportClause.elements.length > 0 &&
        node.exportClause.elements.every((el) => el.isTypeOnly);
      if (!isWholeTypeOnly && !isNamedAllTypeOnly) {
        const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
        findings.push({
          check: "war-room-sdk-isolation",
          file: relPath,
          line: loc.line,
          column: loc.column,
          message: `Runtime re-export from "${node.moduleSpecifier.text}" is forbidden in apps/war-room/src (use "export type" only)`,
        });
      }
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference) &&
      ts.isStringLiteral(node.moduleReference.expression) &&
      isSdkModuleSpecifier(node.moduleReference.expression.text)
    ) {
      const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
      findings.push({
        check: "war-room-sdk-isolation",
        file: relPath,
        line: loc.line,
        column: loc.column,
        message: `Runtime require import from "${node.moduleReference.expression.text}" is forbidden in apps/war-room/src`,
      });
    } else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
      const firstArg = node.arguments[0];
      if (firstArg && ts.isStringLiteral(firstArg) && isSdkModuleSpecifier(firstArg.text)) {
        const isDynamicImport = node.expression.kind === ts.SyntaxKind.ImportKeyword;
        const isRequireCall = ts.isIdentifier(node.expression) && node.expression.text === "require";
        if (isDynamicImport || isRequireCall) {
          const loc = lineAndCol(sourceFile, node.getStart(sourceFile));
          findings.push({
            check: "war-room-sdk-isolation",
            file: relPath,
            line: loc.line,
            column: loc.column,
            message: `Runtime ${isDynamicImport ? "dynamic import" : "require"} of "${firstArg.text}" is forbidden in apps/war-room/src`,
          });
        }
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
}

export function runStaticChecks(rootDir: string): { scannedFiles: number; findings: StaticFinding[] } {
  const files = collectSourceFiles(rootDir);
  const findings: StaticFinding[] = [];

  for (const absPath of files) {
    const relPath = toPosixRelative(rootDir, absPath);
    const content = readFileSync(absPath, "utf8");

    scanLinesForMarkersAndStubs(relPath, content, findings);

    const needsAst =
      (THRESHOLD_CHECK_PREFIXES.some((prefix) => relPath.startsWith(prefix)) && !THRESHOLD_ALLOWLIST.has(relPath)) ||
      relPath.startsWith(WAR_ROOM_SRC_PREFIX);

    if (!needsAst) continue;

    const sourceFile = ts.createSourceFile(absPath, content, ts.ScriptTarget.Latest, true, scriptKindFor(absPath));

    if (THRESHOLD_CHECK_PREFIXES.some((prefix) => relPath.startsWith(prefix)) && !THRESHOLD_ALLOWLIST.has(relPath)) {
      checkThresholdsAndTierLogic(relPath, sourceFile, findings);
    }

    if (relPath.startsWith(WAR_ROOM_SRC_PREFIX)) {
      checkWarRoomImports(relPath, sourceFile, findings);
    }
  }

  return { scannedFiles: files.length, findings };
}

function main(): number {
  const scriptDir = resolve(fileURLToPath(new URL(".", import.meta.url)));
  const rootDir = resolve(scriptDir, "..");
  const { scannedFiles, findings } = runStaticChecks(rootDir);

  if (findings.length === 0) {
    console.log(`[check-static] PASS: scanned ${scannedFiles} source files with 0 violations.`);
    console.log("[check-static] Verified: zero markers, zero unimplemented stubs, zero hardcoded thresholds/tier logic in SDK/defense-core, and zero runtime @morphflag/sdk imports in war-room.");
    return 0;
  }

  console.error(`[check-static] FAIL: found ${findings.length} violation(s) across ${scannedFiles} scanned files:`);
  for (const finding of findings) {
    console.error(`  ${finding.file}:${finding.line}:${finding.column} [${finding.check}] ${finding.message}`);
  }
  return 1;
}

function isEntrypoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return fileURLToPath(import.meta.url).toLowerCase() === resolve(entry).toLowerCase();
}

if (isEntrypoint()) {
  process.exit(main());
}
