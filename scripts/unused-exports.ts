/**
 * @file Fails when something in `src/` is exported but nothing outside its own file imports it. Run by `npm run lint`.
 *
 * An export tells whoever adopts the kit "this is for you to use", so one that only its own file uses is noise: drop
 * the `export`. An export that is deliberately for adopters even though nothing in the kit imports it (a type they
 * annotate their own resources with, say) stays exported: give it a doc comment saying who it is for, with a
 * `@public` tag, and this check leaves it alone.
 *
 * It asks TypeScript's language service for every reference to every export, across `src/`, `test/` and `scripts/`
 * (the files `tsconfig.json` includes), so a name used only by a test counts as used.
 */
import path from 'node:path';
import nodeProcess from 'node:process';
import ts from 'typescript';

/** ESLint sees `process` as untyped under the project's mix of Cloudflare and Node types (see smoke.ts). */
const proc = nodeProcess as unknown as { exitCode?: number };

const root = path.resolve(import.meta.dirname, '..');
const configPath = path.join(root, 'tsconfig.json');
const config = ts.getParsedCommandLineOfConfigFile(
  configPath,
  {},
  { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => {} },
);
if (!config) throw new Error('Could not read tsconfig.json');

const files = new Map(config.fileNames.map((f) => [path.resolve(f), ts.sys.readFile(f) ?? '']));
const host: ts.LanguageServiceHost = {
  getCompilationSettings: () => config.options,
  getScriptFileNames: () => [...files.keys()],
  getScriptVersion: () => '0',
  getScriptSnapshot: (f) => {
    const text = files.get(path.resolve(f)) ?? ts.sys.readFile(f);
    return text === undefined ? undefined : ts.ScriptSnapshot.fromString(text);
  },
  getCurrentDirectory: () => root,
  getDefaultLibFileName: (o) => ts.getDefaultLibFilePath(o),
  fileExists: (f) => ts.sys.fileExists(f),
  readFile: (f) => ts.sys.readFile(f),
  readDirectory: (...a) => ts.sys.readDirectory(...a),
  directoryExists: (d) => ts.sys.directoryExists(d),
  getDirectories: (d) => ts.sys.getDirectories(d),
};
const service = ts.createLanguageService(host, ts.createDocumentRegistry());
const program = service.getProgram();
if (!program) throw new Error('Could not build the program');

const src = path.join(root, 'src') + path.sep;
const problems: string[] = [];

for (const file of program.getSourceFiles()) {
  const fileName = path.resolve(file.fileName);
  if (!fileName.startsWith(src)) continue;
  for (const statement of file.statements) {
    if (!ts.canHaveModifiers(statement)) continue;
    if (!ts.getModifiers(statement)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) continue;
    if (ts.getJSDocTags(statement).some((t) => t.tagName.text === 'public')) continue;
    const names = ts.isVariableStatement(statement)
      ? statement.declarationList.declarations.map((d) => d.name)
      : 'name' in statement && statement.name
        ? [statement.name as ts.Node]
        : [];
    for (const name of names) {
      if (!ts.isIdentifier(name)) continue;
      const refs = service.findReferences(fileName, name.getStart(file)) ?? [];
      const usedElsewhere = refs.some((r) => r.references.some((ref) => path.resolve(ref.fileName) !== fileName));
      if (!usedElsewhere) {
        const { line } = file.getLineAndCharacterOfPosition(name.getStart(file));
        problems.push(`${path.relative(root, fileName)}:${line + 1}  ${name.text}`);
      }
    }
  }
}

if (problems.length) {
  console.error(
    `Exported but not imported outside their own file. Drop the export, or mark one meant for adopters with a doc ` +
      `comment that says so and a @public tag:\n  ${problems.join('\n  ')}`,
  );
  proc.exitCode = 1;
} else {
  console.log('unused-exports: every export in src/ is imported elsewhere or marked @public.');
}
