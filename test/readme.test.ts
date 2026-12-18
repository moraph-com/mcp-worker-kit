/**
 * @file The README's TypeScript examples still compile against the code. Each ```ts block is type-checked as a file in
 * the folder its imports point at (`src/`, `src/tools/`, `src/prompts/` or `src/resources/`), so renaming a type or a
 * helper without updating the README fails here instead of in an adopter's editor.
 *
 * The examples call a few functions an adopter writes themselves (`orgOf`, `mySession`, `myUserById`). They are
 * declared here with plausible types, and nothing else is stubbed.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import ts from 'typescript';

const root = new URL('..', import.meta.url).pathname;
const readme = readFileSync(join(root, 'README.md'), 'utf8');
const blocks = [...readme.matchAll(/```ts\n([\s\S]*?)```/g)].map((m) => m[1]);

/** What the examples assume the adopter already has. */
const ADOPTER = `
declare function orgOf(user: import('${root}src/identity.ts').User): string;
declare function mySession(request: Request, env: unknown): Promise<{ userId: string; name: string; email: string | null; roles: string[] } | null>;
declare function myUserById(id: string, env: unknown): Promise<import('${root}src/identity.ts').User | null>;
`;

/** The folder an example belongs in, from what it imports. */
function folderOf(code: string): string {
  if (!code.includes("from './types.ts'")) return 'src';
  if (/\bTool\b/.test(code)) return 'src/tools';
  if (/\bPrompt\b/.test(code)) return 'src/prompts';
  return 'src/resources';
}

describe('README examples', () => {
  it('include an example for tools, prompts, resources, sign-in and the SDK client', () => {
    assert.deepEqual([...new Set(blocks.map(folderOf))].sort(), ['src', 'src/prompts', 'src/resources', 'src/tools']);
    assert.ok(
      blocks.some((b) => b.includes('@modelcontextprotocol/sdk')),
      'the SDK client example',
    );
  });

  it('type-check against the current code', () => {
    const files = new Map(
      blocks.map((code, i) => [join(root, folderOf(code), `__readme_example_${i}.ts`), code + ADOPTER]),
    );
    const config = ts.getParsedCommandLineOfConfigFile(
      join(root, 'tsconfig.json'),
      {},
      {
        ...ts.sys,
        onUnRecoverableConfigFileDiagnostic: (d) => assert.fail(ts.flattenDiagnosticMessageText(d.messageText, '\n')),
      },
    )!;
    const host = ts.createCompilerHost(config.options);
    const read = host.readFile.bind(host);
    const exists = host.fileExists.bind(host);
    host.readFile = (f) => files.get(f) ?? read(f);
    host.fileExists = (f) => files.has(f) || exists(f);
    const program = ts.createProgram([...files.keys()], config.options, host);
    const problems = ts
      .getPreEmitDiagnostics(program)
      .filter((d) => d.file && files.has(d.file.fileName))
      .map((d) => {
        const { line } = d.file!.getLineAndCharacterOfPosition(d.start ?? 0);
        return `README example ${d.file!.fileName.split('__readme_example_')[1]} line ${line + 1}: ${ts.flattenDiagnosticMessageText(d.messageText, ' ')}`;
      });
    assert.deepEqual(problems, []);
  });
});
