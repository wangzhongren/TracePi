export const projectRoot: string;
export const nativeDir: string;
export const PACKAGE_TARGETS: Record<string, string>;
export const MAX_GENERATED_SOURCE: number;
export function findZig(): string;
export function validateGeneratedSource(source: string): string;
export type CompileResult =
  | {
      ok: true;
      log: string;
      dllPath: string;
      dllFile: string;
      dllBytes: number;
      dllSha: string;
      sourceFile: string;
      stage: string;
    }
  | { ok: false; stage: string; log: string; error: string };
export function compilePackage(options: {
  dir: string;
  arch: string;
  source: string;
  port?: number;
  timeout?: number;
}): CompileResult;
