export type CompiledInjector = { ok: true; exePath: string } | { ok: false; error: string };
export function injectorExePath(arch: string): string;
export function compileInjector(arch: string, timeout?: number): CompiledInjector;
