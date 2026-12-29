export function extractHooksSource(text: string): string;
export function buildPackagingPrompt(options: {
  sample: unknown;
  scripts: { id: string; purpose?: string; source: string }[];
  port?: number;
  arch?: string;
  attempt?: number;
  previousSource?: string;
  previousError?: string;
}): string;
