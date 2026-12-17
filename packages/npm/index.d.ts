export type CleaningPreset = "conservative" | "balanced" | "strict" | "share_ready";

export interface CleaningOutcome {
  original_url: string;
  cleaned_url: string;
  changed: boolean;
  removed_params: Array<{ key: string; reason: string }>;
  unwrapped_hops: string[];
  elapsed_micros: number;
}

export interface TextCleaningOutcome {
  original_text: string;
  cleaned_text: string;
  changed: boolean;
  urls_found: number;
  urls_cleaned: number;
  total_params_removed: number;
}

export function clean_url_string(rawUrl: string, preset?: CleaningPreset | null): string;
export function clean_url(rawUrl: string, preset?: CleaningPreset | null): CleaningOutcome;
export function clean_text(rawText: string, preset?: CleaningPreset | null): TextCleaningOutcome;
export function shuddhi_wasm_version(): string;
export function active_thresholds(): number[];
