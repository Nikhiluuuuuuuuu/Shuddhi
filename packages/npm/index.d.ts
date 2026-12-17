export type CleaningPreset = "conservative" | "balanced" | "strict" | "share_ready";

export interface RemovedParamRecord {
  key: string;
  reason: string;
  is_identity_leak?: boolean;
}

export interface CleaningOutcome {
  original_url: string;
  cleaned_url: string;
  changed: boolean;
  removed_params: RemovedParamRecord[];
  unwrapped_hops: string[];
  security_warnings?: unknown[];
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

export interface ShuddhiInitOptions {
  wasmSource?: BufferSource | WebAssembly.Module | URL | string | Request;
  jsModuleUrl?: string | URL;
}

export function initShuddhi(options?: ShuddhiInitOptions): Promise<void>;
export function isInitialized(): boolean;
export function clean_url_string(rawUrl: string, preset?: CleaningPreset | null): string;
export function clean_url(rawUrl: string, preset?: CleaningPreset | null): CleaningOutcome;
export function clean_text(rawText: string, preset?: CleaningPreset | null): TextCleaningOutcome;
export function shuddhi_wasm_version(): string;
export function active_thresholds(): number[];
