/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_BALLOT_API?: string;
  readonly VITE_BASE_PATH?: string;
  readonly VITE_PUBLIC_BASE?: string;
  readonly VITE_PINNED_LOG_KEYS?: string;
  readonly VITE_TURNSTILE_SITEKEY?: string;
  readonly VITE_CLIENT_BUNDLE_HASH: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
