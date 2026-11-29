import { useEffect, useRef, useState } from "react";

const TURNSTILE_SCRIPT_URL =
  "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

type TurnstileOptions = {
  sitekey: string;
  callback: (token: string) => void;
  "expired-callback": () => void;
  "error-callback": () => void;
};

declare global {
  interface Window {
    turnstile?: {
      render(container: HTMLElement, options: TurnstileOptions): string;
      remove(widgetId: string): void;
    };
  }
}

interface ScriptURLPolicy {
  createScriptURL(value: string): unknown;
}

interface ScriptURLPolicyFactory {
  createPolicy(name: string, policy: { createScriptURL(value: string): string }): ScriptURLPolicy;
}

let scriptPolicy: ScriptURLPolicy | undefined;

function trustedScriptUrl(): string {
  const factory = (window as Window & { trustedTypes?: ScriptURLPolicyFactory }).trustedTypes;
  if (factory === undefined) return TURNSTILE_SCRIPT_URL;
  scriptPolicy ??= factory.createPolicy("glass-turnstile", {
    createScriptURL(value) {
      if (value !== TURNSTILE_SCRIPT_URL) throw new TypeError("Unexpected Turnstile script URL");
      return value;
    }
  });
  return scriptPolicy.createScriptURL(TURNSTILE_SCRIPT_URL) as string;
}

export function TurnstileWidget({
  sitekey,
  onToken,
  resetKey
}: {
  sitekey: string;
  onToken: (token: string) => void;
  resetKey: number;
}) {
  const container = useRef<HTMLDivElement>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (sitekey.trim() === "" || container.current === null) return;
    let active = true;
    let widgetId: string | undefined;
    let script: HTMLScriptElement | undefined;
    const render = () => {
      if (!active || container.current === null) return;
      if (window.turnstile === undefined) {
        setError("Turnstile could not load. Refresh and try again.");
        return;
      }
      widgetId = window.turnstile.render(container.current, {
        sitekey,
        callback: (token) => {
          if (!active) return;
          setError("");
          onToken(token);
        },
        "expired-callback": () => {
          if (active) onToken("");
        },
        "error-callback": () => {
          if (!active) return;
          onToken("");
          setError("Turnstile verification failed. Try again.");
        }
      });
    };

    if (window.turnstile !== undefined) {
      render();
    } else {
      script = document.createElement("script");
      script.async = true;
      script.defer = true;
      script.src = trustedScriptUrl();
      script.addEventListener("load", render, { once: true });
      script.addEventListener(
        "error",
        () => {
          if (active) setError("Turnstile could not load. Refresh and try again.");
        },
        { once: true }
      );
      document.head.append(script);
    }

    return () => {
      active = false;
      if (widgetId !== undefined) window.turnstile?.remove(widgetId);
      script?.remove();
    };
  }, [onToken, resetKey, sitekey]);

  return (
    <div className="turnstile-widget">
      <div ref={container} aria-label="Cloudflare Turnstile verification" />
      {error && (
        <p className="turnstile-error" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
