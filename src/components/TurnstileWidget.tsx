import { useEffect, useRef } from "react";

interface TurnstileRenderOptions {
  readonly sitekey: string;
  readonly theme: "dark" | "light" | "auto";
  readonly callback: (token: string) => void;
  readonly "expired-callback": () => void;
  readonly "error-callback": () => void;
}

interface TurnstileApi {
  readonly render: (
    container: HTMLElement,
    options: TurnstileRenderOptions,
  ) => string;
  readonly reset: (widgetId?: string) => void;
  readonly remove: (widgetId: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

const TURNSTILE_SCRIPT_ID = "cf-turnstile-script";
const TURNSTILE_SCRIPT_SRC =
  "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

interface TurnstileWidgetProps {
  readonly siteKey: string;
  readonly resetSignal: number;
  readonly ariaLabel: string;
  readonly onTokenChange: (token: string | null) => void;
}

export function TurnstileWidget({
  siteKey,
  resetSignal,
  ariaLabel,
  onTokenChange,
}: TurnstileWidgetProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenChangeRef = useRef(onTokenChange);

  useEffect(() => {
    onTokenChangeRef.current = onTokenChange;
  }, [onTokenChange]);

  useEffect(() => {
    let cancelled = false;

    function mountWidget(): void {
      if (cancelled) return;
      const container = containerRef.current;
      const api = window.turnstile;
      if (container === null || api === undefined) return;
      if (widgetIdRef.current !== null) return;

      widgetIdRef.current = api.render(container, {
        sitekey: siteKey,
        theme: "dark",
        callback: (token: string) => {
          onTokenChangeRef.current(token);
        },
        "expired-callback": () => {
          onTokenChangeRef.current(null);
        },
        "error-callback": () => {
          onTokenChangeRef.current(null);
        },
      });
    }

    if (window.turnstile !== undefined) {
      mountWidget();
    } else {
      let script = document.getElementById(
        TURNSTILE_SCRIPT_ID,
      ) as HTMLScriptElement | null;

      if (script === null) {
        script = document.createElement("script");
        script.id = TURNSTILE_SCRIPT_ID;
        script.src = TURNSTILE_SCRIPT_SRC;
        script.async = true;
        script.defer = true;
        document.head.appendChild(script);
      }

      const handleLoad = (): void => {
        mountWidget();
      };

      script.addEventListener("load", handleLoad);
      return () => {
        cancelled = true;
        script?.removeEventListener("load", handleLoad);
        if (widgetIdRef.current !== null && window.turnstile !== undefined) {
          window.turnstile.remove(widgetIdRef.current);
          widgetIdRef.current = null;
        }
      };
    }

    return () => {
      cancelled = true;
      if (widgetIdRef.current !== null && window.turnstile !== undefined) {
        window.turnstile.remove(widgetIdRef.current);
        widgetIdRef.current = null;
      }
    };
  }, [siteKey]);

  useEffect(() => {
    if (resetSignal === 0) return;
    onTokenChangeRef.current(null);
    if (widgetIdRef.current !== null && window.turnstile !== undefined) {
      window.turnstile.reset(widgetIdRef.current);
    }
  }, [resetSignal]);

  return (
    <div className="pt-1">
      <div
        ref={containerRef}
        id="turnstile-container"
        aria-label={ariaLabel}
      />
    </div>
  );
}
