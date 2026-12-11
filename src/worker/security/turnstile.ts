import { z } from "zod";

export const TURNSTILE_VERIFY_URL =
  "https://challenges.cloudflare.com/turnstile/v0/siteverify";
export const TURNSTILE_TIMEOUT_MS = 4000;
const MAX_TURNSTILE_TOKEN_LENGTH = 2048;

const turnstileResponseSchema = z.object({
  success: z.boolean(),
  "error-codes": z.array(z.string()).optional(),
});

export type TurnstileErrorCode =
  | "TURNSTILE_REQUIRED"
  | "TURNSTILE_VERIFICATION_FAILED";

export type TurnstileVerificationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code: TurnstileErrorCode;
      readonly message: string;
    };

export interface VerifyTurnstileParams {
  readonly secretKey: string;
  readonly token: string | undefined;
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
}

/**
 * Verifies a Cloudflare Turnstile response token against siteverify with a
 * strict 4000 ms timeout and zero client IP transmission (Zero-PII policy).
 */
export async function verifyTurnstileToken(
  params: VerifyTurnstileParams,
): Promise<TurnstileVerificationResult> {
  const token = params.token?.trim() ?? "";

  if (token.length === 0) {
    return {
      ok: false,
      code: "TURNSTILE_REQUIRED",
      message:
        "Completa la verificación anti-bots (Turnstile) antes de auditar.",
    };
  }

  if (token.length > MAX_TURNSTILE_TOKEN_LENGTH) {
    return {
      ok: false,
      code: "TURNSTILE_VERIFICATION_FAILED",
      message: "El token de verificación Turnstile es inválido.",
    };
  }

  const fetcher = params.fetchFn ?? globalThis.fetch;
  const timeoutMs = params.timeoutMs ?? TURNSTILE_TIMEOUT_MS;

  const controller = new AbortController();
  const timerId = setTimeout(() => {
    controller.abort();
  }, timeoutMs);

  try {
    const body = new URLSearchParams({
      secret: params.secretKey.trim(),
      response: token,
    });

    const response = await fetcher(TURNSTILE_VERIFY_URL, {
      method: "POST",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: body.toString(),
    });

    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return {
        ok: false,
        code: "TURNSTILE_VERIFICATION_FAILED",
        message:
          "No se pudo verificar el desafío Turnstile. Intenta nuevamente.",
      };
    }

    const rawJson: unknown = await response.json();
    const parsed = turnstileResponseSchema.safeParse(rawJson);

    if (parsed.success && parsed.data.success) {
      return { ok: true };
    }

    return {
      ok: false,
      code: "TURNSTILE_VERIFICATION_FAILED",
      message:
        "La verificación anti-bots (Turnstile) falló o expiró. Intenta nuevamente.",
    };
  } catch {
    return {
      ok: false,
      code: "TURNSTILE_VERIFICATION_FAILED",
      message:
        "Tiempo de espera agotado o error de red al validar Turnstile. Intenta nuevamente.",
    };
  } finally {
    clearTimeout(timerId);
  }
}
