import { en } from "./en";
import { es } from "./es";
import type { Locale, Messages } from "./types";

export const LOCALE_STORAGE_KEY = "header-lens-lang";

const MESSAGES_BY_LOCALE: Readonly<Record<Locale, Messages>> = {
  es,
  en,
};

interface StorageReader {
  getItem(key: string): string | null;
}

interface StorageWriter {
  setItem(key: string, value: string): void;
}

export function isLocale(value: unknown): value is Locale {
  return value === "es" || value === "en";
}

export function getMessages(locale: Locale): Messages {
  return MESSAGES_BY_LOCALE[locale];
}

/**
 * Detects initial UI locale:
 * 1. Persisted preference in `localStorage.getItem('header-lens-lang')` (guarded with try/catch).
 * 2. Browser `navigator.language`: starts with `es` -> `'es'`, everything else -> `'en'`.
 */
export function detectInitialLocale(
  storage?: StorageReader | null,
  navigatorLanguage?: string | null,
): Locale {
  try {
    const targetStorage =
      storage !== undefined
        ? storage
        : typeof window !== "undefined"
          ? window.localStorage
          : null;
    const saved = targetStorage?.getItem(LOCALE_STORAGE_KEY) ?? null;
    if (isLocale(saved)) {
      return saved;
    }
  } catch {
    // Ignore storage access errors in restricted privacy modes
  }

  const rawLang =
    navigatorLanguage !== undefined
      ? navigatorLanguage
      : typeof navigator !== "undefined"
        ? navigator.language
        : null;

  if (
    typeof rawLang === "string" &&
    rawLang.trim().toLowerCase().startsWith("es")
  ) {
    return "es";
  }

  return "en";
}

export function persistLocale(
  locale: Locale,
  storage?: StorageWriter | null,
): void {
  try {
    const targetStorage =
      storage !== undefined
        ? storage
        : typeof window !== "undefined"
          ? window.localStorage
          : null;
    targetStorage?.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore storage write errors in restricted environments
  }
}

export function syncDocumentLocale(locale: Locale): void {
  if (typeof document === "undefined") {
    return;
  }
  const messages = getMessages(locale);
  document.documentElement.lang = locale;
  document.title = messages.meta.title;
}

export {
  localizeErrorMessage,
  localizeFinding,
  localizeReport,
  isKnownErrorCode,
  isKnownFindingId,
} from "./localizeReport";
export {
  API_ERROR_CODES,
  FINDING_IDS,
  type ApiErrorCode,
  type FindingId,
  type FindingLocaleEntry,
  type Locale,
  type Messages,
} from "./types";
export { es, en };
