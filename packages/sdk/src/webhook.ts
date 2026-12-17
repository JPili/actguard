import { createHmac, timingSafeEqual } from "node:crypto";

export const DEFAULT_STRIPE_TOLERANCE_SEC = 300;
export const TEST_STRIPE_SECRET_PREFIX = "whsec_test_";

export type StripeSignatureErrorCode =
  | "missing_secret"
  | "non_test_secret"
  | "malformed_header"
  | "duplicate_timestamp"
  | "invalid_signature"
  | "timestamp_out_of_tolerance";

export interface VerifyStripeSignatureOptions {
  /** Override current unix epoch seconds for deterministic testing. */
  nowSec?: number;
  /** Require secret to start with whsec_test_ (enforced in test/sandbox modes). */
  requireTestSecret?: boolean;
}

export interface VerifyStripeSignatureResult {
  valid: boolean;
  timestamp?: number;
  error?: StripeSignatureErrorCode;
  message?: string;
}

export function isTestStripeSecret(secret: string): boolean {
  return typeof secret === "string" && secret.startsWith(TEST_STRIPE_SECRET_PREFIX);
}

export function assertTestStripeSecret(secret: string): void {
  if (!secret || !isTestStripeSecret(secret)) {
    throw new Error(
      `Stripe webhook secret must carry prefix "${TEST_STRIPE_SECRET_PREFIX}"`,
    );
  }
}

function toUtf8Bytes(rawBody: string | Uint8Array): Uint8Array {
  if (typeof rawBody === "string") {
    return new TextEncoder().encode(rawBody);
  }
  return rawBody;
}

interface ParsedStripeHeader {
  timestamp: number;
  v1Signatures: string[];
}

function parseStripeSignatureHeader(
  header: string,
): { ok: true; value: ParsedStripeHeader } | { ok: false; error: StripeSignatureErrorCode; message: string } {
  if (!header || typeof header !== "string") {
    return {
      ok: false,
      error: "malformed_header",
      message: "Missing Stripe-Signature header",
    };
  }

  let timestamp: number | undefined;
  let seenTimestamp = false;
  const v1Signatures: string[] = [];

  for (const rawPart of header.split(",")) {
    const part = rawPart.trim();
    if (!part) {
      continue;
    }
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      return {
        ok: false,
        error: "malformed_header",
        message: "Malformed Stripe-Signature tag",
      };
    }
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();

    if (key === "t") {
      if (seenTimestamp) {
        return {
          ok: false,
          error: "duplicate_timestamp",
          message: "Duplicate t= timestamp tag in Stripe-Signature",
        };
      }
      seenTimestamp = true;
      if (!/^\d+$/.test(val)) {
        return {
          ok: false,
          error: "malformed_header",
          message: "Invalid numeric t= timestamp in Stripe-Signature",
        };
      }
      const parsed = Number(val);
      if (!Number.isSafeInteger(parsed) || parsed <= 0) {
        return {
          ok: false,
          error: "malformed_header",
          message: "Out-of-range t= timestamp in Stripe-Signature",
        };
      }
      timestamp = parsed;
    } else if (key === "v1") {
      if (/^[0-9a-fA-F]{64}$/.test(val)) {
        v1Signatures.push(val.toLowerCase());
      } else {
        return {
          ok: false,
          error: "malformed_header",
          message: "Malformed v1 signature hex digest",
        };
      }
    }
  }

  if (timestamp === undefined || v1Signatures.length === 0) {
    return {
      ok: false,
      error: "malformed_header",
      message: "Stripe-Signature missing required t= or v1= tag",
    };
  }

  return {
    ok: true,
    value: { timestamp, v1Signatures },
  };
}

/**
 * Verifies a Stripe-Signature header over exact raw request bytes using
 * constant-time HMAC-SHA256 before checking the replay timestamp window.
 */
export function verifyStripeSignature(
  rawBody: string | Uint8Array,
  signatureHeader: string,
  secret: string,
  toleranceSec: number = DEFAULT_STRIPE_TOLERANCE_SEC,
  options: VerifyStripeSignatureOptions = {},
): VerifyStripeSignatureResult {
  if (!secret) {
    return {
      valid: false,
      error: "missing_secret",
      message: "Stripe webhook secret is not configured",
    };
  }

  if (options.requireTestSecret && !isTestStripeSecret(secret)) {
    return {
      valid: false,
      error: "non_test_secret",
      message: `Stripe webhook secret must carry prefix "${TEST_STRIPE_SECRET_PREFIX}"`,
    };
  }

  const parsed = parseStripeSignatureHeader(signatureHeader);
  if (!parsed.ok) {
    return {
      valid: false,
      error: parsed.error,
      message: parsed.message,
    };
  }

  const bodyBytes = toUtf8Bytes(rawBody);
  const hmac = createHmac("sha256", secret);
  hmac.update(`${parsed.value.timestamp}.`);
  hmac.update(bodyBytes);
  const expectedDigest = hmac.digest();

  let matched = false;
  for (const sigHex of parsed.value.v1Signatures) {
    const candidate = Buffer.from(sigHex, "hex");
    if (candidate.length === expectedDigest.length && timingSafeEqual(candidate, expectedDigest)) {
      matched = true;
    }
  }

  if (!matched) {
    return {
      valid: false,
      timestamp: parsed.value.timestamp,
      error: "invalid_signature",
      message: "Stripe-Signature HMAC-SHA256 mismatch",
    };
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - parsed.value.timestamp) > toleranceSec) {
    return {
      valid: false,
      timestamp: parsed.value.timestamp,
      error: "timestamp_out_of_tolerance",
      message: `Stripe-Signature timestamp outside +/-${toleranceSec}s replay window`,
    };
  }

  return {
    valid: true,
    timestamp: parsed.value.timestamp,
  };
}

/**
 * Generates a Stripe-Signature header for test-mode secrets (whsec_test_*).
 */
export function signTestStripePayload(
  rawBody: string | Uint8Array,
  secret: string,
  timestampSec: number = Math.floor(Date.now() / 1000),
): string {
  assertTestStripeSecret(secret);
  const bodyBytes = toUtf8Bytes(rawBody);
  const hmac = createHmac("sha256", secret);
  hmac.update(`${timestampSec}.`);
  hmac.update(bodyBytes);
  return `t=${timestampSec},v1=${hmac.digest("hex")}`;
}
