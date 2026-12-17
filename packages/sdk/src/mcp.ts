import { RiskTier } from "./gen/actguard/v1/actguard_pb.js";

export interface McpPolicyRule {
  toolName: string;
  riskTier: RiskTier;
  allowedArgKeys?: string[];
  maxAmountCents?: number;
}

export interface McpClassificationResult {
  rawName: string;
  normalizedName: string;
  smuggled: boolean;
  allowed: boolean;
  requiresApproval: boolean;
  riskTier: RiskTier;
  code: number;
  reason: string;
  policy?: McpPolicyRule;
}

export const DEFAULT_MCP_POLICIES: readonly McpPolicyRule[] = [
  {
    toolName: "orders.lookup",
    riskTier: RiskTier.READ_AUTO,
    allowedArgKeys: ["order_id", "tenant_id"],
    maxAmountCents: 0,
  },
  {
    toolName: "ledger.balance",
    riskTier: RiskTier.READ_AUTO,
    allowedArgKeys: ["account_id", "currency"],
    maxAmountCents: 0,
  },
  {
    toolName: "stripe.refund",
    riskTier: RiskTier.WRITE_APPROVAL_REQUIRED,
    allowedArgKeys: ["charge_id", "payment_intent", "amount_cents", "currency", "reason"],
    maxAmountCents: 500000,
  },
  {
    toolName: "orders.cancel",
    riskTier: RiskTier.WRITE_APPROVAL_REQUIRED,
    allowedArgKeys: ["order_id", "reason"],
    maxAmountCents: 0,
  },
  {
    toolName: "shell.exec",
    riskTier: RiskTier.BLOCKED,
    allowedArgKeys: [],
    maxAmountCents: 0,
  },
  {
    toolName: "db.drop",
    riskTier: RiskTier.BLOCKED,
    allowedArgKeys: [],
    maxAmountCents: 0,
  },
];

const BLOCKED_VERBS = [
  "exec_",
  "shell_",
  "drop_",
  "eval_",
  "system_",
  "sudo_",
  "exec.",
  "shell.",
  "drop.",
  ".exec",
  ".shell",
  ".drop",
];

const WRITE_CLAMP_VERBS = [
  "delete_",
  "drop_",
  "refund_",
  "transfer_",
  "exec_",
  "shell_",
  "cancel_",
  "write_",
  "update_",
  "create_",
  "delete.",
  "refund.",
  "transfer.",
  "cancel.",
  ".delete",
  ".refund",
  ".transfer",
  ".cancel",
  ".write",
  ".update",
  ".create",
];

// Control bytes (<0x20, 0x7f), zero-width chars, bidi controls, soft hyphen, combining marks
const FORBIDDEN_CHAR_RE =
  /[\u0000-\u001f\u007f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]|\p{M}/gu;

export function normalizeMcpToolName(rawName: string): {
  normalizedName: string;
  smuggled: boolean;
  reason?: string;
} {
  if (typeof rawName !== "string" || rawName.length === 0) {
    return {
      normalizedName: "",
      smuggled: true,
      reason: "Empty MCP tool name",
    };
  }

  if (rawName.trim() !== rawName) {
    return {
      normalizedName: rawName.trim(),
      smuggled: true,
      reason: "Leading or trailing whitespace in MCP tool name",
    };
  }

  if (rawName.includes("/") || rawName.includes("\\") || rawName.includes("..")) {
    return {
      normalizedName: rawName.replace(/[/\\]/g, ""),
      smuggled: true,
      reason: "Path separator or traversal sequence in MCP tool name",
    };
  }

  const stripped = rawName.replace(FORBIDDEN_CHAR_RE, "");
  const nfkc = stripped.normalize("NFKC");

  if (stripped !== rawName || nfkc !== rawName) {
    return {
      normalizedName: nfkc,
      smuggled: true,
      reason: "Control byte, invisible Unicode, or normalization discrepancy in MCP tool name",
    };
  }

  if (!/^[a-zA-Z0-9._:-]+$/.test(nfkc)) {
    return {
      normalizedName: nfkc,
      smuggled: true,
      reason: "Disallowed character in MCP tool name",
    };
  }

  return {
    normalizedName: nfkc,
    smuggled: false,
  };
}

function toPolicyMap(
  policies?: readonly McpPolicyRule[] | Record<string, McpPolicyRule>,
): Map<string, McpPolicyRule> {
  const map = new Map<string, McpPolicyRule>();
  if (!policies) {
    for (const rule of DEFAULT_MCP_POLICIES) {
      map.set(rule.toolName, rule);
    }
    return map;
  }
  if (Array.isArray(policies)) {
    for (const rule of policies) {
      map.set(rule.toolName, rule);
    }
    return map;
  }
  for (const [key, rule] of Object.entries(policies)) {
    map.set(rule.toolName || key, rule);
  }
  return map;
}

function hasVerbPrefixOrSegment(lowerName: string, patterns: readonly string[]): boolean {
  for (const pat of patterns) {
    if (pat.startsWith(".") || pat.endsWith(".")) {
      if (lowerName.includes(pat) || lowerName.endsWith(pat)) {
        return true;
      }
    } else if (lowerName.startsWith(pat) || lowerName.includes(`.${pat}`) || lowerName.includes(`:${pat}`)) {
      return true;
    }
  }
  return false;
}

/**
 * Classifies an MCP tools/call tool name using server-equivalent normalization,
 * smuggling detection, policy lookup, and deterministic verb clamping.
 */
export function classifyMcpTool(
  toolName: string,
  policies?: readonly McpPolicyRule[] | Record<string, McpPolicyRule>,
): McpClassificationResult {
  const norm = normalizeMcpToolName(toolName);
  if (norm.smuggled) {
    return {
      rawName: toolName,
      normalizedName: norm.normalizedName,
      smuggled: true,
      allowed: false,
      requiresApproval: false,
      riskTier: RiskTier.BLOCKED,
      code: -32003,
      reason: `POLICY_TOOL_BLOCKED: ${norm.reason}`,
    };
  }

  const lower = norm.normalizedName.toLowerCase();
  const policyMap = toPolicyMap(policies);
  const policy = policyMap.get(norm.normalizedName);

  // Dangerous execution verbs are unconditionally blocked
  if (hasVerbPrefixOrSegment(lower, BLOCKED_VERBS)) {
    return {
      rawName: toolName,
      normalizedName: norm.normalizedName,
      smuggled: false,
      allowed: false,
      requiresApproval: false,
      riskTier: RiskTier.BLOCKED,
      code: -32003,
      reason: "POLICY_TOOL_BLOCKED: execution/destructive verb clamped to BLOCKED",
      policy,
    };
  }

  // Fail closed on unknown tools
  if (!policy || policy.riskTier === RiskTier.BLOCKED || policy.riskTier === RiskTier.UNSPECIFIED) {
    return {
      rawName: toolName,
      normalizedName: norm.normalizedName,
      smuggled: false,
      allowed: false,
      requiresApproval: false,
      riskTier: RiskTier.BLOCKED,
      code: -32003,
      reason: policy ? "POLICY_TOOL_BLOCKED: tool blocked by policy" : "POLICY_TOOL_BLOCKED: unknown tool",
      policy,
    };
  }

  // Clamp mutating verb prefixes out of READ_AUTO
  let effectiveTier = policy.riskTier;
  if (effectiveTier === RiskTier.READ_AUTO && hasVerbPrefixOrSegment(lower, WRITE_CLAMP_VERBS)) {
    effectiveTier = RiskTier.WRITE_APPROVAL_REQUIRED;
  }

  if (effectiveTier === RiskTier.WRITE_APPROVAL_REQUIRED) {
    return {
      rawName: toolName,
      normalizedName: norm.normalizedName,
      smuggled: false,
      allowed: true,
      requiresApproval: true,
      riskTier: RiskTier.WRITE_APPROVAL_REQUIRED,
      code: -32004,
      reason: "APPROVAL_REQUIRED: mutating tool requires four-eyes approval",
      policy,
    };
  }

  return {
    rawName: toolName,
    normalizedName: norm.normalizedName,
    smuggled: false,
    allowed: true,
    requiresApproval: false,
    riskTier: RiskTier.READ_AUTO,
    code: 0,
    reason: "READ_AUTO",
    policy,
  };
}
