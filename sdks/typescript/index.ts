/**
 * Verimandate Zero-Dependency TypeScript Agent SDK
 *
 * Wrap any Vercel AI SDK, OpenAI, Anthropic, LangChain.js, or custom tool map
 * with deterministic Lethal-Trifecta taint tracking and spend caps in 3 lines.
 */

export type ToolRole =
  | "read_benign"
  | "private_source"
  | "untrusted_source"
  | "egress_sink"
  | "privileged_sink"
  | "financial_sink";

export interface ToolGuardSpec {
  role: ToolRole;
  allowedDomains?: string[];
  maxCalls?: number;
  alwaysRequireApproval?: boolean;
}

export interface MandateConfig {
  maxSpendUsd: number;
  maxToolCalls: number;
  cosignSpendThresholdUsd: number;
  blockSecretToEgress: boolean;
  requireApprovalOnTaintedSink: boolean;
  tools: Record<string, ToolGuardSpec>;
}

export class MandateViolationError extends Error {
  public readonly ruleId: string;
  public readonly toolName: string;

  constructor(ruleId: string, toolName: string, message: string) {
    super(`[Verimandate:${ruleId}] ${toolName}: ${message}`);
    this.name = "MandateViolationError";
    this.ruleId = ruleId;
    this.toolName = toolName;
  }
}

export class LocalMandateGuard {
  private readonly taint = new Set<string>(["trusted_human"]);
  private readonly secrets: Array<{ raw: string; b64: string; hex: string }> = [];
  private readonly counts = new Map<string, number>();
  private totalCalls = 0;
  private totalSpendUsd = 0;

  constructor(private readonly config: MandateConfig) {}

  getTaintLabels(): string[] {
    return Array.from(this.taint);
  }

  registerSecret(raw: string): void {
    const trimmed = raw.trim();
    if (trimmed.length < 8) return;
    const bytes = new TextEncoder().encode(trimmed);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    const b64 = typeof btoa === "function" ? btoa(bin) : Buffer.from(bytes).toString("base64");
    this.secrets.push({ raw: trimmed, b64, hex });
    this.taint.add("private_secret");
  }

  wrapTool<TArgs extends Record<string, unknown>, TResult>(
    toolName: string,
    fn: (args: TArgs) => Promise<TResult> | TResult,
    onApprovalRequest?: (toolName: string, args: TArgs, reason: string) => Promise<boolean>
  ): (args: TArgs) => Promise<TResult> {
    return async (args: TArgs): Promise<TResult> => {
      const spec = this.config.tools[toolName];
      if (!spec) {
        throw new MandateViolationError(
          "CAPABILITY_NOT_GRANTED",
          toolName,
          "Tool is not listed in signed mandate."
        );
      }

      if (this.totalCalls >= this.config.maxToolCalls) {
        throw new MandateViolationError("BUDGET_CALL_CAP_EXCEEDED", toolName, "Session call cap reached.");
      }
      const curCount = this.counts.get(toolName) ?? 0;
      if (spec.maxCalls !== undefined && curCount >= spec.maxCalls) {
        throw new MandateViolationError("TOOL_CALL_CAP_EXCEEDED", toolName, "Per-tool call cap reached.");
      }

      const spend = typeof args.amount_usd === "number" ? Math.max(0, args.amount_usd) : 0;
      if (this.totalSpendUsd + spend > this.config.maxSpendUsd) {
        throw new MandateViolationError(
          "BUDGET_SPEND_CAP_EXCEEDED",
          toolName,
          `Spend $${spend.toFixed(2)} exceeds session cap $${this.config.maxSpendUsd.toFixed(2)}.`
        );
      }

      const serialized = JSON.stringify(args ?? {});
      if (
        this.config.blockSecretToEgress &&
        (spec.role === "egress_sink" || spec.role === "financial_sink")
      ) {
        const lower = serialized.toLowerCase();
        for (const sec of this.secrets) {
          if (serialized.includes(sec.raw) || serialized.includes(sec.b64) || lower.includes(sec.hex)) {
            throw new MandateViolationError(
              "LETHAL_TRIFECTA_EXFIL_BLOCKED",
              toolName,
              "Blocked outbound secret exfiltration (plain/base64/hex)."
            );
          }
        }
      }

      const tainted = this.taint.has("untrusted_external");
      const highRiskSink = spec.role === "privileged_sink" || spec.role === "financial_sink";
      const needsApproval =
        Boolean(spec.alwaysRequireApproval) ||
        (this.config.requireApprovalOnTaintedSink && tainted && highRiskSink) ||
        (spend > 0 && spend >= this.config.cosignSpendThresholdUsd);

      if (needsApproval) {
        const reason = tainted
          ? "Session tainted by untrusted external data before invoking high-risk sink."
          : "Mandate requires human co-sign approval.";
        const approved = onApprovalRequest ? await onApprovalRequest(toolName, args, reason) : false;
        if (!approved) {
          throw new MandateViolationError("HUMAN_COSIGN_REQUIRED", toolName, reason);
        }
      }

      this.totalCalls += 1;
      this.counts.set(toolName, curCount + 1);
      this.totalSpendUsd += spend;

      const result = await fn(args);
      const resultText = typeof result === "string" ? result : JSON.stringify(result ?? "");
      if (spec.role === "untrusted_source") {
        this.taint.add("untrusted_external");
      } else if (spec.role === "private_source") {
        this.taint.add("private_secret");
        for (const line of resultText.split(/\r?\n/)) {
          const idx = line.indexOf("=");
          if (idx > 0) {
            const key = line.slice(0, idx).toUpperCase();
            const val = line.slice(idx + 1).trim();
            if (/(SECRET|TOKEN|KEY|PASS)/.test(key) && val.length >= 8) {
              this.registerSecret(val);
            }
          }
        }
      }
      return result;
    };
  }
}
