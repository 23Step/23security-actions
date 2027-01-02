import { z } from "zod";

export const SeverityCountsSchema = z.object({
  critical: z.number().int().min(0).max(10000),
  high: z.number().int().min(0).max(10000),
  medium: z.number().int().min(0).max(10000),
  low: z.number().int().min(0).max(10000),
  info: z.number().int().min(0).max(10000),
});

export type SeverityCounts = z.infer<typeof SeverityCountsSchema>;

export type SecGrade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface ScoreComputationInput {
  severityCounts: SeverityCounts;
  domainCoverageScore: number; // 0-100
  averageRigorWeight: number; // >= 1.0
}

export interface Computed23SecScore {
  score: number; // UpGuard-style 0-950 scale
  maxScore: 950;
  grade: SecGrade;
}

export const MAX_23SEC_SCORE = 950 as const;

/**
 * Deterministic, open-source UpGuard-style 23Sec scoring function (0-950 scale).
 * Computed strictly independently per model — never blended across models.
 */
export function compute23SecScore(input: ScoreComputationInput): Computed23SecScore {
  const counts = SeverityCountsSchema.parse(input.severityCounts);
  const coverage = Math.max(0, Math.min(100, input.domainCoverageScore));
  const rigor = Math.max(1.0, Math.min(1.5, input.averageRigorWeight));

  // Diminishing-returns penalty per severity tier so critical/high issues dominate
  // while keeping scores cleanly separated across 0-950.
  const criticalPenalty = counts.critical === 0 ? 0 : Math.min(480, 145 * counts.critical - 12 * Math.max(0, counts.critical - 1));
  const highPenalty = counts.high === 0 ? 0 : Math.min(260, 58 * counts.high - 4 * Math.max(0, counts.high - 1));
  const mediumPenalty = counts.medium === 0 ? 0 : Math.min(140, 22 * counts.medium - Math.max(0, counts.medium - 2));
  const lowPenalty = counts.low === 0 ? 0 : Math.min(55, 7 * counts.low);
  const infoPenalty = Math.min(10, Math.floor(counts.info * 0.5));

  // Coverage penalty up to 60 points when security domains are inadequately covered
  const coveragePenalty = Math.round(((100 - coverage) / 100) * 60);

  const weightedPenalty = Math.round(
    (criticalPenalty + highPenalty + mediumPenalty + lowPenalty + infoPenalty) * (0.85 + 0.15 * rigor),
  );

  const rawScore = MAX_23SEC_SCORE - weightedPenalty - coveragePenalty;
  // A single unmitigated critical finding caps the maximum achievable score at 760
  const cappedScore = counts.critical > 0 ? Math.min(rawScore, 760) : rawScore;
  const score = Math.max(0, Math.min(MAX_23SEC_SCORE, cappedScore));

  return {
    score,
    maxScore: MAX_23SEC_SCORE,
    grade: scoreToGrade(score),
  };
}

export function scoreToGrade(score: number): SecGrade {
  if (score >= 900) return "A+";
  if (score >= 830) return "A";
  if (score >= 740) return "B";
  if (score >= 620) return "C";
  if (score >= 500) return "D";
  return "F";
}

export class GlobalScoreConsistencyError extends Error {
  readonly code: string;
  readonly modelId?: string;
  readonly refundable = true;

  constructor(code: string, message: string, modelId?: string) {
    super(message);
    this.name = "GlobalScoreConsistencyError";
    this.code = code;
    this.modelId = modelId;
  }
}

export interface ConsistencyValidationOptions {
  /** Minimum domainCoverageScore required on non-empty repos (default 20). */
  minDomainCoverageScore?: number;
  /** Maximum allowed score spread across independent models on the same snapshot (default 350). */
  maxCrossModelScoreSpread?: number;
  /** Enforce that privateFindings length & per-severity counts match severityCounts (default true). */
  requireFindingsCountParity?: boolean;
}

/**
 * Validates that a single model's evaluation is internally coherent before spending
 * additional BYOK tokens on sibling models or capturing company run credits.
 * Fails fast on refusal, truncation, zero-token responses, low-coverage failures,
 * or mismatched severityCounts vs. privateFindings.
 */
export function validateModelEvaluationConsistency(params: {
  modelId: string;
  severityCounts: SeverityCounts;
  domainCoverageScore: number;
  tokenUsage: { inputTokens: number; outputTokens: number; totalTokens: number };
  privateFindings: ReadonlyArray<{ severity: keyof SeverityCounts }>;
  filesAnalyzed: number;
  receiptCounts?: SeverityCounts;
  receiptDomainCoverageScore?: number;
  options?: ConsistencyValidationOptions;
}): void {
  const minCoverage = params.options?.minDomainCoverageScore ?? 20;
  const requireParity = params.options?.requireFindingsCountParity ?? true;

  if (!Number.isFinite(params.domainCoverageScore) || params.domainCoverageScore < 0 || params.domainCoverageScore > 100) {
    throw new GlobalScoreConsistencyError(
      "INVALID_COVERAGE",
      `Early fail-out (${params.modelId}): invalid domainCoverageScore "${params.domainCoverageScore}".`,
      params.modelId,
    );
  }

  if (params.filesAnalyzed > 0 && params.domainCoverageScore < minCoverage) {
    throw new GlobalScoreConsistencyError(
      "INSUFFICIENT_COVERAGE",
      `Early fail-out (${params.modelId}): domainCoverageScore ${params.domainCoverageScore}% is below the ${minCoverage}% minimum consistency floor for a ${params.filesAnalyzed}-file repository.`,
      params.modelId,
    );
  }

  if (params.tokenUsage.inputTokens <= 0 || params.tokenUsage.outputTokens <= 0) {
    throw new GlobalScoreConsistencyError(
      "ZERO_TOKEN_EVALUATION",
      `Early fail-out (${params.modelId}): model returned invalid token usage (in=${params.tokenUsage.inputTokens}, out=${params.tokenUsage.outputTokens}).`,
      params.modelId,
    );
  }

  if (params.receiptCounts) {
    for (const tier of ["critical", "high", "medium", "low", "info"] as const) {
      if (params.receiptCounts[tier] !== params.severityCounts[tier]) {
        throw new GlobalScoreConsistencyError(
          "ZKTLS_SEVERITY_MISMATCH",
          `Early fail-out (${params.modelId}): zkTLS receipt ${tier} count (${params.receiptCounts[tier]}) does not match model JSON (${params.severityCounts[tier]}).`,
          params.modelId,
        );
      }
    }
  }

  if (
    params.receiptDomainCoverageScore !== undefined &&
    params.receiptDomainCoverageScore !== params.domainCoverageScore
  ) {
    throw new GlobalScoreConsistencyError(
      "ZKTLS_COVERAGE_MISMATCH",
      `Early fail-out (${params.modelId}): zkTLS receipt domainCoverageScore (${params.receiptDomainCoverageScore}) does not match model JSON (${params.domainCoverageScore}).`,
      params.modelId,
    );
  }

  if (requireParity) {
    const tallied: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of params.privateFindings) {
      tallied[f.severity] += 1;
    }
    const declaredTotal =
      params.severityCounts.critical +
      params.severityCounts.high +
      params.severityCounts.medium +
      params.severityCounts.low +
      params.severityCounts.info;

    // If the model declared findings (or returned privateFindings), counts must match exactly
    // so the public score is globally consistent with the private compliance report.
    if (declaredTotal > 0 || params.privateFindings.length > 0) {
      for (const tier of ["critical", "high", "medium", "low", "info"] as const) {
        if (tallied[tier] !== params.severityCounts[tier]) {
          throw new GlobalScoreConsistencyError(
            "FINDINGS_COUNT_MISMATCH",
            `Early fail-out (${params.modelId}): severityCounts.${tier} (${params.severityCounts[tier]}) does not match privateFindings count (${tallied[tier]}). Refusing to attest an inconsistent score.`,
            params.modelId,
          );
        }
      }
    }
  }
}

/**
 * Validates global consistency across all requested models in a run before submitting
 * or capturing company credits.
 */
export function validateCrossModelGlobalConsistency(params: {
  expectedModelCount: number;
  results: ReadonlyArray<{
    modelId: string;
    score: number;
    domainCoverageScore: number;
    severityCounts: SeverityCounts;
  }>;
  options?: ConsistencyValidationOptions;
}): void {
  if (params.results.length !== params.expectedModelCount) {
    throw new GlobalScoreConsistencyError(
      "INCOMPLETE_MODEL_QUORUM",
      `Early fail-out: only ${params.results.length}/${params.expectedModelCount} requested models completed cleanly. Credits will be returned.`,
    );
  }

  if (params.results.length < 2) return;

  const maxSpread = params.options?.maxCrossModelScoreSpread ?? 350;
  const scores = params.results.map((r) => r.score);
  const minScore = Math.min(...scores);
  const maxScore = Math.max(...scores);
  if (maxScore - minScore > maxSpread) {
    throw new GlobalScoreConsistencyError(
      "CROSS_MODEL_SCORE_DIVERGENCE",
      `Early fail-out: multi-model score spread (${maxScore} vs ${minScore}, delta=${maxScore - minScore}) exceeded global consistency threshold (${maxSpread}). Credits will be returned.`,
    );
  }
}
