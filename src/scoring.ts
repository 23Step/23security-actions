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
