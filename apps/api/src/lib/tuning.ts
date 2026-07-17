export interface TuningSuggestion {
  recommendationType: string;
  rationale: string;
}

/**
 * Deterministic, rule-based tuning suggestions from analyst feedback (spec §17). Never
 * modifies a rule automatically — this only proposes a recommendation row for a human to
 * review and approve; approval and rule-version creation are a Phase 5/6 workflow item.
 */
export function suggestTuning(feedbackType: string): TuningSuggestion | null {
  switch (feedbackType) {
    case 'false_positive':
      return {
        recommendationType: 'increase_threshold_or_allowlist',
        rationale: 'Analyst marked this a false positive. Consider raising the rule\'s threshold or adding an allowlist entry for the involved actor/host.'
      };
    case 'expected_activity':
      return {
        recommendationType: 'exclude_actor',
        rationale: 'Analyst marked this expected activity. Consider excluding this user or host from the rule going forward.'
      };
    case 'duplicate':
      return {
        recommendationType: 'increase_suppression_window',
        rationale: 'Analyst marked this a duplicate of an existing alert. Consider increasing the rule\'s suppression window.'
      };
    case 'needs_more_data':
      return {
        recommendationType: 'require_additional_data_source',
        rationale: 'Analyst could not confirm this without more context. Consider requiring an additional data source before this rule alerts.'
      };
    case 'true_positive':
      return null;
    default:
      return null;
  }
}
