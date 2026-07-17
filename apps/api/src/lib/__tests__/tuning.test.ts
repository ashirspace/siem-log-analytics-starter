import { describe, expect, it } from 'vitest';
import { suggestTuning } from '../tuning.js';

describe('suggestTuning', () => {
  it('suggests a threshold/allowlist change for a false positive', () => {
    expect(suggestTuning('false_positive')?.recommendationType).toBe('increase_threshold_or_allowlist');
  });

  it('suggests excluding the actor for expected activity', () => {
    expect(suggestTuning('expected_activity')?.recommendationType).toBe('exclude_actor');
  });

  it('suggests increasing suppression for a duplicate', () => {
    expect(suggestTuning('duplicate')?.recommendationType).toBe('increase_suppression_window');
  });

  it('suggests requiring more data sources when the analyst lacked context', () => {
    expect(suggestTuning('needs_more_data')?.recommendationType).toBe('require_additional_data_source');
  });

  it('returns null for a confirmed true positive (no tuning needed)', () => {
    expect(suggestTuning('true_positive')).toBeNull();
  });

  it('returns null for an unrecognized feedback type rather than throwing', () => {
    expect(suggestTuning('something-unexpected')).toBeNull();
  });
});
