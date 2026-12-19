use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Hit {
    pub file_id: String,
    pub detector: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub tp: usize,
    pub fp: usize,
    pub fn_: usize,
}

impl Counts {
    pub fn precision(&self) -> Option<f64> {
        let predicted = self.tp + self.fp;
        if predicted == 0 {
            None
        } else {
            Some(self.tp as f64 / predicted as f64)
        }
    }

    pub fn recall(&self) -> Option<f64> {
        let expected = self.tp + self.fn_;
        if expected == 0 {
            None
        } else {
            Some(self.tp as f64 / expected as f64)
        }
    }
}

/// Matches expected and actual findings one-to-one by file, detector and half-open span.
pub fn score(expected: &[Hit], actual: &[Hit]) -> BTreeMap<String, Counts> {
    type SpanCounts<'a> = BTreeMap<(&'a str, usize, usize), (usize, usize)>;
    let mut by_detector: BTreeMap<&str, SpanCounts<'_>> = BTreeMap::new();

    for hit in expected {
        let pair = by_detector
            .entry(hit.detector.as_str())
            .or_default()
            .entry((hit.file_id.as_str(), hit.start, hit.end))
            .or_insert((0, 0));
        pair.0 += 1;
    }

    for hit in actual {
        let pair = by_detector
            .entry(hit.detector.as_str())
            .or_default()
            .entry((hit.file_id.as_str(), hit.start, hit.end))
            .or_insert((0, 0));
        pair.1 += 1;
    }

    by_detector
        .into_iter()
        .map(|(detector, spans)| {
            let mut total = Counts::default();
            for (expected_count, actual_count) in spans.into_values() {
                let matched = expected_count.min(actual_count);
                total.tp += matched;
                total.fp += actual_count - matched;
                total.fn_ += expected_count - matched;
            }
            (detector.to_owned(), total)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(file_id: &str, detector: &str, start: usize, end: usize) -> Hit {
        Hit {
            file_id: file_id.to_owned(),
            detector: detector.to_owned(),
            start,
            end,
        }
    }

    fn counts(tp: usize, fp: usize, fn_: usize) -> Counts {
        Counts { tp, fp, fn_ }
    }

    #[test]
    fn exact_matches_are_true_positives_in_any_order() {
        let expected = [hit("file-a", "dni", 3, 12), hit("file-b", "email", 0, 16)];
        let actual = [hit("file-b", "email", 0, 16), hit("file-a", "dni", 3, 12)];

        let report = score(&expected, &actual);

        assert_eq!(report.len(), 2);
        assert_eq!(report.get("dni"), Some(&counts(1, 0, 0)));
        assert_eq!(report.get("email"), Some(&counts(1, 0, 0)));

        let dni = &report["dni"];
        assert_eq!(dni.precision(), Some(1.0));
        assert_eq!(dni.recall(), Some(1.0));

        let email = &report["email"];
        assert_eq!(email.precision(), Some(1.0));
        assert_eq!(email.recall(), Some(1.0));
    }

    #[test]
    fn duplicate_prediction_scores_fifty_percent_precision_and_recall() {
        let expected = [hit("file-a", "dni", 3, 12), hit("file-a", "dni", 20, 29)];
        let actual = [hit("file-a", "dni", 3, 12), hit("file-a", "dni", 3, 12)];

        let report = score(&expected, &actual);

        let dni = &report["dni"];
        assert_eq!(dni, &counts(1, 1, 1));
        assert_eq!(dni.precision(), Some(0.5));
        assert_eq!(dni.recall(), Some(0.5));
    }

    #[test]
    fn duplicate_labels_are_matched_one_to_one() {
        let expected = [hit("file-a", "dni", 3, 12), hit("file-a", "dni", 3, 12)];
        let actual = [hit("file-a", "dni", 3, 12)];

        let report = score(&expected, &actual);

        let dni = &report["dni"];
        assert_eq!(dni, &counts(1, 0, 1));
        assert_eq!(dni.precision(), Some(1.0));
        assert_eq!(dni.recall(), Some(0.5));
    }

    #[test]
    fn wrong_spans_count_as_false_positive_and_false_negative() {
        let expected = [hit("file-a", "dni", 3, 12), hit("file-b", "dni", 10, 19)];
        let actual = [hit("file-a", "dni", 4, 12), hit("file-b", "dni", 10, 18)];

        let report = score(&expected, &actual);

        let dni = &report["dni"];
        assert_eq!(dni, &counts(0, 2, 2));
        assert_eq!(dni.precision(), Some(0.0));
        assert_eq!(dni.recall(), Some(0.0));
    }

    #[test]
    fn cross_file_findings_do_not_match() {
        let expected = [hit("file-a", "dni", 3, 12)];
        let actual = [hit("file-b", "dni", 3, 12)];

        let report = score(&expected, &actual);

        let dni = &report["dni"];
        assert_eq!(dni, &counts(0, 1, 1));
        assert_eq!(dni.precision(), Some(0.0));
        assert_eq!(dni.recall(), Some(0.0));
    }

    #[test]
    fn partial_misses_are_false_negatives_per_detector() {
        let expected = [
            hit("file-a", "dni", 3, 12),
            hit("file-b", "dni", 3, 12),
            hit("file-a", "email", 20, 36),
        ];
        let actual = [hit("file-a", "dni", 3, 12), hit("file-a", "email", 20, 36)];

        let report = score(&expected, &actual);

        assert_eq!(report.len(), 2);

        let dni = &report["dni"];
        assert_eq!(dni, &counts(1, 0, 1));
        assert_eq!(dni.precision(), Some(1.0));
        assert_eq!(dni.recall(), Some(0.5));

        let email = &report["email"];
        assert_eq!(email, &counts(1, 0, 0));
        assert_eq!(email.precision(), Some(1.0));
        assert_eq!(email.recall(), Some(1.0));
    }

    #[test]
    fn extra_hits_are_false_positives_per_detector() {
        let expected = [hit("file-a", "dni", 3, 12)];
        let actual = [
            hit("file-a", "dni", 3, 12),
            hit("file-a", "email", 20, 36),
            hit("file-b", "iban", 8, 32),
        ];

        let report = score(&expected, &actual);

        assert_eq!(report.len(), 3);

        let dni = &report["dni"];
        assert_eq!(dni, &counts(1, 0, 0));
        assert_eq!(dni.precision(), Some(1.0));
        assert_eq!(dni.recall(), Some(1.0));

        for detector in ["email", "iban"] {
            let entry = &report[detector];
            assert_eq!(entry, &counts(0, 1, 0));
            assert_eq!(entry.precision(), Some(0.0));
            assert_eq!(entry.recall(), None);
        }
    }

    #[test]
    fn detector_with_only_missed_labels_reports_na_precision() {
        let expected = [hit("file-a", "email", 20, 36)];
        let actual: [Hit; 0] = [];

        let report = score(&expected, &actual);

        let email = &report["email"];
        assert_eq!(email, &counts(0, 0, 1));
        assert_eq!(email.precision(), None);
        assert_eq!(email.recall(), Some(0.0));
    }

    #[test]
    fn zero_denominators_return_none_for_both_metrics() {
        let empty = Counts::default();
        assert_eq!(empty, counts(0, 0, 0));
        assert_eq!(empty.precision(), None);
        assert_eq!(empty.recall(), None);

        let no_predictions = counts(0, 0, 2);
        assert_eq!(no_predictions.precision(), None);
        assert_eq!(no_predictions.recall(), Some(0.0));

        let no_labels = counts(0, 2, 0);
        assert_eq!(no_labels.precision(), Some(0.0));
        assert_eq!(no_labels.recall(), None);

        let no_expected: [Hit; 0] = [];
        let no_actual: [Hit; 0] = [];
        assert!(score(&no_expected, &no_actual).is_empty());
    }
}
