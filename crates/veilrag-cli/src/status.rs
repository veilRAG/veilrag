#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Success,
    Threshold,
    Usage,
    Incomplete,
    Internal,
}

impl Status {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Threshold => 1,
            Self::Usage => 2,
            Self::Incomplete => 3,
            Self::Internal => 4,
        }
    }
}

pub(crate) fn resolve(a: Status, b: Status) -> Status {
    use Status::{Incomplete, Internal, Success, Threshold, Usage};

    match (a, b) {
        (Internal, _) | (_, Internal) => Internal,
        (Usage, _) | (_, Usage) => Usage,
        (Incomplete, _) | (_, Incomplete) => Incomplete,
        (Threshold, _) | (_, Threshold) => Threshold,
        (Success, Success) => Success,
    }
}

#[cfg(test)]
mod tests {
    use super::{Status, resolve};

    #[test]
    fn codes_match_the_cli_contract() {
        assert_eq!(Status::Success.code(), 0);
        assert_eq!(Status::Threshold.code(), 1);
        assert_eq!(Status::Usage.code(), 2);
        assert_eq!(Status::Incomplete.code(), 3);
        assert_eq!(Status::Internal.code(), 4);
    }

    #[test]
    fn resolves_every_ordered_pair_with_literal_expectations() {
        use Status::{Incomplete, Internal, Success, Threshold, Usage};

        let cases = [
            (Success, Success, Success),
            (Success, Threshold, Threshold),
            (Success, Usage, Usage),
            (Success, Incomplete, Incomplete),
            (Success, Internal, Internal),
            (Threshold, Success, Threshold),
            (Threshold, Threshold, Threshold),
            (Threshold, Usage, Usage),
            (Threshold, Incomplete, Incomplete),
            (Threshold, Internal, Internal),
            (Usage, Success, Usage),
            (Usage, Threshold, Usage),
            (Usage, Usage, Usage),
            (Usage, Incomplete, Usage),
            (Usage, Internal, Internal),
            (Incomplete, Success, Incomplete),
            (Incomplete, Threshold, Incomplete),
            (Incomplete, Usage, Usage),
            (Incomplete, Incomplete, Incomplete),
            (Incomplete, Internal, Internal),
            (Internal, Success, Internal),
            (Internal, Threshold, Internal),
            (Internal, Usage, Internal),
            (Internal, Incomplete, Internal),
            (Internal, Internal, Internal),
        ];

        assert_eq!(cases.len(), 25);
        for (a, b, expected) in cases {
            assert_eq!(resolve(a, b), expected, "a={a:?}, b={b:?}");
        }
    }
}
