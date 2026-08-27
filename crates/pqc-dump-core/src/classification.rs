use serde::{Deserialize, Serialize};

/// Connection-level crypto posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CryptoClass {
    Unencrypted,
    Classical,
    Hybrid,
    Pqc,
    Unknown,
}

impl CryptoClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unencrypted => "UNENCRYPTED",
            Self::Classical => "CLASSICAL",
            Self::Hybrid => "HYBRID",
            Self::Pqc => "PQC",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn risk_weight(&self) -> f32 {
        match self {
            Self::Unencrypted => 1.0,
            Self::Classical => 0.65,
            Self::Unknown => 0.5,
            Self::Hybrid => 0.2,
            Self::Pqc => 0.05,
        }
    }
}

impl std::fmt::Display for CryptoClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn from_score(score: f32) -> Self {
        if score >= 0.8 {
            Self::High
        } else if score >= 0.5 {
            Self::Medium
        } else {
            Self::Low
        }
    }

    pub fn as_f32(&self) -> f32 {
        match self {
            Self::Low => 0.35,
            Self::Medium => 0.65,
            Self::High => 0.9,
        }
    }
}
