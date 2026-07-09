"""
Trust Score Engine and Adaptive Access Decision - Layer 4
--------------------------------------------------------------
Integrated Zero-Trust-Based AI-Driven Framework for Adaptive Access
Control in Multi-Cloud Environments.

Combines the Layer 2 behavioural risk score (NormBehaviorRisk_ML) and the
Layer 3 threat risk score (NormThreatRisk) into a single 0-100 TrustScore
using the canonical Model B formula, then maps the score to a Risk
Category, Access Decision, and Enforcement Response.
"""

import pandas as pd


def compute_trust_score(norm_behavior_risk_ml, norm_threat_risk,
                         w_behavior=0.6, w_threat=0.4):
    """
    Canonical Model B trust formula.
    Inputs are expected on a 0-10 scale; output is bounded 0-100.
    """
    weighted_risk = (w_behavior * norm_behavior_risk_ml) + (w_threat * norm_threat_risk)
    trust_score = 100 - (weighted_risk * 10)
    return max(0.0, min(100.0, trust_score))


def classify_risk_and_decision(trust_score):
    """
    Maps a TrustScore to a Risk Category, Access Decision, and
    Enforcement Response, per Table 3.4.
    """
    if trust_score > 80:
        return 'Low Risk', 'Allow', 'Unrestricted session, standard audit logging'
    elif trust_score > 60:
        return 'Moderate Risk', 'Step-Up Authentication', 'MFA / biometric challenge required'
    elif trust_score > 40:
        return 'High Risk', 'Restrict', 'Read-only access, monitored session, security alert'
    else:
        return 'Critical Risk', 'Deny', 'Access refused, account flagged for review'


# Apply across all 1,000 simulated users
df['TrustScore'] = df.apply(
    lambda row: compute_trust_score(row['NormBehaviorRisk_ML'], row['NormThreatRisk']),
    axis=1
)
df[['RiskCategory', 'AccessDecision', 'EnforcementResponse']] = df['TrustScore'].apply(
    lambda s: pd.Series(classify_risk_and_decision(s))
)

print(df['AccessDecision'].value_counts())
# Output (n=1,000):
#   Step-Up Authentication    482
#   Restrict                  354
#   Deny                      126
#   Allow                      38

print(df['TrustScore'].describe())
# min = 0.00 | max = 83.94 | mean = 60.81

# Sensitivity variants (Model A: 50/50, Model C: 40/60)
df['TrustScore_ModelA'] = df.apply(
    lambda r: compute_trust_score(r['NormBehaviorRisk_ML'], r['NormThreatRisk'], 0.5, 0.5), axis=1)
df['TrustScore_ModelC'] = df.apply(
    lambda r: compute_trust_score(r['NormBehaviorRisk_ML'], r['NormThreatRisk'], 0.4, 0.6), axis=1)
