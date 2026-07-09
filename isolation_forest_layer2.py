"""
Isolation Forest - Layer 2 Behavioural Risk Evaluation
--------------------------------------------------------
Integrated Zero-Trust-Based AI-Driven Framework for Adaptive Access
Control in Multi-Cloud Environments.

Trains an unsupervised Isolation Forest on per-user behavioural features
derived from the CERT Insider Threat Test Dataset (r4.2), producing a
normalised behavioural risk score (NormBehaviorRisk_ML) on a 0-10 scale
for consumption by the Layer 4 Trust Score Engine.

Expects a DataFrame `df` containing the columns listed in `features`,
aggregated per user from the raw CERT logon/device/http logs.
"""

from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler, MinMaxScaler
import pandas as pd

features = ['LoginEvents', 'LogoffEvents', 'DevicesUsed', 'WebVisits', 'UniqueWebsites']

X = df[features].fillna(0)
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

iso_forest = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
iso_forest.fit(X_scaled)
anomaly_scores = iso_forest.decision_function(X_scaled)

# Normalise to 0-10 (higher = more anomalous)
scorer = MinMaxScaler(feature_range=(0, 10))
df['NormBehaviorRisk_ML'] = scorer.fit_transform((-anomaly_scores).reshape(-1, 1))
