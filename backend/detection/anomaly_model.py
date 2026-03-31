from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

from backend.agent.feature_engineering import FEATURE_COLUMNS


class AnomalyModel:
    """Isolation Forest wrapper with a resilient training fallback."""

    def __init__(self, model_path: str | Path | None = None, data_path: str | Path | None = None) -> None:
        base_path = Path(__file__).resolve().parents[2]
        self.model_path = Path(model_path) if model_path else base_path / "models" / "model.pkl"
        self.data_path = Path(data_path) if data_path else base_path / "data" / "sample_data.csv"
        self.model: IsolationForest | None = None
        self.feature_columns = list(FEATURE_COLUMNS)
        self._load_or_train()

    def score(self, record: dict[str, Any]) -> dict[str, Any]:
        assert self.model is not None
        vector = pd.DataFrame([record], columns=self.feature_columns)
        prediction = int(self.model.predict(vector)[0])
        decision = float(self.model.decision_function(vector)[0])
        anomaly_score = max(0.0, min(100.0, (0.16 - decision) * 220))

        return {
            "score": round(anomaly_score, 2),
            "decision_function": round(decision, 4),
            "is_anomalous": prediction == -1 or anomaly_score >= 54,
        }

    def _load_or_train(self) -> None:
        if self.model_path.exists():
            artifact = joblib.load(self.model_path)
            if isinstance(artifact, dict):
                self.model = artifact["model"]
                self.feature_columns = artifact.get("feature_columns", self.feature_columns)
                return
            self.model = artifact
            return

        self._train_fallback_model()

    def _train_fallback_model(self) -> None:
        data = pd.read_csv(self.data_path)
        if "label" in data.columns:
            training_frame = data.loc[data["label"] == 0, self.feature_columns]
        else:
            training_frame = data[self.feature_columns]

        model = IsolationForest(
            contamination=0.14,
            n_estimators=180,
            random_state=42,
        )
        model.fit(training_frame)
        self.model = model
        self.model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": model, "feature_columns": self.feature_columns}, self.model_path)
