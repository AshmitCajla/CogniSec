"""Feature engineering: log-scaling, standardisation, class balancing, splits."""
from __future__ import annotations

from dataclasses import dataclass

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .schema import ATTACK_CLASSES, CLASS_TO_ID, LOG_FEATURES, SEQ_CHANNELS, SEQ_LEN, TABULAR_FEATURES


class Preprocessor:
    """Stateless-at-inference transform: raw flow dict/DataFrame -> model-ready float32."""

    def __init__(self, features: list[str] | None = None):
        self.features = features or list(TABULAR_FEATURES)
        self.scaler = StandardScaler()
        self.fitted = False

    def _raw(self, df: pd.DataFrame) -> np.ndarray:
        X = df.reindex(columns=self.features, fill_value=0.0).astype(np.float64).to_numpy(copy=True)
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        for j, f in enumerate(self.features):
            if f in LOG_FEATURES:
                X[:, j] = np.log1p(np.clip(X[:, j], 0, None))
        return X

    def fit(self, df: pd.DataFrame) -> "Preprocessor":
        self.scaler.fit(self._raw(df))
        self.fitted = True
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        X = self.scaler.transform(self._raw(df))
        return np.clip(X, -8, 8).astype(np.float32)

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        return self.fit(df).transform(df)

    def save(self, path: str) -> None:
        joblib.dump({"features": self.features, "scaler": self.scaler}, path)

    @classmethod
    def load(cls, path: str) -> "Preprocessor":
        d = joblib.load(path)
        p = cls(d["features"])
        p.scaler = d["scaler"]
        p.fitted = True
        return p


def encode_labels(labels: pd.Series) -> np.ndarray:
    return labels.map(lambda c: CLASS_TO_ID.get(str(c).upper(), 0)).to_numpy(dtype=np.int64)


def balance(X: np.ndarray, S: np.ndarray, y: np.ndarray, seed: int = 0, max_per_class: int | None = None
            ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """SMOTE + Tomek-links over the joint (tabular ++ flattened sequence) space.

    Minority attack classes are oversampled with SMOTE, then Tomek links remove
    ambiguous borderline pairs, which reduces false positives around the benign class.
    """
    from imblearn.combine import SMOTETomek
    from imblearn.over_sampling import SMOTE

    counts = np.bincount(y, minlength=len(ATTACK_CLASSES))
    present = counts[counts > 0]
    target = int(np.median(present)) if max_per_class is None else max_per_class
    strategy = {c: max(int(n), target) for c, n in enumerate(counts) if n > 0}
    k = int(max(1, min(5, present.min() - 1)))
    joint = np.concatenate([X, S.reshape(len(S), -1)], axis=1)
    sampler = SMOTETomek(smote=SMOTE(sampling_strategy=strategy, k_neighbors=k, random_state=seed), random_state=seed)
    Jr, yr = sampler.fit_resample(joint, y)
    d = X.shape[1]
    return (Jr[:, :d].astype(np.float32), Jr[:, d:].reshape(-1, SEQ_LEN, SEQ_CHANNELS).astype(np.float32),
            yr.astype(np.int64))


@dataclass
class Splits:
    X_tr: np.ndarray
    S_tr: np.ndarray
    y_tr: np.ndarray
    X_va: np.ndarray
    S_va: np.ndarray
    y_va: np.ndarray
    X_te: np.ndarray
    S_te: np.ndarray
    y_te: np.ndarray
    df_tr: pd.DataFrame
    df_va: pd.DataFrame
    df_te: pd.DataFrame


def make_splits(df: pd.DataFrame, seqs: np.ndarray, pre: Preprocessor, seed: int = 0,
                val: float = 0.15, test: float = 0.15) -> Splits:
    y = encode_labels(df["label"])
    idx = np.arange(len(df))
    strat = y if np.bincount(y).min() >= 3 else None
    i_tr, i_tmp = train_test_split(idx, test_size=val + test, random_state=seed, stratify=strat)
    strat2 = y[i_tmp] if strat is not None else None
    i_va, i_te = train_test_split(i_tmp, test_size=test / (val + test), random_state=seed, stratify=strat2)
    df_tr, df_va, df_te = (df.iloc[i].reset_index(drop=True) for i in (i_tr, i_va, i_te))
    pre.fit(df_tr)
    return Splits(pre.transform(df_tr), seqs[i_tr], y[i_tr], pre.transform(df_va), seqs[i_va], y[i_va],
                  pre.transform(df_te), seqs[i_te], y[i_te], df_tr, df_va, df_te)
