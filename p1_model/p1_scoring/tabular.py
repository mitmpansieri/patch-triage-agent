"""COPIED from Project 1 src/tabular_models.py (commit 11667eb): build_X and the column lists it needs, verbatim
(lines 28, 31-46). The training code (model factories, CV, grid search, metrics import) is not copied."""
from __future__ import annotations

import numpy as np
import pandas as pd

from features import CATEGORICAL, CVSS_PARTS, NUMERIC, KEV_HIST, day0_tabular, kev_history_features

HIGH_CARD = ["vendor_key", "cna", "cwe"]
CVSS_CAT = [f"cvss_{p}" for p in CVSS_PARTS]
NUM = NUMERIC + ["vendor_kev_log_all", "vendor_kev_log_365", "vendor_kev_days_since", "vendor_kev_any",
                 "product_kev_log_all"]


def build_X(df: pd.DataFrame, kev: pd.DataFrame) -> pd.DataFrame:
    X = day0_tabular(df)
    H = kev_history_features(df, kev)
    X["vendor_kev_log_all"] = np.log1p(H["vendor_kev_n_all"])
    X["vendor_kev_log_365"] = np.log1p(H["vendor_kev_n_365"])
    X["vendor_kev_days_since"] = H["vendor_kev_days_since"].fillna(3650)   # never -> 10 years
    X["vendor_kev_any"] = (H["vendor_kev_n_all"] > 0).astype(int)
    X["product_kev_log_all"] = np.log1p(H["product_kev_n_all"])
    return X

