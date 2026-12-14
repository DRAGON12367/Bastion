"""Bastion's machine-learning malware model: the EMBER2024 Windows-program classifier (Apache-2.0), run without LightGBM.

A LightGBM model is a list of decision trees; the text file holds every split. Evaluating them here follows LightGBM's own
rules (numerical and categorical splits, missing values), and tests check the results against LightGBM itself.
The model only ever gives a score: what Bastion does with it is decided in engine.py, together with everything else it knows."""
import math
import threading
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
MODEL = HERE / "EMBER2024_PE.model"
MAX_SIZE = 64_000_000          # bigger programs are skipped: reading them costs more than the score is worth


class _Tree:
    __slots__ = ("feature", "threshold", "dtype", "left", "right", "leaf", "cat_bounds", "cat_bits")

    def __init__(self, f):
        n = int(f["num_leaves"])
        self.leaf = [float(x) for x in f["leaf_value"].split()]
        if n == 1:
            self.feature = []
            return
        self.feature = [int(x) for x in f["split_feature"].split()]
        self.threshold = [float(x) for x in f["threshold"].split()]
        self.dtype = [int(x) for x in f["decision_type"].split()]
        self.left = [int(x) for x in f["left_child"].split()]
        self.right = [int(x) for x in f["right_child"].split()]
        self.cat_bounds = [int(x) for x in f.get("cat_boundaries", "").split()]
        self.cat_bits = [int(x) for x in f.get("cat_threshold", "").split()]

    def value(self, x):
        if not self.feature:
            return self.leaf[0]
        node = 0
        while node >= 0:
            v = x[self.feature[node]]
            dt = self.dtype[node]
            if dt & 1:                                          # categorical split
                if math.isnan(v) or int(v) < 0:
                    node = self.right[node]
                    continue
                iv, ci = int(v), int(self.threshold[node])
                lo, hi = self.cat_bounds[ci], self.cat_bounds[ci + 1]
                word = iv // 32
                inside = word < hi - lo and (self.cat_bits[lo + word] >> (iv % 32)) & 1
                node = self.left[node] if inside else self.right[node]
                continue
            missing = (dt >> 2) & 3                             # 0 none, 1 zero, 2 NaN
            if math.isnan(v) and missing != 2:
                v = 0.0
            if (missing == 1 and abs(v) <= 1e-35) or (missing == 2 and math.isnan(v)):
                node = self.left[node] if dt & 2 else self.right[node]
            else:
                node = self.left[node] if v <= self.threshold[node] else self.right[node]
        return self.leaf[~node]


class Model:
    def __init__(self, path=MODEL):
        self.trees, self.features, self.sigmoid = [], 0, 1.0
        block = None
        for line in Path(path).read_text("utf8").splitlines():
            if line.startswith("Tree="):
                block = {}
                continue
            if "=" not in line:
                if block:
                    self.trees.append(_Tree(block))
                block = None
                continue
            k, v = line.split("=", 1)
            if block is not None:
                block[k] = v
            elif k == "max_feature_idx":
                self.features = int(v) + 1
            elif k == "objective":
                for part in v.split():
                    if part.startswith("sigmoid:"):
                        self.sigmoid = float(part[8:])
            elif k == "end of trees":
                break
        if block:
            self.trees.append(_Tree(block))

    def raw(self, vector):
        x = [float(v) for v in vector]          # float32 features, compared as doubles exactly as LightGBM does
        return sum(t.value(x) for t in self.trees)

    def predict(self, vector):
        return 1.0 / (1.0 + math.exp(-self.sigmoid * self.raw(vector)))


_lock, _model, _extractor = threading.Lock(), None, None


def available():
    try:
        import pefile, signify  # noqa: F401
        return MODEL.exists()
    except ImportError:
        return False


def score(data):
    """Probability (0..1) that this Windows program is malware, by the model alone; None when it cannot be scored."""
    global _model, _extractor
    if not data or data[:2] != b"MZ" or len(data) > MAX_SIZE:
        return None
    with _lock:
        if _model is None:
            from .pefeatures import PEFeatureExtractor
            _model, _extractor = Model(), PEFeatureExtractor()
    try:
        vector = _extractor.feature_vector(data)
    except Exception:           # a damaged or deliberately odd file: no score, the other checks still run
        return None
    if len(vector) != _model.features or not np.all(np.isfinite(vector)):
        return None
    return _model.predict(vector)
