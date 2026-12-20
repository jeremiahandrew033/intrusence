"""Archived NumPy Isolation Forest for *evaluation only*.

Copied from the original Stage 1 implementation to make a paired benchmark
possible. This module is never imported by production inference, never saved
to models/ and does not make old joblib bundles compatible.
"""
import numpy as np


def _c(n):
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    h = np.log(n - 1) + 0.5772156649
    return 2.0 * h - 2.0 * (n - 1) / n


class _ITree:
    __slots__ = ("left", "right", "split_feature", "split_value", "size", "is_leaf")

    def __init__(self):
        self.left = self.right = None
        self.split_feature = self.split_value = None
        self.size = 0
        self.is_leaf = False


def _build_tree(X, max_depth, depth=0):
    node = _ITree()
    node.size = len(X)
    if depth >= max_depth or len(X) <= 1:
        node.is_leaf = True
        return node
    varying = np.flatnonzero(np.max(X, axis=0) > np.min(X, axis=0))
    if not len(varying):
        node.is_leaf = True
        return node
    feat = int(np.random.choice(varying))
    col = X[:, feat]
    split = np.random.uniform(col.min(), col.max())
    node.split_feature = feat
    node.split_value = split
    mask = col < split
    node.left = _build_tree(X[mask], max_depth, depth + 1)
    node.right = _build_tree(X[~mask], max_depth, depth + 1)
    return node


def _path_length(x, node, depth):
    if node.is_leaf:
        return depth + _c(node.size)
    if x[node.split_feature] < node.split_value:
        return _path_length(x, node.left, depth + 1)
    return _path_length(x, node.right, depth + 1)


class LegacyNumpyIsolationForest:
    def __init__(self, n_estimators=100, max_samples=256, contamination=0.05):
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.contamination = contamination
        self.trees = []
        self.max_depth = int(np.ceil(np.log2(max_samples)))
        self._threshold = 0.5
        self.sample_size_ = max_samples

    def fit(self, X):
        if len(X) < 2:
            raise ValueError("At least two benign samples are required")
        n = min(self.max_samples, len(X))
        self.sample_size_ = n
        self.trees = []
        for _ in range(self.n_estimators):
            ids = np.random.choice(len(X), n, replace=False)
            self.trees.append(_build_tree(X[ids], self.max_depth))
        scores = self._raw_scores(X)
        self._threshold = np.percentile(scores, (1 - self.contamination) * 100)
        return self

    def _raw_scores(self, X):
        c_n = _c(getattr(self, "sample_size_", self.max_samples))
        scores = np.zeros(len(X))
        for index, x in enumerate(X):
            mean_path = np.mean([_path_length(x, t, 0) for t in self.trees])
            scores[index] = 2 ** (-mean_path / c_n) if c_n > 0 else 0.5
        return scores

    def predict(self, X):
        return np.where(self._raw_scores(X) > self._threshold, -1, 1)
