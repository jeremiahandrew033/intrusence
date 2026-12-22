"""Metrics for the complete two-stage detection pipeline."""
import numpy as np


def classification_metrics(truth, predicted, labels):
    truth, predicted = np.asarray(truth), np.asarray(predicted)
    if not len(truth) or len(truth) != len(predicted):
        raise ValueError("Evaluation arrays must be nonempty and aligned")
    matrix = np.zeros((len(labels), len(labels)), dtype=int)
    index = {label: i for i, label in enumerate(labels)}
    for actual, guess in zip(truth, predicted):
        matrix[index[actual], index[guess]] += 1
    scores = {}
    for i, label in enumerate(labels):
        tp = matrix[i, i]
        denominator = matrix[i, :].sum() + matrix[:, i].sum()
        scores[str(label)] = round(float(2 * tp / denominator), 4) if denominator else 0.0
    # Each row is a true class, each column a predicted class.
    # Class support is never inferred from predictions.
    per_class = {}
    for i, label in enumerate(labels):
        tp = int(matrix[i, i])
        support = int(matrix[i, :].sum())
        predicted_count = int(matrix[:, i].sum())
        p = tp / predicted_count if predicted_count else 0.0
        r = tp / support if support else 0.0
        f1 = 2 * p * r / (p + r) if p + r else 0.0
        per_class[str(label)] = {
            "precision": round(float(p), 4),
            "recall": round(float(r), 4),
            "f1": round(float(f1), 4),
            "support": support,
            "predicted": predicted_count,
        }
    benign_index = index.get("BENIGN")
    benign_fpr = None
    if benign_index is not None and matrix[benign_index, :].sum():
        benign_fpr = round(float(1 - matrix[benign_index, benign_index] / matrix[benign_index, :].sum()), 4)
    return {
        "accuracy": round(float(np.trace(matrix) / len(truth)), 4),
        "macro_f1": round(float(np.mean(list(scores.values()))), 4),
        "per_class_f1": scores,
        "per_class": per_class,
        "benign_false_positive_rate": benign_fpr,
        "labels": list(labels),
        "confusion_matrix": matrix.tolist(),
        "samples": len(truth),
    }


def exclude_small_classes(X, y_binary, labels, min_count=10):
    """Exclude classes smaller than the declared minimum *before* splitting.

    Never turn an unsupported attack into BENIGN. Returns filtered arrays and a
    documented class->count exclusion mapping.
    """
    X = np.asarray(X)
    y_binary = np.asarray(y_binary)
    labels = np.asarray(labels)
    if min_count < 2:
        raise ValueError("min_count must be >= 2 for stratified holdout")
    if not (len(X) == len(y_binary) == len(labels)):
        raise ValueError("Feature and label arrays must be aligned")
    classes, counts = np.unique(labels, return_counts=True)
    excluded = {str(label): int(count) for label, count in zip(classes, counts) if count < min_count}
    kept = np.isin(labels, [name for name, count in zip(classes, counts) if count >= min_count])
    result_labels = labels[kept]
    if "BENIGN" not in result_labels:
        raise ValueError("Not enough BENIGN rows to train Isolation Forest")
    if not np.any(result_labels != "BENIGN"):
        raise ValueError("No malicious class remains after class-size filtering")
    return X[kept], y_binary[kept], result_labels, excluded
