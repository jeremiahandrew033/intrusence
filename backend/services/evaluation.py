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
    return {
        "accuracy": round(float(np.trace(matrix) / len(truth)), 4),
        "macro_f1": round(float(np.mean(list(scores.values()))), 4),
        "per_class_f1": scores,
        "labels": list(labels),
        "confusion_matrix": matrix.tolist(),
        "samples": len(truth),
    }
