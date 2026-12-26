"""Checks the benchmark split, sampling and metrics code on small made-up data.

The real CICIDS2017 files are not in the repository, so these tests write a small
dataset in the same format and run the real functions on it.
"""
import csv
import random
import sqlite3
from collections import Counter

import numpy as np
import pytest
from sklearn.ensemble import RandomForestClassifier

from ai import cicids2017_training_evaluation as workflow
from ai.cicids2017_training_evaluation import FEATURE_ONLY_COLUMNS, LABELS

GROUPS_PER_LABEL = {"benign": 200, "ddos": 40, "port_scan": 40, "brute_force": 30, "botnet": 20}
ROWS_PER_GROUP = 3


def _write_dataset():
    rows = []
    for label_index, (label, group_count) in enumerate(GROUPS_PER_LABEL.items()):
        for group in range(group_count):
            features = [group + 1, label_index * 100 + 1, 64, 64, 64, 64, 1, 2]
            rows += [(features, label)] * ROWS_PER_GROUP
    # One feature vector that has two different labels, as in the real dataset.
    conflict = [9999, 1, 64, 64, 64, 64, 1, 2]
    rows += [(conflict, "benign"), (conflict, "ddos")]
    random.Random(7).shuffle(rows)

    workflow.DATASET.parent.mkdir(parents=True)
    with workflow.DATASET.open("w", newline="", encoding="utf-8") as data, \
         workflow.PROVENANCE.open("w", newline="", encoding="utf-8") as provenance:
        data_writer, provenance_writer = csv.writer(data), csv.writer(provenance)
        data_writer.writerow(FEATURE_ONLY_COLUMNS + ["label"])
        provenance_writer.writerow(
            ["source_file", "original_row", "timestamp", "canonical_label", "feature_group_hash"]
        )
        for index, (features, label) in enumerate(rows):
            stamp = f"2017-07-03T{9 + index // 3600:02d}:{index // 60 % 60:02d}:{index % 60:02d}"
            data_writer.writerow(features + [label])
            provenance_writer.writerow([f"day{index % 2}.csv", index, stamp, label, "unused"])
    return rows


def _read(name):
    with (workflow.SPLIT_DIR / name).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


@pytest.fixture
def split(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # The workflow uses paths relative to the project.
    rows = _write_dataset()
    summary, db_path = workflow.build_feature_groups()
    connection = sqlite3.connect(db_path)
    try:
        audit = workflow.build_primary_split(connection)
    finally:
        connection.close()
    return rows, summary, audit


def test_split_keeps_every_row_and_never_shares_a_feature_vector(split):
    rows, _, audit = split
    train, test = _read("primary_train.csv"), _read("primary_test.csv")

    assert len(train) + len(test) == len(rows)
    assert Counter(r["label"] for r in train + test) == Counter(label for _, label in rows)
    vectors = [{tuple(r[c] for c in FEATURE_ONLY_COLUMNS) for r in part} for part in (train, test)]
    assert vectors[0].isdisjoint(vectors[1])
    assert audit["feature_hash_overlap"] == 0


def test_split_puts_about_a_fifth_of_every_class_in_the_test_part(split):
    _, _, audit = split
    assert set(audit["train_counts"]) == set(audit["test_counts"]) == set(LABELS)
    for label in LABELS:
        assert audit["test_percent"][label] == pytest.approx(20, abs=5)


def test_feature_audit_reports_vectors_with_conflicting_labels(split):
    _, summary, _ = split
    assert summary["conflicting_label_feature_vectors"] == 1
    assert summary["conflicting_label_rows"] == 2
    assert summary["conflict_class_combinations"] == {"benign|ddos": 1}


def test_training_subset_keeps_all_threats_and_leaves_the_test_part_alone(split, monkeypatch):
    monkeypatch.setattr(workflow, "SUBSET_TARGET_ROWS", 500)
    test_before = workflow.sha256_file(workflow.SPLIT_DIR / "primary_test.csv")

    first = workflow.create_training_subset()
    second = workflow.create_training_subset()

    train_counts = Counter(r["label"] for r in _read("primary_train.csv"))
    subset_counts = first["manifest"]["class_counts"]
    for label in LABELS[1:]:
        assert subset_counts[label] == train_counts[label]
    assert 0 < subset_counts["benign"] < train_counts["benign"]
    assert first["manifest"]["output_sha256"] == second["manifest"]["output_sha256"]
    assert workflow.sha256_file(workflow.SPLIT_DIR / "primary_test.csv") == test_before
    test_hashes = {r["feature_only_hash"] for r in _read("primary_test.csv")}
    assert first["selected_hashes"].isdisjoint(test_hashes)


def test_reported_metrics_match_the_confusion_matrix():
    rng = np.random.default_rng(0)
    y = np.repeat(np.arange(len(LABELS)), 40)
    x = y[:, None] + rng.normal(scale=0.8, size=(len(y), len(FEATURE_ONLY_COLUMNS)))
    model = RandomForestClassifier(n_estimators=5, max_depth=2, random_state=0).fit(x[::2], y[::2])

    metrics, _ = workflow.evaluate_model(model, x[1::2], y[1::2])

    matrix = np.array(metrics["confusion_matrix_counts"])
    assert matrix.sum() == len(y) // 2
    assert metrics["accuracy"] == pytest.approx(np.trace(matrix) / matrix.sum())
    for index, label in enumerate(LABELS):
        assert metrics["per_class"][label]["recall"] == pytest.approx(
            matrix[index, index] / matrix[index].sum()
        )
    binary = metrics["binary_benign_threat"]
    assert binary["fp"] == matrix[0, 1:].sum()
    assert binary["fn"] == matrix[1:, 0].sum()
