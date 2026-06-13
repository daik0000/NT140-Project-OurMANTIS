"""
Stage 3 file-based worker: compute feature + label per node and persist
immediately into per-node JSON result files.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import math
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
for pth in [str(PROJECT_ROOT / "src"), str(PROJECT_ROOT / "src" / "features"), str(PROJECT_ROOT / "src" / "collection")]:
    if pth not in sys.path:
        sys.path.insert(0, pth)

from hosting_features import (
    VirusTotalAuthError,
    VirusTotalError,
    VirusTotalForbiddenError,
    VirusTotalQuotaError,
    calculate_node_hosting_features,
    zero_hosting_features,
)
from labeling import (
    LABEL_UNKNOWN,
    LabelingConfig,
    NodeLabel,
    PersistentVirusTotalClient,
    label_single_node,
    load_malicious_ground_truth,
)
from lexical_features import (
    calculate_node_lexical_features,
    zero_lexical_features,
)


LOGGER = logging.getLogger("mantis.stage3.worker")

SCHEMA_VERSION = "stage3_file_v1"
META_FILENAME = "meta.json"
ROWS_DIRNAME = "rows"
VT_CACHE_DIRNAME = "vt_cache"

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_NODES_PATH = (
    PROJECT_ROOT
    / "output"
    / "graph_2026-05-07"
    / "nodes.csv"
)
DEFAULT_SEED_DIR = (
    PROJECT_ROOT
    / "output"
)
DEFAULT_RESULTS_DIR = PROJECT_ROOT / "results" / "mantis_stage3"
DEFAULT_EXPORT_CSV_PATH = Path(__file__).resolve().with_name("node_features.csv")
DEFAULT_TEST2_CSV_PATH = Path(__file__).resolve().with_name("node_features.test2.csv")

OUTPUT_COLUMNS = [
    "node_id",
    "node",
    "feat_domain",
    "feat_ip",
    "feat_subnet",
    "feat_asn",
    "feat_suspicious",
    "feat_length",
    "feat_entropy",
    "feat_faketld",
    "feat_brand_pos",
    "feat_pop_keywords",
    "feat_similar",
    "feat_minus",
    "length",
    "entropy",
    "num_subdomains",
    "subdomain_len",
    "has_www",
    "valid_tlds",
    "has_single_subdomain",
    "has_tld_subdomain",
    "digit_ex_subdomains_ratio",
    "underscore_ratio",
    "has_ip",
    "has_digits",
    "vowel_ratio",
    "digit_ratio",
    "alphabet_cardinality",
    "repeated_char_ratio",
    "consec_consonants_ratio",
    "consec_digit_ratio",
    "1-gram-mean",
    "1-gram-std",
    "1-gram-median",
    "1-gram-max",
    "1-gram-min",
    "1-gram-lower-q",
    "1-gram-upper-q",
    "2-gram-mean",
    "2-gram-std",
    "2-gram-median",
    "2-gram-max",
    "2-gram-min",
    "2-gram-lower-q",
    "2-gram-upper-q",
    "3-gram-mean",
    "3-gram-std",
    "3-gram-median",
    "3-gram-max",
    "3-gram-min",
    "3-gram-lower-q",
    "3-gram-upper-q",
    "feat_query_count",
    "feat_ip_count",
    "feat_ns_count",
    "feat_isns_domain",
    "feat_issoa_domain",
    "feat_duration",
    "feat_ip_duration",
    "feat_ip_query",
    "feat_ip_apexcount",
    "label",
    "label_source",
]

NON_NUMERIC_COLUMNS = {"node_id", "node", "label", "label_source"}
NUMERIC_COLUMNS = [col for col in OUTPUT_COLUMNS if col not in NON_NUMERIC_COLUMNS]
NON_STANDARDIZED_COLUMNS = {"feat_domain", "feat_ip", "feat_subnet", "feat_asn"}

RESULT_REQUIRED_KEYS = set(OUTPUT_COLUMNS) | {
    "schema_version",
    "node_type",
    "generated_at",
    "error",
}


class StopWorker(RuntimeError):
    """Raised when a worker should stop cleanly due to a VT response."""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage 3 per-node feature + label worker"
    )
    parser.add_argument("--nodes", default=str(DEFAULT_NODES_PATH), help="Stage 2 nodes.csv")
    parser.add_argument("--start", type=int, default=0, help="Start scanning from this node index")
    parser.add_argument(
        "--vt-key",
        default=os.environ.get("VT_API_KEY", ""),
        help="VirusTotal API key for worker mode",
    )
    parser.add_argument(
        "--seed-dir",
        default=str(DEFAULT_SEED_DIR),
        help="Directory containing Stage 1 seed CSVs",
    )
    parser.add_argument(
        "--results-dir",
        default=str(DEFAULT_RESULTS_DIR),
        help="Directory holding per-node result files and VT cache",
    )
    parser.add_argument(
        "--out",
        default=str(DEFAULT_EXPORT_CSV_PATH),
        help="Export path for node_features.csv",
    )
    parser.add_argument(
        "--save-test2",
        action="store_true",
        help="Append successfully processed nodes to node_features.test2.csv",
    )
    parser.add_argument(
        "--test2-out",
        default=str(DEFAULT_TEST2_CSV_PATH),
        help="Path for node_features.test2.csv when using --save-test2",
    )
    parser.add_argument(
        "--export-csv",
        action="store_true",
        help="Export current per-node results to node_features.csv and exit",
    )
    parser.add_argument(
        "--export-test2",
        action="store_true",
        help="Export successfully processed nodes to node_features.test2.csv and exit",
    )
    return parser.parse_args()


def compute_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def meta_path(results_dir: Path) -> Path:
    return results_dir / META_FILENAME


def rows_dir(results_dir: Path) -> Path:
    return results_dir / ROWS_DIRNAME


def vt_cache_dir(results_dir: Path) -> Path:
    return results_dir / VT_CACHE_DIRNAME


def row_result_path(results_dir: Path, node_id: int) -> Path:
    return rows_dir(results_dir) / f"{node_id:08d}.json"


def build_meta_payload(nodes_path: Path) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "nodes_path": str(nodes_path),
        "input_sha256": compute_file_sha256(nodes_path),
        "output_columns": OUTPUT_COLUMNS,
        "initialized_at": datetime.now(timezone.utc).isoformat(),
    }


def atomic_write_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    with open(temp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=True, indent=2)
    os.replace(temp_path, path)


def load_json(path: Path) -> Optional[dict]:
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def ensure_results_metadata(results_dir: Path, nodes_path: Path, *, allow_create: bool) -> dict[str, object]:
    results_dir = Path(results_dir)
    nodes_path = Path(nodes_path)
    expected = build_meta_payload(nodes_path)
    existing = load_json(meta_path(results_dir))

    if existing is None:
        if not allow_create:
            raise FileNotFoundError(f"Results metadata does not exist: {meta_path(results_dir)}")

        results_dir.mkdir(parents=True, exist_ok=True)
        rows_dir(results_dir).mkdir(parents=True, exist_ok=True)
        vt_cache_dir(results_dir).mkdir(parents=True, exist_ok=True)
        atomic_write_json(meta_path(results_dir), expected)
        LOGGER.info("Initialized results directory at %s", results_dir)
        return expected

    if existing.get("schema_version") != SCHEMA_VERSION:
        raise RuntimeError(
            f"Results schema version mismatch: {existing.get('schema_version')} != {SCHEMA_VERSION}"
        )

    if existing.get("nodes_path") != str(nodes_path):
        raise RuntimeError(
            "Results directory was initialized for a different nodes.csv path"
        )

    if existing.get("input_sha256") != expected["input_sha256"]:
        raise RuntimeError(
            "Results directory was initialized for a different nodes.csv fingerprint"
        )

    if existing.get("output_columns") != OUTPUT_COLUMNS:
        raise RuntimeError("Results directory output columns do not match this script")

    rows_dir(results_dir).mkdir(parents=True, exist_ok=True)
    vt_cache_dir(results_dir).mkdir(parents=True, exist_ok=True)
    return existing


def iter_source_nodes(nodes_path: Path, start: int = 0):
    with open(nodes_path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for index, row in enumerate(reader):
            if index < max(start, 0):
                continue
            yield index, str(row.get("node_id", "")).strip(), str(row.get("type", "")).strip().lower()


def type_flags(node_type: str) -> dict[str, int]:
    normalized_type = str(node_type).strip().lower()
    return {
        "feat_domain": 1 if normalized_type in {"fqdn", "apex"} else 0,
        "feat_ip": 1 if normalized_type == "ip" else 0,
        "feat_subnet": 1 if normalized_type == "subnet" else 0,
        "feat_asn": 1 if normalized_type == "asn" else 0,
    }


def base_result_row(node_id: int, node: str, node_type: str) -> dict[str, object]:
    row: dict[str, object] = {column: 0 for column in OUTPUT_COLUMNS}
    row["node_id"] = node_id
    row["node"] = node
    row["label"] = LABEL_UNKNOWN
    row["label_source"] = ""
    row.update(type_flags(node_type))
    return row


def blank_export_row(node_id: int, node: str, node_type: str) -> dict[str, object]:
    row = {column: "" for column in OUTPUT_COLUMNS}
    row["node_id"] = node_id
    row["node"] = node
    row.update(type_flags(node_type))
    return row


def is_valid_result_payload(payload: dict, *, node_id: int, node: str, node_type: str) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("schema_version") != SCHEMA_VERSION:
        return False
    if payload.get("node_id") != node_id:
        return False
    if payload.get("node") != node:
        return False
    if str(payload.get("node_type", "")).strip().lower() != str(node_type).strip().lower():
        return False
    if not RESULT_REQUIRED_KEYS.issubset(payload.keys()):
        return False
    return True


def payload_has_error(payload: dict) -> bool:
    return bool(str(payload.get("error", "")).strip())


def load_valid_result_payload(
    results_dir: Path,
    *,
    node_id: int,
    node: str,
    node_type: str,
    allow_error: bool = False,
) -> Optional[dict]:
    payload = load_json(row_result_path(results_dir, node_id))
    if payload is None:
        return None
    if not is_valid_result_payload(payload, node_id=node_id, node=node, node_type=node_type):
        return None
    if not allow_error and payload_has_error(payload):
        return None
    return payload


def persist_result_payload(
    results_dir: Path,
    *,
    result_row: dict[str, object],
    node_type: str,
    error: str = "",
) -> None:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "node_id": result_row["node_id"],
        "node": result_row["node"],
        "node_type": node_type,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "error": error,
    }
    for column in OUTPUT_COLUMNS:
        payload[column] = result_row[column]
    atomic_write_json(row_result_path(results_dir, int(result_row["node_id"])), payload)


def print_processed_node(node_id: int, node: str, node_type: str, error: str) -> None:
    print(
        {
            "node_id": node_id,
            "node": node,
            "node_type": node_type,
            "error": error,
        },
        flush=True,
    )


def build_label_config(args: argparse.Namespace) -> LabelingConfig:
    return LabelingConfig(
        nodes_path=Path(args.nodes),
        seed_dir=Path(args.seed_dir),
        vt_api_key=args.vt_key,
        cache_dir=vt_cache_dir(Path(args.results_dir)),
        resume=False,
    )


def compute_node_result(
    node_id: int,
    node: str,
    node_type: str,
    vt_client: PersistentVirusTotalClient,
    seed_gt: set[str],
    label_config: LabelingConfig,
) -> tuple[dict[str, object], str]:
    result = base_result_row(node_id, node, node_type)
    errors: list[str] = []

    try:
        result.update(calculate_node_lexical_features(node, node_type))
    except Exception as exc:
        result.update(zero_lexical_features())
        errors.append(f"lexical:{exc}")

    normalized_type = str(node_type).strip().lower()
    if normalized_type in {"subnet", "asn"}:
        result.update(zero_hosting_features())
        return result, "; ".join(errors)

    try:
        result.update(calculate_node_hosting_features(node, node_type, vt_client))
    except (VirusTotalAuthError, VirusTotalForbiddenError, VirusTotalQuotaError) as exc:
        raise StopWorker(str(exc)) from exc
    except VirusTotalError as exc:
        result.update(zero_hosting_features())
        errors.append(f"hosting:{exc}")
    except Exception as exc:
        result.update(zero_hosting_features())
        errors.append(f"hosting:{exc}")

    if normalized_type in {"fqdn", "apex"}:
        try:
            label = label_single_node(node, node_type, vt_client, seed_gt, label_config)
        except (VirusTotalAuthError, VirusTotalForbiddenError, VirusTotalQuotaError) as exc:
            raise StopWorker(str(exc)) from exc
        except VirusTotalError as exc:
            label = NodeLabel(LABEL_UNKNOWN, "")
            errors.append(f"label:{exc}")
        except Exception as exc:
            label = NodeLabel(LABEL_UNKNOWN, "")
            errors.append(f"label:{exc}")

        result["label"] = label.label
        result["label_source"] = label.label_source

    return result, "; ".join(error for error in errors if error)


def export_csv(results_dir: Path, nodes_path: Path, csv_path: Path) -> None:
    ensure_results_metadata(results_dir, nodes_path, allow_create=False)

    stats = compute_standardization(results_dir, nodes_path, allow_error=True)

    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()

        for node_id, node, node_type in iter_source_nodes(nodes_path, start=0):
            payload = load_valid_result_payload(
                results_dir,
                node_id=node_id,
                node=node,
                node_type=node_type,
                allow_error=True,
            )
            if payload is None:
                writer.writerow(blank_export_row(node_id, node, node_type))
                continue

            row = {column: payload.get(column, "") for column in OUTPUT_COLUMNS}
            writer.writerow(standardize_row(row, stats))

    LOGGER.info("Exported %s", csv_path)


def export_test2_csv(results_dir: Path, nodes_path: Path, csv_path: Path) -> None:
    ensure_results_metadata(results_dir, nodes_path, allow_create=False)

    stats = compute_standardization(results_dir, nodes_path, allow_error=False)

    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()

        for node_id, node, node_type in iter_source_nodes(nodes_path, start=0):
            payload = load_valid_result_payload(
                results_dir,
                node_id=node_id,
                node=node,
                node_type=node_type,
                allow_error=False,
            )
            if payload is None:
                continue

            row = {column: payload.get(column, "") for column in OUTPUT_COLUMNS}
            writer.writerow(standardize_row(row, stats))

    LOGGER.info("Exported %s", csv_path)


def open_test2_writer(csv_path: Path) -> tuple[csv.DictWriter, object]:
    csv_path = Path(csv_path)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(csv_path, "a", newline="", encoding="utf-8")
    writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS)
    if csv_path.stat().st_size == 0:
        writer.writeheader()
    return writer, handle


def compute_standardization(
    results_dir: Path,
    nodes_path: Path,
    *,
    allow_error: bool,
) -> dict[str, tuple[float, float]]:
    sums = {column: 0.0 for column in NUMERIC_COLUMNS if column not in NON_STANDARDIZED_COLUMNS}
    sumsq = {column: 0.0 for column in NUMERIC_COLUMNS if column not in NON_STANDARDIZED_COLUMNS}
    counts = {column: 0 for column in NUMERIC_COLUMNS if column not in NON_STANDARDIZED_COLUMNS}

    for node_id, node, node_type in iter_source_nodes(nodes_path, start=0):
        payload = load_valid_result_payload(
            results_dir,
            node_id=node_id,
            node=node,
            node_type=node_type,
            allow_error=allow_error,
        )
        if payload is None:
            continue

        for column in NUMERIC_COLUMNS:
            if column in NON_STANDARDIZED_COLUMNS:
                continue
            value = payload.get(column, "")
            if value == "" or value is None:
                continue
            try:
                numeric = float(value)
            except (TypeError, ValueError):
                continue
            sums[column] += numeric
            sumsq[column] += numeric * numeric
            counts[column] += 1

    stats: dict[str, tuple[float, float]] = {}
    for column in NUMERIC_COLUMNS:
        if column in NON_STANDARDIZED_COLUMNS:
            continue
        count = counts[column]
        if count == 0:
            stats[column] = (0.0, 0.0)
            continue
        mean = sums[column] / count
        variance = max(sumsq[column] / count - mean * mean, 0.0)
        stats[column] = (mean, math.sqrt(variance))

    return stats


def standardize_row(
    row: dict[str, object],
    stats: dict[str, tuple[float, float]],
) -> dict[str, object]:
    standardized = dict(row)
    for column in NUMERIC_COLUMNS:
        if column in NON_STANDARDIZED_COLUMNS:
            continue
        value = row.get(column, "")
        if value == "" or value is None:
            continue
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            continue
        mean, std = stats.get(column, (0.0, 0.0))
        standardized[column] = round((numeric - mean) / std, 6) if std else 0.0
    return standardized


def run_worker(args: argparse.Namespace) -> None:
    if not args.vt_key:
        raise ValueError("--vt-key is required in worker mode")

    nodes_path = Path(args.nodes)
    results_dir = Path(args.results_dir)
    ensure_results_metadata(results_dir, nodes_path, allow_create=True)

    label_config = build_label_config(args)
    seed_gt = load_malicious_ground_truth(nodes_path, Path(args.seed_dir))
    vt_client = PersistentVirusTotalClient(
        api_key=args.vt_key,
        cache_dir=vt_cache_dir(results_dir),
    )

    LOGGER.info("Scanning %s from node index %s", nodes_path, max(args.start, 0))
    processed = 0
    test2_writer: Optional[csv.DictWriter] = None
    test2_handle: Optional[object] = None

    if args.save_test2:
        test2_writer, test2_handle = open_test2_writer(Path(args.test2_out))

    try:
        for node_id, node, node_type in iter_source_nodes(nodes_path, args.start):
            if load_valid_result_payload(
                results_dir,
                node_id=node_id,
                node=node,
                node_type=node_type,
            ) is not None:
                continue

            try:
                result_row, error = compute_node_result(
                    node_id,
                    node,
                    node_type,
                    vt_client,
                    seed_gt,
                    label_config,
                )
            except StopWorker as exc:
                LOGGER.warning("Stopping worker due to VT response: %s", exc)
                break

            persist_result_payload(
                results_dir,
                result_row=result_row,
                node_type=node_type,
                error=error,
            )

            if not error and test2_writer is not None:
                test2_writer.writerow({column: result_row.get(column, "") for column in OUTPUT_COLUMNS})

            print_processed_node(node_id, node, node_type, error)
            processed += 1

    except KeyboardInterrupt:
        LOGGER.info("Interrupted by user after processing %s nodes", processed)
        return
    finally:
        if test2_handle is not None:
            test2_handle.close()

    LOGGER.info("Finished after processing %s nodes", processed)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-8s %(message)s",
    )

    args = parse_args()
    nodes_path = Path(args.nodes)
    results_dir = Path(args.results_dir)
    out_path = Path(args.out)

    if args.export_csv:
        export_csv(results_dir, nodes_path, out_path)
        return

    if args.export_test2:
        export_test2_csv(results_dir, nodes_path, Path(args.test2_out))
        return

    run_worker(args)


if __name__ == "__main__":
    main()
