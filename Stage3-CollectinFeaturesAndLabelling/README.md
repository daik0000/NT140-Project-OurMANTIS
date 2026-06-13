## Usage

Run one or more workers from different start offsets:

```bash
python Stage3-CollectingFeaturesAndLabeling/main.py --start 0 --vt-key KEY_A
python Stage3-CollectingFeaturesAndLabeling/main.py --start 500 --vt-key KEY_B
python Stage3-CollectingFeaturesAndLabeling/main.py --start 1000 --vt-key KEY_C
```

Optional paths:

```bash
python Stage3-CollectingFeaturesAndLabeling/main.py \
  --nodes Stage2-GraphExpansion/output/graph_2026-05-07/nodes.csv \
  --results-dir Stage3-CollectingFeaturesAndLabeling/results \
  --seed-dir Stage1-CollectingSeeds/output \
  --start 0 \
  --vt-key KEY_A
```

Export the current per-node results to `node_features.csv`:

```bash
python Stage3-CollectingFeaturesAndLabeling/main.py --export-csv
```

Export to a custom CSV path:

```bash
python Stage3-CollectingFeaturesAndLabeling/main.py \
  --export-csv \
  --out Stage3-CollectingFeaturesAndLabeling/node_features.csv
```
