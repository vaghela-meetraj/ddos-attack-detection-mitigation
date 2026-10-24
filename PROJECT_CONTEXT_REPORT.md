# Project Context Report

## 1. PROJECT STRUCTURE
```text
c:\Users\Meetraj\Desktop\ddos python
├── artifacts/          # Stores trained models, metadata, and evaluation reports
│   └── kaggle/         # Specific to the Kaggle dataset models
├── configs/            # JSON configuration files (e.g., feature schemas)
├── controller/         # SDN controller code (e.g., Ryu snippets)
├── dashboard/          # UI/Visualization code for the demo
├── data/               # Large data folders
│   ├── processed/      # Split datasets (e.g., kaggle/train.csv, kaggle/test.csv)
│   └── raw/            # Raw datasets (e.g., kaggle_ddos.csv)
├── docs/               # Project documentation
├── mitigation/         # Flow rule generation and mitigation logic
├── ml/                 # Machine learning source code
│   ├── inference/      # Model loading and prediction logic
│   └── preprocessing/  # Feature engineering utilities
├── scripts/            # Executable Python scripts for the ML pipeline
├── tests/              # Unit and integration tests
├── topology/           # Mininet topology scripts
├── traffic_gen/        # Scripts for generating synthetic traffic
├── venv/               # Virtual environment folder (ignored)
└── venv_fresh/         # Alternate virtual environment (ignored)
```
- **`scripts/preprocess_kaggle.py`**: Loads Kaggle data, cleans it, checks for leakage, and splits by contiguous time blocks.
- **`scripts/tune_thresholds.py`**: Loads trained models, calculates validation probabilities, and finds the best classification threshold for `FPR <= 0.02`.
- **`scripts/export_best.py`**: Copies the chosen best model to `best_model.joblib` and generates `best_model_meta.json`.
- **`ml/inference/detector.py`**: Existing wrapper class for loading models and processing features (currently aligned to Synthetic, not Kaggle).

## 2. ENVIRONMENT
- **OS**: Windows
- **Environment**: Virtual environment (`venv/`)
- **Python Version**: 3.12.10
- **Requirements File**: `requirements.txt`
- **Installed Packages**: `scikit-learn==1.3.2`, `pandas==2.1.4`, `numpy==1.26.4`, `joblib==1.3.2`, `matplotlib==3.8.2`, `seaborn==0.13.1`, `xgboost==2.0.3`, `lightgbm==4.2.0`.
- **Model Compatibility**: The model successfully loads with `joblib.load()` using the current `scikit-learn` and `lightgbm` without version warnings.

## 3. TRAINED MODEL
- **Exact Path**: `artifacts/kaggle/best_model.joblib`
- **File Size**: 173 KB (173,252 bytes)
- **Object Type**: `lightgbm.sklearn.LGBMClassifier` (a bare estimator, not an sklearn Pipeline).
- **Preprocessor**: The model has no internal scaler/imputer, and no separate preprocessor is saved. LightGBM handles the raw feature values natively.
- **Predict Proba**: Supports `predict_proba`. The classes are `[0, 1]`, where column `1` represents the DDoS attack class.

## 4. METADATA (`artifacts/kaggle/best_model_meta.json`)
```json
{
    "version": "1.0-kaggle",
    "model_type": "LightGBM",
    "threshold": 0.861,
    "polling_interval_sec": 5,
    "features": [
        "pktcount",
        "bytecount",
        "dur",
        "dur_nsec",
        "tot_dur",
        "flows",
        "packetins",
        "pktperflow",
        "byteperflow",
        "pktrate",
        "Pairflow",
        "Protocol",
        "port_no",
        "tx_bytes",
        "rx_bytes",
        "tx_kbps",
        "rx_kbps",
        "tot_kbps"
    ],
    "metrics": {
        "fpr": 0.008,
        "recall": 0.829,
        "precision": 0.97,
        "f1": 0.894,
        "latency_ms": 1.28
    }
}
```
**Highlights**:
- **Number of Features**: 18
- **Feature Order**: `pktcount`, `bytecount`, ..., `tot_kbps`
- **Label Mapping**: Implicit (0 = Benign, 1 = Attack)
- **Tuned Threshold**: `0.861` (Optimized during `tune_thresholds.py` to maintain an FPR <= 0.02 on the validation set).
- **Model Name**: LightGBM

## 5. DATA
- **Data Paths**:
  - Train: `data/processed/kaggle/train.csv`
  - Validation: `data/processed/kaggle/val.csv`
  - Test: `data/processed/kaggle/test.csv`
- **Test Set Properties**:
  - **Rows**: 15,974
  - **Dtypes**: All 18 features are numeric (`int64` or `float64`).
  - **Label Column**: `label`
  - **Class Distribution**: Class `0` (75.7%), Class `1` (24.3%).
  - **Non-Feature Columns**: Only `label` remains; identifiers (`switch`, `src`, `dst`, `dt`) were dropped during preprocessing.
  - **Quality**: 0 missing values, 0 infinite values.
- **Split Creation (`scripts/preprocess_kaggle.py`)**: The data was split by contiguous time blocks (`dt` column) into Train (60%), Val (20%), and Test (20%). It is NOT shuffled, and no random seed was used. Since it's stored as separate static CSV files, reading `test.csv` will exactly reproduce the evaluation hold-out rows.
- **Feature Matching**: The 18 columns in `test.csv` perfectly match the names and order defined in `best_model_meta.json`.

## 6. EXISTING CODE TO REUSE
- **`scripts/preprocess_kaggle.py`**:
  - `main()`: Cleans dataset, fills NaNs with `0`, label encodes `Protocol`, drops identifiers, and does a time-based train/val/test split.
- **`scripts/tune_thresholds.py`**:
  - `main()`: Contains the evaluation logic demonstrating how to threshold the `predict_proba` output (e.g., `(probs >= threshold).astype(int)`).
- **`ml/inference/detector.py`**:
  - `DDoSDetector` class: A wrapper to load models and `meta.json`. However, its `detect()` function uses a raw packet feature extractor (`compute_features`), which is for the *Synthetic* dataset, not the Kaggle dataset.

## 7. REFERENCE METRICS
From `best_model_meta.json` (evaluated on the test set):
- **Precision**: 0.970
- **Recall**: 0.829
- **F1 Score**: 0.894
- **FPR**: 0.008

## 8. RISKS AND OPEN QUESTIONS
- **Code Inconsistency (`ml/inference/detector.py`)**: The existing wrapper calls `self.model.predict(df)` instead of applying the `0.861` threshold using `predict_proba`. Furthermore, it attempts to import `compute_features` which extracts DPI-style features (Synthetic dataset schema), totally incompatible with the Kaggle OpenFlow schema (18 features). The demo should ignore `detector.py` and implement Kaggle-specific inference.
- **Applying the Threshold**: The metrics from metadata (Precision 0.97, Recall 0.829) can ONLY be reproduced if the demo applies the `0.861` threshold logic. If the demo calls standard `.predict()`, the metrics will differ.
- **No Scaler**: Tree models do not require scaling, and none is used. Just ensure no unexpected standard scaling is added to the demo.

## 9. EXISTING CODE SNIPPETS

**Loading the model (`scripts/tune_thresholds.py`)**
```python
model = joblib.load(f"artifacts/kaggle/lightgbm.pkl") # Exported to best_model.joblib
```

**Building the test set (`scripts/tune_thresholds.py`)**
```python
test_df = pd.read_csv('data/processed/kaggle/test.csv')

with open('configs/feature_schema_kaggle.json', 'r') as f:
    schema = json.load(f)
    features = [col['name'] for col in schema['features']]
    
X_test = test_df[features]
y_test = test_df['label']
```

**Applying the threshold (`scripts/tune_thresholds.py`)**
```python
# Get probabilities for class 1
test_probs = model.predict_proba(X_test)[:, 1]

# Apply custom threshold
test_preds = (test_probs >= best_thresh).astype(int)

# Evaluate
cm_test = confusion_matrix(y_test, test_preds)
```
