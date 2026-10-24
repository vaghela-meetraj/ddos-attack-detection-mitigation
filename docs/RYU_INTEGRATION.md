# Inference contract (Ryu will import this on Ubuntu)
class DDoSDetector:
    def __init__(self, model_path, schema_path, threshold=0.5)
    def predict(self, feature_dict) -> dict   # {"is_attack": bool, "probability": float, "latency_ms": float}
    def predict_batch(self, list_of_dicts)
- Must load in <1s, no GPU, no heavy imports (no TensorFlow/torch).
- Must work in a Py3.9 venv with versions from requirements.txt.
- Must be thread-safe, since Ryu uses eventlet green threads; no multiprocessing inside.
- Missing/NaN features are filled with safe defaults from schema.
- Include a smoke-test script: python -m ml.inference.test_detector.
- Provide RYU_SNIPPET.md showing how the Phase 2 Ryu app will call detector.predict every WINDOW_SEC.