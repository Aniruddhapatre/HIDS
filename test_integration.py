# test_integration.py
import joblib
import numpy as np
from pathlib import Path

print("Testing CyberTrap Model Integration")
print("="*50)

# Load model artifacts
model_path = Path("models/random_forest_model.pkl")
scaler_path = Path("models/scaler.pkl")
encoder_path = Path("models/target_encoder.pkl")

if not model_path.exists():
    print(f"❌ Model not found at {model_path}")
    exit(1)

# Load model
model = joblib.load(model_path)
print(f"✅ Model loaded: {model.__class__.__name__}")

# Load scaler
scaler = joblib.load(scaler_path)
print(f"✅ Scaler loaded")

# Load encoder
encoder = joblib.load(encoder_path)
print(f"✅ Target encoder loaded with {len(encoder.classes_)} classes")

# Load metadata
import json
with open("models/metadata.json", 'r') as f:
    metadata = json.load(f)
print(f"✅ Model metadata loaded")
print(f"   - Accuracy: {metadata.get('accuracy', 'N/A'):.2%}")
print(f"   - Classes: {metadata.get('total_classes', 0)}")
print(f"   - Features: {metadata.get('features_shape', 0)}")

print("\n✅ Model is ready for CyberTrap!")
print("\nYou can now run: python main.py")