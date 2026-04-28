import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, classification_report, precision_score,
    recall_score, f1_score, confusion_matrix
)
import seaborn as sns
import matplotlib.pyplot as plt
import joblib
import os
import numpy as np

# Create models directory if it doesn't exist
os.makedirs("models", exist_ok=True)

# Load the dataset
print("[+] Loading KDD dataset...")
data = pd.read_csv("KDDTest.txt", header=None)

# Last column is an extra label, so use the second last as target
X = data.iloc[:, :-2]
y = data.iloc[:, -2]

print(f"[+] Dataset loaded: {X.shape[0]} samples, {X.shape[1]} features")

# Store feature names for later use
feature_names = [f"feature_{i}" for i in range(X.shape[1])]

# Encode categorical features
print("[+] Encoding categorical features...")
categorical_cols = X.select_dtypes(include=['object']).columns
label_encoders = {}

for col in categorical_cols:
    le = LabelEncoder()
    X[col] = le.fit_transform(X[col])
    label_encoders[col] = le  # Save encoders if needed later

# Encode target labels
print("[+] Encoding target labels...")
target_encoder = LabelEncoder()
y = target_encoder.fit_transform(y)

# Save the target classes for later reference
target_classes = target_encoder.classes_
print(f"[+] Target classes: {target_classes}")
print(f"[+] Total classes: {len(target_classes)}")

# Scale the features
print("[+] Scaling features...")
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# Split into train-test
print("[+] Splitting data...")
X_train, X_test, y_train, y_test = train_test_split(
    X_scaled, y, test_size=0.2, random_state=42
)

# Train Random Forest
print("[+] Training Random Forest model...")
rf = RandomForestClassifier(
    n_estimators=200,
    max_depth=None,
    random_state=42,
    n_jobs=-1,
    class_weight='balanced'  # Add this for imbalanced datasets
)
rf.fit(X_train, y_train)

# Predictions
print("[+] Making predictions...")
y_pred = rf.predict(X_test)

# Accuracy Metrics
accuracy = accuracy_score(y_test, y_pred)
precision = precision_score(y_test, y_pred, average='weighted', zero_division=0)
recall = recall_score(y_test, y_pred, average='weighted', zero_division=0)
f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)

print("\n" + "="*50)
print("MODEL PERFORMANCE METRICS")
print("="*50)
print(f"Accuracy:  {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall:    {recall:.4f}")
print(f"F1 Score:  {f1:.4f}")
print("="*50)

# FIXED CLASSIFICATION REPORT
print("\nClassification Report:")

# Get unique classes that actually appear in test set
unique_test_classes = np.unique(y_test)
unique_pred_classes = np.unique(y_pred)

print(f"\n[+] Classes in test set: {len(unique_test_classes)}")
print(f"[+] Classes predicted: {len(unique_pred_classes)}")
print(f"[+] Classes missing from test set: {len(target_classes) - len(unique_test_classes)}")

# Get the class names for classes that appear in test set
test_class_names = target_encoder.inverse_transform(unique_test_classes)

# Generate report only for classes that exist in test set
report_dict = classification_report(
    y_test, 
    y_pred, 
    labels=unique_test_classes,
    target_names=test_class_names,
    zero_division=0,
    output_dict=True
)

# Print formatted report
print("\n{:<25} {:>10} {:>10} {:>10} {:>10}".format(
    "Class", "Precision", "Recall", "F1-Score", "Support"
))
print("-" * 65)

# FIXED: Iterate through test_class_names directly
for i, class_name in enumerate(test_class_names):
    # Use the class name as key in report_dict
    metrics = report_dict[class_name]
    print("{:<25} {:>10.2f} {:>10.2f} {:>10.2f} {:>10.0f}".format(
        class_name[:24],
        metrics['precision'],
        metrics['recall'],
        metrics['f1-score'],
        metrics['support']
    ))

# Print averages
print("-" * 65)
print("{:<25} {:>10.2f} {:>10.2f} {:>10.2f} {:>10.0f}".format(
    "weighted avg",
    report_dict['weighted avg']['precision'],
    report_dict['weighted avg']['recall'],
    report_dict['weighted avg']['f1-score'],
    report_dict['weighted avg']['support']
))

# Feature Importance
feature_importance = pd.DataFrame({
    'feature': feature_names[:len(rf.feature_importances_)],
    'importance': rf.feature_importances_
}).sort_values('importance', ascending=False)

print("\nTop 10 Most Important Features:")
print(feature_importance.head(10))

# FIXED CONFUSION MATRIX
plt.figure(figsize=(15, 12))

# Create confusion matrix only for classes in test set
cm = confusion_matrix(y_test, y_pred, labels=unique_test_classes)

# Plot
sns.heatmap(cm, annot=True, fmt='d', cmap="Blues", 
            xticklabels=test_class_names, 
            yticklabels=test_class_names)
plt.title(f"Confusion Matrix ({len(unique_test_classes)} classes in test set)", fontsize=16)
plt.xlabel("Predicted Label", fontsize=12)
plt.ylabel("True Label", fontsize=12)
plt.xticks(rotation=45, ha='right')
plt.yticks(rotation=0)
plt.tight_layout()
plt.savefig("models/confusion_matrix.png", dpi=300, bbox_inches='tight')
plt.show()

# Save all artifacts
print("\n[+] Saving model artifacts...")

# Save model
model_path = os.path.join("models", "random_forest_model.pkl")
joblib.dump(rf, model_path)
print(f"✅ Model saved: {model_path}")

# Save scaler
scaler_path = os.path.join("models", "scaler.pkl")
joblib.dump(scaler, scaler_path)
print(f"✅ Scaler saved: {scaler_path}")

# Save target encoder
encoder_path = os.path.join("models", "target_encoder.pkl")
joblib.dump(target_encoder, encoder_path)
print(f"✅ Target encoder saved: {encoder_path}")

# Save feature names
feature_names_path = os.path.join("models", "feature_names.pkl")
joblib.dump(feature_names, feature_names_path)
print(f"✅ Feature names saved: {feature_names_path}")

# Save class mapping for later reference
class_mapping = {i: name for i, name in enumerate(target_classes)}
mapping_path = os.path.join("models", "class_mapping.json")
import json
with open(mapping_path, 'w') as f:
    json.dump(class_mapping, f, indent=2)
print(f"✅ Class mapping saved: {mapping_path}")

# Save model metadata
metadata = {
    'model_type': 'RandomForest',
    'n_estimators': 200,
    'features_shape': X.shape[1],
    'total_classes': len(target_classes),
    'classes_in_test': len(unique_test_classes),
    'classes': list(target_classes),
    'accuracy': float(accuracy),
    'precision': float(precision),
    'recall': float(recall),
    'f1_score': float(f1),
    'training_samples': int(len(X_train)),
    'test_samples': int(len(X_test)),
    'missing_classes': [str(c) for c in target_encoder.inverse_transform(
        [i for i in range(len(target_classes)) if i not in unique_test_classes]
    )]
}

metadata_path = os.path.join("models", "metadata.json")
with open(metadata_path, 'w') as f:
    json.dump(metadata, f, indent=2)
print(f"✅ Metadata saved: {metadata_path}")

print("\n🎉 Training complete! All files saved in 'models/' directory")

# Summary
print("\n" + "="*50)
print("TRAINING SUMMARY")
print("="*50)
print(f"Total classes: {len(target_classes)}")
print(f"Classes in test set: {len(unique_test_classes)}")
print(f"Classes missing: {len(target_classes) - len(unique_test_classes)}")
print(f"Model accuracy: {accuracy:.2%}")
print(f"Model saved to: {os.path.abspath('models/')}")