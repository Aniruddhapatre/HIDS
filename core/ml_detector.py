import joblib
import numpy as np
import pandas as pd
from collections import defaultdict
import time
import os
from config.settings import MODEL_PATH, SCALER_PATH, ML_CONFIDENCE_THRESHOLD

class MLDetector:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.target_encoder = None
        self.feature_names = None
        self.metadata = None
        self.flow_stats = defaultdict(lambda: {
            'packets': [],
            'bytes': 0,
            'start_time': None,
            'last_time': None,
            'src_ports': set(),
            'dst_ports': set(),
            'flags': []
        })
        self.load_model_artifacts()
        
    def load_model_artifacts(self):
        """Load trained model and all associated artifacts"""
        try:
            # Load model
            if os.path.exists(MODEL_PATH):
                self.model = joblib.load(MODEL_PATH)
                print(f"[+] Model loaded from {MODEL_PATH}")
            else:
                print(f"[-] Model not found at {MODEL_PATH}")
                
            # Load scaler
            if os.path.exists(SCALER_PATH):
                self.scaler = joblib.load(SCALER_PATH)
                print(f"[+] Scaler loaded from {SCALER_PATH}")
            
            # Load target encoder
            encoder_path = os.path.join(os.path.dirname(MODEL_PATH), "target_encoder.pkl")
            if os.path.exists(encoder_path):
                self.target_encoder = joblib.load(encoder_path)
                print(f"[+] Target encoder loaded")
            
            # Load feature names
            features_path = os.path.join(os.path.dirname(MODEL_PATH), "feature_names.pkl")
            if os.path.exists(features_path):
                self.feature_names = joblib.load(features_path)
                print(f"[+] Feature names loaded")
            
            # Load metadata
            metadata_path = os.path.join(os.path.dirname(MODEL_PATH), "metadata.json")
            if os.path.exists(metadata_path):
                import json
                with open(metadata_path, 'r') as f:
                    self.metadata = json.load(f)
                print(f"[+] Model metadata loaded - Accuracy: {self.metadata.get('accuracy', 'N/A')}")
                
        except Exception as e:
            print(f"[-] Error loading model artifacts: {e}")
    
    def extract_features_from_packet(self, packet):
        """Extract features from packet in the format your model expects"""
        features = {}
        
        try:
            # This is a simplified feature extraction
            # You need to map real packet data to your 41 NSL-KDD features
            
            # Basic features
            features['duration'] = 0
            features['protocol_type'] = self.get_protocol_type(packet)
            features['service'] = self.get_service(packet)
            features['flag'] = self.get_flag(packet)
            features['src_bytes'] = len(packet) if hasattr(packet, 'len') else 0
            features['dst_bytes'] = 0
            features['land'] = 0
            features['wrong_fragment'] = 0
            features['urgent'] = 0
            
            # Add more features as needed...
            # This is where you need to map your 41 features
            
        except Exception as e:
            print(f"Feature extraction error: {e}")
            
        return features
    
    def get_protocol_type(self, packet):
        """Map packet protocol to NSL-KDD protocol types"""
        if hasattr(packet, 'proto'):
            if packet.proto == 6:
                return 'tcp'
            elif packet.proto == 17:
                return 'udp'
            elif packet.proto == 1:
                return 'icmp'
        return 'tcp'  # default
    
    def get_service(self, packet):
        """Map port to service"""
        if hasattr(packet, 'dport'):
            if packet.dport == 80:
                return 'http'
            elif packet.dport == 443:
                return 'https'
            elif packet.dport == 22:
                return 'ssh'
            elif packet.dport == 21:
                return 'ftp'
            elif packet.dport == 25:
                return 'smtp'
        return 'other'
    
    def get_flag(self, packet):
        """Get TCP flag"""
        if hasattr(packet, 'flags'):
            flags = packet.flags
            if flags == 2:  # SYN
                return 'S0'
            elif flags == 16:  # ACK
                return 'SF'
        return 'SF'
    
    def prepare_features_for_model(self, features_dict):
        """Convert features to format expected by model"""
        try:
            # Create DataFrame with correct feature order
            if self.feature_names:
                df = pd.DataFrame(columns=self.feature_names)
                
                # Fill with zeros initially
                for col in self.feature_names:
                    df.loc[0, col] = 0
                
                # Update with actual values
                for key, value in features_dict.items():
                    if key in self.feature_names:
                        df.loc[0, key] = value
                
                # Handle categorical encoding (simplified)
                for col in df.select_dtypes(include=['object']).columns:
                    df[col] = pd.factorize(df[col])[0]
                
                # Scale features
                if self.scaler:
                    scaled_features = self.scaler.transform(df)
                    return scaled_features
                
                return df.values
                
        except Exception as e:
            print(f"Error preparing features: {e}")
            return None
        
        return None
    
    def predict_packet(self, packet):
        """Predict if packet is malicious"""
        if not self.model:
            return None, 0.0
            
        try:
            # Extract features
            features_dict = self.extract_features_from_packet(packet)
            
            # Prepare for model
            features_array = self.prepare_features_for_model(features_dict)
            
            if features_array is not None:
                # Make prediction
                prediction = self.model.predict(features_array)[0]
                
                # Get probability
                if hasattr(self.model, 'predict_proba'):
                    proba = self.model.predict_proba(features_array)[0]
                    confidence = max(proba)
                else:
                    confidence = 0.95
                
                # Decode prediction if encoder exists
                if self.target_encoder:
                    try:
                        prediction_label = self.target_encoder.inverse_transform([prediction])[0]
                    except:
                        prediction_label = prediction
                else:
                    prediction_label = prediction
                
                # Return True if malicious (assuming binary classification)
                # Adjust this based on your actual labels
                is_malicious = prediction != 0  # or prediction_label != 'normal'
                
                return is_malicious, confidence
                
        except Exception as e:
            print(f"Prediction error: {e}")
            
        return None, 0.0
    
    def predict_batch(self, packets):
        """Predict for multiple packets"""
        predictions = []
        for packet in packets:
            result = self.predict_packet(packet)
            predictions.append(result)
        return predictions