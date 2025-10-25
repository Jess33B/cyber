import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import os
import logging
from datetime import datetime
import threading
import time
from config import Config

class ThreatDetector:
    def __init__(self):
        self.config = Config()
        self.config.create_directories()
        
        # ML Models
        self.isolation_forest = None
        self.random_forest = None
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        
        # Model paths
        self.isolation_forest_path = os.path.join(self.config.MODEL_DIR, 'isolation_forest.joblib')
        self.random_forest_path = os.path.join(self.config.MODEL_DIR, 'random_forest.joblib')
        self.scaler_path = os.path.join(self.config.MODEL_DIR, 'scaler.joblib')
        
        # Training data
        self.training_data = []
        self.is_training = False
        
        self.logger = logging.getLogger(__name__)
        
        # Load existing models if available
        self.load_models()
        
        # Initialize with basic models if none exist
        if self.isolation_forest is None:
            self.initialize_models()
    
    def initialize_models(self):
        """Initialize ML models with default parameters"""
        self.isolation_forest = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=100
        )
        
        self.random_forest = RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            max_depth=10
        )
        
        self.logger.info("Initialized new ML models")
    
    def extract_features_from_packet(self, packet_data):
        """Extract numerical features from packet data for ML"""
        features = []
        
        try:
            # Basic packet features
            features.extend([
                packet_data.get('packet_size', 0),
                packet_data.get('payload_size', 0),
                packet_data.get('src_port', 0),
                packet_data.get('dst_port', 0),
            ])
            
            # Protocol encoding (TCP=1, UDP=2, ICMP=3, Other=0)
            protocol_map = {'TCP': 1, 'UDP': 2, 'ICMP': 3}
            protocol_encoded = protocol_map.get(packet_data.get('protocol', ''), 0)
            features.append(protocol_encoded)
            
            # Time-based features
            timestamp = packet_data.get('timestamp', datetime.now())
            if isinstance(timestamp, datetime):
                features.extend([
                    timestamp.hour,
                    timestamp.minute,
                    timestamp.weekday()
                ])
            else:
                features.extend([0, 0, 0])
            
            # Port-based features
            src_port = packet_data.get('src_port', 0)
            dst_port = packet_data.get('dst_port', 0)
            
            # Well-known port indicators
            features.extend([
                1 if src_port < 1024 else 0,  # Source is well-known port
                1 if dst_port < 1024 else 0,  # Destination is well-known port
                1 if src_port in self.config.SUSPICIOUS_PORTS else 0,
                1 if dst_port in self.config.SUSPICIOUS_PORTS else 0
            ])
            
            # IP-based features (simplified)
            src_ip = packet_data.get('src_ip', '')
            dst_ip = packet_data.get('dst_ip', '')
            
            # Private IP indicators
            features.extend([
                1 if src_ip.startswith(('192.168.', '10.', '172.')) else 0,
                1 if dst_ip.startswith(('192.168.', '10.', '172.')) else 0
            ])
            
            # Packet size categories
            packet_size = packet_data.get('packet_size', 0)
            features.extend([
                1 if packet_size < 64 else 0,    # Small packet
                1 if packet_size > 1500 else 0,  # Large packet
            ])
            
        except Exception as e:
            self.logger.error(f"Error extracting features: {e}")
            # Return default features if extraction fails
            features = [0] * 15
        
        return np.array(features).reshape(1, -1)
    
    def generate_synthetic_training_data(self):
        """Generate synthetic training data for initial model training"""
        np.random.seed(42)
        
        # Normal traffic patterns
        normal_data = []
        for _ in range(1000):
            packet = {
                'packet_size': np.random.normal(800, 200),
                'payload_size': np.random.normal(400, 100),
                'src_port': np.random.choice([80, 443, 22, 21, 25] + list(range(1024, 65535, 100))),
                'dst_port': np.random.choice([80, 443, 22, 21, 25] + list(range(1024, 65535, 100))),
                'protocol': np.random.choice(['TCP', 'UDP', 'ICMP'], p=[0.7, 0.25, 0.05]),
                'timestamp': datetime.now(),
                'src_ip': f"192.168.1.{np.random.randint(1, 255)}",
                'dst_ip': f"10.0.0.{np.random.randint(1, 255)}",
                'is_suspicious': False
            }
            normal_data.append(packet)
        
        # Malicious traffic patterns
        malicious_data = []
        for _ in range(100):
            packet = {
                'packet_size': np.random.choice([64, 1500, 9000]),  # Unusual sizes
                'payload_size': np.random.normal(1000, 500),
                'src_port': np.random.choice(self.config.SUSPICIOUS_PORTS + [0, 65535]),
                'dst_port': np.random.choice(self.config.SUSPICIOUS_PORTS + [0, 65535]),
                'protocol': np.random.choice(['TCP', 'UDP']),
                'timestamp': datetime.now(),
                'src_ip': f"192.168.1.{np.random.randint(1, 255)}",
                'dst_ip': f"8.8.8.{np.random.randint(1, 255)}",  # External IP
                'is_suspicious': True
            }
            malicious_data.append(packet)
        
        return normal_data + malicious_data
    
    def train_models(self, packet_data_list=None):
        """Train ML models on packet data"""
        if packet_data_list is None:
            packet_data_list = self.generate_synthetic_training_data()
        
        self.is_training = True
        self.logger.info("Starting model training...")
        
        try:
            # Extract features and labels
            features_list = []
            labels = []
            
            for packet_data in packet_data_list:
                features = self.extract_features_from_packet(packet_data)
                features_list.append(features.flatten())
                labels.append(1 if packet_data.get('is_suspicious', False) else 0)
            
            X = np.array(features_list)
            y = np.array(labels)
            
            # Scale features
            X_scaled = self.scaler.fit_transform(X)
            
            # Train Isolation Forest (unsupervised)
            self.isolation_forest.fit(X_scaled)
            
            # Train Random Forest (supervised)
            if len(np.unique(y)) > 1:  # Ensure we have both classes
                X_train, X_test, y_train, y_test = train_test_split(
                    X_scaled, y, test_size=0.2, random_state=42, stratify=y
                )
                
                self.random_forest.fit(X_train, y_train)
                
                # Evaluate model
                y_pred = self.random_forest.predict(X_test)
                self.logger.info(f"Model accuracy: {self.random_forest.score(X_test, y_test):.3f}")
                
            # Save models
            self.save_models()
            
            self.logger.info("Model training completed successfully")
            
        except Exception as e:
            self.logger.error(f"Error during model training: {e}")
        finally:
            self.is_training = False
    
    def predict_threat(self, packet_data):
        """Predict if a packet represents a threat"""
        if self.isolation_forest is None or self.random_forest is None:
            return {'is_threat': False, 'confidence': 0.0, 'method': 'no_model'}
        
        try:
            # Extract features
            features = self.extract_features_from_packet(packet_data)
            features_scaled = self.scaler.transform(features)
            
            # Isolation Forest prediction (anomaly detection)
            isolation_pred = self.isolation_forest.predict(features_scaled)[0]
            isolation_score = self.isolation_forest.decision_function(features_scaled)[0]
            
            # Random Forest prediction (classification)
            rf_pred = self.random_forest.predict(features_scaled)[0]
            rf_proba = self.random_forest.predict_proba(features_scaled)[0]
            
            # Combine predictions
            is_anomaly = isolation_pred == -1
            is_threat_rf = rf_pred == 1
            
            # Calculate confidence
            rf_confidence = max(rf_proba) if len(rf_proba) > 1 else 0.5
            isolation_confidence = abs(isolation_score)
            
            # Final decision
            is_threat = is_anomaly or is_threat_rf
            confidence = max(rf_confidence, isolation_confidence)
            
            # Apply threshold
            if confidence < self.config.THREAT_CONFIDENCE_THRESHOLD:
                is_threat = False
            
            return {
                'is_threat': is_threat,
                'confidence': float(confidence),
                'isolation_anomaly': is_anomaly,
                'rf_threat': is_threat_rf,
                'method': 'ml_ensemble'
            }
            
        except Exception as e:
            self.logger.error(f"Error during threat prediction: {e}")
            return {'is_threat': False, 'confidence': 0.0, 'method': 'error'}
    
    def save_models(self):
        """Save trained models to disk"""
        try:
            joblib.dump(self.isolation_forest, self.isolation_forest_path)
            joblib.dump(self.random_forest, self.random_forest_path)
            joblib.dump(self.scaler, self.scaler_path)
            self.logger.info("Models saved successfully")
        except Exception as e:
            self.logger.error(f"Error saving models: {e}")
    
    def load_models(self):
        """Load trained models from disk"""
        try:
            if os.path.exists(self.isolation_forest_path):
                self.isolation_forest = joblib.load(self.isolation_forest_path)
            
            if os.path.exists(self.random_forest_path):
                self.random_forest = joblib.load(self.random_forest_path)
            
            if os.path.exists(self.scaler_path):
                self.scaler = joblib.load(self.scaler_path)
            
            if all([self.isolation_forest, self.random_forest]):
                self.logger.info("Models loaded successfully")
            
        except Exception as e:
            self.logger.error(f"Error loading models: {e}")
    
    def update_training_data(self, packet_data, is_threat):
        """Add new packet data to training dataset"""
        packet_data['is_suspicious'] = is_threat
        self.training_data.append(packet_data)
        
        # Retrain if we have enough new data
        if len(self.training_data) >= 100:
            threading.Thread(
                target=self.retrain_models, 
                daemon=True
            ).start()
    
    def retrain_models(self):
        """Retrain models with new data"""
        if self.is_training:
            return
        
        self.logger.info("Retraining models with new data...")
        self.train_models(self.training_data)
        self.training_data.clear()
    
    def get_model_info(self):
        """Get information about current models"""
        return {
            'isolation_forest_loaded': self.isolation_forest is not None,
            'random_forest_loaded': self.random_forest is not None,
            'scaler_loaded': hasattr(self.scaler, 'mean_'),
            'is_training': self.is_training,
            'training_data_count': len(self.training_data)
        }
