import re
import numpy as np
import csv
import os
from sklearn.tree import DecisionTreeClassifier

DATA_FILE = 'training_data.csv'

def extract_features(url):
    """Extracts numerical features from a URL string."""
    return np.array([
        len(url),                         # Length
        url.count('.'),                   # Dots
        1 if "@" in url else 0,           # Special chars
        url.count('-'),                   # Hyphens
        1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0, # IP presence
        1 if url.startswith("https") else 0 # SSL Protocol
    ]).reshape(1, -1)

def load_training_data():
    """Load training data from CSV file."""
    X = []
    y = []
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, 'r', newline='') as f:
            reader = csv.reader(f)
            next(reader, None)  # Skip header
            for row in reader:
                if len(row) == 7:  # 6 features + 1 label
                    features = [float(x) for x in row[:6]]
                    label = int(row[6])
                    X.append(features)
                    y.append(label)
    return np.array(X), np.array(y)

def save_training_data(X, y):
    """Save training data to CSV file."""
    with open(DATA_FILE, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['length', 'dots', 'at_symbol', 'hyphens', 'ip_present', 'https', 'label'])
        for features, label in zip(X, y):
            writer.writerow(list(features) + [int(label)])

def get_trained_model():
    """Returns a trained classifier using available data."""
    X, y = load_training_data()
    
    # If no data, use default
    if len(X) == 0:
        X = np.array([[25, 2, 0, 0, 0, 1], [110, 6, 1, 4, 1, 0], [18, 1, 0, 0, 0, 1], [95, 5, 1, 2, 0, 0]])
        y = np.array([0, 1, 0, 1])
    
    model = DecisionTreeClassifier()
    model.fit(X, y)
    return model

def get_current_model():
    """Get the current trained model."""
    return ai_model

def add_training_sample(url, vt_stats):
    """Add a new training sample based on URL and VT stats."""
    features = extract_features(url).flatten()
    # Label: 1 if malicious > 0, else 0
    label = 1 if (vt_stats.get('malicious', 0) > 0) else 0
    
    X, y = load_training_data()
    X = np.vstack([X, features]) if len(X) > 0 else np.array([features])
    y = np.append(y, label)
    
    save_training_data(X, y)
    
    # Retrain model if we have enough data (every 10 samples)
    if len(X) % 10 == 0:
        global ai_model
        ai_model = get_trained_model()
        print(f"Model retrained with {len(X)} samples")

# Initialize the model
ai_model = get_trained_model()