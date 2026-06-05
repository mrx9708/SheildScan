import base64
import requests
from flask import Flask, send_file, request, jsonify
from scanner import extract_features, get_current_model, add_training_sample

app = Flask(__name__)

# Replace with your actual key
VT_API_KEY = "da491fa922f442ad6fbe399d7cc7ec6734cf1050aef66fb7b6e96cb2a0efe987"

def get_vt_reputation(url):
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": VT_API_KEY}
    response = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
    
    if response.status_code == 200:
        return response.json()['data']['attributes']['last_analysis_stats']
    return None

@app.route('/')
def index():
    return send_file('index.html')

@app.route('/stats')
def stats():
    from scanner import load_training_data
    X, y = load_training_data()
    total_samples = len(X)
    phishing_samples = sum(y)
    safe_samples = total_samples - phishing_samples
    
    return jsonify({
        "total_training_samples": total_samples,
        "phishing_samples": int(phishing_samples),
        "safe_samples": int(safe_samples),
        "model_accuracy_estimate": "Improving with real-time data"
    })

@app.route('/scan', methods=['POST'])
def scan():
    target_url = request.form.get('url')
    if not target_url:
        return jsonify({"error": "No URL provided"}), 400

    # 1. AI Structural Analysis
    features = extract_features(target_url)
    ai_model = get_current_model()
    probabilities = ai_model.predict_proba(features)[0]
    if len(probabilities) == 1:
        # Only one class in training data
        if ai_model.classes_[0] == 1:
            # Only phishing samples, assume this is safe
            phishing_prob = 0.0
        else:
            # Only safe samples, assume this is safe
            phishing_prob = 0.0
    else:
        phishing_prob = probabilities[1]  # Probability of being phishing
    ai_verdict = "Suspicious" if phishing_prob > 0.5 else "Clean"
    ai_confidence = round(phishing_prob * 100, 2) if ai_verdict == "Suspicious" else round((1 - phishing_prob) * 100, 2)

    # 2. VirusTotal Reputation Analysis
    vt_stats = get_vt_reputation(target_url)

    # 3. Add to training data for real-time learning
    if vt_stats:
        add_training_sample(target_url, vt_stats)

    return jsonify({
        "url": target_url,
        "ai_verdict": ai_verdict,
        "ai_confidence": ai_confidence,
        "vt_stats": vt_stats or {"malicious": 0, "suspicious": 0, "harmless": 0}
    })

if __name__ == '__main__':
    app.run(debug=True)