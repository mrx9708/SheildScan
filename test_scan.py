import requests

# Test the scan endpoint
url = "http://127.0.0.1:5000/scan"
data = {"url": "https://example.com"}

response = requests.post(url, data=data)
print("Response:", response.json())