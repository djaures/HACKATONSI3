import requests

url = "http://127.0.0.1:8000/predict"

# simulate poisoning
payload = {
    "temp": 200,
    "vib": 20,
    "curr": 100
}

response = requests.post(url, params=payload)
print(response.text)
