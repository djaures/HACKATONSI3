import requests
import time

# Test brute force login
for i in range(5):
    r = requests.post('http://127.0.0.1:8000/login/json', json={"username": "admin", "password": "wrongpass"})
    print(f"Login attempt {i+1}: {r.status_code} {r.text}")

# Authentification correcte
r = requests.post('http://127.0.0.1:8000/login/json', json={"username": "admin", "password": "admin123"})
print(f"Login admin: {r.status_code} {r.text}")
if r.ok:
    token = r.json()["access_token"]
else:
    token = None

# Test extraction (flood de requêtes prédictives)
headers = {"Authorization": f"Bearer {token}"}
for i in range(25):
    resp = requests.post('http://127.0.0.1:8000/predict/json', json={"temp": 25, "vib": 10, "curr": 5}, headers=headers)
    print(f"Predict {i+1}: {resp.status_code} {resp.text}")
    if resp.status_code == 429:
        print("Rate limit atteint !")
        break
    time.sleep(1)

# Test accès à l'historique (admin)
hist = requests.get('http://127.0.0.1:8000/history', headers=headers)
print(f"Historique (admin): {hist.status_code} {hist.text}")

# Test accès à l'historique (user)
r_user = requests.post('http://127.0.0.1:8000/login/json', json={"username": "user", "password": "user123"})
token_user = r_user.json()["access_token"]
headers_user = {"Authorization": f"Bearer {token_user}"}
hist_user = requests.get('http://127.0.0.1:8000/history', headers=headers_user)
print(f"Historique (user): {hist_user.status_code} {hist_user.text}")
