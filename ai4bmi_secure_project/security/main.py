import os
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dotenv import load_dotenv
from dotenv import load_dotenv
import json
import time
import csv
from fastapi import FastAPI, HTTPException, Depends, Request, Body
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import numpy as np
from cryptography.fernet import Fernet
from security.auth import create_access_token, verify_token
from security.db import SessionLocal, get_user_by_username
import bcrypt

load_dotenv(os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"))
# --- App & CORS ---
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Static files ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)
FRONTEND_DIR = os.path.join(os.path.dirname(BASE_DIR), "frontend")
app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

# --- Sécurité & modèles ---
SECURITY_LOG = os.path.join(PROJECT_ROOT, "logs/security.log")
FERNET_KEY_PATH = os.path.join(PROJECT_ROOT, "models/fernet.key")
HIST_FILE = os.path.join(PROJECT_ROOT, "logs/prediction_history.enc")
model = joblib.load(os.path.join(PROJECT_ROOT, "models/model.joblib"))
detector = joblib.load(os.path.join(PROJECT_ROOT, "models/anomaly_detector.joblib"))
security = HTTPBearer()



# --- Fonctions utilitaires ---
def log_security(event: dict):
    event["ts"] = time.time()
    with open(SECURITY_LOG, "a") as f:
        f.write(json.dumps(event) + "\n")

def get_security_logs(limit=50):
    if not os.path.exists(SECURITY_LOG):
        return []
    with open(SECURITY_LOG, "r") as f:
        lines = f.readlines()[-limit:]
    return [json.loads(line) for line in lines]

def get_fernet():
    if not os.path.exists(FERNET_KEY_PATH):
        key = Fernet.generate_key()
        with open(FERNET_KEY_PATH, "wb") as f:
            f.write(key)
    else:
        with open(FERNET_KEY_PATH, "rb") as f:
            key = f.read()
    return Fernet(key)

def log_prediction(entry: dict):
    f = get_fernet()
    history = []
    if os.path.exists(HIST_FILE):
        with open(HIST_FILE, "rb") as file:
            try:
                data = f.decrypt(file.read()).decode()
                history = json.loads(data)
            except Exception:
                history = []
    history.insert(0, entry)
    history = history[:100]
    with open(HIST_FILE, "wb") as file:
        file.write(f.encrypt(json.dumps(history).encode()))

def get_history():
    f = get_fernet()
    if not os.path.exists(HIST_FILE):
        return []
    with open(HIST_FILE, "rb") as file:
        try:
            data = f.decrypt(file.read()).decode()
            return json.loads(data)
        except Exception:
            return []

RATE_LIMIT = 20
RATE_WINDOW = 60
rate_limit_cache = {}
def check_rate_limit(ip: str):
    now = int(time.time())
    window = now // RATE_WINDOW
    key = f"{ip}:{window}"
    count = rate_limit_cache.get(key, 0)
    if count >= RATE_LIMIT:
        return False
    rate_limit_cache[key] = count + 1
    return True

def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"

def make_prediction(temp, vib, curr):
    sample = np.array([[temp, vib, curr]])
    anomaly = detector.predict(sample)[0]
    if anomaly == -1:
        raise HTTPException(status_code=400, detail="Anomalous data detected")
    prediction = model.predict(sample)[0]
    return int(prediction)

# --- Auth & RBAC ---
class LoginRequest(BaseModel):
    username: str
    password: str

class PredictRequest(BaseModel):
    temp: float
    vib: float
    curr: float

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    payload = verify_token(token, return_payload=True)
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    return payload

def require_role(role: str):
    def role_checker(user=Depends(get_current_user)):
        if user.get("role") != role:
            raise HTTPException(status_code=403, detail="Accès interdit")
        return user
    return role_checker

# --- Endpoints ---
@app.get("/")
def root():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))

@app.post("/login")
def login(username: str, password: str, request: Request = None):
    db = SessionLocal()
    db_user = get_user_by_username(db, username)
    ip = request.client.host if request and request.client else "unknown"
    if not db_user or not bcrypt.checkpw(password.encode(), db_user.password_hash.encode()):
        log_security({"event": "login_failed", "username": username, "ip": ip})
        raise HTTPException(status_code=401, detail="Invalid credentials")
    log_security({"event": "login_success", "username": username, "ip": ip})
    token = create_access_token({"sub": username, "role": db_user.role})
    return {"access_token": token}

@app.post("/login/json")
def login_json(request: LoginRequest, req: Request = None):
    db = SessionLocal()
    db_user = get_user_by_username(db, request.username)
    ip = req.client.host if req and req.client else "unknown"
    if not db_user or not bcrypt.checkpw(request.password.encode(), db_user.password_hash.encode()):
        log_security({"event": "login_failed", "username": request.username, "ip": ip})
        raise HTTPException(status_code=401, detail="Invalid credentials")
    log_security({"event": "login_success", "username": request.username, "ip": ip})
    token = create_access_token({"sub": request.username, "role": db_user.role})
    return {"access_token": token}

@app.get("/security/logs")
def get_security_logs_endpoint(user=Depends(require_role("admin"))):
    return get_security_logs()

@app.get("/history")
def get_prediction_history(user=Depends(require_role("admin"))):
    return get_history()

@app.post("/predict")
async def predict(temp: float, vib: float, curr: float, request: Request, user=Depends(get_current_user)):
    ip = get_client_ip(request)
    if not check_rate_limit(ip):
        raise HTTPException(status_code=429, detail="Trop de requêtes, réessayez plus tard.")
    prediction = make_prediction(temp, vib, curr)
    log_prediction({"user": user["sub"], "role": user.get("role"), "ip": ip, "temp": temp, "vib": vib, "curr": curr, "prediction": prediction, "ts": time.time()})
    return {"user": user["sub"], "prediction": prediction}

@app.post("/predict/json")
async def predict_json(request: PredictRequest, req: Request, user=Depends(get_current_user)):
    ip = get_client_ip(req)
    if not check_rate_limit(ip):
        raise HTTPException(status_code=429, detail="Trop de requêtes, réessayez plus tard.")
    prediction = make_prediction(request.temp, request.vib, request.curr)
    log_prediction({"user": user["sub"], "role": user.get("role"), "ip": ip, "temp": request.temp, "vib": request.vib, "curr": request.curr, "prediction": prediction, "ts": time.time()})
    return {"user": user["sub"], "prediction": prediction}

# --- Endpoints sécurité avancée ---
@app.get("/security/logs/csv")
def export_security_logs_csv(user=Depends(require_role("admin"))):
    logs = get_security_logs(limit=1000)
    def generate():
        fieldnames = ["ts", "event", "username", "ip"]
        writer = csv.DictWriter((line for line in []), fieldnames=fieldnames)
        yield ','.join(fieldnames) + '\n'
        for log in logs:
            row = {k: str(log.get(k, "")) for k in fieldnames}
            yield ','.join(row.values()) + '\n'
    return StreamingResponse(generate(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=security_logs.csv"})

@app.post("/simulate/poison")
def simulate_poison_attack(n: int = Body(10), user=Depends(require_role("admin"))):
    for i in range(n):
        log_security({"event": "poison", "username": user["sub"], "ip": "simulated", "detail": f"Empoisonnement {i+1}"})
    return {"detail": f"{n} attaques d’empoisonnement simulées"}
import time
from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import numpy as np
from cryptography.fernet import Fernet

# Get the directory where main.py is located
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)

# --- Journalisation sécurité ---
SECURITY_LOG = os.path.join(PROJECT_ROOT, "logs/security.log")
def log_security(event: dict):
    event["ts"] = time.time()
    with open(SECURITY_LOG, "a") as f:
        f.write(json.dumps(event) + "\n")

def get_security_logs(limit=50):
    if not os.path.exists(SECURITY_LOG):
        return []

security = HTTPBearer()

# Get the directory where main.py is located
PROJECT_ROOT = os.path.dirname(BASE_DIR)

# Charger modèles - using absolute paths
model = joblib.load(os.path.join(PROJECT_ROOT, "models/model.joblib"))
detector = joblib.load(os.path.join(PROJECT_ROOT, "models/anomaly_detector.joblib"))

# Utilisateurs simulés avec rôles
USERS = [
    {"username": "admin", "password": "admin123", "role": "admin"},
    {"username": "user", "password": "user123", "role": "user"}
]

# Modèle pour login JSON
class LoginRequest(BaseModel):
    username: str
    password: str

# Modèle pour prédiction JSON
class PredictRequest(BaseModel):
    temp: float
    vib: float
    curr: float


@app.get("/")
def root():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))



# LOGIN - avec query params (pour compatibilité)
@app.post("/login")
def login(username: str, password: str, request: Request = None):
    user = next((u for u in USERS if u["username"] == username and u["password"] == password), None)
    ip = request.client.host if request and request.client else "unknown"
    if not user:
        log_security({"event": "login_failed", "username": username, "ip": ip})
        raise HTTPException(status_code=401, detail="Invalid credentials")
    log_security({"event": "login_success", "username": username, "ip": ip})
    token = create_access_token({"sub": username, "role": user["role"]})
    return {"access_token": token}


# LOGIN - avec JSON body (pour le frontend)
@app.post("/login/json")
def login_json(request: LoginRequest, req: Request = None):
    user = next((u for u in USERS if u["username"] == request.username and u["password"] == request.password), None)
    ip = req.client.host if req and req.client else "unknown"
    if not user:
        log_security({"event": "login_failed", "username": request.username, "ip": ip})
        raise HTTPException(status_code=401, detail="Invalid credentials")
    log_security({"event": "login_success", "username": request.username, "ip": ip})
    token = create_access_token({"sub": request.username, "role": user["role"]})
    return {"access_token": token}

# Vérification Token et extraction du rôle
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    from security.auth import verify_token as verify_token_full
    payload = verify_token_full(token, return_payload=True) if hasattr(verify_token_full, '__call__') else None
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    return payload

# Décorateur pour exiger un rôle
def require_role(role: str):
    def role_checker(user=Depends(get_current_user)):
        if user.get("role") != role:
            raise HTTPException(status_code=403, detail="Accès interdit")
        return user
    return role_checker

@app.get("/security/logs")
def get_security_logs_endpoint(user=Depends(require_role("admin"))):
    return get_security_logs()


# --- Historique chiffré ---
import json
from cryptography.fernet import Fernet
import time
from fastapi import Request

FERNET_KEY_PATH = os.path.join(PROJECT_ROOT, "models/fernet.key")
HIST_FILE = os.path.join(PROJECT_ROOT, "logs/prediction_history.enc")
def get_fernet():
    if not os.path.exists(FERNET_KEY_PATH):
        key = Fernet.generate_key()
        with open(FERNET_KEY_PATH, "wb") as f:
            f.write(key)
    else:
        with open(FERNET_KEY_PATH, "rb") as f:
            key = f.read()
    return Fernet(key)

def log_prediction(entry: dict):
    f = get_fernet()
    history = []
    if os.path.exists(HIST_FILE):
        with open(HIST_FILE, "rb") as file:
            try:
                data = f.decrypt(file.read()).decode()
                history = json.loads(data)
            except Exception:
                history = []
    history.insert(0, entry)
    history = history[:100]
    with open(HIST_FILE, "wb") as file:
        file.write(f.encrypt(json.dumps(history).encode()))

def get_history():
    f = get_fernet()
    if not os.path.exists(HIST_FILE):
        return []
    with open(HIST_FILE, "rb") as file:
        try:
            data = f.decrypt(file.read()).decode()
            return json.loads(data)
        except Exception:
            return []

# --- Limitation de requêtes par IP ---
RATE_LIMIT = 20  # max 20 requêtes / 60s
RATE_WINDOW = 60
rate_limit_cache = {}
def check_rate_limit(ip: str):
    now = int(time.time())
    window = now // RATE_WINDOW
    key = f"{ip}:{window}"
    count = rate_limit_cache.get(key, 0)
    if count >= RATE_LIMIT:
        return False
    rate_limit_cache[key] = count + 1
    return True

def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"

def make_prediction(temp, vib, curr):
    sample = np.array([[temp, vib, curr]])
    anomaly = detector.predict(sample)[0]
    if anomaly == -1:
        raise HTTPException(status_code=400, detail="Anomalous data detected")
    prediction = model.predict(sample)[0]
    return int(prediction)

@app.post("/predict")
async def predict(
    temp: float,
    vib: float,
    curr: float,
    request: Request,
    user=Depends(get_current_user)
):
    ip = get_client_ip(request)
    if not check_rate_limit(ip):
        raise HTTPException(status_code=429, detail="Trop de requêtes, réessayez plus tard.")
    prediction = make_prediction(temp, vib, curr)
    log_prediction({"user": user["sub"], "role": user.get("role"), "ip": ip, "temp": temp, "vib": vib, "curr": curr, "prediction": prediction, "ts": time.time()})
    return {"user": user["sub"], "prediction": prediction}


@app.post("/predict/json")
async def predict_json(request: PredictRequest, req: Request, user=Depends(get_current_user)):
    ip = get_client_ip(req)
    if not check_rate_limit(ip):
        raise HTTPException(status_code=429, detail="Trop de requêtes, réessayez plus tard.")
    prediction = make_prediction(request.temp, request.vib, request.curr)
    log_prediction({"user": user["sub"], "role": user.get("role"), "ip": ip, "temp": request.temp, "vib": request.vib, "curr": request.curr, "prediction": prediction, "ts": time.time()})
    return {"user": user["sub"], "prediction": prediction}
# Endpoint pour l'historique (admin seulement)
@app.get("/history")
def get_prediction_history(user=Depends(require_role("admin"))):
    return get_history()
