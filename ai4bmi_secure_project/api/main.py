from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer
import joblib
import numpy as np

app = FastAPI()
security = HTTPBearer()

model = joblib.load("../models/model.joblib")
detector = joblib.load("../models/anomaly_detector.joblib")

@app.get("/")
def root():
    return {"status":"secure API running"}

@app.post("/predict")
def predict(temp: float, vib: float, curr: float):
    sample = np.array([[temp,vib,curr]])
    anomaly = detector.predict(sample)[0]

    if anomaly == -1:
        raise HTTPException(status_code=400, detail="Anomalous data detected")

    prediction = model.predict(sample)[0]
    return {"failure_prediction": int(prediction)}
