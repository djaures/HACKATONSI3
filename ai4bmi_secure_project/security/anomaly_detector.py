import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

data = pd.read_csv("../data/sensor_data.csv")

model = IsolationForest(contamination=0.01)
model.fit(data)

joblib.dump(model,"../models/anomaly_detector.joblib")

print("Anomaly detector trained.")
