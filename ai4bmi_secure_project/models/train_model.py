import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier

data = pd.read_csv("../data/sensor_data.csv")

data["failure"] = (
    (data["temperature"] > 75) |
    (data["vibration"] > 4.5)
).astype(int)

X = data[["temperature","vibration","current"]]
y = data["failure"]

model = RandomForestClassifier()
model.fit(X,y)

joblib.dump(model,"../models/model.joblib")

print("Model trained and saved.")
