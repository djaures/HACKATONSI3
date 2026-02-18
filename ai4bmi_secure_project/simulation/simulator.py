import random
import csv
import time

def generate_data():
    return {
        "temperature": random.uniform(40, 90),
        "vibration": random.uniform(0.1, 6.0),
        "current": random.uniform(10, 60)
    }

with open("../data/sensor_data.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=["temperature","vibration","current"])
    writer.writeheader()
    for _ in range(1000):
        writer.writerow(generate_data())

print("Dataset generated.")
