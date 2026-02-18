import random
import time

def generate_data():
    return {
        "temperature": random.uniform(40, 80),
        "vibration": random.uniform(0.1, 5.0),
        "courant": random.uniform(10, 50)
    }
