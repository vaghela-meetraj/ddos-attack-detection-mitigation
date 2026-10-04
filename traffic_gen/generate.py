import sys
import os
import random
import uuid
import pandas as pd
from tqdm import tqdm

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from ml.preprocessing.feature_utils import compute_features
from traffic_gen.traffic_profiles import generate_window

def main():
    dataset = []
    profiles = ['benign', 'flash_crowd', 'syn_flood', 'udp_flood', 'slowloris']

    # Generate 100 runs, each with 20 windows (2000 windows total)
    for i in tqdm(range(100)):
        profile = random.choice(profiles)
        run_id = str(uuid.uuid4())
        
        for w in range(20):
            if profile == 'benign':
                num_packets = random.randint(10, 500)
            elif profile == 'slowloris':
                num_packets = random.randint(10, 500)
            elif profile == 'flash_crowd':
                num_packets = random.randint(100, 1500)
            else: # syn_flood, udp_flood
                num_packets = random.randint(100, 1500)
                
            records = generate_window(profile, num_packets)
            features = compute_features(records)
            features['label'] = 0 if profile in ['benign', 'flash_crowd'] else 1
            features['profile'] = profile
            features['run_id'] = run_id
            dataset.append(features)

    df = pd.DataFrame(dataset)
    df.to_csv('dataset.csv', index=False)
    print("Dataset generated with", len(df), "records.")

if __name__ == "__main__":
    main()
