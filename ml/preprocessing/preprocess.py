import pandas as pd
import numpy as np
import os
from sklearn.model_selection import train_test_split

def main():
    if not os.path.exists('dataset.csv'):
        print("dataset.csv not found!")
        return
        
    df = pd.read_csv('dataset.csv')
    
    # 1. Unseen attack hold-out
    unseen_profile = 'slowloris'
    unseen_mask = df['profile'] == unseen_profile
    df_unseen = df[unseen_mask].copy()
    
    # Rest of data for standard split
    df_rest = df[~unseen_mask].copy()
    
    # 2. Scenario/run-based split
    unique_runs = df_rest['run_id'].unique()
    
    # Split run_ids (80% train, 20% test)
    train_runs, test_runs = train_test_split(unique_runs, test_size=0.2, random_state=42)
    
    df_train = df_rest[df_rest['run_id'].isin(train_runs)].copy()
    df_test = df_rest[df_rest['run_id'].isin(test_runs)].copy()
    
    # 3. Leakage Check
    train_run_set = set(df_train['run_id'].unique())
    test_run_set = set(df_test['run_id'].unique())
    intersection = train_run_set.intersection(test_run_set)
    
    print("=== LEAKAGE CHECK ===")
    print(f"Train run_ids count: {len(train_run_set)}")
    print(f"Test run_ids count: {len(test_run_set)}")
    print(f"Overlap between Train and Test run_ids: {len(intersection)}")
    if len(intersection) == 0:
        print("-> SUCCESS: No run_id overlaps. Zero leakage between train and test!")
    else:
        print("-> FAILURE: Data leakage detected!")
        
    # Unseen Check
    train_profiles = df_train['profile'].unique()
    print(f"\n=== UNSEEN ATTACK CHECK ===")
    print(f"Unseen hold-out profile: '{unseen_profile}'")
    print(f"Is '{unseen_profile}' in Train? {'Yes' if unseen_profile in train_profiles else 'No'}")
    
    # Save splits
    os.makedirs('data/processed', exist_ok=True)
    df_train.to_csv('data/processed/train.csv', index=False)
    df_test.to_csv('data/processed/test.csv', index=False)
    df_unseen.to_csv('data/processed/test_unseen.csv', index=False)
    
    print("\n=== SAVED SPLITS ===")
    print(f"Saved to data/processed/")
    print(f"  train.csv: {len(df_train)} records")
    print(f"  test.csv: {len(df_test)} records")
    print(f"  test_unseen.csv: {len(df_unseen)} records")

if __name__ == "__main__":
    main()
