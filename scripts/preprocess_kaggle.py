import pandas as pd
import numpy as np
import os
import json

def main():
    print("Loading Kaggle dataset...")
    df = pd.read_csv('data/raw/kaggle_ddos.csv')
    
    # 1. Handle Duplicates and Missing Values
    initial_len = len(df)
    df.drop_duplicates(inplace=True)
    print(f"Dropped {initial_len - len(df)} duplicate rows.")
    
    # Fill NaNs with 0 (safe for rx_kbps and tot_kbps)
    df.fillna(0, inplace=True)
    
    # Label encode Protocol ('TCP', 'UDP', 'ICMP', etc.) if it's string
    if df['Protocol'].dtype == object:
        df['Protocol'] = df['Protocol'].astype('category').cat.codes
        
    # 2. Drop Identifiers
    # We keep 'dt' for splitting, will drop it before saving
    identifiers = ['switch', 'src', 'dst']
    df.drop(columns=identifiers, inplace=True, errors='ignore')
    
    # 3. Contiguous Time Block Split (No Shuffling)
    unique_dts = sorted(df['dt'].unique())
    n_dts = len(unique_dts)
    
    train_split = int(n_dts * 0.6)
    val_split = int(n_dts * 0.8)
    
    train_dts = unique_dts[:train_split]
    val_dts = unique_dts[train_split:val_split]
    test_dts = unique_dts[val_split:]
    
    train_df = df[df['dt'].isin(train_dts)].copy()
    val_df = df[df['dt'].isin(val_dts)].copy()
    test_df = df[df['dt'].isin(test_dts)].copy()
    
    # 4. Leakage Check
    train_set = set(train_df['dt'].unique())
    val_set = set(val_df['dt'].unique())
    test_set = set(test_df['dt'].unique())
    
    print("\n=== LEAKAGE CHECK ===")
    print(f"Train 'dt' groups: {len(train_set)} (Records: {len(train_df)})")
    print(f"Val 'dt' groups: {len(val_set)} (Records: {len(val_df)})")
    print(f"Test 'dt' groups: {len(test_set)} (Records: {len(test_df)})")
    
    intersect_tv = train_set.intersection(val_set)
    intersect_vt = val_set.intersection(test_set)
    intersect_tt = train_set.intersection(test_set)
    
    total_leaks = len(intersect_tv) + len(intersect_vt) + len(intersect_tt)
    if total_leaks == 0:
        print("-> SUCCESS: No 'dt' overlap. Zero leakage across splits!")
    else:
        print("-> FAILURE: Data leakage detected!")
        
    # Drop 'dt' now that splitting is done
    train_df.drop(columns=['dt'], inplace=True)
    val_df.drop(columns=['dt'], inplace=True)
    test_df.drop(columns=['dt'], inplace=True)
    
    # 5. Save Splits
    os.makedirs('data/processed/kaggle', exist_ok=True)
    train_df.to_csv('data/processed/kaggle/train.csv', index=False)
    val_df.to_csv('data/processed/kaggle/val.csv', index=False)
    test_df.to_csv('data/processed/kaggle/test.csv', index=False)
    
    print("\nSaved to data/processed/kaggle/")

if __name__ == "__main__":
    main()
