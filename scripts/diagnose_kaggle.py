import pandas as pd
import json

def main():
    print("=== Kaggle Split Diagnosis ===")
    
    splits = {
        'train': pd.read_csv('data/processed/kaggle/train.csv'),
        'val': pd.read_csv('data/processed/kaggle/val.csv'),
        'test': pd.read_csv('data/processed/kaggle/test.csv')
    }
    
    # Original 'dt' mapping was lost because we dropped 'dt' in Stage 2!
    # Wait, if we dropped 'dt' during preprocess, how do we get attack share per dt block?
    # I'll need to read raw data, find split indices or re-run the grouping.
    # Actually, we dropped 'dt' before saving.
    # I will read raw data, do the exact same split, and keep 'dt' just for this diagnosis.
    
    df_raw = pd.read_csv('data/raw/kaggle_ddos.csv')
    df_raw.drop_duplicates(inplace=True)
    df_raw.fillna(0, inplace=True)
    if df_raw['Protocol'].dtype == object:
        df_raw['Protocol'] = df_raw['Protocol'].astype('category').cat.codes
        
    unique_dts = sorted(df_raw['dt'].unique())
    n_dts = len(unique_dts)
    train_split = int(n_dts * 0.6)
    val_split = int(n_dts * 0.8)
    
    train_dts = unique_dts[:train_split]
    val_dts = unique_dts[train_split:val_split]
    test_dts = unique_dts[val_split:]
    
    splits_diag = {
        'train': df_raw[df_raw['dt'].isin(train_dts)],
        'val': df_raw[df_raw['dt'].isin(val_dts)],
        'test': df_raw[df_raw['dt'].isin(test_dts)]
    }
    
    for name, df in splits_diag.items():
        print(f"\n--- {name.upper()} SPLIT ---")
        print(f"Total Rows: {len(df)}")
        print("Label Balance:")
        print(df['label'].value_counts(normalize=True).round(3))
        print("Protocol Distribution:")
        print(df['Protocol'].value_counts(normalize=True).round(3))
        print("port_no Distribution:")
        print(df['port_no'].value_counts(normalize=True).round(3))
        
        # Attack share per dt block (average of label per dt)
        attack_per_dt = df.groupby('dt')['label'].mean()
        # Just check if there are blocks with 0 attacks or 100% attacks
        print(f"Blocks with 0% attack: {(attack_per_dt == 0).sum()}")
        print(f"Blocks with >0% attack: {(attack_per_dt > 0).sum()}")
        
    print("\nCheck if test block contains traffic types missing from train:")
    train_protos = set(splits_diag['train']['Protocol'].unique())
    test_protos = set(splits_diag['test']['Protocol'].unique())
    print(f"Train protocols: {train_protos}")
    print(f"Test protocols: {test_protos}")
    missing_protos = test_protos - train_protos
    if missing_protos:
        print(f"WARNING: Test set contains protocols missing from train: {missing_protos}")
    else:
        print("All test protocols are present in train.")
        
    train_ports = set(splits_diag['train']['port_no'].unique())
    test_ports = set(splits_diag['test']['port_no'].unique())
    missing_ports = test_ports - train_ports
    if missing_ports:
        print(f"WARNING: Test set contains port_no missing from train: {missing_ports}")
    else:
        print("All test port_nos are present in train.")

if __name__ == "__main__":
    main()
