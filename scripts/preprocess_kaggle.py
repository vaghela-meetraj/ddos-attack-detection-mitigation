"""Kaggle preprocessing used before scenario/time splitting and model fitting."""
import os
import pandas as pd

def preprocess_frame(df, protocol_categories=None):
    """Apply the training preprocessing to a copy (no fitting occurs here)."""
    result = df.copy()
    if "Protocol" in result.columns and result["Protocol"].dtype == object:
        if protocol_categories is None:
            protocol_categories = sorted(result["Protocol"].dropna().astype(str).unique().tolist())
        result["Protocol"] = pd.Categorical(result["Protocol"].astype(str), categories=protocol_categories).codes
    result.fillna(0, inplace=True)
    return result

def main():
    print("Loading Kaggle dataset...")
    df = pd.read_csv("data/raw/kaggle_ddos.csv")
    initial_len = len(df)
    df.drop_duplicates(inplace=True)
    print("Dropped %d duplicate rows." % (initial_len - len(df)))
    df = preprocess_frame(df)
    identifiers = ["switch", "src", "dst"]
    df.drop(columns=identifiers, inplace=True, errors="ignore")
    unique_dts = sorted(df["dt"].unique())
    train_split = int(len(unique_dts) * 0.6)
    val_split = int(len(unique_dts) * 0.8)
    train_df = df[df["dt"].isin(unique_dts[:train_split])].copy()
    val_df = df[df["dt"].isin(unique_dts[train_split:val_split])].copy()
    test_df = df[df["dt"].isin(unique_dts[val_split:])].copy()
    train_set, val_set, test_set = set(train_df.dt.unique()), set(val_df.dt.unique()), set(test_df.dt.unique())
    if train_set & val_set or val_set & test_set or train_set & test_set:
        raise RuntimeError("Leakage detected across dt partitions")
    print("No dt overlap: train=%d val=%d test=%d groups" % (len(train_set), len(val_set), len(test_set)))
    for part in (train_df, val_df, test_df):
        part.drop(columns=["dt"], inplace=True)
    os.makedirs("data/processed/kaggle", exist_ok=True)
    train_df.to_csv("data/processed/kaggle/train.csv", index=False)
    val_df.to_csv("data/processed/kaggle/val.csv", index=False)
    test_df.to_csv("data/processed/kaggle/test.csv", index=False)
    print("Saved to data/processed/kaggle/")

if __name__ == "__main__":
    main()
