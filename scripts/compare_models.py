import pandas as pd
import numpy as np
import os
import glob
import joblib
import json
from sklearn.metrics import accuracy_score, f1_score, roc_curve, auc
import matplotlib.pyplot as plt

def main():
    test_df = pd.read_csv('data/processed/test.csv')
    features = ['packet_count', 'byte_count', 'syn_ratio', 'asym_flow_ratio', 'src_ip_entropy']
    X_test = test_df[features]
    y_test = test_df['label']
    
    models = glob.glob('ml/models/results/*.pkl')
    
    results = []
    
    plt.figure(figsize=(10, 8))
    
    best_model_name = ""
    best_f1 = -1
    
    for m_path in models:
        m_name = os.path.basename(m_path).replace('.pkl', '')
        model = joblib.load(m_path)
        
        if m_name == 'isolation_forest':
            preds = model.predict(X_test)
            preds = np.where(preds == 1, 0, 1)
            probs = None
        else:
            preds = model.predict(X_test)
            if hasattr(model, 'predict_proba'):
                probs = model.predict_proba(X_test)[:, 1]
            elif hasattr(model, 'decision_function'):
                probs = model.decision_function(X_test)
                # Normalize decision function roughly for plotting overlay
                probs = (probs - probs.min()) / (probs.max() - probs.min())
            else:
                probs = None
                
        acc = accuracy_score(y_test, preds)
        f1 = f1_score(y_test, preds, zero_division=0)
        
        results.append({'model': m_name, 'accuracy': acc, 'f1_score': f1})
        
        if f1 > best_f1:
            best_f1 = f1
            best_model_name = m_name
            
        if probs is not None:
            fpr, tpr, _ = roc_curve(y_test, probs)
            roc_auc = auc(fpr, tpr)
            plt.plot(fpr, tpr, label=f"{m_name} (AUC = {roc_auc:.2f})")
            
    plt.plot([0, 1], [0, 1], 'k--')
    plt.xlabel('False Positive Rate')
    plt.ylabel('True Positive Rate')
    plt.title('ROC Overlay on Standard Test Set')
    plt.legend(loc='lower right')
    plt.savefig('roc_overlay.png')
    plt.close()
    
    res_df = pd.DataFrame(results).sort_values(by='f1_score', ascending=False)
    res_df.to_csv('comparison.csv', index=False)
    
    # Bar chart
    plt.figure(figsize=(12, 6))
    plt.bar(res_df['model'], res_df['f1_score'], color='skyblue')
    plt.xticks(rotation=45)
    plt.title('F1 Score Comparison')
    plt.tight_layout()
    plt.savefig('f1_comparison.png')
    plt.close()
    
    print(f"Best model based on test F1 is {best_model_name} with F1={best_f1:.4f}")
    
    # Export best model
    best_path = f'ml/models/results/{best_model_name}.pkl'
    joblib.dump(joblib.load(best_path), 'best_model.joblib')
    
    meta = {
        'model_name': best_model_name,
        'f1_score': best_f1,
        'features': features
    }
    with open('best_model_meta.json', 'w') as f:
        json.dump(meta, f, indent=4)
        
if __name__ == '__main__':
    main()
