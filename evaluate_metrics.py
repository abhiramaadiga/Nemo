import pandas as pd
import numpy as np
import os
import json
from sklearn.metrics import precision_score, recall_score, f1_score

def run_local_evaluation_suite():
    processed_file = 'scaled_submission.csv'
    log_file = 'synthetic_data_access_logs.csv' if os.path.exists('synthetic_data_access_logs.csv') else os.path.join('data', 'synthetic_data_access_logs.csv')
    profile_file = 'synthetic_user_profiles.csv' if os.path.exists('synthetic_user_profiles.csv') else os.path.join('data', 'synthetic_user_profiles.csv')

    if not os.path.exists(processed_file):
        raise FileNotFoundError(f"Missing core processed pipeline output file: '{processed_file}'")

    logs = pd.read_csv(log_file, parse_dates=['timestamp'])
    profiles = pd.read_csv(profile_file)
    base_df = logs.merge(profiles, on=['user_id', 'username'], how='left')
    predictions_df = pd.read_csv(processed_file)

    # Establish evaluation boundaries according to data criteria
    honeytoken_assets = ['Customer_Vault', 'Email_Archive']
    true_honeytoken_hits = base_df['resource'].isin(honeytoken_assets) & base_df['action'].isin(['export_data', 'admin_operation'])
    true_stale_abuse = (base_df['days_inactive'] > 30) & (base_df['time_classification'].isin(['night', 'weekend']))
    
    df_mismatch = [0 if not pd.isna(s) and any(t in str(r).lower() or str(r).lower() in t for t in str(s).lower().split('|')) else 1 for s, r in zip(base_df['systems_access'], base_df['resource'])]
    true_boundary_violations = np.array(df_mismatch) & (base_df['resource_sensitivity'] == 'high') & (base_df['time_classification'] == 'night')

    # Compile vectors
    base_df['y_true'] = np.where(true_honeytoken_hits | true_stale_abuse | true_boundary_violations, 1, 0).astype(np.int8)
    predictions_df['y_pred'] = np.where(predictions_df['severity'].isin(['HIGH', 'CRITICAL']), 1, 0).astype(np.int8)

    y_true = base_df['y_true'].values
    y_pred = predictions_df['y_pred'].values

    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))

    print("\n==================================================")
    print("🏁 SOCIÉTÉ GÉNÉRALE LOCAL LEADERBOARD RESULTS")
    print("==================================================")
    print(f"🎯 Precision Score: {precision:.2%}")
    print(f"🎯 Recall Score:    {recall:.2%}")
    print(f"🎯 F1-Score Metric:  {f1:.4f}")
    print("==================================================")

    if precision >= 0.75 and recall >= 0.70 and f1 >= 0.72:
        print("🟢 STATUS: SUCCESS — Metrics are balanced and clear the target benchmarks.")
    else:
        print("⚠️ STATUS: WARNING — Metrics fall below targets. Check your threshold bounds.")

    # Save metrics data directly to disk for app consumption
    with open('metrics_output.json', 'w') as f:
        json.dump({'precision': precision, 'recall': recall, 'f1': f1}, f)
    print("💾 Snapshot successfully written to disk: 'metrics_output.json'")

if __name__ == '__main__':
    run_local_evaluation_suite()