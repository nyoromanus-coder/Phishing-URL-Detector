import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from xgboost import XGBClassifier
import joblib
import matplotlib.pyplot as plt

# Load dataset
df = pd.read_csv('data/dataset.csv')

print("Dataset shape:", df.shape)
print("Class distribution:\n", df['class'].value_counts())

# Drop the Index column (not a feature)
df = df.drop(columns=['Index'])

# Features and label
X = df.drop('class', axis=1)
y = df['class']

# Convert labels: -1 (phishing) → 0, 1 (legit) → 1
y = y.map({-1: 0, 1: 1})

print("\nFeatures used:", list(X.columns))
print("Training samples:", len(X_train := X))  # just a preview

# Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42)

print(f"\nTrain size: {len(X_train)} | Test size: {len(X_test)}")

# ── Train Random Forest ──
print("\nTraining Random Forest...")
rf = RandomForestClassifier(n_estimators=100, random_state=42)
rf.fit(X_train, y_train)
rf_pred = rf.predict(X_test)
rf_acc = accuracy_score(y_test, rf_pred)
print(f"Random Forest Accuracy: {rf_acc:.4f}")
print(classification_report(y_test, rf_pred,
      target_names=['Phishing', 'Legitimate']))

# ── Train XGBoost ──
print("\nTraining XGBoost...")
xgb = XGBClassifier(n_estimators=100, random_state=42,
                    eval_metric='logloss', use_label_encoder=False)
xgb.fit(X_train, y_train)
xgb_pred = xgb.predict(X_test)
xgb_acc = accuracy_score(y_test, xgb_pred)
print(f"XGBoost Accuracy: {xgb_acc:.4f}")
print(classification_report(y_test, xgb_pred,
      target_names=['Phishing', 'Legitimate']))

# ── Save the best model ──
best_model = xgb if xgb_acc >= rf_acc else rf
best_name = "XGBoost" if xgb_acc >= rf_acc else "Random Forest"
print(f"\nBest model: {best_name} ({max(xgb_acc, rf_acc):.4f} accuracy)")

joblib.dump(best_model, 'model/phishing_model.pkl')
joblib.dump(list(X.columns), 'model/feature_names.pkl')
print("Model saved to model/phishing_model.pkl")
print("Feature names saved to model/feature_names.pkl")

# ── Feature importance plot ──
plt.figure(figsize=(12, 6))
feat_imp = pd.Series(best_model.feature_importances_,
                     index=X.columns).sort_values(ascending=False)
feat_imp.plot(kind='bar', color='steelblue')
plt.title(f'Feature Importance — {best_name}')
plt.xlabel('Features')
plt.ylabel('Importance Score')
plt.tight_layout()
plt.savefig('model/feature_importance.png')
print("Feature importance chart saved to model/feature_importance.png")
