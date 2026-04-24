import pandas as pd
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
import joblib
import os

def train_model():
    print("Loading dataset...")
    data_path = 'data/raw/phishing_data.csv'
    
    try:
        df = pd.read_csv(data_path)
    except FileNotFoundError:
        print(f"Error: Could not find dataset at {data_path}.")
        return

    target_column = 'Result' if 'Result' in df.columns else 'class'

    # 1. FEATURE ALIGNMENT: We strictly extract ONLY the 8 features we use in our app
    # This removes the "noise" of the 22 unused columns.
    core_features = [
        'having_IP_Address', 'URL_Length', 'Shortining_Service',
        'having_At_Symbol', 'double_slash_redirecting',
        'Prefix_Suffix', 'having_Sub_Domain', 'HTTPS_token'
    ]
    
    # Ensure exact column names match your CSV
    actual_features = [col for col in core_features if col in df.columns]
    
    X = df[actual_features]
    y = df[target_column]

    print(f"Training exclusively on {len(actual_features)} aligned features...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    print("Running GridSearchCV for Hyperparameter Tuning (This may take a minute)...")
    # 2. HYPERPARAMETER TUNING: Testing different combinations to find the best model
    param_grid = {
        'n_estimators': [50, 100, 150], # How many trees in the forest
        'max_depth': [None, 10, 20],    # How deep the trees can think
        'min_samples_split': [2, 5]     # Node splitting rules
    }

    rf_model = RandomForestClassifier(random_state=42)
    grid_search = GridSearchCV(estimator=rf_model, param_grid=param_grid, cv=3, n_jobs=-1)
    grid_search.fit(X_train, y_train)

    best_model = grid_search.best_estimator_
    print(f"\nBest Parameters Found: {grid_search.best_params_}")

    print("Evaluating the Optimized Model...")
    y_pred = best_model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    
    print(f"\nOptimized Model Accuracy: {accuracy * 100:.2f}%\n")
    print(classification_report(y_test, y_pred))

    print("Saving optimized model...")
    os.makedirs('models', exist_ok=True)
    joblib.dump(best_model, 'models/optimized_rf.pkl')
    print("Model saved successfully as 'models/optimized_rf.pkl'")

if __name__ == "__main__":
    train_model()