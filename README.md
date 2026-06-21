# 🎣 Phishing URL Detector

A machine learning-based phishing URL detection system built with **XGBoost**, achieving **~97% accuracy**. Includes a Flask web UI for real-time URL analysis.

## 📌 Overview

This system analyzes URLs and classifies them as **phishing** or **legitimate** using a trained XGBoost model. It extracts key features from URLs and runs them through the model to produce instant predictions.

## ✨ Features

- 🤖 **XGBoost ML Model** — ~97% detection accuracy
- 🌐 **Flask Web UI** — paste any URL and get instant results
- 🔍 **Feature Extraction** — extracts 20+ URL-based features
- 📊 **Feature Importance Chart** — visualizes what makes a URL suspicious
- 📁 **Dataset included** — training data for reproducibility

## 🛠️ Tech Stack

- **Language:** Python
- **ML Library:** XGBoost, scikit-learn
- **Web Framework:** Flask
- **Frontend:** HTML/CSS (Jinja2 templates)

## 📁 Project Structure

```
Phishing-URL-Detector/
├── app.py              # Flask web application
├── features.py         # URL feature extraction module
├── train.py            # Model training script
├── data/
│   └── dataset.csv     # Training dataset
├── model/
│   ├── phishing_model.pkl      # Trained XGBoost model
│   ├── feature_names.pkl       # Feature names
│   └── feature_importance.png  # Feature importance visualization
└── templates/
    └── index.html      # Web UI template
```

## 🚀 Getting Started

### Prerequisites
```bash
pip install flask xgboost scikit-learn pandas numpy
```

### Run the App
```bash
python app.py
```
Open `http://localhost:5000` — paste any URL to check if it's phishing.

### Retrain the Model
```bash
python train.py
```

## 📊 Model Performance

| Metric | Score |
|--------|-------|
| Accuracy | ~97% |
| Algorithm | XGBoost |
| Features | URL-based (length, dots, special chars, etc.) |

## 👨‍💻 Author

**Nyo Romanus (Nyochembeng)**  
BTech Cybersecurity — HIBMAT University Institute of Buea, Cameroon

## 📄 License

Academic project — feel free to learn from and build on it.
