# train_model.py
# Simple trainer: produces model/phishing_model.pkl and model/vectorizer.pkl
# Uses a small sample dataset for demo purposes.

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import train_test_split
import joblib
import os

os.makedirs("model", exist_ok=True)

# Small demo dataset (YOU SHOULD REPLACE WITH YOUR FULL DATA LATER)
texts = [
    "Please verify your account immediately. Click here to login and confirm your details.",
    "Your bank account has been suspended. Verify now to avoid closure.",
    "Important: update your payment information to continue service.",
    "Meet tomorrow at 10 AM. Agenda attached.",
    "Happy birthday! Let's celebrate this weekend.",
    "Here is the meeting notes from yesterday. Please review.",
    "Reminder: your monthly invoice is ready to view in your account.",
    "Do not click suspicious links. Your security is important."
]
# Labels: 1 = phishing, 0 = safe
labels = [1, 1, 1, 0, 0, 0, 0, 0]

# Split just to be tidy (not necessary for saving)
X_train, X_test, y_train, y_test = train_test_split(texts, labels, test_size=0.2, random_state=42)

# Create pipeline: TF-IDF + MultinomialNB
vectorizer = TfidfVectorizer(ngram_range=(1,2), max_df=0.9, min_df=1)
X_train_tfidf = vectorizer.fit_transform(X_train)
model = MultinomialNB(alpha=1.0)
model.fit(X_train_tfidf, y_train)

# Save files
joblib.dump(model, os.path.join("model", "phishing_model.pkl"))
joblib.dump(vectorizer, os.path.join("model", "vectorizer.pkl"))

print("Saved phishing_model.pkl and vectorizer.pkl to ./model/")
