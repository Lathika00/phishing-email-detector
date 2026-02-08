from app import add_to_blacklist

s = """Please verify your account immediately. Click here to login and confirm your details."""
h = add_to_blacklist(s, reason="manual-block")
print("Added hash:", h)
.\venv\Scripts\activate