from flask import Flask
import requests

app = Flask(__name__)


@app.route("/")
def home():
    response = requests.get("https://example.com")
    return {
        "message": "ChainGuard manual test application",
        "status": response.status_code
    }


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)