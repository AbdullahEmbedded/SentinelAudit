from flask import Flask, jsonify

app = Flask(__name__)

@app.route("/")
def index():
    return jsonify({
        "status": "online",
        "framework": "Flask",
        "message": "Sample Python Flask application for technology detection"
    })

@app.route("/api/ping")
def ping():
    return jsonify({"ping": "pong"})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
