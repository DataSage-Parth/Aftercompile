# Synthetic unsafe fixture for scanner demonstration only. Do not run.
from flask import Flask
app = Flask(__name__)
app.config['SECRET_KEY'] = 'synthetic-example-not-a-secret'
@app.route('/')
def index():
    return 'Demo'
app.run(debug=True)
