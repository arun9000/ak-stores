# ak-stores
Website for AK stores


Run (Python 3.9 or newer, nothing to install):

    python app.py

Open http://127.0.0.1:8000. The database file akstores.db is created on first run.

API: GET /api/products, POST /api/signup, POST /api/login, POST /api/orders, GET /api/orders, POST /api/logout

For local practice only. Before going live it needs HTTPS, a production server,
session expiry and login rate limiting.
