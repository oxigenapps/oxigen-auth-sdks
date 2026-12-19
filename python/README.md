# oxigen-auth

Oxigen Auth for Python 3.9+ servers. Standard library only.

```sh
pip install oxigen-auth
```

```python
import os
from oxigen_auth import Oxigen, OxigenError

oxigen = Oxigen(
    "https://login.example.com",
    client_id=os.environ["AUTH_CLIENT_ID"],
    client_secret=os.environ["AUTH_CLIENT_SECRET"],
    audience="https://api.example.com",
)
claims = oxigen.verify_access_token(token, scopes=["orders:read"])
```

Sign-in (authorization code with PKCE), access token validation (RS256), refresh, revocation, client credentials, logout URLs and the users management API. Full guide: the Oxigen developer documentation, chapter "Server SDKs".

Licensed under Apache-2.0.
