# PQC Auth Demo (FastAPI)

End-to-end demo with three tabs:
- Classic (vulnerable in a quantum future): RSA-2048 JWT with RS256
- Toy "quantum" break: factor a tiny RSA key to forge a JWT (conceptual demo)
- Post-Quantum migration: PQ-only using pqcrypto (ML-DSA-65)

## Quick start

1) Create venv and install deps:

```bash
python -m venv .venv
.\.venv\Scripts\activate  
pip install -r requirements.txt
```

2) Run the server:

```bash
uvicorn app.main:app --reload --port 8000
```

Open http://127.0.0.1:8000 in your browser.

If you run uvicorn from inside the `app` directory, use:

```bash
uvicorn main:app --reload --port 8000
```

### Toy forge timing out
The demo now uses a deliberately tiny RSA modulus (128-bit) to keep factoring fast. 

## What this shows

- Classic: A normal RS256 JWT over RSA-2048 and a protected endpoint that validates it.
- Toy break: Uses a deliberately tiny RSA key (256-bit) so we can factor the modulus with `sympy.factorint`, reconstruct the private key, and forge a new JWT with elevated privileges. This illustrates that if RSA were factored (e.g., by a future-scale quantum computer via Shor's algorithm), signatures could be forged and identity stolen.
- Post-Quantum:
  - PQ-only: A minimal “PJWT” structure signed with ML-DSA-65 using `pqcrypto`. Verification uses the included public key.

## API overview

- Classic:
  - POST `/token/classic` -> `{ token }`
  - GET `/protected/classic` with `Authorization: Bearer <token>`

- Toy:
  - POST `/token/toy` -> `{ token, modulus_bits }`
  - POST `/break/toy/forge` with `{ token, claims }` -> `{ forged_token, p, q }`
  - GET `/protected/toy` with `Authorization: Bearer <forged_token>`

- PQ-only (requires pqcrypto):
  - POST `/token/pq` -> `{ protected, payload, signature, publicKey }`
  - POST `/protected/pq` with the same JSON

## Library reference

This demo uses `pqcrypto` for post-quantum signatures (ML-DSA-65). 
