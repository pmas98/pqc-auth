import base64
import json
import os
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jwt import PyJWTError
from sympy import factorint

try:
	from pqcrypto.sign.ml_dsa_65 import generate_keypair as pq_generate_keypair  # type: ignore
	from pqcrypto.sign.ml_dsa_65 import sign as pq_sign  # type: ignore
	from pqcrypto.sign.ml_dsa_65 import verify as pq_verify  # type: ignore
	PQCRYPTO_AVAILABLE = True
	PQ_SIG_FAMILY = "ML-DSA-65"
except Exception:
	PQCRYPTO_AVAILABLE = False
	pq_generate_keypair = None  # type: ignore
	pq_sign = None  # type: ignore
	pq_verify = None  # type: ignore

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import (
	load_pem_private_key,
	load_pem_public_key,
	Encoding,
	NoEncryption,
	PrivateFormat,
	PublicFormat,
)

app = FastAPI(title="PQC Auth Demo", version="0.1.0")

# Static/templates
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)


RSA_SECURE_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537

def generate_rsa_keypair(bits: int = RSA_SECURE_KEY_SIZE) -> Tuple[bytes, bytes]:
	private_key = rsa.generate_private_key(
		public_exponent=RSA_PUBLIC_EXPONENT,
		key_size=bits,
	)
	public_key = private_key.public_key()
	priv_pem = private_key.private_bytes(
		Encoding.PEM,
		PrivateFormat.PKCS8,
		NoEncryption(),
	)
	pub_pem = public_key.public_bytes(
		Encoding.PEM,
		PublicFormat.SubjectPublicKeyInfo,
	)
	return priv_pem, pub_pem


CLASSIC_PRIV_PEM, CLASSIC_PUB_PEM = generate_rsa_keypair(RSA_SECURE_KEY_SIZE)
CLASSIC_ALG = "RS256"


def issue_classic_jwt(subject: str, expires_in_s: int = 600) -> str:
	now = int(time.time())
	payload = {
		"sub": subject,
		"iat": now,
		"exp": now + expires_in_s,
		"role": "user",
		"demo": "classic-secure",
	}
	token = jwt.encode(
		payload,
		CLASSIC_PRIV_PEM,
		algorithm=CLASSIC_ALG,
	)
	return token


def verify_classic_jwt(token: str) -> Dict:
	try:
		payload = jwt.decode(
			token,
			CLASSIC_PUB_PEM,
			algorithms=[CLASSIC_ALG],
		)
		return payload
	except PyJWTError as e:
		raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")


import secrets
from sympy import randprime

def generate_weak_rsa_keypair(modulus_bits: int = 512, public_exponent: int = RSA_PUBLIC_EXPONENT, small_factor_bits: int = 40) -> Tuple[bytes, bytes]:
	large_bits = modulus_bits - small_factor_bits
	large_bits = max(256, large_bits)
	small_bits = max(20, small_factor_bits)
	while True:
		q = randprime(1 << (small_bits - 1), (1 << small_bits) - 1)
		if (q - 1) % public_exponent != 0:
			break
	while True:
		p = randprime(1 << (large_bits - 1), (1 << large_bits) - 1)
		if (p - 1) % public_exponent != 0 and p != q:
			break
	if p < q:
		p, q = q, p
	n = p * q
	phi = (p - 1) * (q - 1)
	d = pow(public_exponent, -1, phi)
	private_numbers = rsa.RSAPrivateNumbers(
		p=int(p),
		q=int(q),
		d=int(d),
		dmp1=int(d % (p - 1)),
		dmq1=int(d % (q - 1)),
		iqmp=int(pow(q, -1, p)),
		public_numbers=rsa.RSAPublicNumbers(e=public_exponent, n=int(n)),
	)
	private_key = private_numbers.private_key()
	public_key = private_key.public_key()
	priv_pem = private_key.private_bytes(
		Encoding.PEM,
		PrivateFormat.PKCS8,
		NoEncryption(),
	)
	pub_pem = public_key.public_bytes(
		Encoding.PEM,
		PublicFormat.SubjectPublicKeyInfo,
	)
	return priv_pem, pub_pem

RSA_TOY_BITS = 512  
TOY_PRIV_PEM, TOY_PUB_PEM = generate_weak_rsa_keypair(RSA_TOY_BITS)
TOY_ALG = "RS256"

def issue_toy_jwt(subject: str, expires_in_s: int = 600) -> str:
	now = int(time.time())
	payload = {
		"sub": subject,
		"iat": now,
		"exp": now + expires_in_s,
		"role": "user",
		"demo": "toy-weak",
	}
	return jwt.encode(payload, TOY_PRIV_PEM, algorithm=TOY_ALG)


def b64url_encode(data: bytes) -> str:
	return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data_b64: str) -> bytes:
	padding_needed = (-len(data_b64)) % 4
	if padding_needed:
		data_b64 += "=" * padding_needed
	return base64.urlsafe_b64decode(data_b64.encode("ascii"))


def parse_rsa_public_numbers_from_pem(pub_pem: bytes) -> Tuple[int, int]:
	pub = load_pem_public_key(pub_pem)
	if not hasattr(pub, "public_numbers"):
		raise ValueError("Unsupported RSA public key")
	pub_numbers = pub.public_numbers()
	return pub_numbers.n, pub_numbers.e


def parse_rsa_private_numbers_from_pem(priv_pem: bytes) -> Tuple[int, int, int]:
	priv = load_pem_private_key(priv_pem, password=None)
	if not hasattr(priv, "private_numbers"):
		raise ValueError("Unsupported RSA private key")
	nums = priv.private_numbers()
	return nums.p, nums.q, nums.d


def forge_toy_jwt_with_factored_key(original_token: str, new_claims: Dict) -> Dict[str, str]:
	n, e = parse_rsa_public_numbers_from_pem(TOY_PUB_PEM)
	factors = factorint(n)  
	primes = []
	for prime_value, multiplicity in factors.items():
		for _ in range(multiplicity):
			primes.append(prime_value)
	if len(primes) != 2:
		raise HTTPException(status_code=500, detail="Unexpected factorization result.")
	p, q = sorted(primes)

	phi = (p - 1) * (q - 1)
	d = pow(e, -1, phi)  

	header = {"alg": TOY_ALG, "typ": "JWT", "kid": "toy-forged"}
	header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))

	try:
		parts = original_token.split(".")
		orig_payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
	except Exception:
		orig_payload = {}

	now = int(time.time())
	payload = {
		**orig_payload,
		**new_claims,
		"iat": now,
		"demo": "toy-forged",
	}
	payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
	signed_data = f"{header_b64}.{payload_b64}".encode("utf-8")

	private_numbers = rsa.RSAPrivateNumbers(
		p=p,
		q=q,
		d=d,
		dmp1=d % (p - 1),
		dmq1=d % (q - 1),
		iqmp=pow(q, -1, p),
		public_numbers=rsa.RSAPublicNumbers(e=e, n=n),
	)
	private_key = private_numbers.private_key()
	signature = private_key.sign(
		signed_data,
		padding.PKCS1v15(),
		hashes.SHA256(),
	)
	signature_b64 = b64url_encode(signature)
	forged = f"{header_b64}.{payload_b64}.{signature_b64}"
	return {
		"forged_token": forged,
		"modulus_bits": str(n.bit_length()),
		"p": str(p),
		"q": str(q),
	}


@dataclass
class PqKeys:
	public_key: Optional[bytes]
	secret_key: Optional[bytes]


def init_pq_keys() -> PqKeys:
	if not PQCRYPTO_AVAILABLE or pq_generate_keypair is None:
		return PqKeys(None, None)
	public_key, secret_key = pq_generate_keypair()
	return PqKeys(public_key, secret_key)


PQ_KEYS = init_pq_keys()


def pq_issue_token(subject: str, expires_in_s: int = 600) -> Dict:
	if not PQCRYPTO_AVAILABLE or PQ_KEYS.secret_key is None or PQ_KEYS.public_key is None or pq_sign is None:
		raise HTTPException(status_code=503, detail="PQ (pqcrypto) library not available")
	now = int(time.time())
	header = {"alg": "PQ-pqcrypto-" + PQ_SIG_FAMILY, "typ": "PJWT"}
	payload = {
		"sub": subject,
		"iat": now,
		"exp": now + expires_in_s,
		"role": "user",
		"demo": "pq-only",
	}
	header_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
	payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
	to_sign = f"{header_b64}.{payload_b64}".encode("utf-8")
	signature = pq_sign(PQ_KEYS.secret_key, to_sign)
	token = {
		"protected": header_b64,
		"payload": payload_b64,
		"signature": b64url_encode(signature),
		"publicKey": b64url_encode(PQ_KEYS.public_key),
	}
	return token


def pq_verify_token(token: Dict) -> Dict:
	if not PQCRYPTO_AVAILABLE or pq_verify is None:
		raise HTTPException(status_code=503, detail="PQ (pqcrypto) library not available")
	try:
		header_b64 = token["protected"]
		payload_b64 = token["payload"]
		signature = b64url_decode(token["signature"])
		public_key = b64url_decode(token["publicKey"])
	except Exception:
		raise HTTPException(status_code=400, detail="Malformed PQ token")
	to_verify = f"{header_b64}.{payload_b64}".encode("utf-8")
	try:
		ok = pq_verify(public_key, to_verify, signature)
	except Exception:
		ok = False
	if not ok:
		raise HTTPException(status_code=401, detail="Invalid PQ signature")
	payload = json.loads(b64url_decode(payload_b64))
	now = int(time.time())
	if "exp" in payload and now > int(payload["exp"]):
		raise HTTPException(status_code=401, detail="Token expired")
	return payload


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
	return templates.TemplateResponse("index.html", {"request": request, "pqcrypto_available": PQCRYPTO_AVAILABLE})


@app.post("/token/classic")
def token_classic(body: Dict):
	sub = body.get("sub", "alice")
	return {"token": issue_classic_jwt(sub)}


@app.get("/protected/classic")
def protected_classic(authorization: Optional[str] = Header(default=None)):
	if not authorization or not authorization.lower().startswith("bearer "):
		raise HTTPException(status_code=401, detail="Missing Bearer token")
	token = authorization.split(" ", 1)[1]
	payload = verify_classic_jwt(token)
	return {"ok": True, "mode": "classic", "payload": payload}


@app.post("/token/toy")
def token_toy(body: Dict):
	sub = body.get("sub", "bob")
	n, _ = parse_rsa_public_numbers_from_pem(TOY_PUB_PEM)
	return {"token": issue_toy_jwt(sub), "modulus_bits": n.bit_length()}


@app.post("/break/toy/forge")
def break_toy_forge(body: Dict):
	original_token = body.get("token")
	if not original_token:
		raise HTTPException(status_code=400, detail="token required")
	new_claims = body.get("claims", {"role": "admin"})
	result = forge_toy_jwt_with_factored_key(original_token, new_claims)
	return result


@app.get("/protected/toy")
def protected_toy(authorization: Optional[str] = Header(default=None)):
	if not authorization or not authorization.lower().startswith("bearer "):
		raise HTTPException(status_code=401, detail="Missing Bearer token")
	token = authorization.split(" ", 1)[1]
	try:
		payload = jwt.decode(token, TOY_PUB_PEM, algorithms=[TOY_ALG])
	except PyJWTError as e:
		raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")
	return {"ok": True, "mode": "toy", "payload": payload}


@app.post("/token/pq")
def token_pq(body: Dict):
	sub = body.get("sub", "carol")
	return pq_issue_token(sub)


@app.post("/protected/pq")
def protected_pq(token: Dict):
	payload = pq_verify_token(token)
	return {"ok": True, "mode": "pq-only", "payload": payload}


@app.get("/healthz")
def healthz():
	return {"status": "ok", "pqcrypto_available": PQCRYPTO_AVAILABLE}


