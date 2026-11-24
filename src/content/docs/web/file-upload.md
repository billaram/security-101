---
title: Insecure file upload
description: How file uploads go wrong (path traversal, stored XSS via SVG, MIME sniffing) and how to accept patient documents safely in FastAPI.
sidebar:
  order: 6
---

Letting patients upload documents is one of the most useful features in a health app, and one of the riskiest. This page shows how a simple "upload your insurance card" endpoint can be turned against you, and how to build one that is safe.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Imagine a clinic front desk with a mail slot. Patients drop in envelopes, and a clerk files them. Now imagine the clerk files each envelope wherever the label on the envelope says, opens anything without looking, and pins whatever is inside to the public notice board. That is what a naive upload endpoint does: it trusts the sender's label, the sender's claimed content, and serves the file back to everyone.

In ClinicLite, patients upload referral letters, insurance cards and photos of rashes. Those files are [**PHI**](/start-here/glossary/#phi) (protected health information), so a leak is a reportable incident. Worse, an uploaded file that runs as code in a clinician's browser can steal that clinician's [**session**](/start-here/glossary/#session) and with it access to every patient in the clinic.

OWASP files these problems under several categories in the OWASP Top 10 (2021): A01 Broken Access Control (path traversal, public buckets), A03 Injection (stored XSS through uploaded HTML or SVG), A04 Insecure Design (no size limits, no scanning) and A05 Security Misconfiguration (missing headers). The main [**CWE**](/start-here/glossary/#cwe) ids are CWE-434 (unrestricted upload of a file with a dangerous type), CWE-22 (path traversal) and CWE-79 (cross-site scripting).

## How it works

An upload request is a `multipart/form-data` HTTP request. Each file part carries three things the client fully controls: a filename, a `Content-Type` header, and the bytes. None of these can be trusted. The attacker can type any filename and any content type, and the bytes can be anything.

There are four main ways this goes wrong:

1. Path traversal. A [**path traversal**](/start-here/glossary/#path-traversal) attack uses a filename like `../../app/main.py` so the server writes outside the upload folder, overwriting code or config.
2. Stored XSS. An SVG image is XML that can contain `<script>`. An `.html` file is a web page. If you serve either from your main domain, the browser runs the script with your [**origin**](/start-here/glossary/#origin), which is [**stored cross-site scripting**](/start-here/glossary/#cross-site-scripting-xss). See [the XSS page](/web/xss/) for the mechanism.
3. MIME sniffing. Even if you label a file `text/plain`, older or permissive browsers may "sniff" the bytes, decide it looks like HTML, and render it. This guessing is called [**MIME sniffing**](/start-here/glossary/#mime-sniffing).
4. Resource abuse. A 5 GB upload, or a zip bomb, can fill your disk or memory and knock the service over. A file carrying malware can infect the clinician who downloads it.

Here is the safe shape we are aiming for:

```text
  Browser (patient)                 ClinicLite API                 Object storage
  +----------------+   1. ask   +-------------------+          +------------------+
  | upload form    | ---------> | check auth, size, |          | private bucket   |
  |                | <--------- | issue presigned   |          | "uploads-raw"    |
  |                |  2. URL    | PUT URL           |          +------------------+
  |                | --------------------------------------->  |  3. PUT bytes    |
  +----------------+                                           +--------+---------+
                                                                        |
                                       4. event: new object             v
                                +-------------------+          +------------------+
                                | scanner worker    | <------- | AV scan, magic   |
                                | (moves if clean)  | -------> | bytes, re-encode |
                                +-------------------+          +--------+---------+
                                                                        |
  Clinician browser          5. download from separate domain           v
  +----------------+  <-----  files.cliniclite-usercontent.example  (attachment,
  | sees file      |           Content-Disposition: attachment       nosniff)
  +----------------+
```

The key ideas: the server never trusts the client's name or type, files live in a private store under names the server picks, and files are served from a different domain with headers that stop the browser from rendering them.

## A worked example

### The vulnerable endpoint

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import os
from fastapi import FastAPI, UploadFile, File
from fastapi.responses import FileResponse

app = FastAPI()
UPLOAD_DIR = "/srv/cliniclite/uploads"

@app.post("/patients/{patient_id}/documents")
async def upload(patient_id: int, file: UploadFile = File(...)):
    # Trusts the client's filename: "../../app/main.py" escapes the folder
    path = os.path.join(UPLOAD_DIR, file.filename)
    with open(path, "wb") as f:
        f.write(await file.read())   # reads everything into memory, no size limit
    # Trusts the client's content type
    return {"name": file.filename, "type": file.content_type}

@app.get("/files/{name}")
async def download(name: str):
    # Served inline from the main app origin, any type, no auth check
    return FileResponse(os.path.join(UPLOAD_DIR, name))
```

Count the problems. The filename goes straight into a path. `file.read()` loads the whole file into memory with no cap. The content type is whatever the client said. The download route has no [**authorization**](/start-here/glossary/#authorization) check, so it is also an [**IDOR**](/start-here/glossary/#idor), and it serves files from the app's own origin, so an uploaded SVG with a script runs as ClinicLite.

### The fixed version

```python
# FIXED
import uuid
import boto3
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel, Field

app = FastAPI()
s3 = boto3.client("s3")
RAW_BUCKET = "cliniclite-uploads-raw"          # private, no public access
ALLOWED = {"application/pdf": "pdf", "image/png": "png", "image/jpeg": "jpg"}
MAX_BYTES = 10 * 1024 * 1024                   # 10 MB

class UploadRequest(BaseModel):
    content_type: str
    size: int = Field(gt=0, le=MAX_BYTES)

@app.post("/patients/{patient_id}/documents/upload-url")
async def create_upload_url(patient_id: int, req: UploadRequest,
                            user=Depends(current_user)):
    if not user.can_write_patient(patient_id):
        raise HTTPException(status_code=404)
    if req.content_type not in ALLOWED:
        raise HTTPException(status_code=415, detail="Only PDF, PNG or JPEG")
    # Server-chosen key: no user-controlled path segments at all
    key = f"raw/{patient_id}/{uuid.uuid4()}.{ALLOWED[req.content_type]}"
    post = s3.generate_presigned_post(
        Bucket=RAW_BUCKET, Key=key, ExpiresIn=300,
        Fields={"Content-Type": req.content_type},
        Conditions=[{"Content-Type": req.content_type},
                    ["content-length-range", 1, MAX_BYTES]],
    )
    save_pending_document(patient_id, key, uploaded_by=user.id)
    return post
```

The API never touches the bytes. It checks who you are, checks the declared type against an allow-list, picks a random key, and hands back a [**presigned URL**](/start-here/glossary/#presigned-url): a short-lived link signed by the server that allows one specific upload. The `content-length-range` condition makes storage itself reject oversized files.

A background worker then does the real checks, because the declared type is still just a claim:

```python
# FIXED
import magic                      # python-magic, reads the file's "magic bytes"
import subprocess

def process_upload(key: str, local_path: str, declared: str) -> None:
    actual = magic.from_file(local_path, mime=True)
    if actual != declared or actual not in ALLOWED:
        quarantine(key, reason=f"type mismatch {declared} vs {actual}")
        return
    # ClamAV exits 1 when it finds malware
    result = subprocess.run(["clamscan", "--no-summary", local_path])
    if result.returncode != 0:
        quarantine(key, reason="malware or scan error")
        return
    if actual.startswith("image/"):
        reencode_image(local_path)     # e.g. Pillow open + save strips odd payloads
    move_to_clean_bucket(key)
```

Note the `subprocess.run` call uses a list of arguments, not a shell string, so the path cannot cause [**command injection**](/start-here/glossary/#command-injection).

Finally, downloads. The API checks authorization and returns a short-lived presigned GET URL for the clean bucket, served through a separate domain such as `files.cliniclite-usercontent.example`, with headers that force a download:

```python
# FIXED
@app.get("/documents/{doc_id}/download")
async def download(doc_id: uuid.UUID, user=Depends(current_user)):
    doc = get_document(doc_id)
    if doc is None or not user.can_read_patient(doc.patient_id):
        raise HTTPException(status_code=404)
    url = s3.generate_presigned_url(
        "get_object",
        Params={"Bucket": "cliniclite-uploads-clean", "Key": doc.key,
                "ResponseContentDisposition": 'attachment; filename="document.' + doc.ext + '"',
                "ResponseContentType": doc.content_type},
        ExpiresIn=60,
    )
    return {"url": url}
```

Set `X-Content-Type-Options: nosniff` on the file domain (in a CDN or bucket response header policy) so the browser must obey the declared type instead of guessing. `Content-Disposition: attachment` tells the browser to save the file rather than render it. A separate domain means that even if something renders, it runs on an origin with no ClinicLite cookies. See [security headers](/web/security-misconfiguration/) for more.

### How to test for it

Run these against your own local ClinicLite or a lab, never someone else's server.

- Path traversal: upload a file with the filename `../../evil.txt` using `curl -F "file=@test.txt;filename=../../evil.txt" http://localhost:8000/...`. Then check the disk. Nothing should appear outside the upload area.
- Type confusion: rename `test.html` to `test.png` and send `Content-Type: image/png`. The worker should quarantine it because the magic bytes say `text/html`.
- SVG XSS: upload an SVG containing `<script>alert(document.domain)</script>`. It should be rejected by the allow-list. If you do allow SVG, open the download link and confirm it downloads, and that any alert shows the file domain, not your app domain.
- Headers: `curl -I` the download URL and look for `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
- Size: try an 11 MB file and confirm storage rejects it.
- Malware: upload the harmless EICAR test file, which every antivirus engine treats as a virus. It should be quarantined.
- Access: as patient A, request patient B's document id. You should get 404.

## Common mistakes

- Checking only the extension. `report.pdf.html` or `photo.png` holding HTML passes a naive check. Check magic bytes on the server, and pick the extension yourself.
- Allowing SVG "because it's an image". SVG is a document format that can carry scripts. If you must accept it, sanitise it or convert it to PNG.
- Sanitising the filename instead of replacing it. Stripping `../` is easy to get wrong (`....//` becomes `../`). Generate a random name and store the original only as display text.
- Public buckets. A "temporary" public-read bucket of patient uploads is one of the most common cloud leaks. Keep buckets private and serve via presigned URLs. See [cloud IAM](/cloud/cloud-iam/).
- Long-lived download links. A presigned URL is a bearer [**token**](/start-here/glossary/#token): anyone with it can fetch the file. Keep expiry short and never log full URLs.
- Scanning synchronously in the request. Antivirus is slow. Scan in a worker and keep files in a quarantine state until clean.
- Forgetting archive and image bombs. A tiny zip can expand to gigabytes, and a small PNG can declare huge dimensions. Limit decompressed size and pixel count.

## Try it yourself

1. Run OWASP Juice Shop locally with `docker run -p 3000:3000 bkimminich/juice-shop` and try its file upload challenges (it has ones on upload size and type).
2. Work through the PortSwigger Web Security Academy "File upload vulnerabilities" labs, which run on PortSwigger's own lab servers built for this.
3. Build the vulnerable FastAPI snippet above on your laptop inside a throwaway folder, exploit the path traversal, then apply the fix and repeat each test from "How to test for it".

## Key terms

- [**Path traversal**](/start-here/glossary/#path-traversal): using `../` in a path to reach files outside the intended folder.
- [**MIME sniffing**](/start-here/glossary/#mime-sniffing): the browser guessing a file's type from its bytes instead of trusting the header.
- [**Presigned URL**](/start-here/glossary/#presigned-url): a short-lived, signed link allowing one storage action.
- [**Cross-site scripting (XSS)**](/start-here/glossary/#cross-site-scripting-xss): attacker script running in your site's origin.
- [**Origin**](/start-here/glossary/#origin): scheme, host and port; the browser's unit of trust.
- [**IDOR**](/start-here/glossary/#idor): accessing another user's object by changing an id.
- [**CWE**](/start-here/glossary/#cwe): MITRE's catalogue of weakness types.
- [**PHI**](/start-here/glossary/#phi): health information tied to a person.

## Go deeper

- [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [PortSwigger: File upload vulnerabilities](https://portswigger.net/web-security/file-upload)
- [CWE-434: Unrestricted Upload of File with Dangerous Type](https://cwe.mitre.org/data/definitions/434.html)
- [CWE-22: Path Traversal](https://cwe.mitre.org/data/definitions/22.html)
- [MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options)
- [MDN: Content-Disposition](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Disposition)
- [AWS: Sharing objects with presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ShareObjectPreSignedURL.html)
