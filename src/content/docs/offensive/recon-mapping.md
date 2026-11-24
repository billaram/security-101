---
title: Recon and mapping your own app
description: Build an attack-surface inventory of your own application from its OpenAPI schema, route tables, JavaScript bundles and a local crawl.
sidebar:
  order: 2
---

Before anyone can test an app, they need a map of it: every page, every API route, every parameter.
This page shows how to build that map for *your own* app, using only your source code and a copy
running on your laptop or your own staging environment.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries. Run every command here against
`localhost` or a staging environment you control, never against a third party.
:::

## Why it matters

Picture a building inspector asked to check fire safety. Their first job is not to light a match; it
is to walk the floor plan and count every door, window and vent. A door they never find is a door
they never check. Attackers work the same way, and they are patient about it.

In security this first phase is called [**reconnaissance**](/start-here/glossary/#reconnaissance)
(recon): learning what exists before trying to break it. The result is a picture of your
[**attack surface**](/start-here/glossary/#attack-surface), the sum of all the places where untrusted
input can reach your code. For ClinicLite that includes the Next.js pages, the FastAPI routes, the
FHIR endpoints, webhooks from the video vendor, and the LLM "visit summary" feature.

Founders are often surprised by their own map. An old `/debug/reset-demo` route, a forgotten
`/v1/` API still deployed next to `/v2/`, an admin endpoint "nobody knows about". Attackers find these
from your public JavaScript and error messages. You should find them first, and you have a huge
advantage: you have the source code. Testing with source access is sometimes called white-box
testing, and it is how you should start.

Remember the legal point from [what penetration testing is](/offensive/what-is-pentesting/): mapping
someone else's application, even passively crawling it with a tool, can breach laws such as the US
CFAA, the UK Computer Misuse Act or India's IT Act 2000, and almost certainly their terms of service.
Map only what you own or have written authorization to test.

## How it works

You build the map from four sources, then merge them into one inventory.

```text
  +-------------------+   +-------------------+   +-------------------+   +----------------+
  | 1. OpenAPI schema |   | 2. Route tables   |   | 3. JS bundles     |   | 4. Local crawl |
  |  /openapi.json    |   |  FastAPI, Next.js |   |  .next/static/*   |   |  ZAP spider    |
  +---------+---------+   +---------+---------+   +---------+---------+   +-------+--------+
            |                       |                       |                     |
            +-----------------------+-----------+-----------+---------------------+
                                                |
                                                v
                                  +---------------------------+
                                  | Attack-surface inventory  |
                                  | route, method, auth, role,|
                                  | data class, owner, tested |
                                  +---------------------------+
```

1. The [**OpenAPI**](/start-here/glossary/#openapi) schema. FastAPI generates a machine-readable
   description of your API at `/openapi.json`. It lists documented routes, methods, parameters and
   request bodies.
2. Route tables. The schema only shows what is documented. Routes declared with
   `include_in_schema=False`, mounted sub-apps, and Next.js route handlers do not appear. Ask the
   framework directly.
3. JavaScript bundles. Your frontend code ships to every browser. Any URL string in it is visible to
   anyone who presses "View source". Searching your own built bundle shows what an outsider sees.
4. A crawl of your local instance. A spider (a program that follows every link and form) running
   against `localhost` discovers what is actually reachable, including routes you forgot.

Each source catches things the others miss. The schema has parameters; the route table has hidden
routes; the bundle shows what leaks; the crawl shows what is live.

## A worked example

### Step 1: read the OpenAPI schema

With ClinicLite's API running locally on port 8000:

```sh
curl -s http://localhost:8000/openapi.json \
  | jq -r '.paths | to_entries[] | .key as $p | .value | keys[] | "\(ascii_upcase) \($p)"' \
  | sort
```

Output looks like `GET /appointments/{appointment_id}` and `POST /messages`. Every `{id}` in a path
is a candidate for [**IDOR**](/start-here/glossary/#idor) testing: can user A fetch user B's record by
changing the number?

### Step 2: list routes the schema hides

Here is the trap. A developer hides an admin route from the docs and assumes that makes it private.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE: "hidden" is not "protected"
from fastapi import FastAPI

app = FastAPI()

@app.post("/internal/reset-demo-data", include_in_schema=False)
async def reset_demo_data():
    # Wipes and reseeds the clinic tables. No auth: "nobody knows this URL".
    ...
    return {"ok": True}
```

`include_in_schema=False` only removes the route from the documentation. The URL still works for
anyone who guesses it, finds it in a log, or reads it in a leaked client script. Hiding a route is
not [**authorization**](/start-here/glossary/#authorization).

The fix has two parts: protect the route properly, and make your inventory list every route,
documented or not.

```python
# FIXED: protect the route, and inventory every route the app really serves
from fastapi import Depends, FastAPI, HTTPException
from fastapi.routing import APIRoute

from cliniclite.auth import CurrentUser, get_current_user  # your auth dependency

app = FastAPI()

def require_platform_admin(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
    if "platform_admin" not in user.roles:
        raise HTTPException(status_code=403, detail="Forbidden")
    return user

@app.post("/internal/reset-demo-data", include_in_schema=False)
async def reset_demo_data(admin: CurrentUser = Depends(require_platform_admin)):
    ...
    return {"ok": True}

def route_inventory(application: FastAPI) -> list[dict]:
    rows = []
    for r in application.routes:
        if isinstance(r, APIRoute):
            deps = [d.call.__name__ for d in r.dependant.dependencies if d.call]
            rows.append({
                "methods": sorted(r.methods),
                "path": r.path,
                "in_schema": r.include_in_schema,
                "dependencies": deps,
            })
    return rows

if __name__ == "__main__":
    for row in route_inventory(app):
        print(row)
```

Run it with `python -m cliniclite.inventory`. Any row with an empty `dependencies` list deserves a
hard look: is this route really meant to be public?

### Step 3: list Next.js routes

With the App Router, routes are folders. Pages are `page.tsx` files; API endpoints are `route.ts`.

```sh
# From the Next.js project root
find app -name 'page.tsx' -o -name 'route.ts' | sort
# Then build and let Next.js print its route table
npx next build
```

The build output lists each route and whether it is static or dynamic. Check that every route under
`app/(clinician)/` or `app/admin/` is protected by your middleware or a server-side session check,
not just hidden from the navigation menu.

### Step 4: see what your JS bundle leaks

```sh
npx next build
grep -rhoE '"/(api|v1|v2|internal)/[A-Za-z0-9_/{}.-]*' .next/static | sort -u
```

This shows every API path baked into the client code, which is exactly what an outsider would
extract. If you see `/internal/...` or a staging hostname, ask why the browser needs to know about it.
Also check for [**secrets**](/start-here/glossary/#secret): any `NEXT_PUBLIC_` variable is shipped to
the browser by design.

### Step 5: crawl your local instance

Use OWASP ZAP's spider against `http://localhost:3000` only (setup is on the
[Burp Suite and ZAP page](/offensive/burp-zap/)). Log in as a test patient first, so the spider sees
authenticated pages too. Compare what it finds with steps 1 to 4.

### Step 6: write the inventory

| Route | Method | Auth | Allowed roles | Data class | Object ID in path? | Owner | Tested |
|---|---|---|---|---|---|---|---|
| `/appointments/{id}` | GET | Session | patient (own), clinician (clinic) | [**PHI**](/start-here/glossary/#phi) | Yes | API team | 2026-11 |
| `/messages` | POST | Session | patient, clinician | PHI | No | API team | 2026-11 |
| `/labs/{id}/pdf` | GET | Session | patient (own), clinician (clinic) | PHI | Yes | API team | Not yet |
| `/webhooks/video` | POST | [**HMAC**](/start-here/glossary/#hmac) signature | video vendor | Metadata | No | Platform | 2026-10 |
| `/visit-summary` | POST | Session | clinician | PHI to LLM | No | AI team | Not yet |
| `/internal/reset-demo-data` | POST | Session | platform_admin | All | No | Platform | Not yet |
| `/fhir/Patient/{id}` | GET | SMART token | scoped by token | PHI | Yes | FHIR team | 2026-09 |

This table is now your testing plan, your [**threat model**](/start-here/glossary/#threat-model)
input, and the scope list for any external pentest.

## Common mistakes

- Trusting the docs as the whole map. OpenAPI only lists documented routes. Always compare against the framework's real route table.
- Hiding instead of protecting. Removing a link from the menu or the schema does not stop a direct request. Every route needs a server-side authorization check.
- Forgetting non-HTTP-page surfaces. Webhooks, file uploads, background job queues, the FHIR server and the LLM prompt are all inputs. Put them in the inventory.
- Mapping production by habit. Crawlers submit forms and click buttons. Against production they can create appointments or send messages to real patients. Use localhost or staging.
- Pointing tools at things you do not own. Your video vendor's API and your identity provider are not yours to crawl, even though your app talks to them.
- Building the map once. Every release adds routes. Regenerate the inventory in CI and diff it, so a new unprotected route stands out in code review.

## Try it yourself

1. Run your own FastAPI app locally, or create a tiny one with three routes, one of them using `include_in_schema=False`.
2. Fetch `/openapi.json` and list its paths with the `jq` command above. Notice the hidden route is missing.
3. Run the `route_inventory` function and notice it is present.
4. If you have a Next.js app, build it and run the `grep` over `.next/static`. Count how many API paths an outsider could read.
5. Fill in the inventory table for your app. Mark every route with an ID in the path for IDOR testing in the [broken access control](/web/broken-access-control/) lesson.
6. Optional: start OWASP Juice Shop locally (`docker run --rm -p 3000:3000 bkimminich/juice-shop`) and practise extracting routes from its `main.js` bundle in your browser's developer tools.

## Key terms

- [**Reconnaissance**](/start-here/glossary/#reconnaissance): the information-gathering phase before testing or attacking.
- [**Attack surface**](/start-here/glossary/#attack-surface): every place untrusted input can reach your system.
- [**OpenAPI**](/start-here/glossary/#openapi): a standard, machine-readable format describing an HTTP API.
- [**Authorization**](/start-here/glossary/#authorization): deciding whether an identified user may do a specific action.
- [**IDOR**](/start-here/glossary/#idor): reaching someone else's record by changing an ID in a request.
- [**Secret**](/start-here/glossary/#secret): a value such as a key or password that grants access and must stay private.
- [**PHI**](/start-here/glossary/#phi): health information that identifies a person.
- [**HMAC**](/start-here/glossary/#hmac): a keyed hash used to prove a message came from someone holding the key.
- [**Threat model**](/start-here/glossary/#threat-model): a structured picture of what can go wrong and what you will do about it.

## Go deeper

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Attack Surface Analysis Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html)
- [FastAPI: metadata and docs URLs](https://fastapi.tiangolo.com/tutorial/metadata/)
- [Next.js App Router routing](https://nextjs.org/docs/app/building-your-application/routing)
- [MITRE ATT&CK Reconnaissance tactic](https://attack.mitre.org/tactics/TA0043/)
- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/)
