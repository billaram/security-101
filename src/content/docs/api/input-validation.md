---
title: Input validation and mass assignment
description: Validate every API request with Pydantic v2 and Zod, use separate create, update and response models, and stop mass assignment bugs.
sidebar:
  order: 2
---

Every byte that arrives at ClinicLite's API was chosen by someone you do not control. This page shows how to describe exactly what a valid request looks like, reject everything else, and avoid the classic bug where a patient promotes themselves to clinician by adding one field.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Imagine a pharmacy prescription form with boxes for name, drug and dose. A careful pharmacist reads only those boxes. A careless one also acts on whatever is scribbled in the margin, including "and give this person the keys to the controlled-drugs cabinet". The margin is the problem, not the boxes.

APIs have the same margin. A request body is just JSON, and the attacker can add any key they like. If your code copies the whole body onto a database row, then `"role": "clinician"` or `"clinic_id": 7` in the margin becomes real. That bug is called [**mass assignment**](/start-here/glossary/#mass-assignment), and it sits under API3 in the [OWASP API Security Top 10 (2023)](/api/owasp-api-top-10/).

Validation also protects everything downstream. Strings that are too long fill your database and logs, unexpected types crash handlers, and odd characters reach places where [**injection**](/start-here/glossary/#injection) becomes possible.

## How it works

[**Input validation**](/start-here/glossary/#input-validation) means checking that incoming data matches an expected shape before you use it. The expected shape is a [**schema**](/start-here/glossary/#schema): field names, types, lengths, ranges and formats. Good validation uses an [**allowlist**](/start-here/glossary/#allowlist): it lists what is permitted and rejects the rest, instead of trying to list every bad thing.

```text
   request JSON                 schema (allowlist)                 handler
 +----------------+        +--------------------------+       +-------------+
 | display_name   | -----> | display_name: str 1..80  | ----> | typed,      |
 | phone          | -----> | phone: E.164 pattern     | ----> | trusted     |
 | role           | --X--> | (unknown field: REJECT)  |       | object      |
 +----------------+        +--------------------------+       +-------------+
                                     |
                                     +--> 422 with field errors
```

Three rules do most of the work:

1. *Reject unknown fields.* In Pydantic v2 that is `extra="forbid"`; in Zod it is `.strict()`. Silently ignoring extra fields is safer than copying them, but rejecting them surfaces bugs and probing.
2. *Separate models per direction.* A create model, an update model and a response model each list only the fields that make sense for that action. Server-controlled fields like `id`, `role`, `clinic_id` and `created_at` never appear in input models.
3. *Constrain every field.* Lengths, numeric ranges, enums and patterns. An unbounded string is an invitation.

Validation is about *shape*. It does not replace [**authorization**](/start-here/glossary/#authorization), which is about *permission*: a perfectly valid `appointment_id` may still belong to someone else.

## A worked example

### The mass assignment bug in FastAPI

ClinicLite lets users edit their profile. This version accepts a plain `dict` and writes every key onto the user row.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from .auth import current_user
from .db import get_session
from .models import User

router = APIRouter()

@router.patch("/me")
async def update_me(
    body: dict,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(get_session),
):
    for key, value in body.items():
        setattr(user, key, value)   # role, clinic_id, is_verified... anything goes
    await db.commit()
    return user                     # returns password_hash and MFA secret too
```

A patient sends this and is now a clinician in a different clinic, able to see that clinic's patients:

```http
PATCH /me HTTP/1.1
Authorization: Bearer <patient token>
Content-Type: application/json

{"display_name": "Asha", "role": "clinician", "clinic_id": 7}
```

### The fix: explicit Pydantic v2 models

```python
# FIXED
from datetime import datetime
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Phone = Annotated[str, StringConstraints(pattern=r"^\+[1-9]\d{6,14}$")]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]

class Role(str, Enum):
    patient = "patient"
    clinician = "clinician"
    clinic_admin = "clinic_admin"

class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

class UserCreate(StrictModel):          # used by the invite-acceptance flow
    email: str = Field(max_length=254)
    display_name: Name
    phone: Phone | None = None

class UserUpdate(StrictModel):          # what a user may change about themselves
    display_name: Name | None = None
    phone: Phone | None = None
    preferred_language: str | None = Field(default=None, pattern=r"^[a-z]{2}(-[A-Z]{2})?$")

class UserOut(BaseModel):               # what the API may reveal
    id: int
    display_name: str
    phone: str | None
    role: Role
    created_at: datetime

@router.patch("/me", response_model=UserOut)
async def update_me(
    body: UserUpdate,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(get_session),
):
    for key, value in body.model_dump(exclude_unset=True).items():
        setattr(user, key, value)       # only fields declared on UserUpdate
    await db.commit()
    return user
```

Now the malicious request gets a 422 response listing `role` and `clinic_id` as "Extra inputs are not permitted". `exclude_unset=True` means a field the client did not send is left alone rather than overwritten with `None`. And `response_model=UserOut` strips `password_hash` from the output even though the ORM object has it.

Changing a role is still possible, but through a separate admin-only endpoint with its own model and its own role check. The principle is [**least privilege**](/start-here/glossary/#least-privilege) applied to fields.

### The same idea in a Next.js route handler with Zod

ClinicLite's Next.js app has a few route handlers of its own, for example saving appointment notes drafted in the browser.

```ts
// FIXED  app/api/appointments/[id]/notes/route.ts
import { z } from "zod";
import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { db } from "@/lib/db";

const NoteUpdate = z
  .object({
    text: z.string().trim().min(1).max(5000),
    visibility: z.enum(["clinician_only", "shared_with_patient"]),
  })
  .strict(); // unknown keys such as authorId or clinicId are rejected

export async function PATCH(
  req: Request,
  { params }: { params: Promise<{ id: string }> },
) {
  const user = await getSessionUser();
  if (!user || user.role !== "clinician") {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }

  const { id } = await params;
  const appointmentId = z.coerce.number().int().positive().safeParse(id);
  const body = NoteUpdate.safeParse(await req.json().catch(() => null));
  if (!appointmentId.success || !body.success) {
    return NextResponse.json({ error: "invalid request" }, { status: 422 });
  }

  const updated = await db.appointmentNote.updateMany({
    where: { appointmentId: appointmentId.data, clinicId: user.clinicId },
    data: body.data, // only text and visibility can reach the database
  });
  if (updated.count === 0) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  return NextResponse.json({ ok: true });
}
```

Note the `clinicId: user.clinicId` condition: validation guaranteed the shape, the `where` clause guarantees the caller may touch this record. Server code, not the request, decides tenancy in a [**multi-tenancy**](/start-here/glossary/#multi-tenancy) app.

## Common mistakes

- *Reusing one model for everything.* A single `User` model used for input and output means any new column becomes writable and readable by default. Separate models make new fields opt-in.
- *Validating only on the client.* Zod in a React form gives users nice error messages, but an attacker skips the form. Validate again on the server, every time.
- *Spreading the body into the ORM.* `User(**body)` or `prisma.user.update({ data: body })` is mass assignment with extra steps. Pass a validated, explicitly typed object.
- *Denylisting dangerous fields.* Removing `role` from the body works until someone adds `is_superuser` next quarter. Allowlist what is permitted instead.
- *Treating validation as sanitizing.* A valid string can still contain HTML or SQL characters. Validation checks shape; output encoding and parameterized queries handle context. See [XSS](/web/xss/) and [injection](/web/injection/).
- *Unbounded strings and lists.* A `notes` field with no `max_length`, or a list of 100,000 IDs, is a resource exhaustion bug waiting to happen.

## Try it yourself

1. In a local FastAPI app, build the vulnerable `PATCH /me` above. Send the malicious body with `curl` and confirm the role changes in Postgres.
2. Swap in `UserUpdate` and `UserOut`. Send the same request and read the 422 error. Then confirm `password_hash` no longer appears in responses.
3. Write a pytest that loops over every field of your ORM `User` model, sends each one in a `PATCH /me`, and asserts that only the intended fields change. This catches mass assignment when someone adds a column later.
4. In OWASP crAPI (run locally with Docker), find the mass assignment challenge and solve it, then explain which model separation would have prevented it.

## Key terms

- [**Input validation**](/start-here/glossary/#input-validation): checking data matches an expected shape before using it.
- [**Schema**](/start-here/glossary/#schema): a precise description of allowed fields, types and limits.
- [**Allowlist**](/start-here/glossary/#allowlist): a list of what is permitted; everything else is rejected.
- [**Mass assignment**](/start-here/glossary/#mass-assignment): copying request fields onto a record, including ones the caller should not set.
- [**Injection**](/start-here/glossary/#injection): untrusted input interpreted as code or commands.
- [**Authorization**](/start-here/glossary/#authorization): deciding what a caller may do.
- [**Least privilege**](/start-here/glossary/#least-privilege): giving only the access a task needs.
- [**Multi-tenancy**](/start-here/glossary/#multi-tenancy): one system serving many separate customers whose data must not mix.

## Go deeper

- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [Pydantic documentation](https://docs.pydantic.dev/latest/)
- [Zod documentation](https://zod.dev/)
- [FastAPI: response models](https://fastapi.tiangolo.com/tutorial/response-model/)
- [Next.js route handlers](https://nextjs.org/docs/app/api-reference/file-conventions/route)
- [CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes](https://cwe.mitre.org/data/definitions/915.html)
