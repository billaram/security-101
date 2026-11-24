---
title: The security mindset
description: How to think like an attacker, why defenders face an uneven fight, and why "secure" always means "secure against what".
sidebar:
  order: 2
---

Before any tool or technique, security is a way of looking at a system. This page teaches the habit of asking "how could this be misused?" and shows it applied to a single ClinicLite endpoint.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone else's system without permission is illegal in most countries.
:::

## Why it matters

Imagine you build a shop door with a great lock. A locksmith walks past, ignores the lock entirely, and notices the hinges are on the outside: three screws and the door comes off. You were thinking about how the door *should* be used. The locksmith was thinking about how it *could* be used.

That gap is the whole game. As a builder, you naturally think in "happy paths": the patient logs in, picks a slot, books an appointment. An attacker thinks in "what if" paths: what if I change the appointment ID in the URL? What if I book 10,000 slots? What if I paste instructions into the chat box that the LLM summary will obey?

The [**security mindset**](/start-here/glossary/#security-mindset) is the habit of running both kinds of thinking on every feature. It is not paranoia. It is the same skill a good tester has, aimed at people who are motivated, patient and creative.

## How it works

### Thinking like an attacker

An attacker does not see "features". They see inputs, and they ask what each input controls. For any piece of a system, three questions do most of the work:

1. *What does the system trust?* A user ID in a request body, a header set by a proxy, a file name, a webhook, the text a model returns.
2. *What happens if that trusted thing is a lie?* If the server believes `patient_id` because the client sent it, anyone can send a different one.
3. *What is worth stealing or breaking here?* For ClinicLite: health records, which are [**PHI**](/start-here/glossary/#phi) (protected health information), prescriptions, clinician accounts, and uptime during clinic hours.

Every input you accept from outside is a place where trust gets decided. The set of all those places is your [**attack surface**](/start-here/glossary/#attack-surface), covered properly in [Attack surface and trust boundaries](/foundations/attack-surface/).

### The attacker-defender asymmetry

Defenders and attackers play by different rules:

```text
   Defender                                Attacker
   +---------------------------+           +---------------------------+
   | must protect EVERY door   |           | needs ONE open door       |
   | works on a schedule       |           | picks the time            |
   | must not break features   |           | does not care what breaks |
   | rules: law, budget, users |           | rules: none (criminals)   |
   +---------------------------+           +---------------------------+
                \                                    /
                 \---> You cannot win by being  <---/
                       perfect. You win by being
                       layered, observant, and fast.
```

This is the [**attacker-defender asymmetry**](/start-here/glossary/#attacker-defender-asymmetry). It sounds discouraging, but it gives a clear strategy. Since you cannot close every door perfectly, you stack several independent protections so one failure is not fatal ([**defense in depth**](/start-here/glossary/#defense-in-depth)), you give each part only the access it needs so a broken part cannot do much ([**least privilege**](/start-here/glossary/#least-privilege)), and you watch for intrusions so you can respond in hours, not months. The [security principles page](/foundations/security-principles/) turns these into rules you can apply.

### "Secure against what?"

"Is ClinicLite secure?" has no answer. "Is ClinicLite secure against a logged-in patient trying to read another patient's lab results?" does. Security is always relative to a [**threat**](/start-here/glossary/#threat): a specific someone or something that could cause harm.

A bored teenager with a script, a former employee with an old password, and a well-funded criminal group are different problems with different defenses. Writing down which ones you care about, what they want, and how they might get it is called a [**threat model**](/start-here/glossary/#threat-model). You will build a full one in [Threat modeling with STRIDE](/sdlc/threat-modeling-stride/). For now, the habit is: whenever someone says "secure", ask "against whom, doing what?"

## A worked example

Let us run the mindset on one ClinicLite feature: a patient views an appointment's details, including the clinician's notes.

### The builder's view

Here is a natural first version. The frontend knows the logged-in patient, shows them their appointments, and calls this endpoint when they click one.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db
from .models import Appointment

router = APIRouter()

@router.get("/appointments/{appointment_id}")
def get_appointment(appointment_id: int, db: Session = Depends(get_db)):
    appt = db.scalar(select(Appointment).where(Appointment.id == appointment_id))
    if appt is None:
        raise HTTPException(status_code=404)
    return {
        "id": appt.id,
        "patient_id": appt.patient_id,
        "clinician_notes": appt.clinician_notes,
        "starts_at": appt.starts_at,
    }
```

It works. Every demo passes. The UI only ever shows a patient their own appointments.

### The attacker's view

Now ask the three questions.

- *What does it trust?* The `appointment_id` in the URL, and nothing else. There is no check of who is asking.
- *What if it is a lie?* A patient sees `/appointments/1042` in the browser's network tab, changes it to `1041`, and gets someone else's clinician notes. IDs are sequential, so a short loop downloads every appointment in the database.
- *What is worth stealing?* Clinician notes are PHI. This is a reportable breach in most healthcare regimes, and it crosses clinic tenants too.

This class of bug is called broken object-level authorization, or [**IDOR**](/start-here/glossary/#idor) (insecure direct object reference). The UI was never the security boundary; the API is. Anyone can call the API directly.

### The fixed version

The fix is to decide [**authorization**](/start-here/glossary/#authorization) (what this caller may do) on the server, from the authenticated identity, for every request.

```python
# FIXED
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import CurrentUser, get_current_user
from .db import get_db
from .models import Appointment

router = APIRouter()

@router.get("/appointments/{appointment_id}")
def get_appointment(
    appointment_id: int,
    user: CurrentUser = Depends(get_current_user),  # verified from the session, not the client
    db: Session = Depends(get_db),
):
    appt = db.scalar(
        select(Appointment).where(
            Appointment.id == appointment_id,
            Appointment.clinic_id == user.clinic_id,    # tenant boundary
            Appointment.patient_id == user.patient_id,  # ownership
        )
    )
    if appt is None:
        # Same answer for "does not exist" and "not yours": no hints for enumeration.
        raise HTTPException(status_code=404)
    return {
        "id": appt.id,
        "clinician_notes": appt.clinician_notes,
        "starts_at": appt.starts_at,
    }
```

Three mindset moves are visible here. Identity comes from a verified session, not from anything the client chose. The query filters on both tenant and owner, so even a bug elsewhere cannot widen it. And the error is the same for "missing" and "forbidden", so an attacker learns nothing from probing. The [authorization models page](/identity/authorization-models/) goes much deeper.

## Common mistakes

- *Treating the UI as the security boundary.* Hiding a button does not stop anyone calling the endpoint. Every check must live on the server.
- *Asking "is it secure?" without "against what?"* Without a named threat you cannot tell whether a defense is enough or wasted effort. Write the threat down, even as one sentence.
- *Assuming attackers are outsiders.* Logged-in patients, curious staff and compromised clinician accounts are the most likely people to probe ClinicLite. Your own users are inside most of your defenses.
- *Assuming nobody will bother.* Automated scanners hit every public IP and domain within minutes of it appearing. You do not need to be famous to be attacked; you only need to be reachable.
- *Chasing exotic attacks first.* Teams worry about zero-days while missing an ownership check. Boring bugs in access control and configuration cause most real incidents.
- *Thinking security is a phase.* The mindset is a habit you apply at design, in code review, and in production, not a one-time audit before launch.

## Try it yourself

Practice the attacker's questions on an app built to be broken.

1. Run OWASP Juice Shop locally: `docker run --rm -p 3000:3000 bkimminich/juice-shop`, then open `http://localhost:3000`.
2. Register an account, add items to your basket, and open your browser's developer tools on the Network tab.
3. For each request, write down what the server seems to trust: IDs in URLs, fields in JSON bodies, headers.
4. Pick one ID and ask "what if this were someone else's?" Try changing a basket ID in a request (Juice Shop has a known challenge for this).
5. Now apply the same three questions to one endpoint in your own app, on your own laptop. Write a one-paragraph threat statement: who, wants what, through which input.

Do not try any of this against a site you do not own.

## Key terms

- [**Security mindset**](/start-here/glossary/#security-mindset): the habit of asking how a feature could be misused, not only how it should be used.
- [**Attacker-defender asymmetry**](/start-here/glossary/#attacker-defender-asymmetry): defenders must cover everything; attackers need one gap.
- [**Threat**](/start-here/glossary/#threat): a person or event that could cause harm to your system.
- [**Threat model**](/start-here/glossary/#threat-model): a written list of what could go wrong, for whom, and what you do about it.
- [**Attack surface**](/start-here/glossary/#attack-surface): every place an outsider can send input into your system.
- [**PHI**](/start-here/glossary/#phi): health information tied to an identifiable person.
- [**IDOR**](/start-here/glossary/#idor): accessing someone else's object by changing its ID.
- [**Authorization**](/start-here/glossary/#authorization): deciding what an identified caller is allowed to do.
- [**Defense in depth**](/start-here/glossary/#defense-in-depth): layering independent protections.
- [**Least privilege**](/start-here/glossary/#least-privilege): giving each part only the access it needs.

## Go deeper

- [OWASP Top 10 (2021)](https://owasp.org/Top10/): the most common web application risk categories, with broken access control at number one.
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html): a practical introduction to asking "what can go wrong?"
- [PortSwigger Web Security Academy: access control](https://portswigger.net/web-security/access-control): free labs that train the attacker's eye.
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/): the deliberately vulnerable app used in the exercise.
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html): the formal weakness behind the worked example.
