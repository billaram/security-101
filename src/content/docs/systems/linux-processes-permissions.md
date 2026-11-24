---
title: Processes, memory, users and permissions on Linux
description: How Linux decides what a running program is allowed to do, from users and file modes to setuid, capabilities and why root inside a container still matters.
sidebar:
  order: 1
---

Almost every server you run, including every container in your Kubernetes cluster, is a Linux process. This page explains how Linux decides what that process can read, write and change, so you can tell when a small mistake turns into a big one.

## Why it matters

Picture the ClinicLite office building. Every employee carries a badge. The badge says who you are (Priya, front desk) and which groups you belong to (front-desk staff, fire wardens). Every door has a small sign listing who may open it. The building manager has a master key that opens everything.

Linux works the same way. Every running program wears a badge (a user and some groups), every file has a sign on its door (its permissions), and one special user, *root*, has the master key. When an attacker breaks into your FastAPI app through a bug, they do not get "the server". They get whatever badge that process was wearing. If the badge is root, they get the master key. If the badge is a low-privilege user that can only read its own code, the damage is much smaller.

This is the [**principle of least privilege**](/start-here/glossary/#principle-of-least-privilege) in its most concrete form. It is also why the [defense in depth](/foundations/security-principles/) idea starts at the operating system, not at the firewall.

## How it works

### Processes and memory

A [**process**](/start-here/glossary/#process) is a running program: the code, its memory, its open files and network connections, plus a badge saying who it runs as. Each process has a number called a PID. Your `uvicorn` server is a process; so is `postgres`, and so is the shell you type into.

Each process gets its own private memory space. The kernel (the core of the operating system that everything else asks for permission) makes sure process A cannot simply read process B's memory. That isolation is why a crash in one program does not corrupt another, and why a leaked database password sitting in your app's memory is not automatically visible to every other user on the box. There are exceptions: root, or a process with the right special privileges, can attach a debugger and read another process's memory.

### Users and groups

Every process runs with a *user ID* (UID) and one or more *group IDs* (GIDs). UID 0 is root. Normal service users usually have UIDs like 1000 or 10001. Files also have an owner UID and an owner GID.

```text
+-------------------------+          +-----------------------------+
| process: uvicorn        |          | file: /app/config.yaml      |
| UID 10001 (cliniclite)  |  open()  | owner: root   group: app    |
| groups: app             | -------> | mode: -rw-r-----  (0640)    |
+-------------------------+          +-----------------------------+
                                       kernel checks:
                                       1. is UID owner? no
                                       2. is process in group "app"? yes -> r--
                                       result: may read, may not write
```

The kernel checks in order: are you the owner? If not, are you in the group? If not, you are "other". It uses only the first set that matches.

### File modes

The permission string `-rw-r-----` has ten characters. The first says what kind of thing it is (`-` file, `d` directory). Then three groups of three: owner, group, other. Each triple is read (`r`), write (`w`) and execute (`x`).

People also write modes as octal numbers, where r=4, w=2, x=1. So `rw-` is 6, `r--` is 4, `---` is 0, and `-rw-r-----` is `0640`. On a directory, `x` means "may enter and look things up", and `w` means "may create, rename and delete files inside it", which matters more than people expect.

### setuid: borrowing someone else's badge

Some programs need to do privileged things on behalf of normal users. `passwd` has to edit `/etc/shadow`, which only root can write. Linux solves this with the *setuid* bit: when a file with setuid is executed, the process runs as the file's *owner*, not as the person who launched it. You see it as an `s` in place of the owner's `x`: `-rwsr-xr-x`.

That is powerful and dangerous. A setuid-root program with a bug is a ready-made ladder from any user to root. This kind of climb is called [**privilege escalation**](/start-here/glossary/#privilege-escalation), and auditing setuid files is one of the first things an attacker (or a careful defender) does on a new machine.

### Capabilities: splitting the master key

Root used to be all-or-nothing. Modern Linux splits root's powers into roughly 40 *capabilities*, each a narrow slice: `CAP_NET_BIND_SERVICE` lets a process listen on ports below 1024, `CAP_SYS_ADMIN` lets it do a huge grab-bag of admin tasks (mounting filesystems and much more), `CAP_SYS_PTRACE` lets it inspect other processes' memory. A process can hold some capabilities and not others. The secure habit is to drop all of them and add back only what you need.

### Containers and root

A container is not a tiny virtual machine. It is an ordinary Linux process that the kernel has fenced off with *namespaces* (its own view of processes, files and network) and *cgroups* (limits on CPU and memory). All containers on a node share one kernel.

That has a sharp consequence. By default, UID 0 inside the container *is* UID 0 on the host kernel, just with fewer capabilities and a restricted view. If the container is also given extra capabilities, a host directory mount, or `privileged: true`, an attacker who gets code execution can often break out to the node. And from the node, they can usually reach every other pod on it, including the one holding [PHI](/data/data-classification/). Running as a non-root user removes a whole class of escape routes; the [containers page](/cloud/containers/) and [Kubernetes page](/cloud/kubernetes/) build on this.

## A worked example

ClinicLite's visit-summary worker writes temporary audio transcripts to disk before sending them to the LLM. Here is how it was first deployed.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE
# Run as root on the VM, make the data dir writable by everyone
sudo mkdir -p /srv/cliniclite/transcripts
sudo chmod 777 /srv/cliniclite/transcripts
sudo cp ./transcode-helper /usr/local/bin/
sudo chmod u+s /usr/local/bin/transcode-helper   # "so the worker can bind port 80"
sudo uvicorn worker:app --host 0.0.0.0 --port 80
```

Three problems stack up. Mode `777` lets any user or compromised process on the box read and tamper with patient transcripts. The setuid bit on a root-owned helper gives every local user a possible path to root. And running `uvicorn` with `sudo` means any remote code execution bug in the app is instantly root.

```sh
# FIXED
# A dedicated system user with no login shell
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cliniclite
sudo mkdir -p /srv/cliniclite/transcripts
sudo chown cliniclite:cliniclite /srv/cliniclite/transcripts
sudo chmod 0700 /srv/cliniclite/transcripts       # only the service user
sudo chmod u-s /usr/local/bin/transcode-helper    # remove setuid
# Listen on an unprivileged port; a load balancer forwards 443 to it
sudo -u cliniclite uvicorn worker:app --host 127.0.0.1 --port 8000
```

The same idea in Kubernetes is a `securityContext`. Again, vulnerable first:

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
apiVersion: v1
kind: Pod
metadata:
  name: summary-worker
spec:
  containers:
    - name: worker
      image: registry.example.com/cliniclite/summary-worker:1.4.2
      securityContext:
        privileged: true
      volumeMounts:
        - name: host-root
          mountPath: /host
  volumes:
    - name: host-root
      hostPath:
        path: /
```

```yaml
# FIXED
apiVersion: v1
kind: Pod
metadata:
  name: summary-worker
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: worker
      image: registry.example.com/cliniclite/summary-worker:1.4.2
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: scratch
          mountPath: /tmp
  volumes:
    - name: scratch
      emptyDir: {}
```

`allowPrivilegeEscalation: false` stops setuid binaries from raising privileges inside the container. `readOnlyRootFilesystem` means an attacker cannot drop new tools into the image. The [**Pod Security Standards**](/start-here/glossary/#pod-security-standards) "restricted" profile enforces most of these settings cluster-wide.

## Common mistakes

- *`chmod 777` to make an error go away.* It fixes the permission error by giving everyone everything. Find out which user needs access and grant exactly that with `chown` and a tight mode.
- *Running app servers as root "because it is just a container".* Container root is host root with a few restrictions, and those restrictions are easy to remove by accident. Set a numeric `USER` in your Dockerfile and `runAsNonRoot: true`.
- *Secrets in world-readable files.* A `.env` file with mode `0644` can be read by every user and process on the machine. Use `0600` and a dedicated owner, or better, a [secrets manager](/sdlc/secrets-management/).
- *Granting `CAP_SYS_ADMIN` to fix one thing.* It is so broad it is often called "the new root". Look for the narrow capability you actually need.
- *Forgetting directory permissions.* A file can be `0600`, but if its directory is writable by others, someone can delete and replace it with their own.
- *Secrets on the command line.* Arguments show up in `ps` for every user on the box and in `/proc/<pid>/cmdline`. Pass secrets via files or environment from a secrets store instead.

## Try it yourself

Do these on your own laptop (Linux, or a Linux VM or container on macOS/Windows).

1. See who you are and what your shell is: `id` and `ps -o pid,user,cmd -p $$`.
2. Make a private file and test it from another user:
   ```sh
   echo "fake lab result" > /tmp/result.txt
   chmod 0600 /tmp/result.txt
   ls -l /tmp/result.txt
   sudo -u nobody cat /tmp/result.txt    # Permission denied
   ```
3. Find setuid binaries on your machine and look up what each is for:
   ```sh
   find / -perm -4000 -type f 2>/dev/null
   ```
4. Inspect a process's capabilities: `grep Cap /proc/$$/status`, then decode with `capsh --decode=<value>` (from the `libcap` package).
5. Compare container users:
   ```sh
   docker run --rm alpine id                       # uid=0(root)
   docker run --rm --user 10001:10001 alpine id    # uid=10001
   docker run --rm --cap-drop ALL alpine sh -c 'grep CapEff /proc/self/status'
   ```
6. On a local kind or minikube cluster, apply the fixed Pod above and run `kubectl exec summary-worker -- id`.

## Key terms

- [**Least privilege**](/start-here/glossary/#least-privilege): give each process only the access it needs, nothing more.
- [**Principle of least privilege**](/start-here/glossary/#principle-of-least-privilege): the formal name for the same rule.
- [**Process**](/start-here/glossary/#process): a running program with its own memory, files and user identity.
- [**Root user**](/start-here/glossary/#root-user): UID 0, the Linux account that bypasses most permission checks.
- [**File permissions**](/start-here/glossary/#file-permissions): read/write/execute rules for owner, group and others.
- [**Setuid**](/start-here/glossary/#setuid): a file flag that makes a program run as its owner instead of its caller.
- [**Linux capabilities**](/start-here/glossary/#linux-capabilities): root's powers split into small, separately grantable pieces.
- [**Privilege escalation**](/start-here/glossary/#privilege-escalation): turning limited access into more powerful access.
- [**Container image**](/start-here/glossary/#container-image): the packaged filesystem and settings a container starts from.
- [**Pod Security Standards**](/start-here/glossary/#pod-security-standards): Kubernetes' built-in baseline and restricted pod rules.

## Go deeper

- [Kubernetes: Configure a Security Context for a Pod or Container](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
- [Kubernetes: Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- [CWE-250: Execution with Unnecessary Privileges](https://cwe.mitre.org/data/definitions/250.html)
- [CWE-732: Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
