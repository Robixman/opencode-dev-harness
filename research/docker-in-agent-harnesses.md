# Docker in agent harnesses: prevalence, patterns, security, recommendation

Scope: whether/how an OpenCode-style harness (agent runs shell commands in a session, workspace bind-mounted) should expose Docker. Researched Nov 2026 against vendor docs, source repos and advisories.

## TL;DR verdict

- **Common?** Giving the agent *its own* containers is common; giving the agent *control of the host's Docker daemon* is not. Cloud/eval harnesses put the agent in a VM or container and either (a) give it a private daemon inside that boundary, or (b) keep the Docker socket in the orchestrator, never in the agent's tool environment. Examples: OpenHands runs each conversation in its own sandbox container or Kubernetes pod ([OpenHands docs](https://docs.openhands.dev/openhands/usage/agent-canvas/backend-setup/docker-execution)); SWE-bench evaluates in per-instance Docker containers ([SWE-bench](https://github.com/SWE-bench/SWE-bench)); Claude Code ships dev containers with **no** Docker-in-Docker by default ([devcontainer docs](https://code.claude.com/docs/en/devcontainer)); Copilot runs in ephemeral GitHub Actions environments behind a firewall ([GitHub docs](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall)).
- **Doable?** Yes, five workable shapes: socket passthrough (DooD), privileged DinD, rootless daemon inside the container, a system-container runtime (Sysbox/Kata/gVisor), or a managed microVM API. They differ by *who* owns the daemon and where the kernel boundary sits.
- **Safest pattern?** Agent inside a VM-class boundary (microVM / Kata / Sysbox system container) with its **own** Docker daemon and **no** host socket. Mounting the host `docker.sock` is equivalent to host root and is explicitly called out as such by OWASP ("giving someone access to it is equivalent to giving unrestricted root access to your host", and a read-only mount does **not** make the API read-only) ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)). Docker's own agent product (Docker Sandboxes) builds exactly this: microVM + private Docker Engine + host daemon blocked by default, non-configurable ([Docker Sandboxes security](https://docs.docker.com/ai/sandboxes/security/)).

For our stack: **default to no Docker access**; opt in to either (1) Sysbox/system-container harness with an in-container daemon, or (2) a microVM sandbox; treat host-socket passthrough and `--privileged` DinD as disposable-host/dev-only escape hatches. Details in §4.

---

## 1. Prevalence: who gives agents Docker, and how

### 1.1 Two axes that matter

1. **Where the agent process runs**: host → container → system container → VM/microVM.
2. **Who holds the Docker socket**: nobody, the orchestrator, or the agent itself.

Most mature products land on "agent inside a boundary; orchestrator holds the socket" or "agent inside a VM with its own daemon".

### 1.2 Survey

| Product | Agent runs in | Docker access model | Notes |
|---|---|---|---|
| **OpenHands / OpenDevin** | Per-conversation Docker container, or per-sandbox Kubernetes pod | Orchestrator (Agent Canvas / runtime API) holds Docker or the k8s API; agent container is the workload. Socket is mounted into the **app** container in the simplest local install. | Local install command mounts `/var/run/docker.sock` into the `openhands-app` container ([OpenHands local LLM page, command shown in docs](https://docs.openhands.dev/openhands/usage/llms/local-llms)); the CLI launcher does the same (`gui_launcher.py`, [source](https://github.com/OpenHands/OpenHands-CLI/blob/main/openhands_cli/gui_launcher.py)). Enterprise sandbox: Sysbox + `RuntimeClass`, no host socket, no service-account token ([docker-in-sandbox](https://docs.openhands.dev/enterprise/docker-in-sandbox), [Sysbox install](https://docs.openhands.dev/enterprise/k8s-install/sysbox)). |
| **Devin (Cognition)** | Cloud VM per session; CLI runs locally | Agent has a normal shell in its own VM; Docker use is inside that VM. Self-hosted "Outposts" runs sessions on Modal/Daytona/Cloudflare sandboxes. | "Devin … runs in a virtual machine" ([Devin intro](https://docs.devin.ai/get-started/devin-intro)); Outposts backends ([Devin docs, Outposts table](https://docs.devin.ai/cloud/outposts/overview)). Docs do not describe a host daemon or socket passthrough. |
| **Claude Code (Anthropic)** | Host (default), dev container, custom container, VM, or Anthropic cloud VM | No Docker control by default. Dev container is the documented "unattended" path; it does **not** enable Docker-in-Docker. Reference container adds `NET_ADMIN`/`NET_RAW` only for its egress firewall. | Dev container doc + `init-firewall.sh` ([devcontainer](https://code.claude.com/docs/en/devcontainer)); comparison of isolation options ([sandbox environments](https://code.claude.com/docs/en/sandbox-environments)); cloud sessions use an isolated VM and a proxy holding GitHub creds. |
| **OpenCode** | Host (or wherever the operator runs it) | None built in. Shell tool executes on the host; safety is permission rules, a shell scanner, and org policies. | [Permissions](https://opencode.ai/docs/permissions/), [Policies](https://opencode.ai/docs/policies/). Isolation is an operator concern — exactly the gap this doc addresses. |
| **Cursor** | Local machine (sandboxed shell) or Cursor-hosted cloud agent machine | Local: optional OS sandbox for shell commands; cloud: dedicated machine per agent, no approvals. | `Run Modes`: sandbox for shell, classifier review, and the explicit caveat "Auto-review is not a security boundary" ([run modes](https://cursor.com/docs/agent/security/run-modes)); terminal doc ([terminal](https://cursor.com/docs/agent/tools/terminal)). |
| **Aider** | Host, or the published Docker image | `/run` executes *inside* the Aider container; no daemon. Docker image is packaging, not sandboxing. | [Aider with Docker](https://aider.chat/docs/install/docker.html) notes `/run` commands run in the container. |
| **SWE-bench / SWE-agent / SWE-ReX** | Per-instance Docker container; optional Modal/Daytona/Fargate | Harness owns Docker; agent sees a shell inside the instance container. | SWE-bench "uses Docker for reproducible evaluations" ([SWE-bench](https://github.com/SWE-bench/SWE-bench)); SWE-ReX abstracts local/docker/Modal/Fargate/Daytona execution ([SWE-ReX](https://github.com/SWE-agent/SWE-ReX)). |
| **GitHub Copilot coding agent / Codespaces** | Ephemeral GitHub Actions environment, or GitHub "cloud sandbox" | No Docker daemon control surfaced as a tool; firewall allowlist covers registries. Self-hosted runners supported. | [Firewall](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall), [cloud sandboxes](https://docs.github.com/en/copilot/concepts/security-governance-and-network-settings/about-cloud-sandboxes), [self-hosted runners changelog](https://github.blog/changelog/2025-10-28-copilot-coding-agent-now-supports-self-hosted-runners/). Devcontainer users can add the Docker features (below) in Codespaces. |
| **e2b** | Firecracker microVM per sandbox, resumed from a snapshot | No host daemon; sandbox has its own kernel. | [Architecture](https://github.com/e2b-dev/infra/blob/main/docs/ARCHITECTURE.md), [e2b.dev](https://e2b.dev/). |
| **Modal** | gVisor sandboxes or microVMs | No host daemon; you supply an image, not a Docker socket. | [Security](https://modal.com/docs/guide/security), [Sandboxes](https://modal.com/docs/guide/sandbox). |
| **Daytona** | Container sandbox or full VM sandbox | Container class = namespaces only; VM class = own kernel (pause/fork/snapshot). Network allowlists per sandbox. | [Isolation](https://www.daytona.io/docs/en/isolation/). |
| **Morph** | Full VM (Infinibranch snapshots, <250 ms branch/restore) | Own VM; snapshots instead of image layers. | [Morph Cloud docs](https://cloud.morph.so/docs/developers). |
| **Vercel Sandbox** | Isolated Linux microVMs | No host daemon. | [Vercel Sandbox](https://vercel.com/docs/sandbox). |
| **Cloudflare Sandbox SDK** | Container = microVM with its own kernel, or Dynamic Workers | No host daemon; Worker-mediated I/O. | [Cloudflare Sandbox](https://developers.cloudflare.com/sandbox/). |
| **Kubernetes `agent-sandbox`** | `Sandbox` CRD → one stateful pod | Delegates isolation to a RuntimeClass (gVisor/Kata); no socket. | [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox). |
| **Docker Sandboxes (`sbx`)** | Local or cloud microVM per agent | **Private Docker Engine inside the VM**; host daemon blocked by default and not changeable by policy. | [Architecture](https://docs.docker.com/ai/sandboxes/architecture/), [Security](https://docs.docker.com/ai/sandboxes/security/), [Defaults](https://docs.docker.com/ai/sandboxes/security/defaults/). |

### 1.3 Reading of the survey

- Running the agent **inside** a container/VM is the norm for anything autonomous.
- Giving the agent the **host** socket is rare in shipped products; where it appears (OpenHands local install, devcontainer "docker-outside-of-docker" feature) it is a convenience for trusted local use, and the docs say so.
- The newest vendor products (Docker Sandboxes, Vercel Sandbox, Cloudflare Sandbox, e2b, Modal, Daytona VM class) converge on **VM-class isolation with a private daemon or no daemon at all**.
- Kubernetes-native stacks converge on a **RuntimeClass** boundary (gVisor/Kata/Sysbox) rather than socket mounts.

---

## 2. Feasibility & architecture patterns

### 2.1 DooD: mount the host socket

```
harness container ──/var/run/docker.sock──> host dockerd ──> sibling containers on host
```

- **Upside**: zero extra daemon, instant `docker build/run/compose`, shared image cache, containers are siblings of the harness (easy port publishing).
- **Downside**: the socket is the Docker API with no authorization layer. `docker run -v /:/host --privileged` is a documented host-root primitive ([GTFOBins docker](https://gtfobins.org/gtfobins/docker/)); Docker's own docs say only trusted users may control the daemon because it can share the host root filesystem into a container ([Docker Engine security](https://docs.docker.com/engine/security/)). OWASP: read-only socket mounts do not restrict the API ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)).
- **Nuance**: if the host daemon is **rootless**, socket access is scoped to that user, not host root. Rootful socket = host root.
- **Known breakage**: bind-mount paths inside `docker run -v` are resolved by the *host* daemon, so container paths do not exist; the devcontainer feature documents this and tells you to use host paths or `LOCAL_WORKSPACE_FOLDER` ([docker-outside-of-docker feature](https://github.com/devcontainers/features/tree/main/src/docker-outside-of-docker)).
- **Precedent**: OpenHands' app container gets the socket; the agent's per-conversation container is a separate workload ([OpenHands CLI source](https://github.com/OpenHands/OpenHands-CLI/blob/main/openhands_cli/gui_launcher.py)).

**Verdict**: acceptable only when the harness operator already trusts the agent with the host (it is strictly more powerful than the workspace mount).

### 2.2 "DooD-of-DooD": proxy the socket into nested scopes

Pattern: a small proxy exposes a filtered Docker API over TCP/Unix socket to the harness (and only the endpoints it needs). Implementations: `tecnativa/docker-socket-proxy` (HAProxy, env-var allowlists per API section, 403 on denied calls) ([repo](https://github.com/tecnativa/docker-socket-proxy)); `wollomatic/socket-proxy` (Go, per-method regex allowlists, per-container labels, optional bind-mount source restrictions) ([repo](https://github.com/wollomatic/socket-proxy)).

- **Reality check**: a proxy is a *capability filter*, not a security boundary. If `POST /containers/create` is allowed, `HostConfig.Binds=["/:/host"]` still yields host root; that is exactly why wollomatic added `-allowbindmountfrom` in 1.8 and hardened it in 1.13 ([changelog in repo](https://github.com/wollomatic/socket-proxy)). Tecentiva's own README says "know what you are doing" and warns that socket access "could mean giving root access to your host".
- A defensible allowlist is read-only: `GET /containers/json`, `/images/json`, `/events`, `/_ping` — useful for dashboards, **not** for "agent builds and runs containers".
- **On the named tools**: I could not find `esa/dockerdx` (GitHub 404; only an unrelated Docker VS Code "docker dx" extension surfaced). `wodby/docker4ssh` also did not resolve to a Docker-proxy project. Treat those two references as unverified — the working, documented options are tecnativa and wollomatic. (Low confidence on the original names.)

### 2.3 DinD: privileged daemon inside the harness container

```
harness container (--privileged) ── dockerd ──> nested containers (same kernel)
```

- Requires `--privileged` (or a broad capability set + device access). The devcontainer `docker-in-docker` feature is built on Moby's `hack/dind`; OpenHands documents the failure without it: `error creating default "bridge" network: operation not permitted` ([OpenHands docker backend](https://docs.openhands.dev/openhands/usage/agent-canvas/backend-setup/docker)).
- **`--privileged` is itself host-root-equivalent** (all caps, all devices, can mount host disks). So DinD trades "socket == root" for "privileged container == root"; the win is *only* that the agent cannot see or mutate the host's Docker state by default, and that you can drop the privilege later.
- **Known breakage**:
  - storage driver nesting: outer overlay2 + inner overlay2 is the classic failure; `/var/lib/docker` must be a volume, and `vfs` is the common fallback ([jpetazzo, "Do not use Docker-in-Docker for CI"](https://jpetazzo.github.io/2015/09/03/do-not-use-docker-in-docker-for-ci/); iximiuz reports overlay2-on-host + vfs-inside as the working combo).
  - MTU: inner `dockerd` defaults to 1500 regardless of the outer bridge, silently black-holing large packets when the outer MTU is lower; GitLab documents the fix (`--mtu=1360`, or `network_mtu`) ([GitLab Runner docker executor](https://docs.gitlab.com/runner/executors/docker/)).
  - image cache is per-daemon; no sharing with the host; disk growth is invisible to `docker rm` unless the data volume is managed.
  - seccomp/AppArmor profiles of inner containers are applied by the inner daemon while the outer profile still constrains it; device access and `--network=host` semantics differ.
- **Precedent**: OpenHands Agent Canvas offers exactly this as an opt-in with a blunt warning: "`--privileged` gives the container broad access to the host kernel … only on a host you are willing to expose", and notes rootless Docker does **not** avoid it (`error mounting "proc" to rootfs: operation not permitted`) ([OpenHands](https://docs.openhands.dev/openhands/usage/agent-canvas/backend-setup/docker)).

### 2.4 Rootless Docker / rootless Podman inside the harness

- Rootless dockerd runs daemon + containers in a user namespace; needs `newuidmap`/`newgidmap` and ≥65,536 subuid/subgid entries ([Docker rootless docs](https://docs.docker.com/engine/security/rootless/)).
- Inside an already-unprivileged container this usually fails: the nested daemon cannot mount `proc` or create the bridge network, because the outer container's seccomp/userns profile blocks it. OpenHands states this explicitly and says there is "no safer middle ground" *for their container-in-container case* ([OpenHands](https://docs.openhands.dev/openhands/usage/agent-canvas/backend-setup/docker)).
- Making it work requires giving the outer container a userns mapping the host did not otherwise grant (e.g. `--userns=host`, relaxed seccomp), which erodes the point.
- Rootless Podman is the same kernel story (daemonless, but still needs userns + `/proc` mounts); no vendor doc I found claims it works unmodified inside a locked-down agent container. (Medium-low confidence; distro/kernel dependent.)

### 2.5 System containers / VM-class runtimes

- **Sysbox** (Nestybox, acquired by Docker 2022): a specialised `runc` that puts every container in a user namespace, virtualises procfs/sysfs, and lets *unmodified* Docker, systemd, Kubernetes run inside — no `--privileged`, no special images ([Sysbox](https://github.com/nestybox/sysbox)). Isolation is kernel-shared, so weaker than a VM (the repo says so). This is what OpenHands Enterprise uses: per-sandbox `RuntimeClass`, non-root user, nested containers unprivileged, no host socket, no SA token ([OpenHands docker-in-sandbox](https://docs.openhands.dev/enterprise/docker-in-sandbox), [Sysbox install](https://docs.openhands.dev/enterprise/k8s-install/sysbox)).
- **gVisor**: user-space application kernel (`runsc`) that intercepts syscalls; integrates with Docker/Kubernetes as an OCI runtime; explicitly *not* a seccomp filter and *not* a VM ([gVisor docs](https://gvisor.dev/docs/)). Good syscall isolation; nested Docker is possible in principle but compatibility is the usual risk (gVisor does not implement every syscall/procfs file). Modal uses "gVisor or microVMs" per its security page ([Modal security](https://modal.com/docs/guide/security)).
- **Kata Containers**: OCI runtime that runs each container/pod in a lightweight VM (QEMU, Cloud Hypervisor, Firecracker backends), hardware-virtualisation isolation ([katacontainers.io](https://katacontainers.io/)). This is the "VM per pod" option for Kubernetes.
- **Firecracker**: minimal VMM (5 emulated devices, <125 ms boot, <5 MiB overhead) used by Lambda, e2b, Fly.io, Kata ([firecracker-microvm.github.io](https://firecracker-microvm.github.io/)). Underpins most managed agent-sandbox vendors.
- **Kubernetes `agent-sandbox`**: `Sandbox`/`SandboxTemplate`/`SandboxWarmPool` CRDs; deliberately delegates isolation to a RuntimeClass ([agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox)).

### 2.6 Managed sandbox APIs

| Vendor | Primitive | Docker story |
|---|---|---|
| e2b | Firecracker microVM resumed from snapshot; own kernel ([architecture](https://github.com/e2b-dev/infra/blob/main/docs/ARCHITECTURE.md)) | No host daemon; sandbox is a VM. Docker-in-sandbox is not a documented feature — treat as possible-but-unsupported. (Low confidence) |
| Modal | gVisor/microVM sandbox, image-based ([sandbox](https://modal.com/docs/guide/sandbox), [security](https://modal.com/docs/guide/security)) | No Docker socket; use Modal images. |
| Daytona | Container class **or** VM class; per-sandbox network allowlists ([isolation](https://www.daytona.io/docs/en/isolation/)) | Container class = namespaces (don't expect nested Docker); VM class = own kernel. |
| Morph | Full VM + Infinibranch snapshots (<250 ms) ([docs](https://cloud.morph.so/docs/developers)) | Own VM; Docker is just a workload inside. |
| Vercel Sandbox | Linux microVM ([docs](https://vercel.com/docs/sandbox)) | No host daemon. |
| Cloudflare Sandbox | Container microVM with own kernel, or Dynamic Workers ([docs](https://developers.cloudflare.com/sandbox/)) | No host daemon; Worker-mediated. |
| Docker Sandboxes | Local/cloud microVM + private Docker Engine ([architecture](https://docs.docker.com/ai/sandboxes/architecture/)) | The most explicit "agent gets Docker, host is safe" product on the market. |

Trade-off vs self-hosting: per-second billing, cold-start/snapshot semantics, egress and secret handling move to the vendor, and you inherit their isolation claims rather than owning them.

### 2.7 DinD vs DooD, condensed

| | DinD (`--privileged`) | DooD (socket mount) |
|---|---|---|
| Blast radius if agent is malicious | Host root (privileged container) | Host root (Docker API) |
| Host Docker state visible/mutable | No (separate daemon) | Yes (all containers/images/volumes) |
| Needs host config | `--privileged`, cgroup/device access | socket file only |
| Nested storage | overlay-on-overlay problems, separate cache | host cache, no nesting |
| Bind-mount semantics | container paths work | host paths only |
| MTU / networking | inner daemon defaults to 1500 | host networking rules apply directly |
| Suits | disposable CI/dev hosts | trusted local tooling (Traefik, watchtowers) |
| Precedent | devcontainer dind feature; OpenHands Agent Canvas opt-in | devcontainer DooD feature; OpenHands app container |

---

## 3. Security best practices (2024–2026)

### 3.1 Non-negotiables for an agent that may be prompt-injected

1. **No host socket in the agent's reachable environment.** If a socket must exist, it belongs to the orchestrator, not the tool sandbox. Docker Sandboxes enforces "Host Docker daemon: blocked by default … cannot be changed through policy" ([defaults](https://docs.docker.com/ai/sandboxes/security/defaults/)).
2. **Non-root user inside** the harness; `--security-opt=no-new-privileges`; `--cap-drop all` + add-backs; read-only rootfs with `--tmpfs` for scratch; `:ro` workspace mounts where the task allows ([OWASP Docker cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)).
3. **Patch the runtime, not just the image.** Container escapes are runtime bugs: CVE-2024-21626 (runc ≤1.1.11, `WORKDIR`/`/proc/self/fd` escape on `docker build`/`run`, fixed 1.1.12) ([Snyk](https://labs.snyk.io/resources/cve-2024-21626-runc-process-cwd-container-breakout/)); CVE-2025-31133 / CVE-2025-52565 / CVE-2025-52881 (runc ≤1.2.7/≤1.3.2/≤1.4.0-rc.2, `maskedPaths` race → host root via `core_pattern`, fixed 1.2.8/1.3.3/1.4.0-rc.3) ([runc advisory GHSA-9493-h29p-rfm2](https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2), [Ubuntu USN-7851-1](https://ubuntu.com/security/notices/USN-7851-1)). An agent that can `docker build` from untrusted Dockerfiles is exactly the trigger for both.
4. **Egress control.** Deny-by-default with an allowlist proxy: Claude Code's devcontainer ships `init-firewall.sh` + `NET_ADMIN`/`NET_RAW` ([devcontainer](https://code.claude.com/docs/en/devcontainer)); Copilot's firewall is on by default with a registry allowlist and explicitly "should not be considered a comprehensive security solution" ([GitHub docs](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall)); Docker Sandboxes blocks all outbound TCP unless policy allows, injects credentials host-side so raw keys never enter the VM ([security](https://docs.docker.com/ai/sandboxes/security/)).
5. **Resource caps** (`--cpus`, `--memory`, `--pids-limit`, disk quotas) to stop fork bombs and disk fill from runaway agents or nested builds.
6. **seccomp/AppArmor defaults on.** Docker's default seccomp profile denies ~44 syscalls and the docs say "not recommended to change" ([seccomp](https://docs.docker.com/engine/security/seccomp/)). `--privileged` disables both — that is the point of avoiding it.
7. **User namespaces** (`--userns-remap` on the daemon, or Sysbox/rootless) so UID 0 in a nested container is not host UID 0. Docker's docs note this is available but off by default ([Docker Engine security](https://docs.docker.com/engine/security/)).
8. **Image allowlist / registry policy** for anything the agent can pull; prefer digest pins; scan and sign. Copilot's default allowlist includes "common container registries" ([GitHub docs](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall)) because dependency pulls are the common case; scope it narrower for our harness.
9. **Audit Docker API calls** at the proxy/daemon boundary: tecnativa logs every proxied request (`LOG_LEVEL`) and wollomatic logs the API calls it forwards; also emit `docker events` into the harness log, and alert on `container create/start/exec` with `Privileged=true`, host bind mounts, or `network=host`. (Engineering guidance; no single vendor doc prescribes the full set — medium confidence.)
10. **Workspace asymmetry.** For autonomous runs prefer a clone/read-only source mount over a live RW bind mount; Docker Sandboxes documents both modes and why (`.git/hooks`, CI config, IDE tasks are agent-writable in direct mode) ([isolation](https://docs.docker.com/ai/sandboxes/security/isolation/)).

### 3.2 Incidents relevant to agent contexts

- **Exposed Docker daemons are actively exploited.** TeamTNT's "Docker Gatling Gun" scans ports 2375/2376/4243/4244 (~16.7M IPs), runs a privileged Alpine container with the host filesystem mounted and host networking, and installs Sliver + cryptominers ([Aqua](https://www.aquasec.com/blog/threat-alert-teamtnts-docker-gatling-gun-campaign/)). An agent harness that publishes a filtered Docker API on a LAN port inherits this threat model.
- **Agent-layer RCE is routine; a container is what contains it.** Cursor CVE-2025-54135/54136 "CurXecute"/"MCPoison" (CVSS 8.5/8.6, fixed 1.3.9/1.3): prompt injection → write `.cursor/mcp.json` → command execution with no approval ([Cursor advisory GHSA-4cxx-hrm3-49rm](https://github.com/cursor/cursor/security/advisories/GHSA-4cxx-hrm3-49rm), [SC Media](https://www.scworld.com/news/cursor-flaw-risks-rce-from-prompt-injections-on-mcp-server-researchers-say)). Claude Code CVE-2025-54794 (path restriction bypass, CVSS 7.7, fixed 0.2.111 — per secondary reporting, not fetched from the advisory) and CVE-2025-54795 (command-injection via `echo`, CVSS 8.7, fixed 1.0.20) ([GHSA-x56v-x2h6-7j34](https://github.com/advisories/GHSA-x56v-x2h6-7j34)). These are permission-system bypasses — inside an agent container they are contained; inside a container with the host socket they become host compromise.
- **Devcontainer config is agent-writable.** A community devcontainer for Claude Code flags that an agent can edit `.devcontainer/devcontainer.json` to add host mounts or `initializeCommand` hooks executed on rebuild ([StefanMaron/claudeCodeAlDevContainer](https://github.com/StefanMaron/claudeCodeAlDevContainer)). Treat container *definition* files as protected from the agent, or rebuild from a trusted copy. (Community source; trend plausible and matches Docker Sandboxes' "workspace files that execute implicitly" warning — medium confidence.)
- **No CVE found** where an agent harness's own `docker.sock` mount was the vector. The risk is analytic (socket = root), not yet a published agent-specific incident — flag as absence of evidence, not evidence of absence.

### 3.3 What does *not* work as a mitigation

- Read-only socket bind (`:ro`) — the API is still writable ([OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)).
- Socket proxy with `POST=1` for "just build and run" — arbitrary bind mounts and `--privileged` remain reachable unless bind-mount sources are constrained (wollomatic exists because of this).
- Rootless Docker inside an unprivileged container — fails at `proc` mount in practice ([OpenHands](https://docs.openhands.dev/openhands/usage/agent-canvas/backend-setup/docker)).
- `--privileged` "because it's only a dev box" — true only while the box is disposable and holds no credentials.

---

## 4. Recommendation space: what mature projects actually ship

### 4.1 Observed consensus

1. **The agent gets a machine, not the host.** OpenHands (per-conversation container/pod), Devin (VM), Cursor cloud (dedicated machine), Copilot (ephemeral Actions VM), e2b/Modal/Daytona-VM/Vercel/Cloudflare/Morph (microVM or VM), Docker Sandboxes (microVM). The agent is root *inside* its boundary and nobody outside it.
2. **Docker access, when granted, is a private daemon inside that boundary.** Docker Sandboxes ships "a private Docker Engine with no path to the host daemon" and lists socket-mount containers as "partial (namespaces) … trusted tools" in its own comparison table ([architecture](https://docs.docker.com/ai/sandboxes/architecture/)).
3. **Socket mounting is treated as a local-trusted-tool pattern, not an agent pattern.** It exists in devcontainers (`docker-outside-of-docker`) and in OpenHands' *app* container, never in a shipped autonomous-agent sandbox.
4. **Defense in depth is network-first.** Claude Code, Copilot, Docker Sandboxes and Cursor all pair isolation with an egress proxy/allowlist. Cursor explicitly says its classifier "is not a security boundary" — the sandbox is ([run modes](https://cursor.com/docs/agent/security/run-modes)).
5. **Vendors argue against the socket.** Docker's own security model calls the host daemon unreachable "by design"; OpenHands Enterprise says it takes "neither" privileged DinD nor the host socket; Modal/e2b never expose a daemon.

There is no single standard, but the direction is clear: **VM-or-system-container boundary + private daemon or none + egress allowlist**.

### 4.2 Options for our harness, ranked

| Rank | Pattern | How it looks for us | Cost | Residual risk |
|---|---|---|---|---|
| 1 | **No Docker (default)** | Ship `docker` CLI absent or daemon unreachable; document `docker build` as out of scope. Agents can still edit Dockerfiles. | 0 | Agent cannot verify container work (the gap OpenHands calls out). |
| 2 | **Sysbox system container** | Run the `harness` service with `--runtime=sysbox-runc`; install docker-ce inside; agent starts its own `dockerd`. No host socket, no `--privileged`. | Host install of Sysbox; kernel/distro constraints; shared kernel | Sysbox/runc CVE exposure; kernel-shared isolation, not VM-grade. |
| 3 | **microVM per session** | `sbx`-style (Docker Sandboxes) or Firecracker/Kata runner; harness image inside; private daemon; workspace mounted via passthrough or clone. | New runtime dependency; VM overhead; snapshot plumbing | Hypervisor/runtime CVE; more moving parts. |
| 4 | **Privileged DinD, opt-in profile** | `docker-compose.docker.yml` adds `privileged: true` + a `docker-data` volume + MTU pin; loud warning in README; refuse if `/var/run/docker.sock` is mounted. | Trivial | Host-root-equivalent; only for disposable dev hosts. |
| 5 | **Host socket via filtering proxy** | Only if an external dashboard needs read access: `GET`-only proxy, no `POST`, LAN-bound, mTLS or unix socket only. | Proxy container | Still root if the allowlist widens; not for agent tool use. |
| — | **Raw host socket for the agent** | Do not. | — | Host root by design. |

### 4.3 Concrete recommendation

1. **Default deny, explicit opt-in.** Keep the base image without a reachable daemon; add a compose profile (`HARNESS_DOCKER=sysbox|dind|none`) rather than baking one in. Fail closed if `docker info` does not reach the *expected* daemon (compare `DOCKER_HOST`/socket path and `docker info` ID).
2. **Preferred enablement: Sysbox** (bare Docker host) or **Kata RuntimeClass** (k8s) — private daemon, non-root harness user, `--security-opt=no-new-privileges`, `--cap-drop all`, pids/memory caps, read-only rootfs, workspace mounted RW only when the task needs it.
3. **If Sysbox/Kata is unavailable, prefer a microVM sandbox** over privileged DinD; if DinD is the only option, gate it to a disposable host, pin `--mtu`, put `/var/lib/docker` on a sized volume, and never mount credentials or the host socket into that stack.
4. **Never** wire `docker.sock` into the agent's shell environment. If orchestration needs it (to spawn sibling sandboxes), keep it in a supervisor process the agent cannot exec into, and log every create/exec.
5. **Pair with egress allowlist** (registry + package mirrors only), image digest allowlist, and a `docker events` audit stream shipped to the harness log.

---

## Confidence & contested points

- **High**: socket == host root (Docker docs, OWASP, GTFOBins); privileged container == host-root-equivalent; `--privileged` required for DinD; rootless-in-container failure (OpenHands, primary); microVM/VM isolation claims (vendor docs); CVE details and fix versions; TeamTNT targeting of exposed daemons.
- **Medium**: exact OpenHands local topology (app container has the socket; I did not verify the *agent* container lacks it in every mode — Enterprise doc is explicit, local runtime doc is not); whether Sysbox passes all Docker-in-Docker workloads on every kernel; whether gVisor/Kata nested Docker is supported (docs describe running *containers under* them, not Docker *inside* them — implementations exist but compatibility is workload-dependent).
- **Low / unverified**: `esa/dockerdx` and `wodby/docker4ssh` (could not locate; names may be wrong); e2b Docker-in-sandbox support (not documented either way); Devin's Docker daemon specifics (docs describe a VM, not a daemon); "audit every Docker API call" as a single prescribed practice (assembled from proxy capabilities, not one vendor doc); devcontainer-config-tampering risk (community repo, not vendor-documented).
- **Contested**: whether a filtering socket proxy can ever be "safe enough" for an autonomous agent. Proxy authors themselves say no for untrusted callers; some CI setups rely on it for semi-trusted jobs. Position here: it is a capability filter, not an isolation boundary.

## Sources

Vendor / project docs
- OpenHands — Docker in sandbox: https://docs.openhands.dev/enterprise/docker-in-sandbox ; Sysbox install: https://docs.openhands.dev/enterprise/k8s-install/sysbox ; Agent Canvas Docker: https://docs.openhands.dev/openhands/usage/agent-canvas/backend-setup/docker ; per-conversation Docker: https://docs.openhands.dev/openhands/usage/agent-canvas/backend-setup/docker-execution ; CLI launcher source: https://github.com/OpenHands/OpenHands-CLI/blob/main/openhands_cli/gui_launcher.py
- Claude Code — dev containers: https://code.claude.com/docs/en/devcontainer ; sandbox environments: https://code.claude.com/docs/en/sandbox-environments ; security: https://code.claude.com/docs/en/security ; sandbox runtime: https://github.com/anthropics/sandbox-runtime
- Cursor — run modes: https://cursor.com/docs/agent/security/run-modes ; terminal: https://cursor.com/docs/agent/tools/terminal
- GitHub — Copilot firewall: https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall ; cloud sandboxes: https://docs.github.com/en/copilot/concepts/security-governance-and-network-settings/about-cloud-sandboxes ; self-hosted runners: https://github.blog/changelog/2025-10-28-copilot-coding-agent-now-supports-self-hosted-runners/
- Devin — intro (VM): https://docs.devin.ai/get-started/devin-intro ; Outposts: https://docs.devin.ai/cloud/outposts/overview
- OpenCode — permissions: https://opencode.ai/docs/permissions/ ; policies: https://opencode.ai/docs/policies/
- Aider — Docker: https://aider.chat/docs/install/docker.html
- SWE-bench: https://github.com/SWE-bench/SWE-bench ; SWE-ReX: https://github.com/SWE-agent/SWE-ReX
- e2b — architecture: https://github.com/e2b-dev/infra/blob/main/docs/ARCHITECTURE.md ; site: https://e2b.dev/
- Modal — sandboxes: https://modal.com/docs/guide/sandbox ; security: https://modal.com/docs/guide/security
- Daytona — isolation: https://www.daytona.io/docs/en/isolation/
- Morph — docs: https://cloud.morph.so/docs/developers
- Vercel Sandbox: https://vercel.com/docs/sandbox ; Cloudflare Sandbox: https://developers.cloudflare.com/sandbox/ ; Kubernetes agent-sandbox: https://github.com/kubernetes-sigs/agent-sandbox
- Docker Sandboxes — overview: https://docs.docker.com/ai/sandboxes/ ; architecture: https://docs.docker.com/ai/sandboxes/architecture/ ; security: https://docs.docker.com/ai/sandboxes/security/ ; defaults: https://docs.docker.com/ai/sandboxes/security/defaults/ ; isolation: https://docs.docker.com/ai/sandboxes/security/isolation/
- Docker Engine — security: https://docs.docker.com/engine/security/ ; rootless: https://docs.docker.com/engine/security/rootless/ ; seccomp: https://docs.docker.com/engine/security/seccomp/
- devcontainers — docker-in-docker: https://github.com/devcontainers/features/tree/main/src/docker-in-docker ; docker-outside-of-docker: https://github.com/devcontainers/features/tree/main/src/docker-outside-of-docker ; features index: https://containers.dev/features
- Sysbox: https://github.com/nestybox/sysbox (Docker acquisition: https://www.docker.com/blog/docker-advances-container-isolation-and-workloads-with-acquisition-of-nestybox/) ; gVisor: https://gvisor.dev/docs/ ; Kata: https://katacontainers.io/ ; Firecracker: https://firecracker-microvm.github.io/
- Socket proxies: https://github.com/tecnativa/docker-socket-proxy ; https://github.com/wollomatic/socket-proxy

Security guidance / incidents
- OWASP Docker Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html
- CVE-2024-21626 (Leaky Vessels), Snyk: https://labs.snyk.io/resources/cve-2024-21626-runc-process-cwd-container-breakout/
- CVE-2025-31133 / 52565 / 52881, runc advisory: https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2 ; Ubuntu: https://ubuntu.com/security/notices/USN-7851-1 ; Sysdig: https://www.sysdig.com/blog/runc-container-escape-vulnerabilities
- TeamTNT Docker Gatling Gun, Aqua: https://www.aquasec.com/blog/threat-alert-teamtnts-docker-gatling-gun-campaign/
- Cursor CurXecute: https://github.com/cursor/cursor/security/advisories/GHSA-4cxx-hrm3-49rm ; https://www.scworld.com/news/cursor-flaw-risks-rce-from-prompt-injections-on-mcp-server-researchers-say
- Claude Code CVE-2025-54795: https://github.com/advisories/GHSA-x56v-x2h6-7j34
- GTFOBins docker: https://gtfobins.org/gtfobins/docker/
- Docker-in-Docker critique: https://jpetazzo.github.io/2015/09/03/do-not-use-docker-in-docker-for-ci/ ; dind wrapper: https://github.com/jpetazzo/dind ; MTU: https://docs.gitlab.com/runner/executors/docker/
