# Cloud, IaC, Containers & CI/CD Playbook

Misconfiguration here often outranks code bugs: a public bucket or a wildcard IAM role exposes everything at once. Tools (Checkov, Trivy, tfsec, kube-linter, hadolint, zizmor) are good at this category. Use them if available, and always apply judgment about what is actually exposed.

## Contents
1. Terraform / CloudFormation / Pulumi / CDK
2. Kubernetes & Helm
3. Dockerfiles & images
4. CI/CD (GitHub Actions, GitLab CI, others)
5. Serverless & BaaS (Lambda, Firebase, Supabase)
6. Secrets management

---

## 1. Infrastructure as Code

**Storage**: S3/GCS/Azure Blob public ACLs or policies (`Principal: "*"`), Block Public Access disabled, no encryption, no versioning for critical data, bucket names referenced in code but not defined (takeover risk for dangling names).

**Network**: security groups/firewalls with `0.0.0.0/0` on admin ports (22, 3389, 5432, 3306, 6379, 9200, 27017), databases with `publicly_accessible = true`, load balancers without TLS or with old TLS policies.

**IAM**: `Action: "*"` / `Resource: "*"`, `iam:PassRole` with `*`, privilege-escalation combinations (`iam:CreatePolicyVersion`, `iam:AttachUserPolicy`, `lambda:UpdateFunctionCode` + a privileged role), long-lived access keys for users instead of roles, overly broad trust policies (`sts:AssumeRole` from any account), GitHub OIDC trust without a `sub` condition restricting repo/branch (any repo can assume the role!).

**Compute**: IMDSv1 allowed (`http_tokens = "optional"`), user-data containing secrets, unencrypted volumes/snapshots shared publicly.

**Logging**: CloudTrail/audit logs disabled, no alerting on root use.

**State**: `terraform.tfstate` committed (it contains secrets in plaintext), a remote state backend without encryption or locking.

## 2. Kubernetes & Helm

- Pods: `privileged: true`, `hostNetwork/hostPID/hostIPC`, `hostPath` mounts (especially `/`, `/var/run/docker.sock`), `runAsUser: 0` or no `runAsNonRoot`, `allowPrivilegeEscalation` not false, added capabilities (`SYS_ADMIN`, `NET_RAW`), no `readOnlyRootFilesystem`, no resource limits.
- RBAC: `cluster-admin` bindings to service accounts, wildcard verbs/resources, `secrets` get/list for app SAs, `pods/exec`, `create pods` (equivalent to node access), default SA token automount when not needed.
- Secrets as plain env values in manifests or `values.yaml`; ConfigMaps holding credentials.
- No NetworkPolicies (flat network; any compromised pod reaches the DB).
- Ingress without TLS, dashboards/Kubelet/etcd exposed, admission control missing (Pod Security Admission `restricted`).

## 3. Dockerfiles & images

- Running as root (no `USER`), `ADD` of remote URLs, `curl | sh`, secrets passed via `ARG`/`ENV` or copied then deleted (they remain in a layer), `COPY . .` including `.env`/`.git` (check `.dockerignore`), `latest` tags or unpinned base images, large base images with many CVEs (consider distroless/alpine/slim), debug tools left in production images, exposed debug ports.
- `docker-compose.yml`: default passwords, services bound to `0.0.0.0`, mounted Docker socket, `privileged`.

## 4. CI/CD

**GitHub Actions (high-impact, frequently vulnerable):**
- `pull_request_target` or `workflow_run` that checks out and runs PR code (`ref: ${{ github.event.pull_request.head.sha }}`). Fork PRs then get secrets and a write token ("pwn request").
- Script injection: `run: echo "${{ github.event.issue.title }}"` and similar for `head_ref`, PR body, comment body, commit message. Fix: pass them via `env:` and quote.
- Third-party actions pinned by tag instead of full commit SHA (tag hijack, as in the tj-actions/changed-files compromise).
- `permissions:` not set (the default token may have write-all), `secrets: inherit` to untrusted reusable workflows, self-hosted runners on public repos.
- Secrets echoed to logs, artifacts containing `.env`, caches poisoned from PR workflows.
- `zizmor` and `actionlint` catch most of these.

**GitLab/others**: protected variables exposed to unprotected branches, `CI_JOB_TOKEN` scope, runners shared across trust levels, Jenkins script consoles, credentials in `Jenkinsfile`.

**Release integrity**: signed commits/tags, provenance (SLSA, npm provenance, Sigstore), who can publish packages, whether branch protection is enforced.

## 5. Serverless & BaaS

- **Lambda/Functions**: over-privileged execution roles, env vars with plaintext secrets, function URLs with `AuthType: NONE`, event injection (S3 object keys, SQS messages treated as trusted), API Gateway without authorizers.
- **Firebase**: Firestore/RTDB rules `allow read, write: if true;` or `if request.auth != null` (any signed-up user reads everything), Storage rules, callable functions without an auth check, App Check not enforced. The web `apiKey` is public, so the rules *are* the security.
- **Supabase**: tables without Row Level Security enabled (the `anon` key is public!), RLS policies using `auth.uid()` incorrectly, the `service_role` key in a frontend or mobile app (critical).
- **Amplify/AppSync/Hasura**: default allow rules, admin secret exposure, introspection.

## 6. Secrets management

- Secrets in repo files, git history, CI logs, Docker layers, mobile bundles, frontend builds, Helm values, Terraform state.
- No rotation story; the same secret across environments; prod secrets used in dev.
- Recommend: a secrets manager (AWS Secrets Manager/SSM, GCP Secret Manager, Vault, Doppler, 1Password), CI OIDC federation instead of static cloud keys, pre-commit hooks (gitleaks), and GitHub secret scanning + push protection.
