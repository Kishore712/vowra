# Deploying Vowra on Google Cloud

The entire deployment is code:
- a container image (`Dockerfile`);
- a TLS proxy configuration (`deploy/caddy/Caddyfile`);
- Terraform for Google Cloud (`deploy/terraform`);
- GitHub Actions that run the same `make` targets you run locally (`.github/workflows`).

Nothing is configured by hand in the console.

## 1. What gets deployed

```
                 internet
                    │  80/443 only (firewall)
                    ▼
        ┌─────────────────────────────── Compute Engine VM (Container-Optimized OS, Shielded VM)
        │  caddy  ── TLS (Let's Encrypt), HSTS, body limit
        │    │        docker network "vowra-internal" (no route out)
        │    ▼
        │  vowra  ── read-only root, all capabilities dropped, UID 10001
        │    │
        │    ▼
        │  /mnt/disks/vowra  ── persistent disk: SQLite database, service keys, log,
        │                        Caddy certificates. Daily snapshots, 14 days.
        └───────────────────────────────
   SSH: only through Identity-Aware Proxy, with OS Login. No SSH keys in metadata.
   Logs and metrics: Cloud Logging and Monitoring. Uptime check and alert on /healthz.
```

**Why one VM and not Cloud Run or a managed instance group.** Vowra v0.1 keeps all of its state in a single SQLite file, including the service signing keys and the transparency log. SQLite needs exactly one writer on a real block device. Serverless containers have no persistent block disk, and network file systems break SQLite locking. So Terraform deliberately creates one VM with one persistent disk. The disk and the static IP are separate resources: replacing the VM, which every deploy does, keeps both.

## 2. Layout

| Path | What it is |
| - | - |
| `Dockerfile`, `.dockerignore` | Two-stage image. A wheel is installed into a virtualenv on `python:3.12-slim`. Debian security updates are applied, pip and setuptools are removed, and it runs as UID 10001 with a health check. |
| `deploy/caddy/Caddyfile` | The proxy configuration. The same file is used locally and on the VM. |
| `deploy/compose/docker-compose.yml` | The production stack on your machine (`make compose-up`). |
| `deploy/terraform/bootstrap/` | Run once per GCP project. Creates the APIs, the state bucket, the Artifact Registry repository, the VM's runtime service account, and (optionally) keyless GitHub CI identities. |
| `deploy/terraform/modules/vowra/` | The environment: VPC, firewall, IP, data disk, snapshot policy, VM with cloud-init, uptime check and alert, and an optional DNS record. |
| `deploy/terraform/live/` | The root configuration every environment uses. Each environment has its own `envs/<env>.tfvars` and `envs/<env>.backend.hcl`. |
| `*/tests/*.tftest.hcl` | `terraform test` suites with a mocked Google provider. They need no credentials. |
| `Makefile` | The entry point for everything below (`make help`). |
| `.github/workflows/ci.yml`, `deploy.yml` | CI on every push and pull request; deploys from `main`. |

Use **one GCP project per environment**, for example `my-vowra-staging` and `my-vowra-production`. Each project gets its own bootstrap, state bucket, registry and identities, so staging credentials can never touch production.

## 3. Prerequisites

- `gcloud` (logged in), Terraform 1.9 or newer, and Docker with `buildx`.
- A GCP project with billing enabled for each environment. For the bootstrap you need Owner, or equivalent, on that project. After the bootstrap, day-to-day deploys need much less (see section 7).
- A DNS name for each environment, for example `vowra-staging.example.com`. It can live in Cloud DNS in the same project, in which case Terraform creates the record, or anywhere else, in which case you point it at the output IP.

## 4. First deployment of an environment

The commands below use staging; repeat them with `production`.

**4.1 Log in for Terraform.**

```bash
gcloud auth application-default login
```

**4.2 Bootstrap the project.** Copy `deploy/terraform/bootstrap/terraform.tfvars.example` to `staging.tfvars` and set `project_id`, `region` and `environment`. Set `github_repository` too if you will deploy from GitHub Actions. Then:

```bash
terraform -chdir=deploy/terraform/bootstrap init
```

```bash
terraform -chdir=deploy/terraform/bootstrap apply -var-file=staging.tfvars
```

Note the outputs: `state_bucket`, `image_repository`, `runtime_service_account`, and the `github_*` values if you enabled CI. The bootstrap keeps local state (`terraform.tfstate`). Keep that file safe, or move it into the new bucket by adding `backend "gcs" { bucket = "<state_bucket>" prefix = "bootstrap" }` and running `terraform init -migrate-state`.

**4.3 Fill in the environment files.** Copy `deploy/terraform/live/envs/staging.tfvars` to `staging.local.tfvars` and `staging.backend.hcl` to `staging.local.backend.hcl`. The `.local` files are git-ignored, so your project ID, bucket and domain stay out of the repository; `make plan` uses them whenever they exist. Edit `staging.local.tfvars` (project, region, zone, domain, `service_account_email` = `runtime_service_account`) and `staging.local.backend.hcl` (`bucket` = `state_bucket`). Set `dns_managed_zone` if Cloud DNS hosts the domain, and `alert_email` to get paged.

**4.4 Build and push the image.** It is pushed by digest, and the digest is what you deploy:

```bash
gcloud auth configure-docker europe-west2-docker.pkg.dev
```

```bash
make push IMAGE_REPO=europe-west2-docker.pkg.dev/my-vowra-staging/vowra
```

The last line printed is `VOWRA_IMAGE=…/vowra@sha256:…`.

**4.5 Plan and apply.** Read the plan before applying it:

```bash
make plan ENV=staging VOWRA_IMAGE=europe-west2-docker.pkg.dev/my-vowra-staging/vowra/vowra@sha256:...
```

```bash
make apply ENV=staging
```

**4.6 DNS and the certificate.** Without `dns_managed_zone`, create an A record for the domain pointing at the `ip_address` output. Caddy requests its Let's Encrypt certificate as soon as the name resolves and port 80 is reachable. The VM's first boot takes 1–3 minutes. Then check:

```bash
curl https://vowra-staging.example.com/healthz
```

```bash
VOWRA_URL=https://vowra-staging.example.com vowra-demo run
```

The demo creates two test owners (Alice and Bob) in the environment. Run it against staging, not production.

## 5. Deploying a new version

1. Push a new image (`make push …`, or let CI do it).
2. Run `make plan` with the new digest. The plan replaces the VM, and only the VM.
3. Run `make apply`.

Terraform replaces the VM whenever what runs on it changes: the image, the domain or a setting. That keeps every VM identical to the code, with no drift. The data disk and IP are reattached, so the database, keys, log and certificates carry over. Expect 1–2 minutes of downtime per deploy, because v0.1 is a single instance. Container-Optimized OS patches itself in place; a newer COS image does not cause a replacement.

`require_image_digest` (default `true`) refuses `:tag` references, so what you planned is exactly what runs.

## 6. CI/CD with GitHub Actions

`ci.yml` runs on every push and pull request, with no cloud credentials:
- `make lint` and `make test`: ruff, strict mypy, and all 263 tests including e2e;
- `make image` and `make image-scan`: Trivy, failing on fixable HIGH or CRITICAL findings;
- `make tf-check`, `tf-test`, `tf-lint` and `iac-scan`: formatting, `terraform validate` plus `terraform test` with mocks, tflint with the Google ruleset, and the Trivy misconfiguration scan.

`deploy.yml` builds, pushes and applies:
- on a push to `main`, it deploys **staging**;
- a manual run can choose **production**. Run it from `main` at a commit that already passed staging.

It authenticates with **Workload Identity Federation**, so no service-account keys exist anywhere. To set it up:
1. Bootstrap each project with `github_repository = "owner/repo"`.
2. In GitHub, create the environments `staging` and `production`. Give `production` required reviewers.
3. Set these environment variables in each:

| Variable | Bootstrap output |
| - | - |
| `GCP_WIF_PROVIDER` | `github_workload_identity_provider` |
| `GCP_BUILD_SA` | `github_build_service_account` |
| `GCP_DEPLOYER_SA` | `github_deployer_service_account` |
| `GCP_IMAGE_REPO` | `image_repository` |
| `VOWRA_TFVARS` | the contents of your `envs/<env>.local.tfvars` |
| `VOWRA_BACKEND_HCL` | the contents of your `envs/<env>.local.backend.hcl` |

Until `GCP_WIF_PROVIDER` is set, the deploy workflow skips itself.

The identity provider rejects tokens from any other repository. Only workflows running on `refs/heads/main` can impersonate the deployer.

## 7. Who can do what

| Identity | Permissions | Purpose |
| - | - | - |
| `vowra-runtime` (the VM) | `logging.logWriter`, `monitoring.metricWriter` on the project; `artifactregistry.reader` on the Vowra repository only | Pull its image, ship logs and metrics |
| `vowra-ci-build` (GitHub, any branch of the repository) | `artifactregistry.writer` on the Vowra repository only | Push images |
| `vowra-deployer` (GitHub, `main` only) | `compute.admin`, `dns.admin`, `monitoring.editor`; `serviceAccountUser` on `vowra-runtime` only; object access on the state bucket only | `terraform apply` for this environment |
| People (SSH) | `roles/iap.tunnelResourceAccessor` and `roles/compute.osLogin` (or `osAdminLogin` for sudo) | Debugging; through IAP only |

No identity holds Owner, Editor or IAM-admin roles after the bootstrap.

## 8. Operations

**Logs.** Cloud Logging → Logs Explorer:

```
resource.type="gce_instance"
labels."compute.googleapis.com/resource_name"="vowra-staging"
```

**Shell on the VM** (the `ssh_command` output):

```bash
gcloud compute ssh vowra-staging --project my-vowra-staging --zone europe-west2-a --tunnel-through-iap
```

On the VM:

```bash
sudo systemctl status vowra caddy vowra-disk
```

```bash
sudo journalctl -u vowra -n 100
```

```bash
docker logs --tail 100 vowra
```

**Uptime.** Terraform creates an uptime check on `https://DOMAIN/healthz` and an alert that fires when two or more regions fail for 5 minutes. It notifies `alert_email` if set.

**Backups.** The data disk is snapshotted daily at `snapshot_start_time` (03:00 UTC) and kept for `snapshot_retention_days`. Snapshots survive deletion of the disk. SQLite runs in WAL mode, so a snapshot is crash-consistent and recovers on open.

**Restoring from a snapshot.** This copies the database back; Terraform's state is untouched.
1. Find the snapshot (`gcloud compute snapshots list --filter="labels.environment=staging"`). Create a disk from it in the VM's zone, and attach it to the VM:

```bash
gcloud compute disks create vowra-restore --source-snapshot=SNAPSHOT --zone europe-west2-a
```

```bash
gcloud compute instances attach-disk vowra-staging --disk vowra-restore --device-name vowra-restore --zone europe-west2-a
```

2. On the VM, run these one at a time:

```bash
sudo systemctl stop caddy vowra
```

```bash
sudo mkdir -p /mnt/restore && sudo mount -o ro /dev/disk/by-id/google-vowra-restore /mnt/restore
```

```bash
sudo mv /mnt/disks/vowra/vowra /mnt/disks/vowra/vowra.before-restore
```

```bash
sudo cp -a /mnt/restore/vowra /mnt/disks/vowra/vowra
```

```bash
sudo umount /mnt/restore && sudo systemctl start vowra caddy
```

3. Detach and delete `vowra-restore`. Once the service is healthy, remove `vowra.before-restore`.

Moving the old directory aside, rather than copying over it, means no write-ahead-log file from the current database can end up next to the restored one.

Restoring rolls the transparency log back. Any owner or witness holding a later checkpoint will see the log as inconsistent. That is the log working as designed, so announce a restore to the people affected.

**Retiring an environment.** The data disk has `prevent_destroy`, because it holds the service keys and the log. Take a final snapshot. Then remove the `prevent_destroy` line in `modules/vowra/main.tf` for that run, and run `terraform destroy` with the environment's var-file. The state bucket in the bootstrap is protected in the same way.

## 9. Security properties of the deployment

| Concern | How it is handled |
| - | - |
| Exposure | The firewall admits 80/443 only; SSH only from IAP's range. Vowra itself sits on an internal Docker network with no route out, reachable only by Caddy. |
| Transport | TLS everywhere through Caddy (Let's Encrypt), with HSTS. HTTP redirects to HTTPS. |
| DNS rebinding and browsers | Vowra accepts only `Host: <domain>` (`VOWRA_ALLOWED_HOSTS`) and refuses browser `Origin`s. A request by IP or under another name never reaches the app. |
| Host | Container-Optimized OS: read-only root and automatic updates. Shielded VM (Secure Boot, vTPM, integrity monitoring); OS Login; project SSH keys and the serial port off. |
| Containers | Read-only root filesystem, all capabilities dropped (Caddy keeps only `NET_BIND_SERVICE`), `no-new-privileges`, PID and memory limits, non-root Vowra. |
| Data at rest | The persistent disk is encrypted (Google-managed keys, or your Cloud KMS key via `kms_key_self_link`). It is mounted `nosuid,nodev,noexec`, and the data directory is `0700`, owned by the container user. |
| Supply chain | Images are deployed by digest only. Registry tags are immutable. CI attaches SBOM and provenance, and Trivy gates both the image and the IaC. |
| Credentials | No service-account keys; CI uses Workload Identity Federation. The runtime account can only pull, log and report metrics. |
| State | Terraform state sits in a private, versioned GCS bucket with public access prevention enforced. |

**Accepted exception.** Trivy rule GCP-0031 ("instance has a public IP") is suppressed on the VM with a comment, because Caddy terminates TLS there.

**Further hardening** if you need it:
- Put an external HTTPS load balancer in front, with a Google-managed certificate and Cloud Armor, so the VM keeps only a private address and gets Cloud NAT for image pulls and COS updates.
- Pin `caddy_image` by digest.
- Set `kms_key_self_link`.
- Add VPC Service Controls around the project.

## 10. Running the production stack locally

```bash
make compose-up
```

```bash
curl -k https://localhost/healthz
```

```bash
make compose-down
```

This uses the same image, Caddyfile and container hardening as the VM, with Caddy's internal CA for `localhost`. To run the demo against it, trust that CA:

```bash
docker cp vowra-caddy-1:/data/caddy/pki/authorities/local/root.crt ./caddy-root.crt
```

```bash
SSL_CERT_FILE=./caddy-root.crt VOWRA_URL=https://localhost vowra-demo run
```
