# Install OpenShield in your own environment

One Linux host with Docker runs everything: the console, API, scan worker,
PostgreSQL and an HTTPS proxy. Scan results stay in your database. If you
configure an AI provider, the evidence for a question is sent to that provider.

You need Docker 25 or later with Compose, 2 GB of memory, and rights to create
a read-only identity in each cloud account you want to scan.

## Install

```bash
git clone https://github.com/OWASP/openshield.git && cd openshield
./deploy/install.sh                          # this computer only
./deploy/install.sh openshield.example.com   # or a public hostname
```

The first run creates `deploy/.env` with new random secrets. A public hostname
gets an HTTPS certificate automatically, so point its DNS at the host and open
ports 80 and 443 first.

For AWS, Contabo, Google Cloud and other clouds, follow [Connect your clouds](../multicloud.md).
For Azure, create a read-only identity (see [Azure setup](../azure-setup.md)):

```bash
az ad sp create-for-rbac --name openshield-scanner --role Reader \
  --scopes /subscriptions/<subscription-id>
```

Put the values in `deploy/.env`. Set `OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS` to
the subscriptions this install may scan. Then run `./deploy/install.sh` again.

## Sign in

```bash
docker compose -f deploy/compose.yml exec api \
  python -m api.token --name "Ada Lovelace" --role admin
```

Paste the token on the sign-in page. Refreshing the page clears it. A token
lasts 8 hours unless you pass `--hours`. Give each person their own name,
because decisions are recorded under it, and an admin cannot approve a request
made under the same name.

| Role | Can |
| --- | --- |
| `viewer` | Read, and ask questions in Chat |
| `operator` | Also request scans, investigations and reviews |
| `admin` | Also approve or reject, and request [attack tests](../attack-test.md) |

To revoke tokens, change `JWT_SECRET` in `deploy/.env` and run the install
script again. This signs everyone out. For a larger team, use an identity
provider: see [Authentication](../security/authentication.md). The console has
no identity provider sign-in button yet, so users would paste its token.

## First scan

Open **Tasks**, choose **New scan** and enter the account: an Azure
subscription ID, `aws:<account id>`, a pinned `contabo:<customer id>` or `gcp:<project id>`.
Review scan coverage and create a [client report](../multicloud.md#client-report) for the approved accounts.

| Problem | Check |
| --- | --- |
| Scan stays queued | `docker compose -f deploy/compose.yml logs worker` |
| Scan fails | The identity's secret, tenant and `Reader` role |
| "Not authorized for that account" | `OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS`, `OPENSHIELD_AUTHORIZED_ACCOUNTS` |
| `FAIL` during install | The message names the setting or role to correct |
| "This result is incomplete" | The identity's read permissions |

To add a model, notifications, a chat bot or MCP servers, see
[Connect the console to your services](../console-services.md).

## Upgrade, back up, remove

```bash
git pull && ./deploy/install.sh
docker compose -f deploy/compose.yml exec db pg_dump -U openshield openshield > backup.sql
docker compose -f deploy/compose.yml down
```

Database migrations run at start. Back up before an upgrade, and keep
`deploy/.env` with the backup. `down` keeps your data. Adding `--volumes`
deletes it permanently.
