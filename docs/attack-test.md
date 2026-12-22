# Attack test

A scan reads settings. An attack test then checks from the internet whether the
exposed resources that the scan found can really be reached. It shows the route
in, the cause and the fix, and lists access that an intruder could use to come
back.

## Run one

1. List the account in `OPENSHIELD_AUTHORIZED_SUBSCRIPTIONS` or
   `OPENSHIELD_AUTHORIZED_ACCOUNTS`. Without this list, attack tests are refused.
2. As an admin, open **Tasks**, choose **New scan** and enter the account.
3. Tick **Attack test**. This confirms that you are authorized to test it.
4. When the scan completes, open its **Attack test** tab.

Only test accounts you own or have written permission to test. The name of the
admin who confirmed it is stored with the scan.

## What it does

| Finding | Test |
| --- | --- |
| Public S3 bucket, Google bucket or Azure container | One anonymous request for a listing of one item |
| SSH, RDP or every port open to the internet | One TCP connection per port, closed at once |
| Database with a public address (AWS, Google Cloud) | One TCP connection |

If every port is open, it tries ports 22, 3389, 1433, 3306, 5432, 6379, 9200
and 27017.

It never tries a login, opens a file, sends an exploit or changes anything.
Targets come only from the account's own inventory during that scan, so an
address cannot be entered by hand. Private addresses are refused. One test
covers at most 40 findings and 100 targets. Storage requests carry the user
agent `OpenShield-attack-test`, so you can find them in your logs.

## Read the result

| Result | Meaning |
| --- | --- |
| Reached | An outsider can do this now |
| Not reached | It failed from the OpenShield server. A firewall may give other networks a different answer |
| Not tested | The target could not be read, or a limit was reached. Do not treat it as safe |

An attack route marks which step was confirmed. Later steps are what an attacker
would try next and were not tried.

**Possible backdoors** lists findings such as roles that outside accounts can
use, permanent administrators, root access keys, and guest or personal accounts
with high privileges. Many are legitimate. Confirm that each one is yours.
OpenShield does not look for malware, web shells or changed files on servers.

## Fix what it found

Open the finding from the route.

- **Public storage:** choose **Investigate bucket** or **Investigate container**.
  OpenShield prepares one exact change, an admin approves it, and the worker
  applies it and checks the result. See [Investigations](investigations.md).
- **Everything else:** follow the fix shown. OpenShield does not apply it.

Then run the attack test again to confirm that the route is closed.
