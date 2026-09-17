# Live AWS integration tests

These are the only tests that touch real infrastructure. They are excluded from
the default `pytest` run and require `NGINX_MCP_INTEGRATION=1`.

## What they prove

A real MCP client starts `server.py` as a separate process, speaks the MCP
protocol to it over stdio, and every tool result comes back from commands that
actually ran on an EC2 instance over SSH. Nothing is mocked. Results are
compared against a baseline collected independently — over a *different* SSH
account, not through the code under test.

## Running

```bash
# 1. stand up the disposable lab (~3 minutes)
cd lab
./bootstrap.sh eu-west-1

# 2. run
source .generated/lab.env
../tests/integration/run_integration.sh

# 3. tear down
./teardown.sh eu-west-1
```

`bootstrap.sh` restricts SSH ingress to the runner's own `/32`, discovered with
`curl https://checkip.amazonaws.com`. The Terraform variable rejects
`0.0.0.0/0` outright.

## What runs where

| Concern | Runs as | Allowed to mutate |
|---|---|---|
| Terraform / Ansible provisioning | `ubuntu` bootstrap account | yes — lab only |
| `nginx-lab-fixture-test` | root, via the lab harness | no; `nginx -t -c` only |
| The MCP server under test | `nginx-diag`, forced command | **no** |
| Baseline collection | `ubuntu` bootstrap account | no |

The MCP gained no write tool to make these tests possible. Everything mutating
lives in the provisioning harness, which runs against the disposable lab only.

## Scenario map

Test numbers match the scenario list in `docs/VALIDATION-REPORT.md`:

| # | Scenario | Test |
|---|---|---|
| 1 | Tool discovery and server listing | `test_01_*` |
| 2 | Version / build inspection | `test_02_*` |
| 3 | Service status and sockets | `test_03_*` |
| 4 | Effective configuration retrieval | `test_04_*` |
| 5 | Virtual-host and upstream extraction | `test_05_*` |
| 6 | Valid and invalid configuration diagnostics | `test_06_*` |
| 7 | Bounded log retrieval | `test_07_*` |
| 8 | Error summaries for controlled 502s | `test_08_*` |
| 9 | Public TLS certificate inspection | `test_09_*` |
| 10 | Approved DNS/TCP/TLS probes | `test_10_*` |
| 11 | Opt-in HTTP probes | `test_11_*` |
| 12 | Partial snapshots | `test_12_*` |
| 13 | Unknown server, permission denied | `test_13_*` |
| 14 | Host-key mismatch rejection | `test_14_*` |
| 15 | Command-injection rejection | `test_15_*` |
| 16 | Arbitrary path / private key rejection | `test_16_*` |
| 17 | Unapproved destination rejection | `test_17_*` |
| 18 | Output limits and timeouts | `test_18_*` |
| 19 | Dummy-secret redaction | `test_19_*` |
| — | No-change verification | `test_20_*` |

## Cost and blast radius

One `t3.micro`, one 8 GB gp3 volume, one VPC, for the length of the run —
cents, if torn down. The traffic the fixtures generate is a few dozen local
`curl` calls. Nothing outside the lab VPC is contacted, and no probe leaves the
instance except to its own addresses.
