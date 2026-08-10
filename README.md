# trail-doctor

Fast, cheap CloudTrail anomaly hunter. No SIEM required.

> `cargo run -- samples/cloudtrail-sample.jsonl` → summary table of risky IAM, logging tampering, and weird IPs.

![build](https://img.shields.io/badge/rust-stable-blue) ![license](https://img.shields.io/badge/license-MIT-green)

## Why

CloudTrail is noisy. Most teams only notice:

- someone disabling logging (`StopLogging`, `DeleteTrail`, `UpdateTrail` with validation off)
- privilege escalation (`AttachUserPolicy`, `PutRolePolicy`, etc)
- AssumeRole from new / cross-account location
- PassRole abuse

Modern CSPM tools are heavy and expensive. trail-doctor is a single binary you can run in CI or locally.

## Quickstart

```bash
# install
cargo install trail-doctor
# or from source
git clone https://github.com/hawakall/trail-doctor
cd trail-doctor
cargo build --release

# run on sample
./target/debug/trail-doctor samples/cloudtrail-sample.jsonl

# JSON output for CI
./target/debug/trail-doctor samples/cloudtrail-sample.jsonl --output json > findings.json

# only critical
./target/debug/trail-doctor samples/cloudtrail-sample.jsonl --min-sev critical

# only one detector
./target/debug/trail-doctor samples/cloudtrail-sample.jsonl --only disable_logging,priv_esc
```

### Input format

Supports both:

- JSON-Lines (one CloudTrail record per line) – default export from S3
- JSON array `[{...}, {...}]`
- Object with `{"Records": [...]}` – AWS API format

```bash
aws cloudtrail lookup-events | jq .Events > events.json
# or export from S3
aws s3 cp s3://my-trail-bucket/AWSLogs/.../file.json.gz - | gunzip | cargo run -- -
```

## Detectors

Detectors live in `src/detectors/` – easy to add new ones.

| detector | id | severity | what |
|----------|----|----------|------|
| AssumeRole anomaly | `assume_role` | MED/HIGH | `AssumeRole`, `AssumeRoleWithSAML` – flags cross-account and failures |
| Disable logging | `disable_logging` | HIGH/CRIT | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `StopConfigurationRecorder` |
| Privilege escalation | `priv_esc` | HIGH/CRIT | `AttachUserPolicy`, `PutRolePolicy`, `AddUserToGroup`, `CreateLoginProfile`, `CreateAccessKey`, `PassRole` |
| New IP | `new_ip` | LOW | write events from IP not in top-2 baseline – catches VPN change / hijack |

Add your own:

```rust
pub struct MyDet;
impl Detector for MyDet {
  fn name(&self) -> &'static str { "my_det" }
  fn check(&self, rec: &Record, ctx: &Context) -> Option<Finding> { /* ... */ }
}
```

Then register in `detectors/mod.rs::all_detectors()`.

## Sample output

```
┌──────┬──────────────┬──────────────────────────────────────────┬──────────────────────┬──────────────────────┬──────────────┬──────────────────────┐
│ SEV  │ DETECTOR     │ TITLE                                    │ PRINCIPAL            │ EVENT                │ IP           │ TIME                 │
├──────┼──────────────┼──────────────────────────────────────────┼──────────────────────┼──────────────────────┼──────────────┼──────────────────────┤
│ CRIT │ disable_log… │ Logging tampering: DeleteTrail           │ bob                  │ DeleteTrail          │ 198.51.100.5 │ 2026-08-09T10:16:00Z │
│ CRIT │ priv_esc     │ Potential priv-esc: AttachUserPolicy (…) │ alice                │ AttachUserPolicy     │ 203.0.113.10 │ 2026-08-09T11:00:00Z │
│ HIGH │ assume_role  │ Cross-account AssumeRole                 │ alice                │ AssumeRole           │ 203.0.113.10 │ 2026-08-09T10:12:00Z │
...
── Summary ──
  records scanned: 10
  findings: 8
    CRIT: 2
    HIGH: 3
    LOW: 3
```

All HIGH/CRIT also print details with colors to stderr.

## CI integration

```yaml
# .github/workflows/trail.yml
- run: cargo install trail-doctor
- run: trail-doctor s3://my-bucket/cloudtrail.jsonl --output json --min-sev high > td.json
- run: cat td.json
```

Fail build if findings: `test $(jq length td.json) -eq 0`

## Roadmap

- [ ] --known-ips file for baseline
- [ ] enrich with GeoIP / ASN
- [ ] detect console login without MFA
- [ ] KMS key disable / schedule deletion
- [ ] real-time tail from CloudWatch Logs

## Contributing

PRs welcome – especially new detectors. Please add a test case to `samples/`.

## License

MIT – see LICENSE
