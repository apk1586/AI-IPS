# AI-IPS

## Passive live monitoring

List interfaces and start packet monitoring from the project root:

```powershell
python -m backend.main --list-interfaces
python -m backend.main --interface 0
```

Use `--count N` to stop after N packets. Packet capture may require elevated
permissions on Windows. The default capture avoids printing every packet and
does not write packet-by-packet metadata. Add `--verbose-packets` for console
details or `--log-packets` to opt in to packet metadata logging:

```powershell
python -m backend.main --interface 4 --count 1000 --log-packets
```

JSONL logs rotate at 20 MiB with five backups. Packet and prediction logs
contain network identifiers; protect the `logs` directory and follow your
organization's retention policy.

The existing rule-based detector remains active. TCP and UDP packets are also
grouped into bidirectional five-tuple flows; the CIC v3 model classifies each
flow after 60 seconds of inactivity or when capture stops. These predictions
are recorded in `logs/ml_predictions.jsonl` and do not block traffic or create
security alerts.

The live flow feature builder is experimental and is not the CICFlowMeter
implementation used to create the training CSVs. Bulk features are left
missing and filled by the saved model's imputer. Treat its classifications as
research output, especially for Web Attack: the current validation report
shows weak Web Attack performance and very few examples. Validate with
independent captures before relying on these predictions. The flow table is
limited to 50,000 active flows; packets for new flows are skipped if it is
full. This is passive monitoring, not a production-ready prevention system.