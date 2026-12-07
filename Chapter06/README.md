# Chapter 6: Cost and Resilience: Managing Data Over Time

| File | Description |
| ---- | ----------- |
| `my-first-ilm-policy-api.json` | The request body for the ILM policy the chapter builds in Kibana |
| `install-es-warm.sh` | Adding a fourth node for the warm tier (VM or Docker) and later converting it to frozen, plus the Azure keystore commands |
| `eck-warm-nodeset.yaml` | The Chapter 2 ECK manifest with the warm nodeSet added |
| `dev-tools-requests.txt` | The chapter's Dev Tools requests: bootstrap index, rollover, data stream, snapshot repository, and restore |

## Creating the ILM policy with the API

`my-first-ilm-policy-api.json` creates the same policy as the Kibana steps: rollover at 3 days or 50 GB, Warm after 3 days, Cold after 8 days, and Delete after 108 days. The Frozen phase is left out, as in the Kibana steps, until the chapter adds a snapshot repository.

1. Open **Dev Tools ➜ Console**.
2. Type `PUT _ilm/policy/my-first-ilm-policy` on the first line.
3. Paste the full contents of `my-first-ilm-policy-api.json` on the lines below it, and run the request.

Check it with:

```
GET _ilm/policy/my-first-ilm-policy
```

The policy also appears in **Stack Management ➜ Index Lifecycle Policies**.
