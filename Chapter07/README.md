# Chapter 7: Manipulating and Alerting on Data with Elasticsearch

| File | Description |
| ---- | ----------- |
| `my-first-watch.json` | The Watch from *Manipulating data with Watcher for advanced conditions*. Paste it into **Stack Management ➜ Watcher ➜ Create advanced watch** with the ID `my-first-watch`, then test it in Dev Tools with `POST _watcher/watch/my-first-watch/_execute`. Watcher requires a Gold subscription or higher. |
| `national-parks-demo.yaml` | The National Parks Demo workflow |
| `summarize-hackernews.yaml` | The optional Summarize Hackernews workflow |
| `LICENSE-elastic-workflows.txt` | The Apache License 2.0, which covers the two workflow files |

## Workflows

The two workflow files are unmodified copies from Elastic's public workflows repository (https://github.com/elastic/workflows), taken at commit `636557b8d813624d4f7df5ecc139f27e0270209b`. They are licensed under the Apache License 2.0. A copy of the license is in `LICENSE-elastic-workflows.txt`.

| File | Source path | Used in |
|---|---|---|
| `national-parks-demo.yaml` | `examples/examples/national-parks-demo.yaml` | The National Parks Demo walkthrough |
| `summarize-hackernews.yaml` | `examples/utilities/summarize-hackernews.yaml` | The optional Summarize Hackernews example |

We pinned that commit because it is the last version of the National Parks Demo workflow that runs on 9.4. Later versions use syntax that 9.4 does not support.

## Load a workflow in Kibana

1. Open **Workflows** and create a new Workflow.
2. Remove the content shown in the editor and paste the full contents of the YAML file.
3. Save the Workflow and click the play icon to run it.

`national-parks-demo.yaml` needs nothing else. `summarize-hackernews.yaml` needs the setup below first.

## Set up summarize-hackernews.yaml

This workflow scrapes the Hacker News front page through the Firecrawl API, asks an LLM to format the top 10 posts, and posts the result to a Slack channel. It needs three things from outside Elastic, and two Connectors in Kibana. Both Connectors need a paid subscription: the Slack Connector needs Gold or higher, and the AI Connector needs Enterprise. The 30-day trial covers both.

The workflow refers to its Connectors by ID: `openai` for the AI Connector and `slacky` for the Slack Connector. If you give your Connectors exactly those IDs when you create them, you don't need to change the Connector references in the YAML.

### 1. Get a Firecrawl API key

1. Sign up at https://www.firecrawl.dev.
2. Copy an API key from your Firecrawl dashboard.

### 2. Create a Slack incoming webhook

You need a Slack workspace where you are allowed to add apps.

1. Go to https://api.slack.com/apps and click **Create New App**, then **From scratch**. Name the app and pick your workspace.
2. Under **Features**, open **Incoming Webhooks** and turn on **Activate Incoming Webhooks**.
3. Click **Add New Webhook to Workspace**, choose the channel to post to, and click **Allow**.
4. Copy the webhook URL. Treat it as a secret: anyone with the URL can post to the channel.

### 3. Create the Slack Connector

1. In Kibana, go to **Stack Management ➜ Connectors** and click **Create connector**.
2. Select **Slack**, then **Webhook** (not **Web API**). The workflow's `slack` step posts through a webhook.
3. Set **Connector name** to anything you like, and set **Connector ID** to `slacky`.
4. Paste the webhook URL and click **Save**.

### 4. Create the AI Connector

You need access to an LLM: an OpenAI API key, Amazon Bedrock or Google Gemini credentials, or a self-hosted model with an OpenAI-compatible API.

1. In **Stack Management ➜ Connectors**, click **Create connector**.
2. Select **OpenAI**, **Amazon Bedrock**, or **Google Gemini**. For a self-hosted model, select **OpenAI** and set the provider to **Other (OpenAI Compatible Service)**.
3. Set **Connector ID** to `openai`, whichever provider you choose.
4. Fill in the provider's URL, model, and credentials, and click **Save**.

### 5. Load and run the workflow

1. Create a new Workflow and paste the contents of `summarize-hackernews.yaml`, as described above.
2. Under `consts`, replace `secret` with your Firecrawl API key:

   ```yaml
   consts:
     firecrawlApiKey: <firecrawl_api_key>
   ```

   The key is stored in plain text in the saved Workflow, so anyone who can open the Workflow can read it. Use a key you can revoke, and revoke it when you finish.
3. Save the Workflow and click the play icon to run it. The digest appears in your Slack channel.
4. The workflow also has a daily scheduled trigger. Disable the Workflow when you finish testing if you don't want a digest every day.

If a step fails with "No connector or inference endpoint found for ID", check that the Connector IDs are exactly `openai` and `slacky`.
