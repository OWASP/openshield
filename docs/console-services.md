# Connect the console to your services

Pages under **System** are stored in the OpenShield database and used by the
API and the worker. Administrators change them. Everyone who signs in can read
them.

Addresses and credentials are different. They are set in the server's
environment only. A page refers to a connection by its **name**, and shows
"Not connected on server" until that name exists. This way a console user can
never read a key or send it to a new address.

For the self-hosted install, add the variables to `deploy/.env` and run
`./deploy/install.sh` again. The API and the worker need the same values.

## Models (LLM page)

| Provider on the page | Variables |
| --- | --- |
| Azure OpenAI | `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_API_KEY`. The model is the deployment name |
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |
| Ollama | `OLLAMA_BASE_URL`, such as `http://ollama:11434` |
| OpenAI compatible | `OPENSHIELD_MODEL_BASE_URL`, optional `OPENSHIELD_MODEL_API_KEY` |

`AI_API_KEY` is used when `AI_PROVIDER` names the same provider. Without a saved
profile, Chat uses the server's own model (`AI_PROVIDER` and related settings).
An answer in Chat takes at most 80 seconds, whatever limit an agent has.

## Notifications

```bash
OPENSHIELD_NOTIFY_CHANNELS='{"ops": {"url": "https://hooks.example.com/..."}, "phone": {"chat_id": "12345"}}'
```

The name is the channel name on the page. Slack, Teams, DingTalk and Webhook
need `url`. Telegram needs `chat_id` and `OPENSHIELD_TELEGRAM_TOKEN`. A
`secret` signs DingTalk messages, and adds an
`X-OpenShield-Signature: sha256=<hmac of the body>` header to webhooks.

The worker announces findings that are new since the previous scan of the same
account, grouped by rule. "Include status changes" adds findings that are no
longer reported and review updates. A failed message is tried five times.

## Chat bot

Set `OPENSHIELD_TELEGRAM_TOKEN`, then allow chat IDs on the page. The bot has the
viewer role, so it cannot request scans or approve anything. It answers only
when the server authorizes exactly one Azure subscription, or no Azure
subscription and exactly one account of another cloud.

## MCP and custom tools

```bash
OPENSHIELD_MCP_SERVERS='{"Assets": {"url": "https://mcp.example.com/mcp", "token": "...", "tools": ["lookup"]}}'
OPENSHIELD_CUSTOM_TOOLS='{"open_ticket": {"url": "https://tools.example.com/ticket", "token": "...", "read_only": false}}'
```

- MCP uses streamable HTTP. SSE and stdio are not supported. Agents can call
  only the tools listed in `tools`, whatever the server offers. List only tools
  that every user of the agent may call: viewers can use them too.
- A custom tool receives `{"tool": name, "arguments": {...}}` by POST. If its
  parameters on the page are a JSON Schema object, the model gets that schema.
  Viewers cannot call it unless `read_only` is `true`.
- Results are passed to the model as untrusted data.

## Agents

An agent uses the tools, skills and MCP servers assigned to it. With a trigger,
the worker runs it once for each account concerned: after a completed
scan, after a review is requested or decided, or daily at a UTC time. It has the
viewer role and saves its report in **Workspace**, folder "Agent reports". A
daily run missed by more than an hour waits for the next day.

## Interception rules

Rules are checked when a review or change is requested, when it is approved, and
again by the worker just before it writes. They also apply to agent tools.

- Asset rules block first. Then the enabled rule with the highest priority wins.
- **Allow** and **Require approval** both keep the normal approval.
- **Model review** asks the chosen model before an approval is recorded. It can
  stop the change, never approve it. If the model fails, or model review is switched
  off in Settings, the change is stopped.
- OpenShield does not record regions, so a region rule blocks every change.
- Tools from MCP servers follow only rules for "All actions".

## Shared browser

OpenShield does not run a browser. If you operate one, set
`OPENSHIELD_BROWSER_URL` to its HTTPS address and the page links to it for
operators and administrators.

## What is stored

| Record | Content | Kept |
| --- | --- | --- |
| Tool calls | Tool, shortened arguments, duration, status | 30 days, newest 5000 |
| Model calls, if recording is on | Model, duration, tokens. Never message text | Same |
| Traffic, if capture is on | Method, path, status, duration. Never a query, header or body | Same, administrators only |
| Conversations | The caller's own chats, visible to that caller only | Until deleted |
| Workspace files | Text files, readable by everyone who signs in | Until deleted |
