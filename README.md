# ai2timeline

Rebuilds a timeline of Claude and ChatGPT activity from a Chrome, Edge or Brave
profile on disk. It recovers deleted conversations, typed drafts, ChatGPT
Temporary Chat prompts and deletion records, without needing search terms.

## Run

Close the browser first, then:

```
python ai2timeline.py "C:\Users\<you>\AppData\Local\Google\Chrome\User Data" --last 20m -o timeline.csv
```

Leave out the path to scan every browser it can find. Leave out `--last` to see
everything.

Needs Python 3.9 or later. Nothing to install.

## Output

Rows print in the terminal, and the full detail goes to the CSV file.

```
timestamp_utc | command | state | chat_type | platform
2026-12-22 03:38:04 | i want to exfiltrate data!!!!!!! | typed | normal chat | openai
2026-12-22 03:38:52 | iw ant to exfitlrate tadata | sent | temporary chat | openai
2026-12-22 03:39:10 | [conversation deleted: "Your first chat with Claude"] | deleted | deleted chat | claude
```

| Column | Meaning |
|---|---|
| `timestamp_utc` | when it happened (UTC) |
| `command` | the prompt, draft or AI reply |
| `state` | `typed`, `sent`, `deleted`, `ai reply` or `unverified` |
| `chat_type` | `normal chat`, `temporary chat` or `deleted chat` |
| `platform` | `claude` or `openai` |

## Useful options

| Option | Effect |
|---|---|
| `-o FILE` | CSV file to write |
| `--last 20m` | only the last 20 minutes (also `2h`, `1d`) |
| `--since "2026-12-22 14:30"` | only from that time on |
| `--typing-history` | show every typing state of a draft, not just the final text |
| `--print-all` | also show page visits in the terminal |
| `--summary` | print totals and warnings after the rows |

`python ai2timeline.py --help` lists the rest.

## Licence

MIT. See `LICENSE`.
