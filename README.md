# ai2timeline

Rebuilds a timeline of Claude and ChatGPT activity from a Chrome, Edge or Brave
profile on disk. It recovers deleted conversations, typed drafts, ChatGPT
Temporary Chat prompts and deletion records, without needing search terms.

## Run

Close Chrome first, then:

```
python ai2timeline.py --last 20m
```

It reads Google Chrome's data on this computer automatically and writes
`ai_timeline.csv` in the current folder. Leave out `--last` to see everything.

To read something else, give the folder, or use `--all-browsers`:

```
python ai2timeline.py "D:\evidence\User Data" -o timeline.csv
python ai2timeline.py --all-browsers -o timeline.csv
```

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
| `state` | `typed`, `sent`, `deleted`, `ai reply` or `unverified` (see below) |
| `chat_type` | `normal chat`, `temporary chat` or `deleted chat` |
| `platform` | `claude` or `openai` |

`typed` is text recovered from the prompt box. Each draft gets one row showing the
fullest text that was typed, even if it was erased afterwards. `unverified` is
cached text with no known author.

## Useful options

| Option | Effect |
|---|---|
| `-o FILE` | CSV file to write (default `ai_timeline.csv`) |
| `--last 20m` | only the last 20 minutes (also `2h`, `1d`) |
| `--since "2026-12-22 14:30"` | only from that time on |
| `--typing-history` | show every typing and erasing step of a draft, not just the fullest text |
| `--all-browsers` | scan Edge, Brave and the desktop apps too, not just Chrome |
| `--print-all` | also show page visits in the terminal |
| `--summary` | print totals and warnings after the rows |

`python ai2timeline.py --help` lists the rest.

## Licence

MIT. See `LICENSE`.
