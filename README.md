# Selfdox Check

Find where **your own identity** leaks from your code: commit emails, real names, home-folder paths, photo GPS, camera serial numbers, document authors, and what your GitHub account shows the public.

It checks **every commit and every file version in history**, not just the current files. A file you deleted three commits ago is still public.

No dependencies outside the Python standard library. Nothing is sent anywhere unless you ask for a GitHub scan, and that only talks to `api.github.com`.

## Run it

```bash
git clone https://github.com/ClamPowder/Selfdox-Check.git && cd Selfdox-Check
python -m selfdox ~/code/my-repo --me "Jane Doe" --me jane.doe@gmail.com --me 613-555-0100
python -m selfdox --github YourHandle --me-file ~/.config/selfdox/me.txt
```

Python 3.10+ and `git`. Or `pip install .` and run `selfdox-check`.

**Tell it who you are.** `--me` (repeatable) or a file of identifiers, one per line: real name, personal emails, phone, old handles. Exact matches anywhere are flagged **high**. Phone numbers match in any format (`613-555-0100`, `(613) 555 0100`, `+1 613 555 0100`). Keep that file outside your repos: `~/.config/selfdox/me.txt` is read by default, or set `SELFDOX_ME`.

## What it finds

| Severity | Finding | Where it looks |
|---|---|---|
| **High** | Your identifiers | Commit authors, committers, `Co-authored-by` trailers, every file version, gists, your GitHub bio |
| **High** | Commit email that's one of yours | Local history and GitHub (commits, public push events) |
| **High** | Photo GPS coordinates | EXIF in JPEG, TIFF, PNG |
| **High** | Non-noreply email in a GPG key | Your public GitHub GPG keys |
| Medium | Any non-noreply commit email | Same as above |
| Medium | Home-folder paths: `C:\Users\you`, `/Users/you`, `/home/you` | Text files, and compiled files (`.pyc`) that embed build paths |
| Medium | Camera serial numbers, owner, artist | EXIF |
| Medium | Document author, last-modified-by, company | `.docx` `.xlsx` `.pptx` `.odt` `.pdf` |
| Medium | Public profile name, location, company, website | GitHub profile |
| Low | Other email addresses in files | Text files (could be anyone's; `--no-emails` hides them) |

Values are masked in the output (`ja••••@gmail.com`). Add `--show` to print them in full, or `--json` for scripts.

Exit code is `1` if anything medium or high is found, so it works as a CI or pre-push check.

| Option | |
|---|---|
| `--github USER` | Scan the account's profile, GPG keys, public push events, commits in its repos and gists |
| `--exclude GLOB` | Skip file contents matching a path glob, e.g. `tests/*` (repeatable). Patterns in a `.selfdoxignore` at the repo root are read too. Commit identities are always checked |
| `--head-only` | Current files only (fast); history is the default |
| `--min-severity medium` | Hide low findings |
| `--commit-pages N` | GitHub: pages of 100 commits per repo (default 3). Clone big repos and scan them locally instead |
| `--json`, `--show`, `--no-emails` | |

Set `GITHUB_TOKEN` (no scopes needed) to raise GitHub's limit from 60 to 5,000 requests an hour.

## Fixing what it finds

- **Commit emails and names:** rewrite with [`git filter-repo --mailmap`](https://github.com/newren/git-filter-repo), force-push, then:
  - `git config user.email <id>+<user>@users.noreply.github.com` in each repo
  - GitHub → Settings → Emails → **Keep my email addresses private** and **Block command line pushes that expose my email**
- **Files:** fix the file, then purge old versions with `git filter-repo --replace-text` (or `--invert-paths`) and force-push.
- **Photos:** `exiftool -all= photo.jpg`, then purge the old version.
- **After a force-push:** old commits can still be opened by their exact ID, and open pull requests keep them alive. Delete and recreate the repo for a clean break, or ask GitHub Support to purge cached views. Public push events are visible for 90 days and may already be in archives like GH Archive.

## As a CI check

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }          # full history
- run: pip install git+https://github.com/ClamPowder/Selfdox-Check && selfdox-check . --min-severity medium
```

Don't put your `--me` list in a public workflow. That publishes the very identifiers you're hiding. Run `--me` checks locally.

## License

MIT
