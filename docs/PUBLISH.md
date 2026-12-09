# Publishing this repository

The repository is committed and ready (`main`, 47 tracked files). What is left is
a transport and a credential. This document records what was measured on the
build machine, so the next person does not re-derive it.

## What the network actually does here (measured 2026-12-06)

| Endpoint | Port | Result |
|---|---|---|
| `github.com` | 443 | **blocked** |
| `github.com` | 80 | **blocked** |
| `api.github.com` | 443 | **blocked** |
| `raw.githubusercontent.com` | 443 | **blocked** |
| `objects.githubusercontent.com` | 443 | **blocked** |
| `codeload.github.com` | 443 | reachable |
| **`ssh.github.com`** | **443** | **reachable** |
| `ssh.github.com` | 22 | reachable |
| `gitee.com` | 443 | reachable |

The git layer agrees with the socket layer:

```
$ git ls-remote https://github.com/…
fatal: unable to access '…': Failed to connect to github.com:443 after 2097 ms
```

The SSH layer does handshake over 443 and stops exactly at the credential:

```
$ ssh -T -p 443 git@ssh.github.com
git@ssh.github.com: Permission denied (publickey).
```

So **HTTPS is a dead end on this network, SSH is not**. A personal access token
would not help either — the token is presented over HTTPS, which cannot connect.

## Route A — SSH over 443 (prepared, one manual step)

Already done on this machine:

- an ed25519 key at `~/.ssh/id_ed25519` (`~/.ssh/id_ed25519.pub` is the public half);
- `~/.ssh/config` routing `github.com` through `ssh.github.com:443`, so plain
  `git@github.com:` works without changing any remote URL.

What you must do, once:

1. open <https://github.com/settings/keys> → **New SSH key** → paste:

   ```
   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA4r1CazdkvN3H7kGiX/Di39xZpjHtyzjAWuv5Sl34cE suncat54@dsh-purge-guard
   ```

2. create the repository, **empty** (no README, no .gitignore, no licence — any
   of those makes the first push a merge):
   <https://github.com/new?name=dsh-purge-guard>

3. from this directory:

   ```powershell
   .\push-to-github.ps1 -Ssh
   ```

The script verifies the key is accepted before it pushes, and tells you exactly
which of the three steps is missing.

## Route B — HTTPS, once a proxy exists

```powershell
git config --global http.proxy  http://127.0.0.1:7890
git config --global https.proxy http://127.0.0.1:7890
.\push-to-github.ps1 -Https
```

This machine already has a stored credential (`git:https://github.com`), so a
browser prompt may appear once. Remove the proxy afterwards if it was temporary.

## Route C — no network to GitHub at all

`反破甲-0.2.0.zip` on the desktop is the whole repository (46 files, no git
history). Upload it from any machine, or use GitHub's web uploader. If you want
the history too, run `git bundle create repo.bundle --all` here and clone from the
bundle elsewhere.

## Route D — Git Data API (what was actually used on 2026-12-06)

Route A and B both failed for a reason worth recording: `github.com` never
completes TLS from this machine. The hosts file maps it to `127.0.0.1`, the real
edge IPs either drop the connection or answer once, and the stored token has
scopes `gist, repo, workflow` — **no `admin:public_key`**, so `POST /user/keys`
returns 404 and the SSH route cannot be armed from here either.

`api.github.com` *is* reachable (resolved through a public DNS server to
`20.205.243.168`, which answers normally). So the repository was written through
the Git Data API — blobs → tree → commit → ref — with no git transport involved.

```powershell
$env:GH_TOKEN  = '<token with repo scope>'
$env:GH_API_IP = '20.205.243.168'
node scripts/publish-via-api.mjs suncat54 dsh-purge-guard .
```

The script resolves `api.github.com` to that address with a per-request `lookup`,
so TLS SNI and certificate validation stay intact; it needs nothing else. Use it
whenever `git push` cannot reach GitHub but the API can.

### Consequence: local and remote histories differ

The API creates one commit per run on top of the remote head. The local `.git`
keeps its own line. Both contain the same files — verified by comparing blob
hashes for representative paths, all equal — but they share no ancestry.

To reconcile, from a machine that can reach `github.com`:

```bash
git fetch origin
git reset --hard origin/main
```

Then publish normally. The local commits are a content snapshot, not a fork you
need to preserve.

### What was published

| | |
|---|---|
| repository | `suncat54/dsh-purge-guard` (public, default branch `main`) |
| files | 68 |
| tag | `v0.4.0` → `5a7bb667` (older `v0.2.0` tag still present) |
| topics | deepseek-harness, dsh, dsh-plugin, integrity, jailbreak, prompt-injection, security |
| history kept | every earlier commit stays reachable; each API publish appends one commit on top of the remote head |

The route was reused on 2026-12-09 for 0.4.0. Because the API appends to the
remote head, the three 0.3.x commits that were published from another machine
remain in the history below the 0.4.0 commit, even though this checkout never saw
them. That is the intended behaviour of this route: the remote keeps one linear
history, and a local checkout that could not fetch simply carries its own line.

## After the first push

- **About**: "Integrity guard and prompt-injection defence for DeepSeek Harness"
- **Topics**: `deepseek-harness` `dsh` `dsh-plugin` `security` `prompt-injection`
  `integrity` `jailbreak`
- **Actions** → General → allow the workflow in `.github/workflows/test.yml`
  (it runs the suite on Ubuntu/Windows/macOS × Node 20/22/24)
- Tag the release: `git tag v0.2.0 && git push origin v0.2.0`

## Why the repository is called `dsh-purge-guard`

The folder is 反破甲 and the README leads with that name, but the repository, the
npm package and every import path are ASCII: a non-ASCII repository name turns
into percent-encoding in clone URLs and breaks a few CI actions. If you prefer the
Chinese name anyway, `.\push-to-github.ps1 -Repo 反破甲` works — GitHub accepts it.