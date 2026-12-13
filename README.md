# CairnVault

A shared password manager on [CairnDB](https://github.com/Quadratic-Labs/cairndb).
There is no server: the bucket holds only ciphertext and signed events, and
every client enforces the access rules itself when it replays the log.

Status: core library and command line. No graphical interface yet, and no
KeePass import or export yet. Only the filesystem backend has been exercised;
S3, GCS and Azure go through the same CairnDB storage API but are untested here.

## Install

Requires Python 3.14.

```bash
uv sync                                  # development
uv tool install '.[keyring,s3]'          # as a command; extras are optional
```

Extras: `keyring` enables `cairnvault unlock`; `desktop` adds the window
(below); `s3`, `gcs` and `azure` pull the matching CairnDB storage backend.

## Use

```bash
# Each person, once: create a key pair protected by a passphrase.
cairnvault keygen                        # prints your public key, cvpk-...

# The first admin creates the store in an empty bucket.
cairnvault init team --name "Acme" --as alice \
    --storage '{"type": "s3", "bucket": "acme-vault"}'      # or --path DIR
# -> prints the store id

# Everyone else points at the same bucket and pins the store id.
cairnvault join team --store-id <id> --storage '{"type": "s3", "bucket": "acme-vault"}'

# An admin adds users from the public keys they sent.
cairnvault user add bob cvpk-...

# Vaults are the unit of sharing.
cairnvault vault create infra
cairnvault vault grant infra bob --role writer      # reader | writer | owner
cairnvault add infra GitHub -u ops --url https://github.com --generate
cairnvault get github --copy                        # clipboard, cleared after 30 s
cairnvault ls
cairnvault search git
cairnvault edit github --generate
cairnvault history github

# Offboarding: the vault key is replaced, and the passwords the person
# could read are listed until they are changed.
cairnvault vault revoke infra bob
cairnvault exposed

cairnvault status                                   # store id, pending rotations, warnings
cairnvault log                                      # who did what
```

Each command asks for the passphrase. `cairnvault unlock` keeps the key in the
OS keyring for a while instead; `CAIRNVAULT_PASSPHRASE` supplies it to scripts.
`--offline` reads from the local copy without contacting the bucket.

Local files follow the XDG base directories:

| What | Linux | Windows |
|---|---|---|
| Key file, store definitions | `~/.config/cairnvault/` | `%APPDATA%\cairnvault\` |
| Verified copy of each log | `~/.local/share/cairnvault/` | `%LOCALAPPDATA%\cairnvault\` |

`XDG_CONFIG_HOME` and `XDG_DATA_HOME` are honoured. `CAIRNVAULT_HOME` (or
`--home`) puts everything under one directory instead.

## Desktop window

```bash
pip install 'cairnvault[desktop]'        # brings Qt (PySide6)
cairnvault-desktop                       # or: python -m cairnvault.desktop
```

The window asks for the passphrase (or uses the key left by `cairnvault
unlock`). The sidebar chooses what the body lists; a panel opens on the
right only when you choose a row or start a form.

| Sidebar | Body | Panel |
|---|---|---|
| All entries | every entry you can open, with search | read, copy, edit, delete, new entry |
| a vault, Entries tab | the entries of that vault | the same |
| a vault, Members tab | who can open it, and as what | change a role, remove, add a member; replace the key |
| Users | the users of the store, and your own public key | make or withdraw an admin, remove, add a user |

A copied password leaves the clipboard after 30 seconds if it is still
there. The window syncs every minute, and falls back to the local copy,
read only, when the bucket is out of reach. Only store admins change
users and only vault owners change members; everyone sees who is who.

| Key | Action |
|---|---|
| Double-click, Ctrl+Shift+C | copy the password |
| Ctrl+B | copy the username |
| Ctrl+F, Ctrl+N, Ctrl+Shift+N | find, new entry, new vault |
| F5, Ctrl+L, Esc | sync, lock, close the panel |

Creating a key, `init`, `join`, the recovery kit and `restore` are still
done with the `cairnvault` command. The window has been run on Windows
against Azure for unlocking and browsing; the rest is only covered by the
headless tests (Qt's offscreen platform).

## Backup and recovery

Three things matter, and each has its own safeguard.

**Your key.** Without the key file and its passphrase, your access is gone.

```bash
cairnvault recovery-kit      # prints the key as cvsk-XXXX-XXXX-... to keep on paper
cairnvault recover           # rebuilds the key file from it, under a new passphrase
cairnvault passwd            # changes the passphrase of the key file
```

The recovery key is the key itself, with no passphrase: keep it offline. If
both the key file and the recovery key are lost, generate a new key and ask
an admin to add it and the vault owners to grant access again. That cannot
help for a vault you alone owned, or a store you alone administered.

**The bucket.** Enable versioning or object lock. Beyond that, every
synced client holds a complete copy of the log, and can put back what the
bucket lost:

```bash
cairnvault restore                          # refill the configured bucket
cairnvault restore --storage '{...}'        # or rebuild the store in a new, empty bucket
cairnvault relocate --storage '{...}'       # everyone else then points at the new bucket
```

`restore` writes the original signed commits, so the store keeps its id and
nobody has to trust the person who ran it. It refuses a bucket whose
remaining commits differ from the local copy. Run it from the most
up-to-date machine (`cairnvault --offline status` shows the commit count);
a client that had seen later commits can run it again to add them.

**Reading without the bucket.** `cairnvault --offline get ...` reads the local
copy as of the last sync. It needs the key file and passphrase as usual.

## How it is secured

- **Identity.** A user is an Ed25519 key pair. The seed lives in
  `~/.config/cairnvault/identity.json`, encrypted under the passphrase (Argon2id).
- **Entries.** Each vault has a symmetric key. An entry (title, username,
  password, URL, notes, custom fields) is encrypted as a whole with
  XChaCha20-Poly1305, bound to its store, vault, entry id and key epoch.
- **Sharing.** The vault key is sealed to each member's public key.
  Removing a member replaces the key (a new *epoch*); the previous key is
  kept encrypted under the new one so members still read the history.
- **Access control.** Every event is signed and checked at replay against
  the state before it: store admins manage users, vault owners manage
  members, owners and writers write entries. Events that break a rule are
  ignored by every client, identically. `cairnvault log --rejected` shows them.
- **History.** Each event names the log position and hash its signer had
  verified, so an event is only valid on the history it was written for.
  A client pins the store id and remembers the commits it verified; it
  refuses a bucket that holds another store or that lost verified history.

The rules are in `src/cairnvault/state.py`; `tests/test_attacks.py` shows what
a holder of bucket credentials can write and why it has no effect.

## What it does not protect against

- **A removed member keeps what they could read.** Rotating the vault key
  protects new data only. Change the passwords listed by `cairnvault exposed`.
- **Reads leave no trace.** Reading is a plain GET on the bucket.
- **Vandalism by credential holders.** Anyone who can write to the bucket can
  fill the log with ignored events, and anyone who can delete can destroy
  it. Give each user credentials without delete permission, and enable
  object lock or versioning on the bucket.
- **Truncation by whoever controls the bucket.** A client that already saw the
  removed commits detects it; a client syncing for the first time cannot.
- **Metadata.** User names, public keys, vault membership, entry counts and
  write times are readable by anyone with bucket access. Vault names, entry
  titles and all entry fields are not.
- **A compromised machine.** While a command runs, the unlocked key and the
  decrypted entries are in that process's memory.

See *Backup and recovery* above for what to keep, and what cannot be recovered.

## Library

```python
from cairnvault import Identity, Store

async with Store(storage, cache_path, identity, store_id) as store:
    await store.sync()
    entry_id = await store.put_entry("infra", {"title": "GitHub", "password": "..."})
    print(store.entry("infra/GitHub").get("password"))
```

## Development

```bash
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

`main` carries the development version of the next release. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the release process and
[CHANGELOG.md](CHANGELOG.md) for what changed.
