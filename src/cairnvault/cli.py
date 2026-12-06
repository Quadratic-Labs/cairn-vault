"""
The `cairnvault` command line.

Every command is a thin layer over `cairnvault.store.Store`: unlock the
identity, open the configured store, sync, do one thing, print.

Built on argparse, to add no dependency of our own.
"""

import argparse
import asyncio
import getpass
import json
import logging
import os
import secrets
import string
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from cairnvault import clipboard, crypto, session
from cairnvault.errors import VaultError
from cairnvault.identity import Identity, keyfile_public_key
from cairnvault.profile import Profile
from cairnvault.store import FIELDS, EntryInfo, Store

PASSPHRASE_ENV = "CAIRNVAULT_PASSPHRASE"
NEW_PASSPHRASE_ENV = "CAIRNVAULT_NEW_PASSPHRASE"
PASSWORD_ALPHABET = string.ascii_letters + string.digits + "-_.!@#%^*+="

Args = argparse.Namespace


# -- plumbing -----------------------------------------------------------------


def say(message: str = "") -> None:
    print(message)


def warn(message: str) -> None:
    print(message, file=sys.stderr)


def quiet_storage_engine(verbose: bool) -> None:
    """
    Keep CairnDB's own log lines out of the command's output.

    CairnDB logs every commit at INFO on stdout through structlog, which
    is its dependency, not ours. This is the only place we touch it.
    """
    import structlog

    level = logging.INFO if verbose else logging.ERROR
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(level))
    if sys.stdout is None:
        # A windowed program on Windows has no console, and structlog fails
        # on the missing stream, hiding the error it was about to report.
        structlog.configure(logger_factory=structlog.ReturnLoggerFactory())


def ask_passphrase(
    prompt: str = "Passphrase: ", *, confirm: bool = False, env: str = PASSPHRASE_ENV
) -> str:
    if (value := os.environ.get(env)) is not None:
        return value
    value = getpass.getpass(prompt)
    if confirm and getpass.getpass("Again: ") != value:
        raise VaultError("the two entries differ")
    return value


def ask_new_passphrase(env: str = PASSPHRASE_ENV) -> str:
    passphrase = ask_passphrase("New passphrase: ", confirm=True, env=env)
    if not passphrase:
        raise VaultError("the passphrase must not be empty")
    return passphrase


def confirmed(question: str, assume_yes: bool) -> bool:
    return assume_yes or input(f"{question} [y/N] ").strip().lower() == "y"


def unlock_identity(profile: Profile) -> Identity:
    """From the OS keyring if `unlock` was run, else with the passphrase."""
    public_key = keyfile_public_key(profile.keyfile)  # a clear error if there is no key file
    if (seed := session.recall(profile.home)) is not None:
        identity = Identity(seed)
        if identity.public_key == public_key:
            return identity
    return Identity.load(profile.keyfile, ask_passphrase())


def with_store(
    args: Args, action: Callable[[Store], Awaitable[None]], *, write: bool = False
) -> None:
    """Open the configured store as the unlocked identity and run `action`."""

    async def go() -> None:
        config = args.profile.load(args.store)
        if write and args.offline:
            raise VaultError("this command writes to the store; it cannot run --offline")
        identity = unlock_identity(args.profile)
        async with Store(config.storage, config.cache_path, identity, config.store_id) as store:
            if args.offline:
                store.load_cache()
            else:
                await store.sync()
            if store.me is None:
                warn("note: your key is not a user of this store")
            await action(store)

    asyncio.run(go())


def table(rows: list[tuple[str, ...]], header: tuple[str, ...]) -> None:
    if not rows:
        return
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(len(header))]
    for row in [header, *rows]:
        say("  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)).rstrip())


def parse_storage(path: Path | None, storage: str | None) -> dict[str, Any]:
    if (path is None) == (storage is None):
        raise VaultError("give the bucket with exactly one of --path or --storage")
    if path is not None:
        return {"type": "filesystem", "path": str(path.expanduser().resolve())}
    assert storage is not None
    try:
        config = json.loads(storage)
    except ValueError as exc:
        raise VaultError(f"--storage is not valid JSON: {exc}") from None
    if not isinstance(config, dict) or "type" not in config:
        raise VaultError('--storage must be a JSON object with a "type"')
    return config


def generate_password(length: int) -> str:
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))


def custom_fields(pairs: list[str] | None) -> dict[str, str]:
    fields = {}
    for pair in pairs or []:
        name, sep, value = pair.partition("=")
        if not sep or not name:
            raise VaultError(f"--set expects NAME=VALUE, got {pair!r}")
        fields[name] = value
    return fields


def report_exposed(store: Store, vault: str | None = None) -> None:
    try:
        exposed = store.exposed(vault)
    except VaultError:
        return
    if exposed:
        say(
            f"! {len(exposed)} password(s) were readable by former members and should be "
            "changed: `cairnvault exposed`"
        )


def entry_rows(entries: list[EntryInfo]) -> None:
    rows = [
        (e.path, e.get("username"), e.get("url"), e.id.hex()[:8], "exposed" if e.exposed_to else "")
        for e in entries
    ]
    table(rows, ("ENTRY", "USERNAME", "URL", "ID", ""))


# -- identity -----------------------------------------------------------------


def cmd_keygen(args: Args) -> None:
    profile: Profile = args.profile
    if profile.keyfile.exists():
        raise VaultError(f"key file already exists: {profile.keyfile}")
    identity = Identity.generate()
    identity.save(profile.keyfile, ask_new_passphrase())
    say(f"Key file: {profile.keyfile}")
    say("Without this file and its passphrase, access is lost.")
    say("Run `cairnvault recovery-kit` and keep the result on paper.")
    say("Your public key (send it to a store admin):")
    say(crypto.encode_public_key(identity.public_key))


def cmd_whoami(args: Args) -> None:
    say(crypto.encode_public_key(keyfile_public_key(args.profile.keyfile)))


def cmd_unlock(args: Args) -> None:
    profile: Profile = args.profile
    identity = Identity.load(profile.keyfile, ask_passphrase())
    session.remember(profile.home, identity.seed, args.minutes * 60)
    say(f"Unlocked for {args.minutes:g} minutes.")


def cmd_lock(args: Args) -> None:
    session.forget(args.profile.home)
    say("Locked.")


def cmd_passwd(args: Args) -> None:
    profile: Profile = args.profile
    identity = Identity.load(profile.keyfile, ask_passphrase("Current passphrase: "))
    identity.save(profile.keyfile, ask_new_passphrase(NEW_PASSPHRASE_ENV), overwrite=True)
    say("Passphrase changed. Backups of the old key file still open with the old passphrase.")


def cmd_recovery_kit(args: Args) -> None:
    profile: Profile = args.profile
    # Always the passphrase, never the unlocked session: this prints the key itself.
    identity = Identity.load(profile.keyfile, ask_passphrase())
    say("CairnVault recovery key")
    say(f"Public key: {crypto.encode_public_key(identity.public_key)}")
    say()
    say(f"    {crypto.encode_recovery_key(identity.seed)}")
    say()
    say("Whoever holds this key is you: it opens every vault you can open, without")
    say("the passphrase. Write it down or print it, keep it offline, and clear this")
    say("screen. To use it: `cairnvault recover`.")


def cmd_recover(args: Args) -> None:
    profile: Profile = args.profile
    if profile.keyfile.exists():
        raise VaultError(
            f"key file already exists: {profile.keyfile}; move it away first if it is lost"
        )
    identity = Identity(crypto.decode_recovery_key(input("Recovery key: ")))
    identity.save(profile.keyfile, ask_new_passphrase())
    say(f"Key file: {profile.keyfile}")
    say("Recovered the identity with public key:")
    say(crypto.encode_public_key(identity.public_key))


# -- stores -------------------------------------------------------------------


def cmd_init(args: Args) -> None:
    profile: Profile = args.profile

    async def go() -> None:
        if profile.exists(args.alias):
            raise VaultError(f"a store named {args.alias!r} is already configured")
        config = parse_storage(args.path, args.storage)
        identity = unlock_identity(profile)
        cache = profile.cache_path(args.alias)
        async with await Store.create(
            config, cache, identity, name=args.name, admin_name=args.as_name
        ) as store:
            assert store.store_id is not None
            profile.save(args.alias, config, store.store_id)
            say(f"Created store {args.name!r}.")
            say("Store id (give it to the people who join, with the bucket location):")
            say(store.store_id.hex())

    asyncio.run(go())


def cmd_join(args: Args) -> None:
    profile: Profile = args.profile

    async def go() -> None:
        if profile.exists(args.alias):
            raise VaultError(f"a store named {args.alias!r} is already configured")
        config = parse_storage(args.path, args.storage)
        try:
            trusted = bytes.fromhex(args.store_id.strip())
        except ValueError:
            raise VaultError("the store id is not hexadecimal") from None
        pk = keyfile_public_key(profile.keyfile)
        # Verify the bucket against the id before trusting it locally.
        async with Store(config, profile.cache_path(args.alias), None, trusted) as store:
            await store.sync()
            profile.save(args.alias, config, trusted)
            say(f"Joined store {store.state.store_name!r}.")
            user = store.state.users.get(pk)
            if user is None or not user.active:
                say("Your key is not a user yet. Send an admin your public key:")
                say(crypto.encode_public_key(pk))
            else:
                say(f"You are {user.name}.")

    asyncio.run(go())


def cmd_restore(args: Args) -> None:
    profile: Profile = args.profile

    async def go() -> None:
        config = profile.load(args.store)
        elsewhere = args.path is not None or args.storage is not None
        storage = parse_storage(args.path, args.storage) if elsewhere else config.storage
        async with Store(storage, config.cache_path, None, config.store_id) as store:
            present, missing = await store.restore(dry_run=True)
            total = present + missing
            say(f"Local copy: {total} commits. Bucket: {present} of them.")
            if not missing:
                say("The bucket already holds everything in the local copy.")
            elif not confirmed(f"Write the {missing} missing commits to the bucket?", args.yes):
                raise VaultError("not restored")
            else:
                await store.restore()
                await store.sync()
                say(f"Restored {missing} commits; the bucket is at commit {store.state.head}.")
        if elsewhere and storage != config.storage:
            profile.save(config.alias, storage, config.store_id)
            say(f"Store {config.alias!r} now uses this bucket.")
            say("Other people point at it with `cairnvault relocate`.")

    asyncio.run(go())


def cmd_relocate(args: Args) -> None:
    profile: Profile = args.profile

    async def go() -> None:
        config = profile.load(args.store)
        storage = parse_storage(args.path, args.storage)
        # The new place must hold the same store and all the history we verified.
        async with Store(storage, config.cache_path, None, config.store_id) as store:
            await store.sync()
            profile.save(config.alias, storage, config.store_id)
            say(f"Store {config.alias!r} now uses this bucket (commit {store.state.head}).")

    asyncio.run(go())


def cmd_use(args: Args) -> None:
    args.profile.set_default(args.alias)


def cmd_status(args: Args) -> None:
    async def go(store: Store) -> None:
        config = args.profile.load(args.store)
        state = store.state
        me = store.me
        assert state.store_id is not None
        say(f"Store:    {state.store_name} [{config.alias}]")
        say(f"Store id: {state.store_id.hex()}")
        say(f"Storage:  {json.dumps(config.storage)}")
        say(f"Log:      {state.head} commits")
        role = "admin" if me and me.admin else "user"
        say(f"You:      {me.name + ' (' + role + ')' if me else 'not a user'}")
        for warning in store.warnings():
            say(f"! {warning}")
        exposed = store.exposed()
        if exposed:
            say(f"! {len(exposed)} password(s) known to former members: `cairnvault exposed`")
        rejected = sum(1 for a in store.activity() if not a.ok)
        if rejected:
            say(f"! {rejected} invalid event(s) ignored: `cairnvault log --rejected`")

    with_store(args, go)


def cmd_sync(args: Args) -> None:
    async def go(store: Store) -> None:
        say(f"Up to date at commit {store.state.head}.")

    with_store(args, go)


def cmd_log(args: Args) -> None:
    async def go(store: Store) -> None:
        names = {v.id: v.label for v in store.vaults()}
        rows = []
        for act in store.activity():
            if args.rejected and act.ok:
                continue
            about = []
            if act.vault is not None:
                about.append(names.get(act.vault, act.vault.hex()[:8]))
            if act.entry is not None:
                about.append(f"entry {act.entry.hex()[:8]}")
            if act.subject is not None and act.subject != act.signer:
                about.append(store.user_name(act.subject))
            rows.append((
                str(act.seq.commit),
                act.ts,
                store.user_name(act.signer) if act.signer else "?",
                act.type,
                " ".join(about),
                "" if act.ok else f"IGNORED: {act.reason}",
            ))  # fmt: skip
        table(rows[-args.count :], ("COMMIT", "TIME", "BY", "EVENT", "ABOUT", ""))

    with_store(args, go)


# -- users --------------------------------------------------------------------


def cmd_user_ls(args: Args) -> None:
    async def go(store: Store) -> None:
        rows = [
            (u.name, "admin" if u.admin else "", crypto.encode_public_key(u.pk))
            for u in store.users()
        ]
        table(rows, ("NAME", "", "PUBLIC KEY"))

    with_store(args, go)


def cmd_user_add(args: Args) -> None:
    async def go(store: Store) -> None:
        pk = crypto.decode_public_key(args.public_key)
        await store.add_user(args.name, pk, admin=args.admin)
        say(f"Added {args.name}. Grant them vaults with `cairnvault vault grant`.")

    with_store(args, go, write=True)


def cmd_user_rm(args: Args) -> None:
    async def go(store: Store) -> None:
        pending = await store.remove_user(args.name)
        say(f"Removed {args.name}.")
        for vault in pending:
            say(f"! vault {vault.label} awaits a key rotation by one of its owners")
        report_exposed(store)

    with_store(args, go, write=True)


def cmd_user_admin(args: Args) -> None:
    async def go(store: Store) -> None:
        await store.set_admin(args.name, not args.off)
        say(f"{args.name} is {'no longer' if args.off else 'now'} an admin.")

    with_store(args, go, write=True)


# -- vaults -------------------------------------------------------------------


def cmd_vault_ls(args: Args) -> None:
    async def go(store: Store) -> None:
        rows = [
            (
                v.label,
                v.role or "-",
                str(v.entry_count),
                str(len(v.members)),
                "rotation pending" if v.rotation_pending else "",
            )
            for v in store.vaults()
        ]
        table(rows, ("VAULT", "ROLE", "ENTRIES", "MEMBERS", ""))

    with_store(args, go)


def cmd_vault_create(args: Args) -> None:
    async def go(store: Store) -> None:
        name = args.name
        if any(v.name is not None and v.name.casefold() == name.casefold() for v in store.vaults()):
            raise VaultError(f"you already have a vault named {name!r}")
        await store.create_vault(name)
        say(f"Created vault {name}.")

    with_store(args, go, write=True)


def cmd_vault_members(args: Args) -> None:
    async def go(store: Store) -> None:
        members = store.vault(args.vault).members
        rows = sorted((store.user_name(pk), role) for pk, role in members.items())
        table(rows, ("USER", "ROLE"))

    with_store(args, go)


def cmd_vault_grant(args: Args) -> None:
    async def go(store: Store) -> None:
        await store.grant(args.vault, args.user, args.role)
        say(f"{args.user} is {args.role} of {args.vault}.")

    with_store(args, go, write=True)


def cmd_vault_revoke(args: Args) -> None:
    async def go(store: Store) -> None:
        await store.revoke(args.vault, args.user)
        say(f"{args.user} no longer has access to {args.vault}.")
        report_exposed(store, args.vault)

    with_store(args, go, write=True)


def cmd_vault_rotate(args: Args) -> None:
    async def go(store: Store) -> None:
        await store.rotate(args.vault)
        say(f"Vault {args.vault} has a new key (epoch {store.vault(args.vault).epoch}).")

    with_store(args, go, write=True)


# -- entries ------------------------------------------------------------------


def cmd_add(args: Args) -> None:
    async def go(store: Store) -> None:
        vault, title = store.vault(args.vault), args.title
        if any(e.title.casefold() == title.casefold() for e in store.entries(vault.id)):
            raise VaultError(f"{vault.label} already has an entry titled {title!r}")
        if args.generate:
            secret = generate_password(args.length)
        elif args.password is not None:
            secret = args.password
        else:
            secret = getpass.getpass("Password for the entry: ")
        fields = {"title": title, "password": secret} | custom_fields(args.set)
        for name in ("username", "url", "notes"):
            if (value := getattr(args, name)) is not None:
                fields[name] = value
        await store.put_entry(vault.id, fields)
        say(f"Added {vault.label}/{title}.")

    with_store(args, go, write=True)


def cmd_edit(args: Args) -> None:
    async def go(store: Store) -> None:
        found = store.entry(args.entry)
        if found.fields is None:
            raise VaultError("this entry does not decrypt; delete it or restore from history")
        fields = dict(found.fields) | custom_fields(args.set)
        for name in ("title", "username", "url", "notes"):
            if (value := getattr(args, name)) is not None:
                fields[name] = value
        if args.generate:
            fields["password"] = generate_password(args.length)
        elif args.password is not None:
            fields["password"] = args.password
        elif args.ask:
            fields["password"] = getpass.getpass("New password for the entry: ")
        if fields == found.fields:
            raise VaultError("nothing to change")
        await store.put_entry(found.vault.id, fields, found.id)
        say(f"Updated {found.vault.label}/{fields.get('title', '')}.")

    with_store(args, go, write=True)


def cmd_rm(args: Args) -> None:
    async def go(store: Store) -> None:
        found = store.entry(args.entry)
        if not confirmed(f"Delete {found.path}?", args.yes):
            raise VaultError("not deleted")
        await store.delete_entry(found.vault.id, found.id)
        say(f"Deleted {found.path}.")

    with_store(args, go, write=True)


def cmd_ls(args: Args) -> None:
    async def go(store: Store) -> None:
        entry_rows(store.entries(args.vault))

    with_store(args, go)


def cmd_search(args: Args) -> None:
    async def go(store: Store) -> None:
        entry_rows(store.search(args.query))

    with_store(args, go)


def cmd_get(args: Args) -> None:
    async def go(store: Store) -> None:
        found = store.entry(args.entry)
        if found.fields is None:
            raise VaultError("this entry does not decrypt")
        if args.copy or args.field:
            name = args.field or "password"
            if name not in found.fields:
                raise VaultError(f"{found.path} has no field {name!r}")
            value = str(found.fields[name])
            if not args.copy:
                say(value)
                return
            clipboard.copy(value)
            if args.clear_after > 0:
                clipboard.clear_later(value, args.clear_after)
                say(f"Copied {name} of {found.path}; clipboard clears in {args.clear_after:g}s.")
            else:
                say(f"Copied {name} of {found.path}.")
            return
        say(f"{found.path}  [{found.id.hex()[:8]}]")
        ordered = [f for f in FIELDS if f in found.fields] + sorted(set(found.fields) - set(FIELDS))
        for name in ordered:
            if name == "title":
                continue
            value = str(found.fields[name])
            if name == "password" and not args.show:
                value = "********  (--show, or --copy)"
            say(f"  {name + ':':<10} {value}")
        say(
            f"  {'updated:':<10} {found.updated} by {store.user_name(found.author)}"
            f" (version {found.versions})"
        )
        if found.exposed_to:
            who = ", ".join(store.user_name(pk) for pk in found.exposed_to)
            say(f"  ! this password was readable by {who}: change it")

    with_store(args, go)


def cmd_history(args: Args) -> None:
    async def go(store: Store) -> None:
        found = store.entry(args.entry)
        rows = []
        for number, version in enumerate(store.history(found.vault.id, found.id), start=1):
            fields = version.fields or {}
            password = str(fields.get("password", ""))
            rows.append((
                str(number),
                version.ts,
                store.user_name(version.author),
                "deleted" if version.deleted else str(fields.get("title", "(unreadable)")),
                str(fields.get("username", "")),
                password if args.show else ("*" * 8 if password else ""),
            ))  # fmt: skip
        table(rows, ("VERSION", "TIME", "BY", "TITLE", "USERNAME", "PASSWORD"))

    with_store(args, go)


def cmd_exposed(args: Args) -> None:
    async def go(store: Store) -> None:
        rows = [
            (e.path, ", ".join(store.user_name(pk) for pk in e.exposed_to), e.updated)
            for e in store.exposed(args.vault)
        ]
        if not rows:
            say("No exposed passwords.")
        table(rows, ("ENTRY", "READABLE BY", "LAST CHANGED"))

    with_store(args, go)


# -- parser -------------------------------------------------------------------


def _command(
    group: Any, name: str, handler: Callable[[Args], None] | None, summary: str
) -> argparse.ArgumentParser:
    sub = group.add_parser(name, help=summary, description=summary)
    if handler is not None:
        sub.set_defaults(handler=handler)
    return sub


def _bucket_options(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--path", type=Path, help="directory used as the bucket (filesystem)")
    sub.add_argument(
        "--storage",
        help='CairnDB storage as JSON, e.g. \'{"type": "s3", "bucket": "team-vault"}\'',
    )


def _entry_options(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--username", "-u")
    sub.add_argument("--url")
    sub.add_argument("--notes")
    sub.add_argument("--password", help="the password (visible in shell history!)")
    sub.add_argument("--generate", "-g", action="store_true", help="generate a random password")
    sub.add_argument("--length", type=int, default=24, help="length of a generated password")
    sub.add_argument(
        "--set", action="append", metavar="NAME=VALUE", help="custom field (repeatable)"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cairnvault",
        description="A shared password manager on CairnDB. Secrets live in the bucket, "
        "encrypted on this machine before they are sent; a local copy of the same "
        "encrypted data allows offline reads.",
    )
    parser.add_argument(
        "--home",
        type=Path,
        help="keep all local files in this directory "
        "(default: $CAIRNVAULT_HOME, else the XDG directories)",
    )
    parser.add_argument(
        "--store",
        "-s",
        default=os.environ.get("CAIRNVAULT_STORE"),
        help="alias of the store to use (default: $CAIRNVAULT_STORE, else the default store)",
    )
    parser.add_argument(
        "--offline", action="store_true", help="read from the local copy, without the bucket"
    )
    parser.add_argument("--verbose", action="store_true", help="show storage engine logs")
    top = parser.add_subparsers(metavar="COMMAND", required=True)
    entry_help = "vault/title, title, or id prefix"

    # identity
    _command(top, "keygen", cmd_keygen, "Create your identity: a passphrase-protected key pair.")
    _command(top, "whoami", cmd_whoami, "Print your public key.")
    sub = _command(
        top, "unlock", cmd_unlock, "Keep the key unlocked in the OS keyring for a while."
    )
    sub.add_argument("--minutes", type=float, default=15.0, help="how long to stay unlocked")
    _command(top, "lock", cmd_lock, "Forget the unlocked key.")
    _command(top, "passwd", cmd_passwd, "Change the passphrase of your key file.")
    _command(top, "recovery-kit", cmd_recovery_kit, "Print your key in a form to keep on paper.")
    _command(top, "recover", cmd_recover, "Rebuild your key file from a recovery key.")

    # stores
    sub = _command(
        top, "init", cmd_init, "Create a store in an empty bucket; you become its first admin."
    )
    sub.add_argument("alias", help="local name for the store")
    sub.add_argument("--name", required=True, help="name of the team or store")
    sub.add_argument(
        "--as", dest="as_name", required=True, metavar="NAME", help="your user name in the store"
    )
    _bucket_options(sub)
    sub = _command(top, "join", cmd_join, "Configure an existing store on this machine.")
    sub.add_argument("alias", help="local name for the store")
    sub.add_argument("--store-id", required=True, help="store id, as given by an admin")
    _bucket_options(sub)
    sub = _command(top, "use", cmd_use, "Make a configured store the default.")
    sub.add_argument("alias")
    _command(top, "status", cmd_status, "Show the store, who you are, and what needs attention.")
    _command(top, "sync", cmd_sync, "Fetch and verify new commits from the bucket.")
    sub = _command(
        top, "restore", cmd_restore, "Put back commits the bucket lost, from the local copy."
    )
    _bucket_options(sub)
    sub.add_argument("--yes", "-y", action="store_true", help="do not ask")
    sub = _command(top, "relocate", cmd_relocate, "Point this machine at the store's new bucket.")
    _bucket_options(sub)
    sub = _command(top, "log", cmd_log, "Show who did what: the signed history of the store.")
    sub.add_argument("--count", "-n", type=int, default=20, help="how many events to show")
    sub.add_argument("--rejected", action="store_true", help="only events that were ignored")

    # entries
    sub = _command(
        top, "add", cmd_add, "Add an entry. Asks for the password unless given or generated."
    )
    sub.add_argument("vault")
    sub.add_argument("title")
    _entry_options(sub)
    sub = _command(
        top, "edit", cmd_edit, "Change fields of an entry; the old version stays in its history."
    )
    sub.add_argument("entry", help=entry_help)
    sub.add_argument("--title", help="new title")
    sub.add_argument("--ask", action="store_true", help="ask for a new password")
    _entry_options(sub)
    sub = _command(top, "rm", cmd_rm, "Delete an entry (its history stays in the log).")
    sub.add_argument("entry", help=entry_help)
    sub.add_argument("--yes", "-y", action="store_true", help="do not ask")
    sub = _command(top, "ls", cmd_ls, "List entries, of one vault or of all you can open.")
    sub.add_argument("vault", nargs="?")
    sub = _command(top, "search", cmd_search, "Find entries by title, username, URL or notes.")
    sub.add_argument("query")
    sub = _command(top, "get", cmd_get, "Show an entry. The password stays hidden unless asked.")
    sub.add_argument("entry", help=entry_help)
    sub.add_argument("--field", "-f", help="print only this field's value")
    sub.add_argument(
        "--copy", "-c", action="store_true", help="copy the password (or --field) to the clipboard"
    )
    sub.add_argument("--show", action="store_true", help="print the password too")
    sub.add_argument(
        "--clear-after",
        type=float,
        default=30.0,
        metavar="SECONDS",
        help="seconds before the clipboard is cleared (0: never)",
    )
    sub = _command(top, "history", cmd_history, "Show every version of an entry.")
    sub.add_argument("entry", help=entry_help)
    sub.add_argument("--show", action="store_true", help="print past passwords")
    sub = _command(
        top, "exposed", cmd_exposed, "List unchanged passwords that a former member could read."
    )
    sub.add_argument("vault", nargs="?")

    # users
    group = _command(top, "user", None, "Manage the users of the store (admins).")
    users = group.add_subparsers(metavar="COMMAND", required=True)
    _command(users, "ls", cmd_user_ls, "List the users of the store.")
    sub = _command(users, "add", cmd_user_add, "Add a user, given the public key they sent you.")
    sub.add_argument("name")
    sub.add_argument("public_key", help="the user's cvpk-... key")
    sub.add_argument("--admin", action="store_true", help="make the user a store admin")
    sub = _command(users, "rm", cmd_user_rm, "Remove a user from the store and from every vault.")
    sub.add_argument("name")
    sub = _command(users, "admin", cmd_user_admin, "Make a user a store admin (--off: withdraw).")
    sub.add_argument("name")
    sub.add_argument("--off", action="store_true", help="withdraw admin rights")

    # vaults
    group = _command(top, "vault", None, "Manage vaults and their members.")
    vaults = group.add_subparsers(metavar="COMMAND", required=True)
    _command(vaults, "ls", cmd_vault_ls, "List vaults. Those you hold no key for show only an id.")
    sub = _command(vaults, "create", cmd_vault_create, "Create a vault; you are its owner.")
    sub.add_argument("name")
    sub = _command(vaults, "members", cmd_vault_members, "List who can open a vault.")
    sub.add_argument("vault")
    sub = _command(vaults, "grant", cmd_vault_grant, "Give a user access, or change their role.")
    sub.add_argument("vault")
    sub.add_argument("user")
    sub.add_argument("--role", default="writer", choices=("reader", "writer", "owner"))
    sub = _command(vaults, "revoke", cmd_vault_revoke, "Remove a member and replace the vault key.")
    sub.add_argument("vault")
    sub.add_argument("user")
    sub = _command(vaults, "rotate", cmd_vault_rotate, "Replace a vault's key with a fresh one.")
    sub.add_argument("vault")

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one command; returns the process exit code."""
    args = build_parser().parse_args(argv)
    quiet_storage_engine(args.verbose)
    args.profile = Profile(args.home)
    try:
        args.handler(args)
    except (VaultError, ValueError) as exc:
        warn(f"error: {exc}")
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


def run() -> None:
    # Passwords may hold any character; never let the console encoding lose one.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    sys.exit(main())
