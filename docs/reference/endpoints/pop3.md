# POP3 endpoint

The `pop3` endpoint provides access to the `INBOX` of an account in
[`storage.imapsql`](../storage/imapsql.md). It can share the same accounts
and messages as the IMAP endpoint. Clients sign in with their existing
username and password.

Add this block to a configuration that defines `local_authdb`,
`local_mailboxes` and global TLS:

```
pop3 tls://0.0.0.0:995 {
    auth &local_authdb
    storage &local_mailboxes
}
```

Use port 995 and SSL/TLS in the mail client. To also accept connections
with STARTTLS on port 110, use both addresses:

```
pop3 tls://0.0.0.0:995 tcp://0.0.0.0:110 {
    auth &local_authdb
    storage &local_mailboxes
}
```

## Configuration

- `auth` selects a username/password authentication module. It can be
  repeated to try multiple providers.
- `storage` selects the storage module. The maildrop must support
  moving messages by UID, as provided by `storage.imapsql`.
- `tls` inherits global TLS settings by default. It can be set locally
  using the [server TLS configuration](../tls.md#server-side).
- `insecure_auth` defaults to `no`. Use both `tls off` and
  `insecure_auth yes` to run a plaintext endpoint for local testing.
- `auth_map` and `storage_map` optionally map the login name to the
  authentication and storage account names, respectively.
  `auth_map_normalize` and `storage_map_normalize` control normalization
  before the corresponding lookup and default to `auto`. Use the same
  mapping as [IMAP](imap.md) to access the same account.
- `debug` enables debug logging and inherits the global debug setting.

## Maildrop behavior

POP3 numbers the messages present at login and assigns each a persistent
`UIDL`. New deliveries appear at the next login. Only one POP3 session
per storage account can open the maildrop at a time within a Maddy process.
IMAP and POP3 share the inbox, so a message removed through IMAP may become
unavailable during a POP3 session.

`DELE` marks a message for deletion in the current session. `RSET` clears
these marks. On a valid `QUIT`, the server moves the marked messages from
`INBOX` to the account's IMAP trash mailbox. If no trash mailbox is
designated, it uses or creates a folder named `Trash`. A disconnect or
timeout discards the pending marks. To keep downloaded messages in
`INBOX`, select **Leave messages on server** in the POP3 client.
