# Security rules

What Cap guarantees, and what it leaves to the application.

## What the engine guarantees

- **A declared door is checked every time.** Context functions and the
  host's `capabilities/2` run on every request, patch, event and message.
  Cap caches nothing between checks. What a context function returns is as
  current as what it reads: see rule 3 below.
- **A denied door stays shut.** The plug halts the conn and the hooks halt
  the mount, patch, event or message whatever the host's `deny/3` returns.
- **An unmapped door raises.** A routed action, a live action in a mapping
  that does not name it, an event or a message without a mapping raises
  instead of running. Where the router is known, the first two fail the
  build.
- **Requiring nothing must be said.** `~CAP()` does not compile, and a
  mapping with no context at all raises. `:skip` opens a door without
  loading or checking anything, and is visible in review. The one other
  way is a context key mapped to an empty list (rule 4): its context
  function still runs and the host is still asked, but no capability is
  required of it. Review every empty list like a `:skip`.
- **Deferred capabilities fail closed.** Only a predicate that returns
  exactly `true` grants.
- **An unknown capability does not compile.**
- **An unknown key of `authorize/0` does not compile.** A mistyped option
  (`event_mapings`) would otherwise be ignored and the door would compile
  without it. The error names the key and the keys the door accepts.

## What it does not guarantee

- **A module without `authorize/0` is not checked.** Cap passes it through.
  Keep the coverage test of the [testing guide](testing.md) so that such a
  module is a listed, reviewed exception.
- **A LiveView whose `authorize/0` has no `live_action_mappings` key is not
  checked on mount.** Its events and messages still are. Declare the key
  for every routed LiveView.
- **A message mapping is only as strict as its clauses.** A catch-all
  `info_mapping` skips every message, future ones included.

## Rules for writing context functions

Most authorization bugs are in which context a door is checked against.

1. **Derive the tenant from the record, not from the URL.** For a door that
   takes an id, load the record and return it (or its owner) as the context.
   Checking the organization named in the path lets a member of one
   organization open another's record by id.
2. **Load nested records through the whole chain.** A comment is checked
   through its post and the post's owner, not through the comment alone.
3. **Event and message contexts load the record again by the id of the one
   the live action loaded** (`Items.get_item!(socket.assigns.authz.item.id)`),
   not by an id from the event's params, and not by returning
   `socket.assigns.authz.<key>` itself: that is the record as the live
   action last saw it, and a right that depends on a field that changed
   since (an owner, a status) would be decided on the old value.
4. **Scoping a query is not authorization.** A scoped `get!` that raises is
   a 404, not a decision. Authorize first. The exception is a door that must
   not reveal whether a record exists: its context function loads the record
   only for a caller who may reach it, and the mapping may then require
   nothing of that key with an empty list.
5. **One clause per message.** No catch-all in `info_mapping`.

## Rules for the host

- End `capabilities/2` with a clause that returns `[]`.
- Decide from current data. A capability computed at sign-in and kept in the
  session outlives its revocation.
- `deny/3` for a controller must send a response, and for a live action must
  redirect.
- Do not let a denial tell records apart: answer a record the principal may
  not see like one that does not exist.

## Gating what is rendered

Hiding a button is not authorization, and every hidden action still needs
its door mapped. To hide it, check the capabilities the live action
assigned:

```elixir
Cap.has_capability?(~CAP(manage_post), @current_capabilities.post)
```
