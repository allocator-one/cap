# LiveViews

```elixir
use Phoenix.LiveView
use Cap.LiveView, host: MyAppWeb.Authorization, router: MyAppWeb.Router
```

Both options are required. `router:` is the router that reaches the
LiveView, so that a routed live action `authorize/0` does not map fails the
build; `router: false` declines that check in so many words.

A LiveView has three kinds of door, and `authorize/0` declares all of them:

```elixir
@impl Cap.LiveView
def authorize do
  %{
    redirect_path: "/",
    live_action_context: %{item: fn _socket, _action, params -> Items.get_item!(params["id"]) end},
    live_action_mappings: %{show: %{item: ~CAP(read)}, edit: %{item: ~CAP(write)}},
    event_context: %{item: fn socket, _params -> Items.get_item!(socket.assigns.authz.item.id) end},
    event_mappings: %{"save" => %{item: ~CAP(write)}, "toggle_details" => :skip},
    info_context: %{item: fn socket, _message -> Items.get_item!(socket.assigns.authz.item.id) end},
    info_mapping: &info_mapping/1
  }
end

defp info_mapping({:item_updated, _item}), do: %{item: ~CAP(read)}
defp info_mapping(:tick), do: :skip
```

## Live actions

The live action is checked on mount and again on every patch, so
`push_patch` to `:edit` is checked like a fresh visit. The loaded contexts
are assigned under `:authz` and what the principal holds under
`:current_capabilities`. A denial is redirected to `redirect_path`; the
host's `deny/3` must redirect, and Cap raises if it does not, because a
denied patch would otherwise stay on the page.

A route without a live action has the action `nil`; map it as `nil: ...`.

## Events

Every `handle_event/3` is checked before it runs. An event without a mapping
raises `Cap.UnmappedEvent`. A denied event leaves the LiveView up and its
handler does not run; the host tells the user, by default with a flash.

Cap needs to know every event the LiveView handles, so each `handle_event/3`
clause must match the event name literally. A clause such as
`def handle_event(event, params, socket)` fails compilation.

## Messages

A LiveView that defines `handle_info/2` needs an `info_mapping`: a function
from the message to a capability map or `:skip`. Write one clause per
message and no catch-all. A message without a clause raises, which is how
Cap asks what a new message requires. `Cap.Credo.NoCatchAllInfoMapping`
flags a catch-all.

A `use` macro may inject a `handle_info/2` clause for a message one of its
own hooks halts before Cap sees it. It exempts that one clause from the
compile-time check by setting `@_auth_info_exempt true` on the line before
it. The attribute is consumed by the clause.

## Context functions

| Key | Receives |
| --- | --- |
| `live_action_context` | `(socket, live_action, params)` |
| `event_context` | `(socket, params)` |
| `info_context` | `(socket, message)` |

They run on every check, but what they return is only as current as what
they read. An event or message context derives the record from the socket,
not from an id in the event's params, and loads it again by the id of the one
the live action loaded (`Items.get_item!(socket.assigns.authz.item.id)`). A
context that returns `socket.assigns.authz.item` itself checks the record as
it was when the live action last ran, so a right that depends on a field
that can change while the page is open (an owner, a status) would be decided
on the old value.

## Hook order

`use Cap.LiveView` mounts `Cap.LiveView.Hooks` at that point of the
`on_mount` chain. A hook mounted earlier sees events and messages first; one
that halts its own global event keeps that event from reaching Cap, where it
would have no mapping.

A LiveView rendered inside another with `live_render/3` receives no params,
so it is checked on mount only.

See `Cap.LiveView` for every option.
