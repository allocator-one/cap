# 🧢 Cap

Capability-based authorization for Phoenix applications.

Every door into the application (a controller action, a LiveView's live
action, an event, a message, a LiveComponent's event) declares which
capabilities it requires and in which context. Cap loads the context, asks
the application which capabilities the principal holds there, and lets the
door open or hands the denial back to the application. A door that declares
`authorize/0` but leaves a routed action, event or message unmapped fails the
build or raises. A door that declares nothing is not checked at all, and
neither is a LiveView whose `authorize/0` has no `live_action_mappings` on
mount: keep the coverage test of the [testing guide](guides/testing.md) so
that one cannot slip in.

```elixir
defmodule MyAppWeb.PostLive do
  use Phoenix.LiveView
  use Cap.LiveView, host: MyAppWeb.Authorization, router: MyAppWeb.Router

  import MyApp.Capabilities, only: [sigil_CAP: 2]

  @impl Cap.LiveView
  def authorize do
    %{
      redirect_path: "/",
      live_action_context: %{post: fn _socket, _action, params -> Posts.get_post!(params["id"]) end},
      live_action_mappings: %{show: %{post: ~CAP(view_post)}, edit: %{post: ~CAP(manage_post)}},
      event_context: %{post: fn socket, _params -> Posts.get_post!(socket.assigns.authz.post.id) end},
      event_mappings: %{"save" => %{post: ~CAP(manage_post)}}
    }
  end
end
```

## What Cap is made of

| Module | What it is |
| --- | --- |
| `Cap.Registry` | Declares the capabilities the application knows and generates the `~CAP` sigil, which rejects an unknown name at compile time. |
| `Cap.Host` | The behaviour the application implements once: who is acting, what they hold in a context, and how a denial is answered. |
| `Cap.Controller`, `Cap.LiveView`, `Cap.LiveComponent` | `use` one in a door to declare `authorize/0` and have it enforced and validated. |
| `Cap.Authorizer` | The check itself, for authorizing outside a door with the same configuration. |
| `Cap` | `has_capability?/2` and `deferred/2`, over a list of held capabilities. |
| `Cap.Testing` | A sweep for doors that declare no `authorize/0`. |
| `Cap.Credo.NoCatchAllInfoMapping` | A Credo check for a message mapping that skips everything. |

Cap knows nothing about users, sessions, roles or tenants, and reads no
application configuration. Everything it needs comes through the host.

## Guides

1. [Getting started](guides/getting_started.md): the registry, the host and the first door.
2. [Controllers](guides/controllers.md)
3. [LiveViews](guides/live_views.md)
4. [LiveComponents](guides/live_components.md)
5. [Security rules](guides/security.md): what the engine guarantees and what stays the application's job.
6. [Testing](guides/testing.md)

## Requirements

Phoenix, Phoenix LiveView, Plug and Telemetry. Credo is optional and needed
only for the Credo check.

## Installation

Cap is not on Hex yet. Depend on a tag of this repository:

```elixir
def deps do
  [
    {:cap, git: "https://github.com/allocator-one/cap.git", tag: "v0.1.2"}
  ]
end
```

## Development

```sh
mix deps.get
mix test
mix format --check-formatted
```

Versions follow [the changelog](CHANGELOG.md). A release is a `vX.Y.Z` tag on
`main` with the same version in `mix.exs`.

## Licence

MIT. See [LICENSE](LICENSE).
