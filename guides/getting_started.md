# Getting started

Wiring Cap into a Phoenix application takes three things: a registry of
capabilities, a host, and an `authorize/0` in each door.

## 1. Declare the capabilities

```elixir
defmodule MyApp.Capabilities do
  use Cap.Registry, capabilities: [:view_post, :manage_post, :manage_members]
end
```

The module gets a `~CAP` sigil. `~CAP(view_post manage_post)` is a list of
`Cap.Capability` structs, and a name the registry does not declare fails the
compilation of the module that wrote it. Import the sigil wherever
capabilities are written:

```elixir
import MyApp.Capabilities, only: [sigil_CAP: 2]
```

Every module that uses the sigil depends on the registry at compile time, so
keep the registry free of references to the rest of the application.

A capability names one kind of thing a principal may do (`manage_post`), not
a role. Roles, plans and ownership are how the application decides who holds
it.

## 2. Implement the host

The host is the one place Cap meets the application's users and rules.

```elixir
defmodule MyAppWeb.Authorization do
  use Cap.Host

  import MyApp.Capabilities, only: [sigil_CAP: 2]

  @impl Cap.Host
  def principal(conn_or_socket), do: conn_or_socket.assigns[:current_user]

  @impl Cap.Host
  def capabilities(%Post{} = post, %User{} = user) do
    ~CAP(view_post) ++
      Cap.deferred(~CAP(manage_post), fn -> post.author_id == user.id end)
  end

  def capabilities(_context, _principal), do: []
end
```

- `principal/1` reads who is acting from the conn or the socket. Cap passes
  the result to `capabilities/2` unchanged, `nil` for a visitor included.
- `capabilities/2` returns what that principal holds in a context, as one
  flat list. It runs on every check, so a revoked right shows on the next
  one. End with a clause that returns `[]`: a context or a principal the host
  does not know holds nothing.
- `Cap.deferred/2` puts a capability behind a predicate that runs only if
  the capability is checked. Use it for a decision that costs a query. Only
  a predicate that returns exactly `true` grants.

`use Cap.Host` also defines `deny/3`, which answers a denial: a redirect with
a flash where the door names a `redirect_path`, a 404 otherwise, and a flash
for a denied event. Override it to render denials the application's way; see
`Cap.Host` for what each kind of door needs back.

## 3. Declare a door

```elixir
defmodule MyAppWeb.PostController do
  use Phoenix.Controller, formats: [:html]
  use Cap.Controller, host: MyAppWeb.Authorization, router: MyAppWeb.Router

  import MyApp.Capabilities, only: [sigil_CAP: 2]

  @impl Cap.Controller
  def authorize do
    %{
      context: %{post: fn _action, _conn, params -> Posts.get_post!(params["id"]) end},
      redirect_path: "/posts",
      action_mappings: %{
        show: %{post: ~CAP(view_post)},
        update: %{post: ~CAP(manage_post)}
      }
    }
  end

  def show(conn, _params), do: render(conn, :show, post: conn.assigns.authz.post)
end
```

`authorize/0` returns the door's configuration:

- a map of **context functions**, each loading what the door touches;
- **mappings** from each action or event to the capabilities it requires,
  per context key. `:skip` opens a door on purpose.

On each request Cap runs the context functions the mapping names, asks the
host what the principal holds in each context, and requires every listed
capability. The loaded contexts are assigned under `:authz`, so the action
uses the record the check was made against instead of loading it again.

The guides for [controllers](controllers.md), [LiveViews](live_views.md) and
[LiveComponents](live_components.md) cover each kind of door.

## 4. Observe decisions

Every decision is a telemetry event: `[:cap, :authorize, :allow]` and
`[:cap, :authorize, :deny]`, with the `:kind` of door, its `:module`, the
`:principal`, and the action or event. Attach a handler to log denials or to
tag error reports with what the principal holds. The payload of a message a
LiveView received is never put into telemetry.

## Wiring through a shared macro

Most applications `use` their own web module in every door. Put Cap there so
no door can forget it:

```elixir
def live_view do
  quote do
    use Phoenix.LiveView
    use Cap.LiveView, host: MyAppWeb.Authorization, router: MyAppWeb.Router
    import MyApp.Capabilities, only: [sigil_CAP: 2]
  end
end
```

A door that `use`s Cap and defines no `authorize/0` is passed through
unchecked. [Testing](testing.md) shows how to fail the build for those.
