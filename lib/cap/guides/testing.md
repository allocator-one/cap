# Testing

## A door

Test a door through the door: request the action or mount the LiveView as a
principal who lacks the capability and assert the denial, then as one who
holds it.

```elixir
test "a member cannot delete a post", %{conn: conn} do
  {:ok, view, _html} = conn |> log_in(member) |> live(~p"/posts/#{post}")

  assert render_click(view, "delete") =~ "You are not authorized"
  assert Posts.get_post!(post.id)
end
```

For a LiveComponent, target the component's element so the event takes the
path the browser's would.

## The host

`capabilities/2` is a pure function of a context and a principal. Test it
directly, one case per rule, including the ones that hold nothing:

```elixir
test "an author manages their own post" do
  held = MyAppWeb.Authorization.capabilities(post, author)

  assert Cap.has_capability?(~CAP(manage_post), held)
  refute Cap.has_capability?(~CAP(manage_post), MyAppWeb.Authorization.capabilities(post, reader))
end
```

`Cap.has_capability?/2` evaluates deferred capabilities, so the test reads
the same whether a rule is deferred or not.

## Coverage: no door without `authorize/0`

Cap passes a module without `authorize/0` through unchecked.
`Cap.Testing.authorize_coverage/2` finds those modules: the LiveViews and
controllers a router reaches and the LiveComponents that handle events.

```elixir
defmodule MyAppWeb.AuthorizeCoverageTest do
  use ExUnit.Case, async: true

  # Each exception says why the module may go without authorize/0.
  @exceptions %{
    MyAppWeb.SessionController => "serves sign-in itself",
    MyAppWeb.PageLive => "public marketing page"
  }

  test "every door declares authorize/0 or is a listed exception" do
    coverage = Cap.Testing.authorize_coverage(MyAppWeb.Router, otp_app: :my_app, exceptions: @exceptions)

    assert coverage.live_views.unlisted == []
    assert coverage.controllers.unlisted == []
    assert coverage.components.unlisted == []
    assert coverage.stale == [], "these exceptions are no longer needed"
  end
end
```

Modules are read from their compiled files and not loaded, so the test is
fast.

## Compile-time validation

A test that a bad `authorize/0` fails the build defines the module inside
`assert_raise`:

```elixir
assert_raise ArgumentError, ~r/No authorization mapping for event "rename"/, fn ->
  defmodule BadLive do
    use MyAppWeb, :live_view
    ...
  end
end
```

## Credo

Add the check for catch-all message mappings to `.credo.exs`:

```elixir
{Cap.Credo.NoCatchAllInfoMapping, []}
```

## Telemetry in tests

Telemetry handlers are global, and a handler runs in the process that
decided. A controller test decides in the test process, but a LiveView or a
LiveComponent decides in its own, so a filter on `self()` drops its events.
A test that attaches a handler to `[:cap, :authorize, ...]` should instead
match on what the test created, such as the event's `:principal`, or
concurrent tests will see each other's decisions.
