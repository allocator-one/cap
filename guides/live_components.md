# LiveComponents

An event sent with `phx-target={@myself}` reaches the component and nothing
else: the LiveView's hooks never see it. A component that handles events
therefore declares its own `authorize/0`.

```elixir
defmodule MyAppWeb.ItemComponent do
  use Phoenix.LiveComponent
  use Cap.LiveComponent, host: MyAppWeb.Authorization, principal_assign: :current_user

  import MyApp.Capabilities, only: [sigil_CAP: 2]

  @impl Cap.LiveComponent
  def authorize do
    %{
      event_context: %{item: fn socket, _params -> Items.get_item!(socket.assigns.item.id) end},
      event_mappings: %{"delete" => %{item: ~CAP(write)}, "expand" => :skip}
    }
  end

  @impl Phoenix.LiveComponent
  def handle_event("delete", _params, socket), do: ...
  def handle_event("expand", _params, socket), do: ...
end
```

`use Cap.LiveComponent` wraps the component's `handle_event/3`. The wrapper
checks the event and calls the component's own clause only when the
principal holds what the event requires. As in a LiveView, an event without
a mapping raises `Cap.UnmappedEvent`, a handled event without a mapping
fails compilation, and every clause must match its event name literally.

As in a LiveView, an event context loads the record again by the id of the one
in the assigns (`Items.get_item!(socket.assigns.item.id)`) instead of
returning the assign, which is the record as the parent last passed it.

## The principal

A component has its own assigns and sees only what its parent passes.

- With `principal_assign: :current_user`, the principal is that assign. The
  parent passes it (`current_user={@current_user}`), and Cap keeps it on the
  component's socket across updates, even when the component's `update/2`
  copies assigns selectively. An authorized component rendered without it
  raises at its first update, unless `validate_principal: false`.
- Without `principal_assign`, the principal is the host's `principal/1` of
  the component's socket.

Never authorize a component against an assign the browser can influence. The
principal comes from the parent LiveView, which got it from the session.

## Denials

A denied event is handed to the host's `deny/3` as `:component_event`, with
the component as `:module` and the LiveView it is rendered in as `:view`.
The default host puts a flash on the component's socket, which only shows if
the component renders its own flash. An application that shows messages
elsewhere (a toast on the page, say) overrides `deny/3` for this kind.

## A component without events

A component that only renders what its authorized parent loaded needs no
`authorize/0`. Give it one as soon as it gains a `handle_event/3`.

See `Cap.LiveComponent` for every option, and `Cap.LiveComponent.Hooks` for
wiring the wrapper from an application's own `@before_compile` callback.
