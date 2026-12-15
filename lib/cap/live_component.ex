defmodule Cap.LiveComponent do
  @moduledoc """
  Authorization for the events of a Phoenix LiveComponent.

      defmodule MyAppWeb.ItemComponent do
        use Phoenix.LiveComponent
        use Cap.LiveComponent, host: MyAppWeb.Authorization

        import MyApp.Capabilities, only: [sigil_CAP: 2]

        @impl Cap.LiveComponent
        def authorize do
          %{
            event_context: %{
              default: &event_context/2,
              item: &item_context/2
            },
            event_mappings: %{
              "delete" => %{item: ~CAP(write)},
              "toggle" => %{default: ~CAP(read)},
              "expand" => :skip
            }
          }
        end

        defp event_context(socket, _params), do: socket.assigns.current_org
        defp item_context(socket, _params), do: Items.get_item!(socket.assigns.item.id)
      end

  `use Cap.LiveComponent` declares the behaviour, wraps the component's
  `handle_event/3` so every event is checked before its clause runs, and
  validates `authorize/0` when the component compiles. A component without
  `authorize/0` is left as it is. See `Cap.LiveComponent.Hooks` for what the
  wrapper does on each event.

  A LiveView's hooks do not see a component's events: an event with
  `phx-target={@myself}` reaches the component only, so a component that
  handles events declares its own `authorize/0`.

  ## Options of `use`

  - `host` - Required. The application's `Cap.Host`. Leaving it out is a
    compile error.
  - `principal_assign` - Optional. The assign that holds the component's
    principal, such as `:current_user`. A component has its own assigns and
    sees only what its parent passes, so with this option the principal is
    that assign, and the component keeps it across updates even when its
    `update/2` copies assigns selectively. Without it the principal is the
    host's `c:Cap.Host.principal/1` of the component's socket.
  - `validate_principal` - Optional, `true` by default, and read only with
    `principal_assign`. An authorized component whose parent did not pass the
    assign raises at its first update. With `false` it is checked as whatever
    the host makes of a `nil` principal.

  ## Configuration returned by `authorize/0`

  - `event_context` - Required. Map of context functions.
  - `event_mappings` - Required. Map of event names to capability maps.

  ## Context functions

  A context function receives `(socket, params)` and returns the context: the
  organization, record or other term the event touches. The context is passed
  to the host's `c:Cap.Host.capabilities/2` to learn what the principal holds
  there.

  Context functions run on every event, so each check sees fresh data.

  ## Mapping values

  - `%{context_key: ~CAP(capability ...)}` - Map of context keys to required capabilities.
    - Each context key must have a function in the `event_context` map.
    - All listed capabilities must be held for the event to run.
  - `:skip` - Allow the event without authorization.

  An event the component handles and `event_mappings` does not name fails
  compilation. `handle_event/3` clauses must match on the event name
  directly, so that every event the component handles is known.

  Several contexts for one event:

      event_mappings: %{
        "save" => %{default: ~CAP(write), item: ~CAP(write)}
      }
  """

  @type capabilities() :: [Cap.Capability.t()]

  @type authorization_config :: %{
          required(:event_context) => %{atom() => function()},
          required(:event_mappings) => %{String.t() => :skip | %{atom() => capabilities()}}
        }

  @doc "The component's authorization configuration. See the module documentation."
  @callback authorize() :: authorization_config()

  @optional_callbacks [authorize: 0]

  @doc false
  defmacro __using__(opts) do
    # Expanded as if inside a function, so naming the host here gives the
    # component a runtime dependency on it, not a compile-time one.
    opts = Macro.expand_literals(opts, %{__CALLER__ | function: {:authorize, 0}})

    host =
      case Keyword.keyword?(opts) and Keyword.fetch(opts, :host) do
        {:ok, host} when is_atom(host) and host not in [nil, true, false] ->
          host

        _missing ->
          raise ArgumentError, """
          use Cap.LiveComponent needs the application's Cap.Host module in #{inspect(__CALLER__.module)}:

              use Cap.LiveComponent, host: MyAppWeb.Authorization
          """
      end

    hook_opts = Keyword.take(opts, [:principal_assign, :validate_principal])

    quote do
      @behaviour Cap.LiveComponent

      Module.register_attribute(__MODULE__, :_auth_event_handlers, accumulate: true)

      @cap_live_component {unquote(host), unquote(hook_opts)}
      @on_definition Cap.CompileTimeValidation
      @before_compile Cap.LiveComponent.Wrapper
      @after_compile {Cap.CompileTimeValidation, :__live_component__}
    end
  end
end
