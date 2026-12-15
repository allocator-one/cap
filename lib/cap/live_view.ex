defmodule Cap.LiveView do
  @moduledoc """
  Authorization for a Phoenix LiveView: its live actions, events and messages.

      defmodule MyAppWeb.ItemLive do
        use Phoenix.LiveView
        use Cap.LiveView, host: MyAppWeb.Authorization, router: MyAppWeb.Router

        import MyApp.Capabilities, only: [sigil_CAP: 2]

        @impl Cap.LiveView
        def authorize do
          %{
            redirect_path: "/unauthorized",
            live_action_context: %{
              default: &live_action_context/3,
              item: &item_context/3
            },
            live_action_mappings: %{
              # a route without a live action has `nil`
              nil: %{default: ~CAP(read)},
              index: %{default: ~CAP(read)},
              show: %{item: ~CAP(read)},
              edit: %{item: ~CAP(write)}
            },
            event_context: %{
              default: &event_context/2,
              item: &item_event_context/2
            },
            event_mappings: %{
              "delete" => %{item: ~CAP(write)}
            },
            info_context: %{
              default: &info_context/2
            },
            info_mapping: &info_mapping/1
          }
        end

        defp live_action_context(socket, _live_action, _params), do: socket.assigns.current_org
        defp item_context(_socket, _live_action, params), do: Items.get_item!(params["id"])
        defp event_context(socket, _params), do: socket.assigns.current_org
        defp item_event_context(socket, _params), do: Items.get_item!(socket.assigns.item.id)
        defp info_context(socket, _message), do: socket.assigns.current_org

        defp info_mapping({:item_updated, _item}), do: %{default: ~CAP(read)}
      end

  `use Cap.LiveView` declares the behaviour, mounts `Cap.LiveView.Hooks` at
  that point of the LiveView's `on_mount` chain, and validates `authorize/0`
  when the LiveView compiles: every `handle_event/3` clause must match its
  event name literally and have a mapping, and a LiveView with `handle_info/2`
  must have an `info_mapping`. Put it after `use Phoenix.LiveView` and after
  any hook that must see an event or a message before authorization.

  ## Options of `use`

  - `host` - Required. The application's `Cap.Host`. Leaving it out is a
    compile error.
  - `router` - Required. The router that routes to this LiveView, or
    `false`. With a router, a live action it reaches and
    `live_action_mappings` does not name fails compilation. `router: false`
    skips that check, and the same omission then raises when the page is
    opened. Leaving the option out is a compile error. As in
    `Cap.Controller`, the router is a runtime dependency, so the check runs
    when the LiveView itself compiles.

  ## Configuration returned by `authorize/0`

  - `redirect_path` - Required. Path to redirect on access denial, or a 0-arity or 2-arity function (receives socket and params) that returns a path or a `{path, level, message}` tuple to override the default flash level and message. `level` must be one of `:error`, `:warning`, `:info`, `:success`.
  - `live_action_context` - Required if `live_action_mappings` present. Map of context functions.
  - `live_action_mappings` - Optional. Map of `live_action` atoms to capability maps.
  - `event_context` - Required if `event_mappings` present. Map of context functions.
  - `event_mappings` - Optional. Map of event name strings to capability maps.
  - `info_context` - Required if `info_mapping` present. Map of context functions.
  - `info_mapping` - Optional. A 1-arity function `(message) -> capability_map | :skip` for `handle_info`.
  - `assigns_key` - Optional. The key under which context values are assigned. Defaults to `:authz`.
  - `authorized_event` - Optional. A 4-arity function (socket, event, contexts, required
    capabilities) called once an event passed its check, to record what an authorized
    caller is about to do.

  ## Context Functions

  Context functions are called to build the context passed to the capabilities system:

  - `live_action_context`: receives `(socket, live_action, params)` and returns a context value.
  - `event_context`: receives `(socket, params)` and returns a context value.
  - `info_context`: receives `(socket, message)` and returns a context value.

  The context value is passed to the host's `c:Cap.Host.capabilities/2` to learn what
  the principal holds in that context.

  ## Mapping Values

  For `live_action_mappings` and `event_mappings`:

  - `%{context_key: ~CAP(capability ...)}` - Map of context keys to required capabilities.
    - Each context key must have a corresponding function in the context map.
    - All listed capabilities must be present for authorization to succeed.
  - `:skip` - Allow without authorization.

  For `info_mapping`:

  - `%{context_key: ~CAP(capability ...)}` - Map of context keys to required capabilities.
  - `:skip` - Allow the message through without authorization.

  ## Examples

  Simple capability check using default context:

      live_action_mappings: %{
        index: %{default: ~CAP(read)},
        new: %{default: ~CAP(write)}
      }

  Resource-based check using item context:

      live_action_mappings: %{
        show: %{item: ~CAP(read)},
        edit: %{item: ~CAP(write)}
      }

  Multiple context checks:

      event_mappings: %{
        "save" => %{default: ~CAP(write), item: ~CAP(write)}
      }

  ## Data freshness

  Context functions run on every `handle_params`, `handle_event` and `handle_info`,
  so each check sees fresh data.
  """

  @type flash_level() :: :error | :warning | :info | :success
  @type redirect_result() ::
          String.t()
          | {String.t(), flash_level(), String.t()}
  @type redirect_path_fn() :: (-> redirect_result()) | (term(), term() -> redirect_result())

  @type capabilities() :: [Cap.Capability.t()]

  @type authorization_config :: %{
          required(:redirect_path) => redirect_path_fn() | String.t(),
          optional(:live_action_context) => %{atom() => function()},
          optional(:live_action_mappings) => %{atom() => :skip | %{atom() => capabilities()}},
          optional(:event_context) => %{atom() => function()},
          optional(:event_mappings) => %{String.t() => :skip | %{atom() => capabilities()}},
          optional(:info_context) => %{atom() => function()},
          optional(:info_mapping) => (term() -> :skip | %{atom() => capabilities()}),
          optional(:assigns_key) => atom(),
          optional(:authorized_event) => (term(), String.t(), map(), map() -> any())
        }

  @doc "The LiveView's authorization configuration. See the module documentation."
  @callback authorize() :: authorization_config()

  @optional_callbacks [authorize: 0]

  @doc false
  defmacro __using__(opts) do
    # Expanded as if inside a function, so naming the host and the router here
    # gives the LiveView a runtime dependency on them, not a compile-time one.
    opts = Macro.expand_literals(opts, %{__CALLER__ | function: {:authorize, 0}})

    host =
      case Keyword.keyword?(opts) and Keyword.fetch(opts, :host) do
        {:ok, host} when is_atom(host) and host not in [nil, true, false] ->
          host

        _missing ->
          raise ArgumentError, """
          use Cap.LiveView needs the application's Cap.Host module in #{inspect(__CALLER__.module)}:

              use Cap.LiveView, host: MyAppWeb.Authorization
          """
      end

    # No default: leaving the router out would skip the routed-door check
    # without a word, so opting out has to be written.
    router =
      case Keyword.fetch(opts, :router) do
        {:ok, false} ->
          nil

        {:ok, router} when is_atom(router) and router not in [nil, true] ->
          router

        _missing ->
          raise ArgumentError, """
          use Cap.LiveView needs to know the router in #{inspect(__CALLER__.module)}:

              use Cap.LiveView, host: MyAppWeb.Authorization, router: MyAppWeb.Router

          With the router, a live action it reaches in this LiveView and authorize/0 does not map
          fails compilation. To go without that check, say so:

              use Cap.LiveView, host: MyAppWeb.Authorization, router: false
          """
      end

    quote do
      @behaviour Cap.LiveView

      Module.register_attribute(__MODULE__, :_auth_event_handlers, accumulate: true)
      Module.register_attribute(__MODULE__, :_auth_has_handle_info?, [])

      @cap_router unquote(router)
      @on_definition Cap.CompileTimeValidation
      @after_compile {Cap.CompileTimeValidation, :__live_view__}

      on_mount {Cap.LiveView.Hooks, unquote(host)}
    end
  end
end
