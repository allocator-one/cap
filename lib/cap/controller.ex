defmodule Cap.Controller do
  @moduledoc """
  Authorization for a Phoenix controller.

      defmodule MyAppWeb.ItemController do
        use Phoenix.Controller, formats: [:html]
        use Cap.Controller, host: MyAppWeb.Authorization, router: MyAppWeb.Router

        import MyApp.Capabilities, only: [sigil_CAP: 2]

        @impl Cap.Controller
        def authorize do
          %{
            context: %{
              default: &context/3,
              item: &item_context/3
            },
            redirect_path: "/unauthorized",
            action_mappings: %{
              index: %{default: ~CAP(read)},
              show: %{item: ~CAP(read)},
              create: %{default: ~CAP(write)},
              update: %{item: ~CAP(write)},
              delete: %{item: ~CAP(write)}
            }
          }
        end

        defp context(_action, conn, _params), do: conn.assigns.current_org
        defp item_context(_action, _conn, params), do: Items.get_item!(params["id"])
      end

  `use Cap.Controller` declares the behaviour, adds `Cap.Controller.Plug` at
  that point of the controller's pipeline, and validates `authorize/0` when the
  controller compiles. Put it after `use Phoenix.Controller` and after any plug
  that must run before authorization.

  ## Options of `use`

  - `host` - Required. The application's `Cap.Host`. Leaving it out is a
    compile error.
  - `router` - Required. The router that routes to this controller, or
    `false`. With a router, an action it reaches and `action_mappings` does
    not name fails compilation. `router: false` skips that check, and the
    same omission then raises on the first request to the action. Leaving
    the option out is a compile error, so the check is never skipped by
    accident.

    The controller depends on the router at runtime only, so a router change
    does not recompile every controller. The cost: the check runs when the
    controller compiles, which a full build always does and an incremental
    build does only if the controller itself changed. A route added to an
    unchanged controller is therefore caught by the next full build, and until
    then by the plug, which raises on an action without a mapping instead of
    running it.

  ## Configuration returned by `authorize/0`

  - `context` - Required. Map of context functions.
  - `action_mappings` - Required. Map of controller action atoms to capability maps.
  - `redirect_path` - Optional. Path to redirect on access denial, or a 0-arity or
    2-arity function (receives conn and params) that returns a path or a
    `{path, level, message}` tuple to override the default flash level and message.
    `level` must be one of `:error`, `:warning`, `:info`, `:success`.
    If not provided, a denial is a 404.
  - `authorized_action` - Optional. A 4-arity function (conn, action, contexts, required
    capabilities) called once an action passed its check; it returns the conn, so it can
    register what to record about the request once its response is known.
  - `assigns_key` - Optional. The key under which context values are assigned. Defaults to `:authz`.
  - `denial_response` - Optional. Read by the host's `c:Cap.Host.deny/3`, which decides how
    a denial looks. The default host answers `:json` with a JSON 404; an application's
    host may define more values and lists them in `c:Cap.Host.denial_responses/0`. A value
    the host does not list fails compilation. A door that sets it is not redirected: its
    `redirect_path` is not resolved.

  ## Context functions

  A context function receives `(action, conn, params)` and returns the context:
  the organization, record or other term the action touches. The context is
  passed to the host's `c:Cap.Host.capabilities/2` to learn what the principal
  holds there.

  Context functions run on every request, so each check sees fresh data.

  ## Mapping values

  - `%{context_key: ~CAP(capability ...)}` - Map of context keys to required capabilities.
    - Each context key must have a function in the `context` map.
    - All listed capabilities must be held for the action to run.
  - `:skip` - Allow without authorization.

  Simple capability check using the default context:

      action_mappings: %{
        index: %{default: ~CAP(read)},
        create: %{default: ~CAP(write)}
      }

  Several contexts for one action:

      action_mappings: %{
        update: %{default: ~CAP(write), item: ~CAP(write)}
      }
  """

  @type flash_level() :: :error | :warning | :info | :success
  @type redirect_result() ::
          String.t()
          | {String.t(), flash_level(), String.t()}
  @type redirect_path_fn() :: (-> redirect_result()) | (term(), term() -> redirect_result())

  @type capabilities() :: [Cap.Capability.t()]

  @type authorization_config :: %{
          required(:context) => %{atom() => function()},
          required(:action_mappings) => %{atom() => :skip | %{atom() => capabilities()}},
          optional(:redirect_path) => redirect_path_fn() | String.t(),
          optional(:denial_response) => term(),
          optional(:assigns_key) => atom(),
          optional(:authorized_action) => (Plug.Conn.t(), atom(), map(), map() -> Plug.Conn.t())
        }

  @doc "The controller's authorization configuration. See the module documentation."
  @callback authorize() :: authorization_config()

  @optional_callbacks [authorize: 0]

  @doc false
  defmacro __using__(opts) do
    # Expanded as if inside a function, so naming the host and the router here
    # gives the controller a runtime dependency on them, not a compile-time one.
    opts = Macro.expand_literals(opts, %{__CALLER__ | function: {:authorize, 0}})

    host =
      case Keyword.keyword?(opts) and Keyword.fetch(opts, :host) do
        {:ok, host} when is_atom(host) and host not in [nil, true, false] ->
          host

        _missing ->
          raise ArgumentError, """
          use Cap.Controller needs the application's Cap.Host module in #{inspect(__CALLER__.module)}:

              use Cap.Controller, host: MyAppWeb.Authorization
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
          use Cap.Controller needs to know the router in #{inspect(__CALLER__.module)}:

              use Cap.Controller, host: MyAppWeb.Authorization, router: MyAppWeb.Router

          With the router, a action it reaches in this controller and authorize/0 does not map
          fails compilation. To go without that check, say so:

              use Cap.Controller, host: MyAppWeb.Authorization, router: false
          """
      end

    quote do
      @behaviour Cap.Controller

      @cap_router unquote(router)
      @cap_host unquote(host)
      @after_compile {Cap.CompileTimeValidation, :__controller__}

      plug Cap.Controller.Plug, host: unquote(host)
    end
  end
end
