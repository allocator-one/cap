defmodule AllocatorOneWeb.Authorization.LiveView do
  @moduledoc """
  Behaviour for LiveViews that implement authorization.

  ## Usage

      @impl AllocatorOneWeb.Authorization.LiveView
      def authorize do
        %{
          redirect_path: ~p"/unauthorized",
          live_action_context: %{
            default: &live_action_context/3,
            item: &fetch_item/3
          },
          live_action_mappings: %{
            # in case live_action is not defined you can use `nil` as key
            nil: %{default: ~CAP(read)},
            index: %{default: ~CAP(read)},
            show: %{item: ~CAP(read)},
            edit: %{item: ~CAP(write)}
          },
          event_context: %{
            default: &default_event_context/2,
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

      defp live_action_context(socket, _live_action, _params) do
        socket.assigns.current_org
      end

      defp default_event_context(socket, _params) do
        socket.assigns.current_org
      end

      defp info_context(socket, _msg) do
        socket.assigns.current_org
      end

      defp item_context(socket, _live_action, params) do
        Items.get_item!(params["id"])
      end

      defp item_event_context(socket, _params) do
        Repo.reload!(socket.assigns.item)
      end

      defp info_mapping({:item_updated, _item}), do: %{default: ~CAP(read)}

  ## Options

  - `redirect_path` - Required. Path to redirect on access denial, or a 0-arity or 2-arity function (receives socket and params) that returns a path or a `{path, level, message}` tuple to override the default flash level and message. `level` must be one of `:error`, `:warning`, `:info`, `:success`.
  - `live_action_context` - Required if `live_action_mappings` present. Map of context functions.
  - `live_action_mappings` - Optional. Map of `live_action` atoms to capability maps.
  - `event_context` - Required if `event_mappings` present. Map of context functions.
  - `event_mappings` - Optional. Map of event name strings to capability maps.
  - `info_context` - Required if `info_mapping` present. Map of context functions.
  - `info_mapping` - Optional. A 1-arity function `(message) -> capability_map | :skip` for `handle_info`.
  - `assigns_key` - Optional. The key under which context values are assigned. Defaults to `:authz`.

  ## Context Functions

  Context functions are called to build the context passed to the capabilities system:

  - `live_action_context`: receives `(socket, live_action, params)` and returns a context value.
  - `event_context`: receives `(socket, params)` and returns a context value.
  - `info_context`: receives `(socket, message)` and returns a context value.

  The context value is passed to `AllocatorOne.Authorization.Capabilities.get_user_capabilities/2`
  to determine what capabilities the user has in that context.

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

  ## Data Freshness

  Context functions are called on every `handle_params`, `handle_event`, and `handle_info`,
  ensuring authorization checks use fresh data. The capabilities system determines what
  actions the user can perform based on the current context.
  """

  @type flash_level() :: :error | :warning | :info | :success
  @type redirect_result() ::
          String.t()
          | {String.t(), flash_level(), String.t()}
  @type redirect_path_fn() :: (-> redirect_result()) | (term(), term() -> redirect_result())

  @type capabilities() :: [AllocatorOne.Authorization.Cap.Capability.t()]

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

  @callback authorize() :: authorization_config()

  @optional_callbacks [authorize: 0]
end
