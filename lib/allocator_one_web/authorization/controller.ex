defmodule AllocatorOneWeb.Authorization.Controller do
  @moduledoc """
  Behaviour for controllers that implement authorization.

  ## Usage

      @impl AllocatorOneWeb.Authorization.Controller
      def authorize do
        %{
          context: %{
            default: &context/3,
            item: &item_context/3
          },
          redirect_path: ~p"/unauthorized",
          action_mappings: %{
            index: %{default: [:read]},
            show: %{item: [:read]},
            create: %{default: [:write]},
            update: %{item: [:write]},
            delete: %{item: [:write]}
          }
        }
      end

      defp context(_action, conn, _params) do
        conn.assigns.current_org
      end

      defp item_context(_action, _conn, params) do
        Items.get_item!(params["id"])
      end

  ## Options

  - `context` - Required. Map of context functions.
  - `action_mappings` - Required. Map of controller action atoms to capability maps.
  - `redirect_path` - Optional. Path to redirect on access denial, or function that
    receives the conn and returns the path. If not provided, returns 404.

  ## Context Functions

  Context functions are called to build the context passed to the capabilities system:

  - `context`: receives `(action, conn, params)` and returns a context value.

  The context value is passed to `AllocatorOne.Authorization.Capabilities.get_user_capabilities/2`
  to determine what capabilities the user has in that context.

  ## Mapping Values

  For `action_mappings`:

  - `%{context_key: [:capability, ...]}` - Map of context keys to required capabilities.
    - Each context key must have a corresponding function in the context map.
    - All listed capabilities must be present for authorization to succeed.
  - `:skip` - Allow without authorization.

  ## Examples

  Simple capability check using default context:

      action_mappings: %{
        index: %{default: [:read]},
        create: %{default: [:write]}
      }

  Resource-based check using item context:

      action_mappings: %{
        show: %{item: [:read]},
        update: %{item: [:write]}
      }

  Multiple context checks:

      action_mappings: %{
        update: %{default: [:write], item: [:write]}
      }

  ## Data Freshness

  Context functions are called for every controller action, ensuring authorization checks use
  fresh data. The capabilities system determines what actions the user can perform based
  on the current context.
  """

  @type authorization_config :: %{
          required(:context) => %{atom() => function()},
          required(:action_mappings) => %{atom() => :skip | %{atom() => [atom()]}},
          optional(:redirect_path) => function() | String.t()
        }

  @callback authorize() :: authorization_config()

  @optional_callbacks [authorize: 0]
end
