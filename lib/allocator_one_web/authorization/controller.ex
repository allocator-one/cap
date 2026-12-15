defmodule AllocatorOneWeb.Authorization.Controller do
  @moduledoc """
  Behaviour for controllers that implement authorization. The engine is
  `Cap.Controller`; this module is the name the application's controllers
  implement and the place its own `denial_response` values are documented.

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
            index: %{default: ~CAP(read)},
            show: %{item: ~CAP(read)},
            create: %{default: ~CAP(write)},
            update: %{item: ~CAP(write)},
            delete: %{item: ~CAP(write)}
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
  - `redirect_path` - Optional. Path to redirect on access denial, or a 0-arity or
    2-arity function (receives conn and params) that returns a path or a
    `{path, level, message}` tuple to override the default flash level and message.
    `level` must be one of `:error`, `:warning`, `:info`, `:success`.
    If not provided, returns 404.
  - `authorized_action` - Optional. A 4-arity function (conn, action, contexts, required
    capabilities) called once an action passed its check; it returns the conn, so it can
    register what to record about the request once its response is known.
  - `assigns_key` - Optional. The key under which context values are assigned. Defaults to `:authz`.
  - `denial_response` - Optional. Set to `:json` for a stable JSON 404 response, or
    `{:json, :forbidden}` for a JSON 403 where an API's contract answers unknown and
    forbidden records alike with 403 (the iOS data room API), or `{:json, :not_found_envelope}`
    for a product API door whose denial must read as a missing record: the API's own error
    envelope (`AllocatorOneInfraoneApi.Errors`) as a 404, so no body tells the two apart.
    Any other value fails compilation: the values are the ones
    `AllocatorOneWeb.Authorization.Host.denial_responses/0` lists.

  ## Context Functions

  Context functions are called to build the context passed to the capabilities system:

  - `context`: receives `(action, conn, params)` and returns a context value.

  The context value is passed to `AllocatorOne.Authorization.Capabilities.get_user_capabilities/2`
  to determine what capabilities the user has in that context.

  ## Mapping Values

  For `action_mappings`:

  - `%{context_key: ~CAP(capability ...)}` - Map of context keys to required capabilities.
    - Each context key must have a corresponding function in the context map.
    - All listed capabilities must be present for authorization to succeed.
  - `:skip` - Allow without authorization.

  ## Examples

  Simple capability check using default context:

      action_mappings: %{
        index: %{default: ~CAP(read)},
        create: %{default: ~CAP(write)}
      }

  Resource-based check using item context:

      action_mappings: %{
        show: %{item: ~CAP(read)},
        update: %{item: ~CAP(write)}
      }

  Multiple context checks:

      action_mappings: %{
        update: %{default: ~CAP(write), item: ~CAP(write)}
      }

  ## Data Freshness

  Context functions are called for every controller action, ensuring authorization checks use
  fresh data. The capabilities system determines what actions the user can perform based
  on the current context.
  """

  @type authorization_config :: Cap.Controller.authorization_config()

  @callback authorize() :: authorization_config()

  @optional_callbacks [authorize: 0]
end
