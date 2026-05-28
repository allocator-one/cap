defmodule AllocatorOneWeb.Authorization.LiveComponent do
  @moduledoc """
  Behaviour for LiveComponents that implement authorization.

  ## Usage

      @impl AllocatorOneWeb.Authorization.LiveComponent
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

      defp event_context(socket, _params) do
        socket.assigns.current_org
      end

      defp item_context(socket, _params) do
        socket.assigns.item
      end

  ## Options

  - `event_context` - Required. Map of context functions.
  - `event_mappings` - Required. Map of event name strings to capability maps.

  ## Context Functions

  Context functions are called to build the context passed to the capabilities system:

  - `event_context`: receives `(socket, params)` and returns a context value.

  The context value is passed to `AllocatorOne.Authorization.Capabilities.get_user_capabilities/2`
  to determine what capabilities the user has in that context.

  ## Mapping Values

  For `event_mappings`:

  - `%{context_key: ~CAP(capability ...)}` - Map of context keys to required capabilities.
    - Each context key must have a corresponding function in the event_context map.
    - All listed capabilities must be present for authorization to succeed.
  - `:skip` - Allow the event without authorization.

  ## Examples

  Simple capability check using default context:

      event_mappings: %{
        "view" => %{default: ~CAP(read)},
        "create" => %{default: ~CAP(write)}
      }

  Resource-based check using item context:

      event_mappings: %{
        "delete" => %{item: ~CAP(write)},
        "edit" => %{item: ~CAP(write)}
      }

  Multiple context checks:

      event_mappings: %{
        "save" => %{default: ~CAP(write), item: ~CAP(write)}
      }

  ## Data Freshness

  Context functions are called on every `handle_event`, ensuring authorization checks use
  fresh data. The capabilities system determines what actions the user can perform based
  on the current context.
  """

  @type capabilities() :: [AllocatorOne.Authorization.Cap.Capability.t()]

  @type authorization_config :: %{
          required(:event_context) => %{atom() => function()},
          required(:event_mappings) => %{String.t() => :skip | %{atom() => capabilities()}}
        }

  @callback authorize() :: authorization_config()

  @optional_callbacks [authorize: 0]
end
