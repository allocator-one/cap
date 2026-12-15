defmodule Cap.LiveComponent.Hooks do
  @moduledoc """
  Authorizes a LiveComponent's events against its `authorize/0`.

  `use Cap.LiveComponent` registers `Cap.LiveComponent.Wrapper` as a
  `@before_compile` callback. For a component that defines `authorize/0` and
  `handle_event/3` it wraps `handle_event/3`: the wrapper calls this module,
  which checks the event and calls the component's own clause only when the
  principal holds what the event requires. See `Cap.LiveComponent` for the
  configuration.

  An event mapped to `:skip` runs unchecked, and an event without a mapping
  raises `Cap.UnmappedEvent`. A denial is handed to the host's
  `c:Cap.Host.deny/3` as `:component_event`, and the component's clause does
  not run.

  With `principal_assign`, every component's `update/2` (and `update_many/1`,
  where it defines one) is wrapped too, so the assign the parent passed stays
  on the component's socket whatever the component's own `update/2` copies.

  Each decision is a telemetry event, `[:cap, :authorize, :allow]` with
  `:capabilities` or `[:cap, :authorize, :deny]`, carrying `kind:
  :component_event`, the component as `:module`, the LiveView it is rendered
  in as `:view`, the `:event` and the `:principal`.
  """

  alias Cap.Authorizer

  @doc false
  def __keep_principal__(module, principal_assign, assigns, socket, validate?) do
    cond do
      Map.has_key?(assigns, principal_assign) ->
        Phoenix.Component.assign(socket, principal_assign, Map.fetch!(assigns, principal_assign))

      Map.has_key?(socket.assigns, principal_assign) ->
        socket

      validate? ->
        raise_missing_principal(module, principal_assign)

      true ->
        socket
    end
  end

  defp raise_missing_principal(module, principal_assign) do
    raise ArgumentError, """
    LiveComponent Validation Error: [#{inspect(module)}] #{principal_assign} missing.

    An authorized LiveComponent is checked against its `#{principal_assign}` assign.
    The parent must pass it:

        <.live_component
          module={#{inspect(module)}}
          id="..."
          #{principal_assign}={@#{principal_assign}}
        />
    """
  end

  @doc false
  def __authorize_event__(host, principal_assign, module, event, params, socket, super_fn) do
    authz_config = Authorizer.authorize_config(module)
    validate_config!(authz_config, module)

    %{event_mappings: event_mappings, event_context: event_context} = authz_config

    case Map.get(event_mappings, event) do
      nil ->
        raise_missing_event_mapping(socket, event, event_mappings)

      :skip ->
        super_fn.(event, params, socket)

      required_capabilities ->
        principal = principal(host, principal_assign, socket)

        case Authorizer.fetch_authorized_context(host, principal, required_capabilities, event_context, [
               socket,
               params
             ]) do
          {:ok, _contexts, current_capabilities} ->
            :telemetry.execute([:cap, :authorize, :allow], %{}, %{
              kind: :component_event,
              module: module,
              view: socket.view,
              event: event,
              capabilities: current_capabilities,
              principal: principal
            })

            super_fn.(event, params, socket)

          {:error, :missing_required_capabilities} ->
            raise_missing_event_mapping(socket, event, event_mappings)

          {:error, :missing_context, context_key} ->
            raise ArgumentError, """
            Missing event_context function with key #{inspect(context_key)} defined in #{inspect(event_context)}.
            """

          _ ->
            {:noreply,
             __deny_event__(host, socket, %{
               module: module,
               event: event,
               authorize: authz_config,
               principal: principal
             })}
        end
    end
  end

  # Also what a component that checks its own capabilities per event calls,
  # so its denial is reported and answered like any other.
  @doc false
  def __deny_event__(host, socket, %{module: module, event: event, authorize: authz_config, principal: principal}) do
    :telemetry.execute([:cap, :authorize, :deny], %{}, %{
      kind: :component_event,
      module: module,
      view: socket.view,
      event: event,
      principal: principal
    })

    host.deny(:component_event, socket, %{module: module, view: socket.view, event: event, authorize: authz_config})
  end

  defp principal(host, nil, socket), do: host.principal(socket)
  defp principal(_host, principal_assign, socket), do: socket.assigns[principal_assign]

  defp validate_config!(authz_config, module) do
    required_keys = [:event_mappings, :event_context]

    missing_keys =
      Enum.filter(required_keys, fn key ->
        not Map.has_key?(authz_config, key)
      end)

    if missing_keys != [] do
      raise_missing_config_keys(module, missing_keys)
    end
  end

  defp raise_missing_event_mapping(socket, event, existing_mappings) do
    module = socket.view
    existing_events = existing_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

    raise Cap.UnmappedEvent,
      module: module,
      event: event,
      message: """
      No authorization mapping for event #{inspect(event)} in #{inspect(module)}.

      Existing mappings: #{existing_events}

      To fix this, add a mapping in your authorize/0 callback:

          event_mappings: %{
            "#{event}" => %{default: ~CAP(write)},      # For simple capability checks
            # or
            "#{event}" => %{resource: ~CAP(write)},     # For resource-based checks
            # or
            "#{event}" => :skip                         # To skip authorization
          }
      """
  end

  defp raise_missing_config_keys(module, missing_keys) do
    missing_list = Enum.map_join(missing_keys, ", ", &inspect/1)

    raise ArgumentError, """
    Missing required authorization config keys #{missing_list} in #{inspect(module)}.

    Your authorize/0 callback must return a map with these required keys:

        def authorize do
          %{
            event_context: %{                       # Required: map of context functions
              default: fn socket, params -> ... end # Context function: (socket, params) -> context
            },
            event_mappings: %{                      # Required: event_name -> capability map
              "create" => %{default: ~CAP(write)},  # Simple capability check
              "delete" => %{resource: ~CAP(write)}, # Resource-based check
              "debug" => :skip                      # Skip authorization
            }
          }
        end
    """
  end
end
