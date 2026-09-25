defmodule AllocatorOneWeb.Authorization.LiveComponentHooks do
  @moduledoc """
  ATTENTION!!! This module MUST have ZERO aliases/imports to application modules.

  Every LiveComponent has a compile-time dependency on this module (via @before_compile).
  Any outgoing dependency would create a compile-connected cycle causing A LOT of file
  recompilations on every change. Use private functions with `Module.concat` for any
  application module references.

  ---

  Macro-based authorization for LiveComponent handle_event/3.

  Automatically included via `use AllocatorOneWeb, :live_component`.
  See `AllocatorOneWeb.Authorization.LiveComponent` for usage documentation.
  """
  use Gettext, backend: AllocatorOneWeb.Gettext

  require Logger

  defmacro __before_compile__(env) do
    if Module.defines?(env.module, {:authorize, 0}) and Module.defines?(env.module, {:handle_event, 3}) do
      quote do
        defoverridable handle_event: 3

        def handle_event(event, params, socket) do
          AllocatorOneWeb.Authorization.LiveComponentHooks.__authorize_event__(
            __MODULE__,
            event,
            params,
            socket,
            &super/3
          )
        end
      end
    end
  end

  @doc false
  def __authorize_event__(module, event, params, socket, super_fn) do
    authz_config = helpers_module().get_authz_config(module)
    validate_config!(authz_config, module)
    event_mappings = Map.fetch!(authz_config, :event_mappings)
    do_authorize_event(authz_config, event_mappings, event, params, socket, super_fn)
  end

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

  defp do_authorize_event(authz_config, event_mappings, event, params, socket, super_fn) do
    %{event_context: event_context} = authz_config

    case Map.get(event_mappings, event) do
      nil ->
        raise_missing_event_mapping(socket, event, event_mappings)

      :skip ->
        super_fn.(event, params, socket)

      required_capabilities ->
        case helpers_module().fetch_authorized_context(
               socket.assigns[:current_user],
               required_capabilities,
               event_context,
               [
                 socket,
                 params
               ]
             ) do
          {:ok, _contexts, _current_capabilities} ->
            super_fn.(event, params, socket)

          {:error, :missing_required_capabilities} ->
            raise_missing_event_mapping(socket, event, event_mappings)

          {:error, :missing_context, context_key} ->
            raise ArgumentError, """
            Missing event_context function with key #{inspect(context_key)} defined in #{inspect(event_context)}.
            """

          _ ->
            {:noreply, deny_event(socket)}
        end
    end
  end

  defp deny_event(socket) do
    Logger.warning("Authorization denied for component event",
      denied_module: socket.view,
      user_id: socket.assigns[:current_user] && socket.assigns.current_user.id
    )

    live_flash_module().notify(:error, gettext("You are not authorized to perform this action"))

    socket
  end

  defp raise_missing_event_mapping(socket, event, existing_mappings) do
    module = socket.view
    existing_events = existing_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

    raise unmapped_event_module(),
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

  defp helpers_module, do: Module.concat(["AllocatorOne", "Authorization", "Helpers"])
  defp live_flash_module, do: Module.concat(["AllocatorOneWeb", "LiveFlash"])
  defp unmapped_event_module, do: Module.concat(["AllocatorOneWeb", "Authorization", "UnmappedEvent"])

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
