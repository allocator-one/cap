defmodule AllocatorOneWeb.Authorization.LiveComponentHooks do
  @moduledoc """
  ATTENTION!!! This module MUST have ZERO aliases/imports to application modules.

  Every LiveComponent has a compile-time dependency on this module (via @before_compile).
  Any outgoing dependency would create a compile-connected cycle causing A LOT of file
  recompilations on every change. Use private functions with `Module.concat` for any
  application module references.

  ---

  Macro-based authorization for LiveComponent handle_event/3.

  The principal is the component's `current_scope` assign, which the parent
  passes (`current_scope={@current_scope}`); there is no `current_user`
  fallback. `__before_compile__/1` wraps every component's `update/2` so the
  socket keeps the scope its parent passed even when `update/2` copies assigns
  selectively, and, outside `:prod`, so an authorized component rendered
  without the prop raises at its first update.

  Automatically included via `use AllocatorOneWeb, :live_component`.
  See `AllocatorOneWeb.Authorization.LiveComponent` for usage documentation.
  """
  use Gettext, backend: AllocatorOneWeb.Gettext

  require Logger

  defmacro __before_compile__(env) do
    authorized? = Module.defines?(env.module, {:authorize, 0})

    event_hook =
      if authorized? and Module.defines?(env.module, {:handle_event, 3}) do
        quote do
          defoverridable handle_event: 3

          @impl Phoenix.LiveComponent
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

    # Every component's socket carries the `current_scope` its parent passed,
    # whatever its `update/2` does with the rest of the assigns: event
    # authorization reads it from the socket. Outside `:prod`, an authorized
    # component rendered without the prop fails at its first update instead of
    # silently authorizing as a visitor.
    # credo:disable-for-next-line Credo.Check.Warning.MixEnv
    prod? = Mix.env() == :prod
    validate? = authorized? and not prod?

    update_hook =
      if Module.defines?(env.module, {:update, 2}) do
        quote do
          defoverridable update: 2

          @impl Phoenix.LiveComponent
          def update(assigns, socket) do
            socket =
              AllocatorOneWeb.Authorization.LiveComponentHooks.__put_scope__(
                __MODULE__,
                assigns,
                socket,
                unquote(validate?)
              )

            AllocatorOneWeb.Authorization.LiveComponentHooks.__update__(assigns, socket, fn socket ->
              super(assigns, socket)
            end)
          end
        end
      else
        quote do
          @impl Phoenix.LiveComponent
          def update(assigns, socket) do
            socket =
              AllocatorOneWeb.Authorization.LiveComponentHooks.__put_scope__(
                __MODULE__,
                assigns,
                socket,
                unquote(validate?)
              )

            AllocatorOneWeb.Authorization.LiveComponentHooks.__update__(assigns, socket, fn socket ->
              {:ok, Phoenix.Component.assign(socket, assigns)}
            end)
          end
        end
      end

    batch_update_hook =
      if Module.defines?(env.module, {:update_many, 1}) do
        quote do
          defoverridable update_many: 1

          @impl Phoenix.LiveComponent
          def update_many(assigns_sockets) do
            AllocatorOneWeb.Authorization.LiveComponentHooks.__update_many__(
              __MODULE__,
              assigns_sockets,
              unquote(validate?),
              &super/1
            )
          end
        end
      end

    quote do
      unquote(event_hook)
      unquote(update_hook)
      unquote(batch_update_hook)
    end
  end

  @doc false
  def __put_scope__(module, assigns, socket, validate?) do
    socket =
      cond do
        Map.has_key?(assigns, :current_scope) -> Phoenix.Component.assign(socket, :current_scope, assigns.current_scope)
        Map.has_key?(socket.assigns, :current_scope) -> socket
        validate? -> raise_missing_scope(module)
        true -> socket
      end

    universe_access_hook_module().attach_component_guards(socket, module)
  end

  @doc false
  def __update__(assigns, socket, callback),
    do: universe_access_hook_module().guard_component_update(assigns, socket, callback)

  @doc false
  def __update_many__(module, assigns_sockets, validate?, callback) do
    assigns_sockets =
      Enum.map(assigns_sockets, fn {assigns, socket} ->
        {assigns, __put_scope__(module, assigns, socket, validate?)}
      end)

    universe_access_hook_module().guard_component_updates(assigns_sockets, callback)
  end

  defp raise_missing_scope(module) do
    raise ArgumentError, """
    LiveComponent Validation Error: [#{inspect(module)}] current_scope missing.

    An authorized LiveComponent is checked against the request's `current_scope`.
    The parent must pass it alongside the other principal props:

        <.live_component
          module={#{inspect(module)}}
          id="..."
          current_scope={@current_scope}
          current_user={@current_user}
        />
    """
  end

  @doc false
  def __authorize_event__(module, event, params, socket, super_fn) do
    authz_config = Cap.Authorizer.authorize_config(module)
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
        case Cap.Authorizer.fetch_authorized_context(
               host_module(),
               socket.assigns[:current_scope],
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

  # Also used by components that check their own capabilities per event
  # (`CompanySearchComponent`), so the denial reads the same everywhere.
  @doc false
  def __deny_event__(socket), do: deny_event(socket)

  defp deny_event(socket) do
    Logger.warning("Authorization denied for component event",
      denied_module: socket.view,
      user_id: scope_user_id(socket)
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

  # Components read only `current_scope`; a parent that passes none renders a
  # visitor (and fails the dev/test check in `__validate_scope__/3`).
  defp scope_user_id(%{assigns: %{current_scope: %{user: %{id: id}}}}), do: id
  defp scope_user_id(_socket), do: nil

  defp host_module, do: Module.concat(["AllocatorOneWeb", "Authorization", "Host"])
  defp live_flash_module, do: Module.concat(["AllocatorOneWeb", "LiveFlash"])
  defp unmapped_event_module, do: Module.concat(["AllocatorOneWeb", "Authorization", "UnmappedEvent"])
  defp universe_access_hook_module, do: Module.concat(["AllocatorOneWeb", "Universe", "AccessHook"])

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
