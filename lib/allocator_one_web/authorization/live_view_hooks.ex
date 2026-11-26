defmodule AllocatorOneWeb.Authorization.LiveViewHooks do
  @moduledoc """
  LiveView on_mount hooks for authorization.

  Automatically mounted via `use AllocatorOneWeb, :live_view`.
  See `AllocatorOneWeb.Authorization.LiveView` for usage documentation.
  """
  use Gettext, backend: AllocatorOneWeb.Gettext

  import Phoenix.Component, only: [assign: 3]
  import Phoenix.LiveView

  alias AllocatorOne.Authorization.Helpers
  alias AllocatorOneWeb.Authorization.UnmappedEvent
  alias AllocatorOneWeb.SentryContext
  alias AllocatorOneWeb.TokenLink

  require Logger

  def on_mount(:default, params, session, socket) do
    live_view_module = socket.view
    socket = TokenLink.assign_session_token(socket, session)

    authz_config = Helpers.get_authz_config(live_view_module)

    if authz_config do
      # verify on mount
      with {:cont, socket} <- handle_params_hook(authz_config, params, nil, socket) do
        socket =
          socket
          |> attach_params_hook(authz_config)
          |> attach_hook(:authorization_handle_event, :handle_event, &handle_event_hook(authz_config, &1, &2, &3))
          |> attach_hook(:authorization_handle_info, :handle_info, &handle_info_hook(authz_config, &1, &2))

        {:cont, socket}
      end
    else
      {:cont, socket}
    end
  end

  # A LiveView nested with `live_render/3` (it has a parent) never receives
  # params, and Phoenix raises on a `:handle_params` hook there: the check on
  # mount above is its only one.
  defp attach_params_hook(%{parent_pid: parent_pid} = socket, _authz_config) when is_pid(parent_pid), do: socket

  defp attach_params_hook(socket, authz_config),
    do: attach_hook(socket, :authorization_handle_params, :handle_params, &handle_params_hook(authz_config, &1, &2, &3))

  defp handle_params_hook(authz_config, params, uri, socket) do
    case Map.get(authz_config, :live_action_mappings) do
      nil ->
        {:cont, socket}

      live_action_mappings ->
        do_handle_params(authz_config, live_action_mappings, params, uri, socket)
    end
  end

  defp do_handle_params(authz_config, live_action_mappings, params, _uri, socket) do
    %{live_action_context: live_action_context} = authz_config
    live_action = socket.assigns.live_action

    case Map.fetch(live_action_mappings, live_action) do
      {:ok, :skip} ->
        {:cont, socket}

      {:ok, required_capabilities} ->
        result =
          Helpers.fetch_authorized_context(
            Helpers.principal(socket),
            required_capabilities,
            live_action_context,
            [
              socket,
              live_action,
              params
            ]
          )

        case result do
          {:ok, contexts, current_capabilities} ->
            assigns_key = Map.get(authz_config, :assigns_key, :authz)

            socket =
              socket
              |> assign(assigns_key, contexts)
              |> assign(:current_capabilities, current_capabilities)

            SentryContext.set_capabilities_context(current_capabilities)

            {:cont, socket}

          {:error, :missing_required_capabilities} ->
            raise_missing_live_action_mapping(socket.view, live_action, live_action_mappings)

          {:error, :missing_context, context_key} ->
            raise_missing_context_func("live_action_context", context_key, live_action_context)

          _ ->
            {:halt, deny_access(authz_config, socket, params)}
        end

      :error ->
        raise_missing_live_action_mapping(socket.view, live_action, live_action_mappings)
    end
  end

  defp handle_event_hook(authz_config, event, params, socket) do
    case Map.get(authz_config, :event_mappings) do
      nil ->
        {:cont, socket}

      event_mappings ->
        do_handle_event(authz_config, event_mappings, event, params, socket)
    end
  end

  defp do_handle_event(authz_config, event_mappings, event, params, socket) do
    %{event_context: event_context} = authz_config

    case Map.fetch(event_mappings, event) do
      {:ok, :skip} ->
        {:cont, socket}

      {:ok, required_capabilities} ->
        result =
          Helpers.fetch_authorized_context(
            Helpers.principal(socket),
            required_capabilities,
            event_context,
            [
              socket,
              params
            ]
          )

        case result do
          {:ok, contexts, _current_capabilities} ->
            notify_authorized_event(authz_config, socket, event, contexts, required_capabilities)
            {:cont, socket}

          {:error, :missing_required_capabilities} ->
            raise_missing_event_mapping(socket.view, event, event_mappings)

          {:error, :missing_context, context_key} ->
            raise_missing_context_func("event_context", context_key, event_context)

          _ ->
            {:halt, deny_event(socket)}
        end

      :error ->
        raise_missing_event_mapping(socket.view, event, event_mappings)
    end
  end

  # An optional `:authorized_event` callback in `authorize/0` (`fn socket, event,
  # contexts, required_capabilities -> any end`) runs once an event passed its
  # check, so a page can record what an authorized caller is about to do (the
  # org admin audit of a data room space, IO-24469).
  defp notify_authorized_event(authz_config, socket, event, contexts, required_capabilities) do
    case Map.get(authz_config, :authorized_event) do
      callback when is_function(callback, 4) -> callback.(socket, event, contexts, required_capabilities)
      _none -> :ok
    end
  end

  defp handle_info_hook(authz_config, msg, socket) do
    case Map.get(authz_config, :info_mapping) do
      nil ->
        {:cont, socket}

      info_mapping_fn ->
        do_handle_info(authz_config, info_mapping_fn, msg, socket)
    end
  end

  defp do_handle_info(authz_config, info_mapping_fn, msg, socket) do
    %{info_context: info_context} = authz_config

    case call_info_mapping(info_mapping_fn, msg, socket) do
      :skip ->
        {:cont, socket}

      required_capabilities ->
        authorized =
          Helpers.fetch_authorized_context(
            Helpers.principal(socket),
            required_capabilities,
            info_context,
            [
              socket,
              msg
            ]
          )

        case authorized do
          {:ok, _contexts, _current_capabilities} ->
            {:cont, socket}

          {:error, :missing_required_capabilities} ->
            raise_missing_info_mapping(socket.view, msg)

          {:error, :missing_context, context_key} ->
            raise_missing_context_func("info_context", context_key, info_context)

          _ ->
            {:halt, deny_event(socket)}
        end
    end
  end

  defp call_info_mapping(info_mapping_fn, msg, socket) do
    info_mapping_fn.(msg)
  rescue
    e in FunctionClauseError ->
      fn_info = Function.info(info_mapping_fn)

      if e.module == fn_info[:module] and e.function == fn_info[:name] and e.arity == fn_info[:arity] do
        raise_missing_info_mapping(socket.view, msg, e)
      else
        reraise e, __STACKTRACE__
      end
  end

  defp deny_access(authz_config, socket, params) do
    Logger.warning("Authorization denied for page access",
      denied_module: socket.view,
      denied_live_action: socket.assigns[:live_action],
      user_id: Helpers.principal_user_id(socket)
    )

    redirect_path_or_fn = Map.fetch!(authz_config, :redirect_path)

    {redirect_opts, custom_flash} = Helpers.get_redirect_opts(redirect_path_or_fn, [socket, params])

    {level, message} =
      custom_flash || {:error, gettext("You are not authorized to access this page")}

    socket
    |> put_flash(level, message)
    |> redirect(redirect_opts)
  end

  defp deny_event(socket) do
    Logger.warning("Authorization denied for event",
      denied_module: socket.view,
      user_id: Helpers.principal_user_id(socket)
    )

    put_flash(socket, :error, gettext("You are not authorized to perform this action"))
  end

  defp raise_missing_context_func(context_mapping_name, context_key, contexts) do
    raise ArgumentError, """
    Missing context function in #{context_mapping_name} with key #{inspect(context_key)} defined in #{inspect(contexts)}.
    """
  end

  defp raise_missing_live_action_mapping(module, live_action, existing_mappings) do
    existing_mappings = existing_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

    raise ArgumentError, """
    No required capabilities defined for live_action #{inspect(live_action)} in #{inspect(module)}.

    Existing mappings: #{existing_mappings}

    To fix this, add a mapping in your authorize/0 callback:

        live_action_mappings: %{
          #{Atom.to_string(live_action)}: %{default: ~CAP(required_capability)},  # Capability check
          #{Atom.to_string(live_action)}: :skip                                   # To skip authorization
        }
    """
  end

  defp raise_missing_event_mapping(module, event, existing_mappings) do
    existing_events = existing_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

    raise UnmappedEvent,
      module: module,
      event: event,
      message: """
      No authorization mapping for event #{inspect(event)} in #{inspect(module)}.

      Existing mappings: #{existing_events}

      To fix this, add a mapping in your authorize/0 callback:

          event_mappings: %{
            "#{event}" => %{default: ~CAP(required_capability)},   # Capability check
            # or
            "#{event}" => :skip                                    # To skip authorization
          }
      """
  end

  defp raise_missing_info_mapping(module, msg, original_error \\ nil) do
    original_error_info = if original_error, do: "\nOriginal error: #{Exception.message(original_error)}\n"

    raise ArgumentError, """
    No info_mapping clause matches message #{inspect(msg)} in #{inspect(module)}.
    #{original_error_info}
    To fix this, add a matching clause in your info_mapping/1 function:

        defp info_mapping(#{inspect(msg)}) do
          %{default: ~CAP(required_capability)}        # Context with required capabilities
          # or
          :skip                                        # To skip authorization
        end

    Map each message explicitly; a catch-all clause would skip authorization for
    every message the LiveView handles later (docs/rules/authorization.md).
    """
  end
end
