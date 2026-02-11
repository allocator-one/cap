defmodule AllocatorOneWeb.Authorization.LiveViewHooks do
  @moduledoc """
  LiveView on_mount hooks for authorization.

  Automatically mounted via `use AllocatorOneWeb, :live_view`.
  See `AllocatorOneWeb.Authorization.LiveView` for usage documentation.
  """
  use Gettext, backend: AllocatorOneWeb.Gettext

  import Phoenix.Component, only: [assign: 2, assign: 3]
  import Phoenix.LiveView

  alias AllocatorOneWeb.Authorization.Helpers

  def on_mount(:default, params, _session, socket) do
    live_view_module = socket.view

    authz_config = Helpers.get_authz_config(live_view_module)

    if authz_config do
      validate_config!(authz_config, live_view_module)

      # verify on mount
      with {:cont, socket} <- handle_params_hook(authz_config, params, nil, socket) do
        socket =
          socket
          |> attach_hook(:authorization_handle_params, :handle_params, &handle_params_hook(authz_config, &1, &2, &3))
          |> attach_hook(:authorization_handle_event, :handle_event, &handle_event_hook(authz_config, &1, &2, &3))
          |> attach_hook(:authorization_handle_info, :handle_info, &handle_info_hook(authz_config, &1, &2))

        {:cont, socket}
      end
    else
      {:cont, socket}
    end
  end

  defp validate_config!(authz_config, module) do
    required_keys = [:redirect_path]

    missing_keys =
      Enum.filter(required_keys, fn key ->
        not Map.has_key?(authz_config, key)
      end)

    if missing_keys != [] do
      raise_missing_config_keys(module, missing_keys)
    end
  end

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
            socket.assigns[:current_user],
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
            socket =
              socket
              |> assign(contexts)
              |> assign(:current_capabilities, current_capabilities)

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
            socket.assigns[:current_user],
            required_capabilities,
            event_context,
            [
              socket,
              params
            ]
          )

        case result do
          {:ok, _contexts, _current_capabilities} ->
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
            socket.assigns[:current_user],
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
      raise_missing_info_mapping(socket.view, msg, e)
  end

  defp deny_access(authz_config, socket, params) do
    redirect_path_or_fn = Map.fetch!(authz_config, :redirect_path)

    redirect_opts = Helpers.get_redirect_opts(redirect_path_or_fn, [socket, params])

    socket
    |> put_flash(:error, gettext("You are not authorized to access this page"))
    |> redirect(redirect_opts)
  end

  defp deny_event(socket) do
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
          #{Atom.to_string(live_action)}: %{default: [:required_capability]},     # Capability check
          #{Atom.to_string(live_action)}: :skip                                   # To skip authorization
        }
    """
  end

  defp raise_missing_event_mapping(module, event, existing_mappings) do
    existing_events = existing_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

    raise ArgumentError, """
    No authorization mapping for event #{inspect(event)} in #{inspect(module)}.

    Existing mappings: #{existing_events}

    To fix this, add a mapping in your authorize/0 callback:

        event_mappings: %{
          "#{event}" => %{default: [:required_capability]},      # Capability check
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
          [:required_capability]                       # List of required capabilities
          # or
          :skip                                        # To skip authorization
        end

    Or add a catch-all clause:

        defp info_mapping(_), do: :skip
    """
  end

  defp raise_missing_config_keys(module, missing_keys) do
    missing_list = Enum.map_join(missing_keys, ", ", &inspect/1)

    raise ArgumentError, """
    Missing required authorization config keys #{missing_list} in #{inspect(module)}.

    Your authorize/0 callback must return a map with these required keys:

        def authorize do
          %{
            redirect_path: ~p"/",                                  # Required: path to redirect on access denial
            live_action_context: %{default: &live_action_context/3},  # Required if live_action_mappings present
            live_action_mappings: %{},                             # Optional: live_action -> [:capabilities]
            event_context: %{default: &event_context/2},           # Required if event_mappings present
            event_mappings: %{},                                   # Optional: event_name -> [:capabilities]
            info_context: %{default: &info_context/2},             # Required if info_mapping present
            info_mapping: &info_mapping/1                          # Optional: (message) -> [:capabilities] | :skip
          }
        end
    """
  end
end
