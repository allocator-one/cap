defmodule Cap.LiveView.Hooks do
  @moduledoc """
  Authorizes a LiveView against its `authorize/0`: the live action on mount
  and on every patch, and each event and message before its handler runs.

      on_mount {Cap.LiveView.Hooks, MyAppWeb.Authorization}

  `use Cap.LiveView` mounts it. A LiveView without `authorize/0` is left
  untouched. See `Cap.LiveView` for the configuration.

  Mount it after any hook that must see an event or a message first: a hook
  that halts its own global event keeps that event from reaching this one,
  where an event without a mapping raises `Cap.UnmappedEvent`.

  An allowed action assigns the loaded contexts under `assigns_key` and what
  the principal holds under `:current_capabilities`. A denial is handed to
  the host's `c:Cap.Host.deny/3` as `:live_action`, `:live_event` or
  `:live_info`, and the mount, patch, event or message is halted.

  Each decision is a telemetry event, `[:cap, :authorize, :allow]` with
  `:capabilities` or `[:cap, :authorize, :deny]`, carrying `:kind`,
  `:module`, `:principal` and the `:action` or `:event`. A message's
  payload stays out of telemetry, where any subscriber could read it; the
  host's `c:Cap.Host.deny/3` still receives it as `:message`.

  A LiveView rendered inside another with `live_render/3` never receives
  params, so it is checked on mount only.
  """

  import Phoenix.Component, only: [assign: 3]
  import Phoenix.LiveView, only: [attach_hook: 4]

  alias Cap.Authorizer
  alias Phoenix.LiveView.Socket

  @doc """
  Checks the LiveView's action on mount and attaches the hooks that check
  each later patch, event and message. `host` is the application's `Cap.Host`.
  """
  @spec on_mount(module(), map() | atom(), map(), Socket.t()) ::
          {:cont | :halt, Socket.t()}
  def on_mount(host, params, _session, socket) when is_atom(host) do
    authz_config = Authorizer.authorize_config(socket.view)

    if authz_config do
      config = {authz_config, host}

      # verify on mount
      with {:cont, socket} <- handle_params_hook(config, params, nil, socket) do
        socket =
          socket
          |> attach_params_hook(config)
          |> attach_hook(:authorization_handle_event, :handle_event, &handle_event_hook(config, &1, &2, &3))
          |> attach_hook(:authorization_handle_info, :handle_info, &handle_info_hook(config, &1, &2))

        {:cont, socket}
      end
    else
      {:cont, socket}
    end
  end

  # A LiveView nested with `live_render/3` (it has a parent) never receives
  # params, and Phoenix raises on a `:handle_params` hook there: the check on
  # mount above is its only one.
  defp attach_params_hook(%{parent_pid: parent_pid} = socket, _config) when is_pid(parent_pid), do: socket

  defp attach_params_hook(socket, config),
    do: attach_hook(socket, :authorization_handle_params, :handle_params, &handle_params_hook(config, &1, &2, &3))

  defp handle_params_hook({authz_config, _host} = config, params, uri, socket) do
    case Map.get(authz_config, :live_action_mappings) do
      nil ->
        {:cont, socket}

      live_action_mappings ->
        do_handle_params(config, live_action_mappings, params, uri, socket)
    end
  end

  defp do_handle_params({authz_config, host} = config, live_action_mappings, params, _uri, socket) do
    %{live_action_context: live_action_context} = authz_config
    live_action = socket.assigns.live_action

    case Map.fetch(live_action_mappings, live_action) do
      {:ok, :skip} ->
        {:cont, socket}

      {:ok, required_capabilities} ->
        principal = host.principal(socket)

        result =
          Authorizer.fetch_authorized_context(host, principal, required_capabilities, live_action_context, [
            socket,
            live_action,
            params
          ])

        case result do
          {:ok, contexts, current_capabilities} ->
            assigns_key = Map.get(authz_config, :assigns_key, :authz)

            socket =
              socket
              |> assign(assigns_key, contexts)
              |> assign(:current_capabilities, current_capabilities)

            allowed(:live_action, socket, %{action: live_action}, current_capabilities, principal)

            {:cont, socket}

          {:error, :missing_required_capabilities} ->
            raise_missing_live_action_mapping(socket.view, live_action, live_action_mappings)

          {:error, :missing_context, context_key} ->
            raise_missing_context_func("live_action_context", context_key, live_action_context)

          _ ->
            {:halt, deny_access(config, socket, params, principal)}
        end

      :error ->
        raise_missing_live_action_mapping(socket.view, live_action, live_action_mappings)
    end
  end

  defp handle_event_hook({authz_config, _host} = config, event, params, socket) do
    case Map.get(authz_config, :event_mappings) do
      nil ->
        {:cont, socket}

      event_mappings ->
        do_handle_event(config, event_mappings, event, params, socket)
    end
  end

  defp do_handle_event({authz_config, host} = config, event_mappings, event, params, socket) do
    %{event_context: event_context} = authz_config

    case Map.fetch(event_mappings, event) do
      {:ok, :skip} ->
        {:cont, socket}

      {:ok, required_capabilities} ->
        principal = host.principal(socket)

        result =
          Authorizer.fetch_authorized_context(host, principal, required_capabilities, event_context, [
            socket,
            params
          ])

        case result do
          {:ok, contexts, current_capabilities} ->
            allowed(:live_event, socket, %{event: event}, current_capabilities, principal)
            notify_authorized_event(authz_config, socket, event, contexts, required_capabilities)
            {:cont, socket}

          {:error, :missing_required_capabilities} ->
            raise_missing_event_mapping(socket.view, event, event_mappings)

          {:error, :missing_context, context_key} ->
            raise_missing_context_func("event_context", context_key, event_context)

          _ ->
            {:halt, deny_event(config, :live_event, socket, %{event: event}, principal)}
        end

      :error ->
        raise_missing_event_mapping(socket.view, event, event_mappings)
    end
  end

  # An optional `:authorized_event` callback in `authorize/0` (`fn socket, event,
  # contexts, required_capabilities -> any end`) runs once an event passed its
  # check, so a page can record what an authorized caller is about to do.
  defp notify_authorized_event(authz_config, socket, event, contexts, required_capabilities) do
    case Map.get(authz_config, :authorized_event) do
      callback when is_function(callback, 4) -> callback.(socket, event, contexts, required_capabilities)
      _none -> :ok
    end
  end

  defp handle_info_hook({authz_config, _host} = config, msg, socket) do
    case Map.get(authz_config, :info_mapping) do
      nil ->
        {:cont, socket}

      info_mapping_fn ->
        do_handle_info(config, info_mapping_fn, msg, socket)
    end
  end

  defp do_handle_info({authz_config, host} = config, info_mapping_fn, msg, socket) do
    %{info_context: info_context} = authz_config

    case call_info_mapping(info_mapping_fn, msg, socket) do
      :skip ->
        {:cont, socket}

      required_capabilities ->
        principal = host.principal(socket)

        authorized =
          Authorizer.fetch_authorized_context(host, principal, required_capabilities, info_context, [
            socket,
            msg
          ])

        case authorized do
          {:ok, _contexts, current_capabilities} ->
            allowed(:live_info, socket, %{message: msg}, current_capabilities, principal)
            {:cont, socket}

          {:error, :missing_required_capabilities} ->
            raise_missing_info_mapping(socket.view, msg)

          {:error, :missing_context, context_key} ->
            raise_missing_context_func("info_context", context_key, info_context)

          _ ->
            {:halt, deny_event(config, :live_info, socket, %{message: msg}, principal)}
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

  defp allowed(kind, socket, door, current_capabilities, principal) do
    :telemetry.execute(
      [:cap, :authorize, :allow],
      %{},
      door
      |> Map.delete(:message)
      |> Map.merge(%{kind: kind, module: socket.view, capabilities: current_capabilities, principal: principal})
    )
  end

  defp denied(kind, socket, door, principal) do
    :telemetry.execute(
      [:cap, :authorize, :deny],
      %{},
      door |> Map.delete(:message) |> Map.merge(%{kind: kind, module: socket.view, principal: principal})
    )
  end

  # The socket the host returns halts the mount or the patch. A halted patch
  # without a redirect would leave the LiveView up on the page it was denied,
  # so a host that does not redirect fails the page instead.
  defp deny_access({authz_config, host}, socket, params, principal) do
    live_action = socket.assigns[:live_action]
    denied(:live_action, socket, %{action: live_action}, principal)

    redirect = Authorizer.redirect_opts(Map.fetch!(authz_config, :redirect_path), [socket, params])

    case host.deny(:live_action, socket, %{
           module: socket.view,
           action: live_action,
           authorize: authz_config,
           redirect: redirect
         }) do
      %{redirected: nil} ->
        raise ArgumentError, """
        #{inspect(host)}.deny/3 did not redirect the denied live action #{inspect(live_action)} of #{inspect(socket.view)}.

        A denied live action must leave the page: return the socket from
        Phoenix.LiveView.redirect/2 or push_navigate/2.
        """

      redirected_socket ->
        redirected_socket
    end
  end

  # The event or message is halted whatever the host returns: its handler never runs.
  defp deny_event({authz_config, host}, kind, socket, door, principal) do
    denied(kind, socket, door, principal)

    host.deny(kind, socket, Map.merge(door, %{module: socket.view, authorize: authz_config}))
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

    raise Cap.UnmappedEvent,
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
    every message the LiveView handles later.
    """
  end
end
