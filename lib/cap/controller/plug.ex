defmodule Cap.Controller.Plug do
  @moduledoc """
  Authorizes a controller action against the controller's `authorize/0`.

      plug Cap.Controller.Plug, host: MyAppWeb.Authorization

  `use Cap.Controller` adds this plug. A controller without `authorize/0`
  passes through untouched. See `Cap.Controller` for the configuration.

  An allowed action continues with the loaded contexts assigned under
  `assigns_key`. A denied one is handed to the host's `c:Cap.Host.deny/3` and
  is always halted, whatever the host returns.

  Each decision is a telemetry event:

    * `[:cap, :authorize, :allow]` with `%{kind: :controller_action, module:,
      action:, capabilities:, principal:}`, where `capabilities` maps each
      context key to what the principal holds there;
    * `[:cap, :authorize, :deny]` with `%{kind: :controller_action, module:,
      action:, principal:}`.
  """
  @behaviour Plug

  import Phoenix.Controller, only: [action_name: 1, controller_module: 1]
  import Plug.Conn, only: [assign: 3, halt: 1]

  alias Cap.Authorizer

  @doc "Takes `host: module`, the application's `Cap.Host`, and returns it."
  @impl Plug
  def init(opts) do
    case is_list(opts) and Keyword.fetch(opts, :host) do
      {:ok, host} when is_atom(host) and host not in [nil, true, false] ->
        host

      _missing ->
        raise ArgumentError, """
        Cap.Controller.Plug needs the application's Cap.Host module:

            plug Cap.Controller.Plug, host: MyAppWeb.Authorization
        """
    end
  end

  @doc "Authorizes the conn's action with `host`, the value `init/1` returned."
  @impl Plug
  def call(conn, host) when is_atom(host) do
    controller_module = controller_module(conn)
    authz_config = Authorizer.authorize_config(controller_module)

    if authz_config do
      validate_config!(authz_config, controller_module)
      authorize_action(authz_config, conn, host)
    else
      conn
    end
  end

  defp validate_config!(authz_config, module) do
    required_keys = [:context, :action_mappings]

    missing_keys =
      Enum.filter(required_keys, fn key ->
        not Map.has_key?(authz_config, key)
      end)

    if missing_keys != [] do
      raise_missing_config_keys(module, missing_keys)
    end
  end

  defp authorize_action(authz_config, conn, host) do
    %{context: context, action_mappings: action_mappings} = authz_config
    action = action_name(conn)

    case Map.get(action_mappings, action) do
      nil ->
        raise_missing_action_mapping(controller_module(conn), action, action_mappings)

      :skip ->
        conn

      required_capabilities ->
        principal = host.principal(conn)

        case Authorizer.fetch_authorized_context(host, principal, required_capabilities, context, [
               action,
               conn,
               conn.params
             ]) do
          {:ok, contexts, current_capabilities} ->
            :telemetry.execute([:cap, :authorize, :allow], %{}, %{
              kind: :controller_action,
              module: controller_module(conn),
              action: action,
              capabilities: current_capabilities,
              principal: principal
            })

            conn = notify_authorized_action(authz_config, conn, action, contexts, required_capabilities)

            assigns_key = Map.get(authz_config, :assigns_key, :authz)
            assign(conn, assigns_key, contexts)

          {:error, :missing_required_capabilities} ->
            raise_missing_action_mapping(controller_module(conn), action, action_mappings)

          {:error, :missing_context, context_key} ->
            raise ArgumentError, """
            Missing context function with key #{inspect(context_key)} defined in #{inspect(context)}.
            """

          _ ->
            deny_access(authz_config, conn, host, principal)
        end
    end
  end

  # An optional `:authorized_action` callback in `authorize/0` (`fn conn, action,
  # contexts, required_capabilities -> conn end`) runs once an action passed its
  # check and returns the conn, so a door can register what to record about the
  # authorized request, for instance once its response is known.
  defp notify_authorized_action(authz_config, conn, action, contexts, required_capabilities) do
    case Map.get(authz_config, :authorized_action) do
      callback when is_function(callback, 4) -> callback.(conn, action, contexts, required_capabilities)
      _none -> conn
    end
  end

  defp deny_access(authz_config, conn, host, principal) do
    module = controller_module(conn)
    action = action_name(conn)

    :telemetry.execute([:cap, :authorize, :deny], %{}, %{
      kind: :controller_action,
      module: module,
      action: action,
      principal: principal
    })

    details = %{module: module, action: action, authorize: authz_config}

    details =
      case {Map.get(authz_config, :denial_response), Map.get(authz_config, :redirect_path)} do
        {nil, redirect_path_or_fn} when not is_nil(redirect_path_or_fn) ->
          Map.put(details, :redirect, Authorizer.redirect_opts(redirect_path_or_fn, [conn, conn.params]))

        # A door that sets `denial_response` is answered in that form, so its
        # `redirect_path` is not resolved: a function there is never called.
        _no_redirect ->
          details
      end

    # Halted here as well: a host that forgets to halt must not let the action run.
    :controller_action
    |> host.deny(conn, details)
    |> halt()
  end

  defp raise_missing_action_mapping(module, action, existing_mappings) do
    existing_actions = existing_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

    raise ArgumentError, """
    No authorization mapping for action #{inspect(action)} in #{inspect(module)}.

    Existing mappings: #{existing_actions}

    To fix this, add a mapping in your authorize/0 callback:

        action_mappings: %{
          #{action}: %{example: ~CAP(write)}, # Check `example` context
          # or
          #{action}: %{other: ~CAP(write)},   # Check `other` context
          # or
          #{action}: :skip                    # To skip authorization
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
            context: %{                    # Required: map of context functions
              default: fn action, conn, params -> ... end
            },
            action_mappings: %{            # Required: action -> capability map
              index: %{example: ~CAP(read)},  # Check `example` context
              show: %{other: ~CAP(read)},     # Check `other` context
              create: :skip                   # Skip authorization
            },
            redirect_path: ~p"/"           # Optional: path to redirect on access denial
          }
        end
    """
  end
end
