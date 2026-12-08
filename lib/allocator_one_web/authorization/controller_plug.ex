defmodule AllocatorOneWeb.Authorization.ControllerPlug do
  @moduledoc """
  Plug for controller authorization.

  Automatically plugged via `use AllocatorOneWeb, :controller`.
  See `AllocatorOneWeb.Authorization.Controller` for usage documentation.
  """
  @behaviour Plug

  use Gettext, backend: AllocatorOneWeb.Gettext

  import Phoenix.Controller
  import Plug.Conn

  alias AllocatorOne.Authorization.Helpers
  alias AllocatorOneWeb.SentryContext

  require Logger

  @impl Plug
  def init(opts), do: opts
  @impl Plug
  def call(conn, _opts) do
    controller_module = controller_module(conn)
    authz_config = Helpers.get_authz_config(controller_module)

    if authz_config do
      validate_config!(authz_config, controller_module)
      authorize_action(authz_config, conn)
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

  defp authorize_action(authz_config, conn) do
    %{context: context, action_mappings: action_mappings} = authz_config
    action = action_name(conn)

    case Map.get(action_mappings, action) do
      nil ->
        raise_missing_action_mapping(controller_module(conn), action, action_mappings)

      :skip ->
        conn

      required_capabilities ->
        case Helpers.fetch_authorized_context(
               Helpers.principal(conn),
               required_capabilities,
               context,
               [
                 action,
                 conn,
                 conn.params
               ]
             ) do
          {:ok, contexts, current_capabilities} ->
            SentryContext.set_capabilities_context(current_capabilities)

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
            deny_access(authz_config, conn)
        end
    end
  end

  # An optional `:authorized_action` callback in `authorize/0` (`fn conn, action,
  # contexts, required_capabilities -> conn end`) runs once an action passed its
  # check and returns the conn, so a door can register what to record about the
  # authorized request, for instance once its response is known (the org admin
  # audit of a data room space, IO-24469).
  defp notify_authorized_action(authz_config, conn, action, contexts, required_capabilities) do
    case Map.get(authz_config, :authorized_action) do
      callback when is_function(callback, 4) -> callback.(conn, action, contexts, required_capabilities)
      _none -> conn
    end
  end

  defp deny_access(authz_config, conn) do
    Logger.warning("Authorization denied for controller action",
      denied_module: controller_module(conn),
      denied_action: action_name(conn),
      user_id: Helpers.principal_user_id(conn)
    )

    case {Map.get(authz_config, :denial_response), Map.get(authz_config, :redirect_path)} do
      {:json, _redirect_path} ->
        conn
        |> put_status(:not_found)
        |> json(%{error: "not_found"})
        |> halt()

      # A product API door whose denial reads as a record that is not there: the API's own error
      # envelope, the one its missing records answer with, so that no body tells them apart.
      {{:json, :not_found_envelope}, _redirect_path} ->
        conn
        |> AllocatorOneInfraoneApi.Errors.send_error(404, "not_found", "Not found")
        |> halt()

      # The JSON 403 every other forbidden API answer renders (`ErrorJSON`).
      {{:json, :forbidden}, _redirect_path} ->
        conn
        |> put_format("json")
        |> AllocatorOneWeb.ErrorHTML.render_error(:forbidden)
        |> halt()

      {_, nil} ->
        conn
        |> put_resp_content_type("text/plain")
        |> send_resp(:not_found, "Not Found")
        |> halt()

      {_, redirect_path_or_fn} ->
        {redirect_opts, custom_flash} = Helpers.get_redirect_opts(redirect_path_or_fn, [conn, conn.params])

        {level, message} =
          custom_flash || {:error, gettext("You are not authorized to access this page")}

        conn
        |> put_flash(level, message)
        |> redirect(redirect_opts)
        |> halt()
    end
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
