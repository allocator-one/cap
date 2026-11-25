defmodule AllocatorOne.Authorization.Helpers do
  @moduledoc false

  alias AllocatorOne.Accounts.Scope
  alias AllocatorOne.Accounts.ScopeBuilder
  alias AllocatorOne.Accounts.User
  alias AllocatorOne.Authorization.Capabilities

  @type result ::
          {:ok, map(), map()}
          | {:error, :unauthorized}
          | {:error, :missing_context, term()}
          | {:error, :missing_required_capabilities}

  @doc """
  Resolves each required context and checks the principal holds its
  capabilities. `principal` is the request's `current_scope`; a `%User{}` or
  `nil` still works through the deprecated compatibility path in `Capabilities`.
  """
  @spec fetch_authorized_context(Scope.t() | User.t() | nil, map(), map(), list()) :: result()
  def fetch_authorized_context(principal, %{} = required_capabilities, %{} = context_fns, context_fn_args)
      when map_size(required_capabilities) > 0 do
    results =
      Enum.reduce_while(required_capabilities, {%{}, %{}}, fn
        {key, required_capabilities}, {contexts, context_capabilities} ->
          case Map.fetch(context_fns, key) do
            {:ok, context_fn} ->
              context = apply(context_fn, context_fn_args)
              current_capabilities = Capabilities.get_user_capabilities(context, capability_principal(principal))

              if Enum.all?(required_capabilities, &Capabilities.has_capability?(&1, current_capabilities)) do
                {:cont, {Map.put(contexts, key, context), Map.put(context_capabilities, key, current_capabilities)}}
              else
                {:halt, {:error, :unauthorized}}
              end

            :error ->
              {:halt, {:error, :missing_context, key}}
          end
      end)

    with {%{} = contexts, %{} = current_capabilities} <- results do
      {:ok, contexts, current_capabilities}
    end
  end

  def fetch_authorized_context(_principal, %{} = required_capabilities, %{} = _context_fns, _context_fn_args)
      when map_size(required_capabilities) == 0, do: {:error, :missing_required_capabilities}

  def fetch_authorized_context(_principal, _required_capabilities, _context_fns, _context_fn_args),
    do: {:error, :unauthorized}

  @doc """
  The principal the enforcement modules authorize: the conn's or socket's
  `current_scope` when the boundary assigned one (an explicit `nil` included,
  which `Capabilities` treats as a visitor), otherwise the legacy
  `current_user`. The fallback is the deprecated compatibility path for
  surfaces that have not received a scope yet (LiveComponents until IO-13965);
  IO-13978 removes it.
  """
  @spec principal(%{assigns: map()}) :: Scope.t() | User.t() | nil
  def principal(%{assigns: %{current_scope: scope}}), do: scope
  def principal(%{assigns: assigns}), do: Map.get(assigns, :current_user)

  @doc "The id of the principal's user, for denial logs. `nil` for a visitor."
  @spec principal_user_id(%{assigns: map()}) :: term() | nil
  def principal_user_id(conn_or_socket) do
    case principal(conn_or_socket) do
      %Scope{user: %{id: id}} -> id
      %Scope{} -> nil
      %{id: id} -> id
      _other -> nil
    end
  end

  @doc """
  Gets authorization config from a module's `authorize/0` callback.

  Returns the authorization config map or `nil` if the callback is not defined.
  """
  @spec get_authz_config(module()) :: map() | nil
  def get_authz_config(module) do
    if Code.ensure_loaded?(module) and function_exported?(module, :authorize, 0), do: module.authorize()
  end

  @spec get_redirect_opts(function() | binary(), list()) ::
          {list({:to | :external, binary()}), {:error | :warning | :info | :success, binary()} | nil}
  def get_redirect_opts(redirect_path_or_fn, fn_args) do
    result =
      cond do
        is_function(redirect_path_or_fn, 2) -> apply(redirect_path_or_fn, fn_args)
        is_function(redirect_path_or_fn, 0) -> redirect_path_or_fn.()
        true -> redirect_path_or_fn
      end

    {redirect_to, custom_flash} =
      case result do
        {path, level, message}
        when is_binary(path) and level in [:error, :warning, :info, :success] and is_binary(message) ->
          {path, {level, message}}

        path when is_binary(path) ->
          {path, nil}

        other ->
          raise ArgumentError, """
          Invalid redirect_path return value: #{inspect(other)}.

          Expected one of:
            - a string path
            - {path, level, message} where path is a string, level is one of
              :error, :warning, :info, :success, and message is a string

          For example: {"/entities/1", :info, "Message"}
          """
      end

    redirect_uri = URI.parse(redirect_to)
    redirect_type = if redirect_uri.host, do: :external, else: :to

    {[{redirect_type, redirect_to}], custom_flash}
  end

  defp capability_principal(principal)
       when is_nil(principal) or is_struct(principal, Scope) or is_struct(principal, User),
       do: ScopeBuilder.ensure_scope(principal)

  # The plain-map stand-ins tests put in `current_user` for a mocked adapter
  # are passed on unchanged, as Capabilities' deprecated clause does, until
  # IO-13978 retires both.
  defp capability_principal(principal), do: principal
end
