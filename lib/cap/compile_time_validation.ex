defmodule Cap.CompileTimeValidation do
  @moduledoc """
  Checks a module's `authorize/0` when the module compiles, so a door that is
  routed but not mapped, a mapping that names a context nobody loads, or a
  capability written without `~CAP` fails the build instead of a request.

  `use Cap.Controller` registers the check. An application that wires the plug
  by hand calls `validate_controller/2` from its own `@after_compile` callback.

  Every module that authorizes depends on this one at compile time, so it
  depends on nothing but `Cap.Capability`: a dependency added here recompiles
  every door whenever that dependency changes.
  """

  alias Cap.Capability

  @doc false
  def __controller__(env, _bytecode), do: validate_controller(env.module, Module.get_attribute(env.module, :cap_router))

  @doc """
  Validates the controller's `authorize/0`, if it defines one.

  With a `router`, every action the router reaches in this controller must be
  named in `action_mappings`. `nil` skips that check. Raises `ArgumentError`
  naming the fix.
  """
  @spec validate_controller(module(), module() | nil) :: :ok
  def validate_controller(module, router) do
    Code.ensure_compiled!(module)
    authz_config = get_authz_config(module)

    if authz_config do
      routes = if router, do: Phoenix.Router.routes(router), else: []

      controller_actions =
        for route <- routes, reduce: [] do
          controller_actions ->
            case route do
              %{plug: ^module, plug_opts: action} ->
                [action | controller_actions]

              _ ->
                controller_actions
            end
        end

      validate_redirect_path!(authz_config, module)

      controller_action_mappings = Map.get(authz_config, :action_mappings, %{})

      for action <- controller_actions do
        if not Map.has_key?(controller_action_mappings, action) do
          existing_mappings = controller_action_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

          raise ArgumentError, """
          No required capabilities defined for controller action #{inspect(action)} in #{inspect(module)}.

          Existing mappings: #{existing_mappings}

          To fix this, add a mapping in your authorize/0 callback:

              action_mappings: %{
                #{Atom.to_string(action)}: %{default: ~CAP(required_capability)},  # Capability check
                #{Atom.to_string(action)}: :skip                                   # To skip authorization
              }
          """
        end
      end

      validate_paired_keys!(authz_config, module, [
        {:action_mappings, :context}
      ])

      :ok
    else
      :ok
    end
  end

  @doc false
  @spec validate_redirect_path!(map(), module(), boolean()) :: :ok
  def validate_redirect_path!(authz_config, module, required? \\ false) do
    case Map.fetch(authz_config, :redirect_path) do
      {:ok, value} when is_binary(value) or is_function(value, 0) or is_function(value, 2) ->
        :ok

      {:ok, _value} ->
        raise ArgumentError, """
        Unsupported redirect_path value in #{inspect(module)}.

        redirect_path must be a string, a 0-arity function, or a 2-arity function (receives socket/conn and params).
        """

      :error when required? ->
        raise ArgumentError, """
        Missing required :redirect_path in #{inspect(module)}.

        Your authorize/0 callback must include a redirect_path:

            redirect_path: ~p"/",  # path to redirect on access denial
        """

      :error ->
        :ok
    end
  end

  @doc false
  @spec validate_paired_keys!(map(), module(), [{atom(), atom()}]) :: :ok
  def validate_paired_keys!(authz_config, module, pairs) do
    for {mapping_key, context_key} <- pairs,
        Map.has_key?(authz_config, mapping_key) do
      context = Map.get(authz_config, context_key)

      if not is_map(context) do
        raise ArgumentError, """
        Missing or invalid #{inspect(context_key)} in #{inspect(module)}.

        #{inspect(context_key)} must be a map of context functions when #{inspect(mapping_key)} is present.

        To fix this, add #{inspect(context_key)} in your authorize/0 callback:

            #{context_key}: %{
              default: &my_context_function/#{context_arity(context_key)}
            }
        """
      end

      validate_context_mapping!(
        module,
        context_key,
        context,
        Map.fetch!(authz_config, mapping_key)
      )
    end

    :ok
  end

  defp validate_context_mapping!(module, context_key, context, mapping) when is_map(mapping) do
    mapped_context_keys =
      Enum.flat_map(mapping, fn
        {_key, :skip} -> []
        {_key, mapped_contexts} -> Map.keys(mapped_contexts)
      end)

    for {mapping_key, contexts} <- mapping do
      contexts = if contexts == :skip, do: %{}, else: contexts

      for {mapped_context_key, capabilities} <- contexts,
          capability <- capabilities do
        if not match?(%Capability{}, capability) do
          raise ArgumentError, """
          Invalid bare capability #{inspect(capability)} in context #{inspect(mapped_context_key)} of #{inspect(mapping_key)} in #{inspect(module)}.

          To fix this wrap the capability with the ~CAP sigil:

            ~CAP(#{capability})

          """
        end
      end

      for key <- mapped_context_keys do
        if not Map.has_key?(context, key) do
          raise ArgumentError, """
          Missing context function for #{inspect(key)} in #{inspect(context_key)} in #{inspect(module)}.

          To fix this, add #{inspect(key)} in the #{inspect(context_key)} authorize/0 callback:

            #{context_key}: %{
              #{key}: &my_context_function/#{context_arity(context_key)}
            }
          """
        end
      end
    end

    :ok
  end

  defp validate_context_mapping!(_module, _context_key, _context, mapping) when is_function(mapping), do: :ok

  defp context_arity(:live_action_context), do: 3
  defp context_arity(:context), do: 3
  defp context_arity(:event_context), do: 2
  defp context_arity(:info_context), do: 2

  defp get_authz_config(module) do
    if function_exported?(module, :authorize, 0),
      do: module.authorize()
  end
end
