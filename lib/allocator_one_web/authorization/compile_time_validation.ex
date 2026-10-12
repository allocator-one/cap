defmodule AllocatorOneWeb.Authorization.CompiletimeValidation do
  @moduledoc """
  ATTENTION!!! This module MUST have ZERO aliases/imports to application modules.

  Every LiveView, LiveComponent, and controller has a compile-time dependency on this
  module (via @on_definition/@after_compile). Any outgoing dependency from here would
  create a compile-connected cycle causing A LOT of file recompilations on every change.

  Use private functions with `Module.concat` for any application module references.
  """

  alias AllocatorOne.Authorization.Cap.Capability

  def __on_definition__(env, _kind, :handle_event, args, _guards, _body) do
    case List.first(args) do
      event_name when is_binary(event_name) ->
        Module.put_attribute(env.module, :_auth_event_handlers, event_name)

      # ignore the handle_event wrapper injected by the `before_compile` hook
      {_, _, AllocatorOneWeb.Authorization.LiveComponentHooks} ->
        :ok

      _ ->
        Module.put_attribute(env.module, :_auth_event_without_pattern_match, true)
    end

    :ok
  end

  def __on_definition__(env, _kind, :handle_info, _args, _guards, _body) do
    if Module.defines?(env.module, {:authorize, 0}) do
      Module.put_attribute(env.module, :_auth_has_handle_info?, true)
    end

    :ok
  end

  def __on_definition__(_env, _kind, _name, _args, _guards, _body), do: :ok

  defp validate_event_handler!(authz_config, module, event_name) do
    event_mappings = Map.get(authz_config, :event_mappings, %{})

    if not Map.has_key?(event_mappings, event_name) do
      existing_events = event_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

      raise ArgumentError, """
      No authorization mapping for event #{inspect(event_name)} in #{inspect(module)}.

      Existing mappings: #{existing_events}

      To fix this, add a mapping in your authorize/0 callback:

          event_mappings: %{
            "#{event_name}" => %{default: ~CAP(required_capability)},   # Capability check
            # or
            "#{event_name}" => :skip                                    # To skip authorization
          }
      """
    end

    :ok
  end

  defp validate_event_handlers!(authz_config, env) do
    env.module
    |> Module.get_attribute(:_auth_event_handlers, [])
    |> Enum.each(&validate_event_handler!(authz_config, env.module, &1))
  end

  def validate_controller(env, _bytecode) do
    Code.ensure_compiled!(env.module)
    authz_config = get_authz_config(env.module)
    module = env.module

    if authz_config do
      routes = Phoenix.Router.routes(router_module())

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

      validate_redirect_path!(authz_config, env.module)

      controller_action_mappings = Map.get(authz_config, :action_mappings, %{})

      for action <- controller_actions do
        if not Map.has_key?(controller_action_mappings, action) do
          existing_mappings = controller_action_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

          raise ArgumentError, """
          No required capabilities defined for controller action #{inspect(action)} in #{inspect(env.module)}.

          Existing mappings: #{existing_mappings}

          To fix this, add a mapping in your authorize/0 callback:

              action_mappings: %{
                #{Atom.to_string(action)}: %{default: ~CAP(required_capability)},  # Capability check
                #{Atom.to_string(action)}: :skip                                   # To skip authorization
              }
          """
        end
      end

      validate_paired_keys!(authz_config, env.module, [
        {:action_mappings, :context}
      ])

      :ok
    else
      :ok
    end
  end

  def validate_live_view(env, _bytecode) do
    Code.ensure_compiled!(env.module)
    authz_config = get_authz_config(env.module)
    module = env.module

    if authz_config do
      if Module.get_attribute(env.module, :_auth_event_without_pattern_match) do
        raise ArgumentError, """
        authorize/0 callback cannot be used with handle_event/3 clauses that do not pattern match directly on the event name.
        """
      end

      routes = Phoenix.Router.routes(router_module())

      live_actions =
        for route <- routes, reduce: [] do
          live_actions ->
            case route do
              %{metadata: %{phoenix_live_view: {^module, live_action, _, _}}} ->
                [live_action | live_actions]

              _ ->
                live_actions
            end
        end

      validate_redirect_path!(authz_config, env.module, true)

      live_action_mappings = Map.get(authz_config, :live_action_mappings, %{})

      for action <- live_actions do
        if not Map.has_key?(live_action_mappings, action) do
          existing_mappings = live_action_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

          raise ArgumentError, """
          No required capabilities defined for live_action #{inspect(action)} in #{inspect(env.module)}.

          Existing mappings: #{existing_mappings}

          To fix this, add a mapping in your authorize/0 callback:

              live_action_mappings: %{
                #{Atom.to_string(action)}: %{default: ~CAP(required_capability)},  # Capability check
                #{Atom.to_string(action)}: :skip                                   # To skip authorization
              }
          """
        end
      end

      validate_paired_keys!(authz_config, env.module, [
        {:live_action_mappings, :live_action_context},
        {:event_mappings, :event_context},
        {:info_mapping, :info_context}
      ])

      validate_event_handlers!(authz_config, env)

      if Module.get_attribute(env.module, :_auth_has_handle_info?) do
        info_mapping_fn = Map.get(authz_config, :info_mapping)

        if not is_function(info_mapping_fn, 1) do
          raise ArgumentError, """
          No required `:info_mapping` defined for `handle_info` implementation in #{inspect(env.module)}.

          To fix this, add a info_mapping in your authorize/0 callback:

              info_mapping: &info_mapping/1
          """
        end
      end

      :ok
    else
      :ok
    end
  end

  def validate_live_component(env, _bytecode) do
    Code.ensure_compiled!(env.module)
    authz_config = get_authz_config(env.module)

    if authz_config do
      if Module.get_attribute(env.module, :_auth_event_without_pattern_match) do
        raise ArgumentError, """
        authorize/0 callback cannot be used with handle_event/3 clauses that do not pattern match directly on the event name.
        """
      end

      validate_paired_keys!(authz_config, env.module, [
        {:event_mappings, :event_context}
      ])

      validate_event_handlers!(authz_config, env)
    end

    :ok
  end

  defp validate_redirect_path!(authz_config, module, required? \\ false) do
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

  defp validate_paired_keys!(authz_config, module, pairs) do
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

  @router_module Module.concat(["AllocatorOneWeb", "Router"])

  # Test-only on purpose (IO-16330): a router chosen by config or module could
  # lack this module's routes, and validation would then pass vacuously.
  if Mix.env() == :test do
    defp router_module do
      Application.get_env(
        :allocator_one,
        :test_authorization_router,
        @router_module
      )
    end
  else
    defp router_module, do: @router_module
  end

  defp get_authz_config(module) do
    if function_exported?(module, :authorize, 0),
      do: module.authorize()
  end
end
