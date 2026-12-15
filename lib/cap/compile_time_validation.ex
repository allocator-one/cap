defmodule Cap.CompileTimeValidation do
  @moduledoc """
  Checks a module's `authorize/0` when the module compiles, so a door that is
  routed but not mapped, a mapping that names a context nobody loads, or a
  capability written without `~CAP` fails the build instead of a request.

  `use Cap.Controller`, `use Cap.LiveView` and `use Cap.LiveComponent`
  register the checks. An application that wires a door by hand calls
  `validate_controller/3`, `validate_live_view/2` or
  `validate_live_component/1` from its own `@after_compile` callback, and for
  a LiveView or a LiveComponent names this module in `@on_definition` too.

  Every module that authorizes depends on this one at compile time, so it
  depends on nothing but `Cap.Capability`: a dependency added here recompiles
  every door whenever that dependency changes.
  """

  alias Cap.Capability

  # Every key each kind of door reads from `authorize/0`, as its moduledoc
  # lists them. A new option is added here and there together.
  @controller_keys [:context, :action_mappings, :redirect_path, :denial_response, :assigns_key, :authorized_action]
  @live_view_keys [
    :redirect_path,
    :live_action_context,
    :live_action_mappings,
    :event_context,
    :event_mappings,
    :info_context,
    :info_mapping,
    :assigns_key,
    :authorized_event
  ]
  @live_component_keys [:event_context, :event_mappings]

  # The handle_event/3 wrapper `Cap.LiveComponent.Wrapper` adds before compile
  # matches no event name on purpose, and marks its first argument with this
  # module as the variable's context so it can be told apart here.
  @doc false
  def __on_definition__(_env, _kind, :handle_event, [{_, _, __MODULE__} | _], _guards, _body), do: :ok

  def __on_definition__(env, _kind, :handle_event, args, _guards, _body) do
    case List.first(args) do
      event_name when is_binary(event_name) ->
        Module.put_attribute(env.module, :_auth_event_handlers, event_name)

      _ ->
        Module.put_attribute(env.module, :_auth_event_without_pattern_match, true)
    end

    :ok
  end

  # Every `handle_info/2` clause counts, wherever `authorize/0` sits in the module: the
  # check runs after the module compiles, so definition order must not decide whether a
  # clause needs an `info_mapping`. A `use` macro that injects a clause for a message a
  # global hook halts before authorization exempts that one clause with
  # `@_auth_info_exempt true` on the line before it; the marker is consumed by the clause.
  def __on_definition__(env, _kind, :handle_info, _args, _guards, _body) do
    if Module.get_attribute(env.module, :_auth_info_exempt, false) do
      Module.delete_attribute(env.module, :_auth_info_exempt)
    else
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

  @doc false
  @spec validate_event_handlers!(map(), module()) :: :ok
  def validate_event_handlers!(authz_config, module) do
    module
    |> Module.get_attribute(:_auth_event_handlers, [])
    |> Enum.each(&validate_event_handler!(authz_config, module, &1))
  end

  @doc false
  def __controller__(env, _bytecode) do
    validate_controller(
      env.module,
      Module.get_attribute(env.module, :cap_router),
      Module.get_attribute(env.module, :cap_host)
    )
  end

  @doc false
  def __live_view__(env, _bytecode), do: validate_live_view(env.module, Module.get_attribute(env.module, :cap_router))

  @doc false
  def __live_component__(env, _bytecode), do: validate_live_component(env.module)

  @doc """
  Validates the controller's `authorize/0`, if it defines one.

  With a `router`, every action the router reaches in this controller must be
  named in `action_mappings`. `nil` skips that check. A `denial_response`
  must be one of the `host`'s `c:Cap.Host.denial_responses/0`. Raises
  `ArgumentError` naming the fix.
  """
  @spec validate_controller(module(), module() | nil, module()) :: :ok
  def validate_controller(module, router, host) do
    Code.ensure_compiled!(module)
    authz_config = get_authz_config(module)

    if authz_config do
      validate_known_keys!(authz_config, module, @controller_keys)
      validate_denial_response!(authz_config, module, host)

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

  @doc """
  Validates the LiveView's `authorize/0`, if it defines one, while the module
  is still open: it reads what `__on_definition__/6` recorded about the
  module's `handle_event/3` and `handle_info/2` clauses.

  With a `router`, every live action the router reaches in this LiveView must
  be named in `live_action_mappings`. `nil` skips that check. Raises
  `ArgumentError` naming the fix.
  """
  @spec validate_live_view(module(), module() | nil) :: :ok
  def validate_live_view(module, router) do
    Code.ensure_compiled!(module)
    authz_config = get_authz_config(module)

    if authz_config do
      validate_known_keys!(authz_config, module, @live_view_keys)

      if Module.get_attribute(module, :_auth_event_without_pattern_match) do
        raise ArgumentError, """
        authorize/0 callback cannot be used with handle_event/3 clauses that do not pattern match directly on the event name.
        """
      end

      routes = if router, do: Phoenix.Router.routes(router), else: []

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

      validate_redirect_path!(authz_config, module, true)

      live_action_mappings = Map.get(authz_config, :live_action_mappings, %{})

      for action <- live_actions do
        if not Map.has_key?(live_action_mappings, action) do
          existing_mappings = live_action_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

          raise ArgumentError, """
          No required capabilities defined for live_action #{inspect(action)} in #{inspect(module)}.

          Existing mappings: #{existing_mappings}

          To fix this, add a mapping in your authorize/0 callback:

              live_action_mappings: %{
                #{Atom.to_string(action)}: %{default: ~CAP(required_capability)},  # Capability check
                #{Atom.to_string(action)}: :skip                                   # To skip authorization
              }
          """
        end
      end

      validate_paired_keys!(authz_config, module, [
        {:live_action_mappings, :live_action_context},
        {:event_mappings, :event_context},
        {:info_mapping, :info_context}
      ])

      validate_event_handlers!(authz_config, module)

      if Module.get_attribute(module, :_auth_has_handle_info?) do
        info_mapping_fn = Map.get(authz_config, :info_mapping)

        if not is_function(info_mapping_fn, 1) do
          raise ArgumentError, """
          No required `:info_mapping` defined for `handle_info` implementation in #{inspect(module)}.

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

  @doc """
  Validates the LiveComponent's `authorize/0`, if it defines one, while the
  module is still open: it reads what `__on_definition__/6` recorded about
  the module's `handle_event/3` clauses.

  Every event the component handles must be named in `event_mappings`, and
  every clause must match on the event name. Raises `ArgumentError` naming
  the fix.
  """
  @spec validate_live_component(module()) :: :ok
  def validate_live_component(module) do
    Code.ensure_compiled!(module)
    authz_config = get_authz_config(module)

    if authz_config do
      validate_known_keys!(authz_config, module, @live_component_keys)

      if Module.get_attribute(module, :_auth_event_without_pattern_match) do
        raise ArgumentError, """
        authorize/0 callback cannot be used with handle_event/3 clauses that do not pattern match directly on the event name.
        """
      end

      validate_paired_keys!(authz_config, module, [
        {:event_mappings, :event_context}
      ])

      validate_event_handlers!(authz_config, module)
    end

    :ok
  end

  # A key outside the set a door kind reads is a typo of one inside it: the
  # door would compile and the option would do nothing.
  defp validate_known_keys!(authz_config, module, known_keys) do
    case Map.keys(authz_config) -- known_keys do
      [] ->
        :ok

      [unknown | _] ->
        raise ArgumentError, """
        Unknown key #{inspect(unknown)} in authorize/0 of #{inspect(module)}.#{did_you_mean(unknown, known_keys)}

        The keys this door accepts: #{Enum.map_join(known_keys, ", ", &inspect/1)}
        """
    end
  end

  defp did_you_mean(unknown, known_keys) when is_atom(unknown) do
    {closest, distance} =
      known_keys
      |> Enum.map(&{&1, String.jaro_distance(Atom.to_string(unknown), Atom.to_string(&1))})
      |> Enum.max_by(&elem(&1, 1))

    if distance >= 0.8, do: " Did you mean #{inspect(closest)}?", else: ""
  end

  defp did_you_mean(_unknown, _known_keys), do: ""

  # The host answers the values it lists; any other would fall to the answer
  # of a door that set none, without a word.
  defp validate_denial_response!(authz_config, module, host) do
    with {:ok, value} when not is_nil(value) <- Map.fetch(authz_config, :denial_response),
         accepted = denial_responses(host),
         false <- value in accepted do
      raise ArgumentError, """
      Unknown denial_response #{inspect(value)} in authorize/0 of #{inspect(module)}.

      The values #{inspect(host)} answers: #{Enum.map_join(accepted, ", ", &inspect/1)}

      To add one, answer it in #{inspect(host)}.deny/3 and list it in #{inspect(host)}.denial_responses/0.
      """
    else
      _valid -> :ok
    end
  end

  defp denial_responses(host) do
    Code.ensure_compiled!(host)

    if function_exported?(host, :denial_responses, 0), do: host.denial_responses(), else: [:json]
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
