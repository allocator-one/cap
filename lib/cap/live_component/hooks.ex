defmodule Cap.LiveComponent.Hooks do
  @moduledoc """
  Authorizes a LiveComponent's events against its `authorize/0`.

  `use Cap.LiveComponent` registers this module as a `@before_compile`
  callback. For a component that defines `authorize/0` and `handle_event/3`
  it wraps `handle_event/3`: the wrapper checks the event and calls the
  component's own clause only when the principal holds what the event
  requires. See `Cap.LiveComponent` for the configuration.

  An event mapped to `:skip` runs unchecked, and an event without a mapping
  raises `Cap.UnmappedEvent`. A denial is handed to the host's
  `c:Cap.Host.deny/3` as `:component_event`, and the component's clause does
  not run.

  With `principal_assign`, every component's `update/2` (and `update_many/1`,
  where it defines one) is wrapped too, so the assign the parent passed stays
  on the component's socket whatever the component's own `update/2` copies.

  Each decision is a telemetry event, `[:cap, :authorize, :allow]` with
  `:capabilities` or `[:cap, :authorize, :deny]`, carrying `kind:
  :component_event`, the component as `:module`, the LiveView it is rendered
  in as `:view`, the `:event` and the `:principal`.
  """

  alias Cap.Authorizer

  @doc false
  defmacro __before_compile__(env) do
    {host, opts} = Module.get_attribute(env.module, :cap_live_component)
    __wrap__(env, host, opts)
  end

  @doc """
  The definitions `__before_compile__/1` adds to the component being compiled,
  for an application that registers its own `@before_compile` callback and
  calls this from it.

  `host` is the application's `Cap.Host`, or a quoted expression that
  evaluates to it: the expression is placed in the wrapper and evaluated on
  each event, so an application can name its host without giving every
  component a dependency on it. `opts` are `principal_assign` and
  `validate_principal` of `use Cap.LiveComponent`.
  """
  @spec __wrap__(Macro.Env.t(), Macro.t(), keyword()) :: Macro.t()
  def __wrap__(env, host, opts \\ []) do
    principal_assign = Keyword.get(opts, :principal_assign)
    authorized? = Module.defines?(env.module, {:authorize, 0})

    quote do
      unquote(event_hook(env, host, principal_assign, authorized?))
      unquote(update_hooks(env, principal_assign, authorized? and Keyword.get(opts, :validate_principal, true)))
    end
  end

  defp event_hook(env, host, principal_assign, authorized?) do
    if authorized? and Module.defines?(env.module, {:handle_event, 3}) do
      # The wrapper matches no event name on purpose. Its first argument
      # carries this context so the compile-time validation can tell it from
      # a clause of the component that forgot to match one.
      event = Macro.var(:event, Cap.CompileTimeValidation)

      quote do
        defoverridable handle_event: 3

        @impl Phoenix.LiveComponent
        def handle_event(unquote(event), params, socket) do
          Cap.LiveComponent.Hooks.__authorize_event__(
            unquote(host),
            unquote(principal_assign),
            __MODULE__,
            unquote(event),
            params,
            socket,
            &super/3
          )
        end
      end
    end
  end

  defp update_hooks(_env, nil, _validate?), do: nil

  defp update_hooks(env, principal_assign, validate?) do
    update_hook =
      if Module.defines?(env.module, {:update, 2}) do
        quote do
          defoverridable update: 2

          @impl Phoenix.LiveComponent
          def update(assigns, socket) do
            super(
              assigns,
              Cap.LiveComponent.Hooks.__keep_principal__(
                __MODULE__,
                unquote(principal_assign),
                assigns,
                socket,
                unquote(validate?)
              )
            )
          end
        end
      else
        quote do
          @impl Phoenix.LiveComponent
          def update(assigns, socket) do
            socket =
              Cap.LiveComponent.Hooks.__keep_principal__(
                __MODULE__,
                unquote(principal_assign),
                assigns,
                socket,
                unquote(validate?)
              )

            {:ok, Phoenix.Component.assign(socket, assigns)}
          end
        end
      end

    batch_update_hook =
      if Module.defines?(env.module, {:update_many, 1}) do
        quote do
          defoverridable update_many: 1

          @impl Phoenix.LiveComponent
          def update_many(assigns_sockets) do
            super(
              Enum.map(assigns_sockets, fn {assigns, socket} ->
                {assigns,
                 Cap.LiveComponent.Hooks.__keep_principal__(
                   __MODULE__,
                   unquote(principal_assign),
                   assigns,
                   socket,
                   unquote(validate?)
                 )}
              end)
            )
          end
        end
      end

    quote do
      unquote(update_hook)
      unquote(batch_update_hook)
    end
  end

  @doc false
  def __keep_principal__(module, principal_assign, assigns, socket, validate?) do
    cond do
      Map.has_key?(assigns, principal_assign) ->
        Phoenix.Component.assign(socket, principal_assign, Map.fetch!(assigns, principal_assign))

      Map.has_key?(socket.assigns, principal_assign) ->
        socket

      validate? ->
        raise_missing_principal(module, principal_assign)

      true ->
        socket
    end
  end

  defp raise_missing_principal(module, principal_assign) do
    raise ArgumentError, """
    LiveComponent Validation Error: [#{inspect(module)}] #{principal_assign} missing.

    An authorized LiveComponent is checked against its `#{principal_assign}` assign.
    The parent must pass it:

        <.live_component
          module={#{inspect(module)}}
          id="..."
          #{principal_assign}={@#{principal_assign}}
        />
    """
  end

  @doc false
  def __authorize_event__(host, principal_assign, module, event, params, socket, super_fn) do
    authz_config = Authorizer.authorize_config(module)
    validate_config!(authz_config, module)

    %{event_mappings: event_mappings, event_context: event_context} = authz_config

    case Map.get(event_mappings, event) do
      nil ->
        raise_missing_event_mapping(socket, event, event_mappings)

      :skip ->
        super_fn.(event, params, socket)

      required_capabilities ->
        principal = principal(host, principal_assign, socket)

        case Authorizer.fetch_authorized_context(host, principal, required_capabilities, event_context, [
               socket,
               params
             ]) do
          {:ok, _contexts, current_capabilities} ->
            :telemetry.execute([:cap, :authorize, :allow], %{}, %{
              kind: :component_event,
              module: module,
              view: socket.view,
              event: event,
              capabilities: current_capabilities,
              principal: principal
            })

            super_fn.(event, params, socket)

          {:error, :missing_required_capabilities} ->
            raise_missing_event_mapping(socket, event, event_mappings)

          {:error, :missing_context, context_key} ->
            raise ArgumentError, """
            Missing event_context function with key #{inspect(context_key)} defined in #{inspect(event_context)}.
            """

          _ ->
            {:noreply,
             __deny_event__(host, socket, %{
               module: module,
               event: event,
               authorize: authz_config,
               principal: principal
             })}
        end
    end
  end

  # Also what a component that checks its own capabilities per event calls,
  # so its denial is reported and answered like any other.
  @doc false
  def __deny_event__(host, socket, %{module: module, event: event, authorize: authz_config, principal: principal}) do
    :telemetry.execute([:cap, :authorize, :deny], %{}, %{
      kind: :component_event,
      module: module,
      view: socket.view,
      event: event,
      principal: principal
    })

    host.deny(:component_event, socket, %{module: module, view: socket.view, event: event, authorize: authz_config})
  end

  defp principal(host, nil, socket), do: host.principal(socket)
  defp principal(_host, principal_assign, socket), do: socket.assigns[principal_assign]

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

  defp raise_missing_event_mapping(socket, event, existing_mappings) do
    module = socket.view
    existing_events = existing_mappings |> Map.keys() |> Enum.map_join(", ", &inspect/1)

    raise Cap.UnmappedEvent,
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
