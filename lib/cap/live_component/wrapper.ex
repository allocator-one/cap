defmodule Cap.LiveComponent.Wrapper do
  @moduledoc """
  The definitions Cap adds to a LiveComponent while it compiles: the
  `handle_event/3` wrapper that authorizes each event, and the `update/2`
  wrappers that keep the principal on the component's socket.

  `use Cap.LiveComponent` registers this module as a `@before_compile`
  callback. The wrappers call `Cap.LiveComponent.Hooks` when an event or an
  update arrives; what they do is described there.

  Every component depends on this module at compile time, so it holds the
  code generation and nothing else: a change here recompiles every
  component, and a change to how a check runs (`Cap.LiveComponent.Hooks`,
  `Cap.Authorizer`) recompiles none.
  """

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
end
