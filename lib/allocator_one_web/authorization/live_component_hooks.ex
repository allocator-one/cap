defmodule AllocatorOneWeb.Authorization.LiveComponentHooks do
  @moduledoc """
  ATTENTION!!! This module MUST have ZERO aliases/imports to application modules.

  Every LiveComponent has a compile-time dependency on this module (via @before_compile).
  Any outgoing dependency would create a compile-connected cycle causing A LOT of file
  recompilations on every change. Use private functions with `Module.concat` for any
  application module references.

  ---

  Wires every LiveComponent to Cap (`Cap.LiveComponent.Wrapper`), which
  authorizes `handle_event/3` against the component's `authorize/0`.

  `Cap.LiveComponent.Wrapper` is the one module named here, because its code
  runs while a component compiles. The functions below that run on an event
  reach `Cap.LiveComponent.Hooks` through `Module.concat`, like every other
  module this one calls: named directly, a change to how Cap runs a check
  would recompile every LiveComponent.

  The principal is the component's `current_scope` assign, which the parent
  passes (`current_scope={@current_scope}`); there is no `current_user`
  fallback. Cap wraps every component's `update/2` so the socket keeps the
  scope its parent passed even when `update/2` copies assigns selectively,
  and, outside `:prod`, so an authorized component rendered without the prop
  raises at its first update.

  `__guard_updates__/1` is the application's own wrapper of `update/2` and
  `update_many/1`: the Universe guards. It is registered before
  `__before_compile__/1`, so Cap's wrapper is the outer one and the guards
  see a socket that already carries the scope.

  Automatically included via `use AllocatorOneWeb, :live_component`.
  See `AllocatorOneWeb.Authorization.LiveComponent` for usage documentation.
  """

  alias Cap.LiveComponent.Wrapper

  defmacro __before_compile__(env) do
    # Outside `:prod`, an authorized component rendered without the prop fails
    # at its first update instead of silently authorizing as a visitor.
    # credo:disable-for-next-line Credo.Check.Warning.MixEnv
    validate? = Mix.env() != :prod

    Wrapper.__wrap__(
      env,
      quote(do: AllocatorOneWeb.Authorization.LiveComponentHooks.__host__()),
      principal_assign: :current_scope,
      validate_principal: validate?
    )
  end

  defmacro __guard_updates__(env) do
    update_hook =
      if Module.defines?(env.module, {:update, 2}) do
        quote do
          defoverridable update: 2

          @impl Phoenix.LiveComponent
          def update(assigns, socket) do
            AllocatorOneWeb.Authorization.LiveComponentHooks.__update__(__MODULE__, assigns, socket, fn socket ->
              super(assigns, socket)
            end)
          end
        end
      else
        quote do
          @impl Phoenix.LiveComponent
          def update(assigns, socket) do
            AllocatorOneWeb.Authorization.LiveComponentHooks.__update__(__MODULE__, assigns, socket, fn socket ->
              {:ok, Phoenix.Component.assign(socket, assigns)}
            end)
          end
        end
      end

    batch_update_hook =
      if Module.defines?(env.module, {:update_many, 1}) do
        quote do
          defoverridable update_many: 1

          @impl Phoenix.LiveComponent
          def update_many(assigns_sockets) do
            AllocatorOneWeb.Authorization.LiveComponentHooks.__update_many__(
              __MODULE__,
              assigns_sockets,
              &super/1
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
  def __host__, do: Module.concat(["AllocatorOneWeb", "Authorization", "Host"])

  @doc false
  def __update__(module, assigns, socket, callback) do
    socket = universe_access_hook_module().attach_component_guards(socket, module)
    universe_access_hook_module().guard_component_update(assigns, socket, callback)
  end

  @doc false
  def __update_many__(module, assigns_sockets, callback) do
    assigns_sockets =
      Enum.map(assigns_sockets, fn {assigns, socket} ->
        {assigns, universe_access_hook_module().attach_component_guards(socket, module)}
      end)

    universe_access_hook_module().guard_component_updates(assigns_sockets, callback)
  end

  @doc false
  def __authorize_event__(module, event, params, socket, super_fn) do
    cap_hooks_module().__authorize_event__(__host__(), :current_scope, module, event, params, socket, super_fn)
  end

  # Used by components that check their own capabilities per event
  # (`CompanySearchComponent`), so the denial reads the same everywhere.
  @doc false
  def __deny_event__(socket) do
    cap_hooks_module().__deny_event__(__host__(), socket, %{
      module: socket.view,
      event: nil,
      authorize: %{},
      principal: socket.assigns[:current_scope]
    })
  end

  defp cap_hooks_module, do: Module.concat(["Cap", "LiveComponent", "Hooks"])

  defp universe_access_hook_module, do: Module.concat(["AllocatorOneWeb", "Universe", "AccessHook"])
end
