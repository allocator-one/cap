defmodule AllocatorOneWeb.Authorization.CompiletimeValidation do
  @moduledoc """
  ATTENTION!!! This module MUST have ZERO aliases/imports to application modules.

  Every LiveView, LiveComponent, and controller has a compile-time dependency on this
  module (via @on_definition/@after_compile). Any outgoing dependency from here would
  create a compile-connected cycle causing A LOT of file recompilations on every change.

  Use private functions with `Module.concat` for any application module references.
  """

  @host_module Module.concat(["AllocatorOneWeb", "Authorization", "Host"])

  def __on_definition__(env, kind, name, args, guards, body),
    do: Cap.CompileTimeValidation.__on_definition__(env, kind, name, args, guards, body)

  def validate_controller(env, _bytecode),
    do: Cap.CompileTimeValidation.validate_controller(env.module, router_module(), @host_module)

  def validate_live_view(env, _bytecode), do: Cap.CompileTimeValidation.validate_live_view(env.module, router_module())

  def validate_live_component(env, _bytecode), do: Cap.CompileTimeValidation.validate_live_component(env.module)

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
end
