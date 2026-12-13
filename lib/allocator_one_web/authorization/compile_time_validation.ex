defmodule AllocatorOneWeb.Authorization.CompiletimeValidation do
  @moduledoc """
  ATTENTION!!! This module MUST have ZERO aliases/imports to application modules.

  Every LiveView, LiveComponent, and controller has a compile-time dependency on this
  module (via @on_definition/@after_compile). Any outgoing dependency from here would
  create a compile-connected cycle causing A LOT of file recompilations on every change.

  Use private functions with `Module.concat` for any application module references.
  """

  # The handle_event wrapper the LiveComponent hooks inject before compile
  # matches no event name on purpose.
  def __on_definition__(
        _env,
        _kind,
        :handle_event,
        [{_, _, AllocatorOneWeb.Authorization.LiveComponentHooks} | _],
        _guards,
        _body
      ), do: :ok

  def __on_definition__(env, kind, name, args, guards, body),
    do: Cap.CompileTimeValidation.__on_definition__(env, kind, name, args, guards, body)

  def validate_controller(env, _bytecode), do: Cap.CompileTimeValidation.validate_controller(env.module, router_module())

  def validate_live_view(env, _bytecode), do: Cap.CompileTimeValidation.validate_live_view(env.module, router_module())

  def validate_live_component(env, _bytecode) do
    Code.ensure_compiled!(env.module)
    authz_config = get_authz_config(env.module)

    if authz_config do
      if Module.get_attribute(env.module, :_auth_event_without_pattern_match) do
        raise ArgumentError, """
        authorize/0 callback cannot be used with handle_event/3 clauses that do not pattern match directly on the event name.
        """
      end

      Cap.CompileTimeValidation.validate_paired_keys!(authz_config, env.module, [
        {:event_mappings, :event_context}
      ])

      Cap.CompileTimeValidation.validate_event_handlers!(authz_config, env.module)
    end

    :ok
  end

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
