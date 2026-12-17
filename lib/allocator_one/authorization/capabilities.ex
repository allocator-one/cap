defmodule AllocatorOne.Authorization.Capabilities do
  @moduledoc """
  Computes the capabilities a principal holds in a context (an org, a fund, a
  book, ...). The principal is the request's `AllocatorOne.Accounts.Scope`
  (`current_scope`); read it from the conn or socket rather than passing the
  user. A caller holding only a user builds its scope with
  `AllocatorOne.Accounts.ScopeBuilder` first.

  Uses an adapter pattern for testability via Mox.
  """

  alias AllocatorOne.Accounts.Scope
  alias AllocatorOne.Authorization.CapabilitiesImpl

  @type context :: any() | nil

  @type user_capabilities :: Cap.capabilities()

  @typedoc "What the adapter receives: the request's scope."
  @type principal :: Scope.t()

  @callback get_user_capabilities(context(), principal()) :: user_capabilities()

  @doc """
  Defers the given capabilities with the given predicate function.
  The predicate function will only be executed if and when the capability is checked.
  This can be used to defer expensive capability checks for an authz context until and if they are required.

  Example:

    get_user_capabilities(%Fund{} = fund, %Scope{} = scope) do
      [
        deferred(~CAP(view_fund_profile), fn -> Funds.invited_to_fund?(scope, fund) end)
      ]
    end

  """
  @spec deferred([Cap.Capability.t()], (-> boolean())) :: [Cap.DeferredCapability.t()]
  defdelegate deferred(capabilities, callback), to: Cap

  @doc """
  Returns the capabilities the scope's principal holds in the given context.
  """
  @spec get_user_capabilities(context(), Scope.t()) :: user_capabilities()
  def get_user_capabilities(context, %Scope{} = scope), do: compute(context, scope)

  defp compute(context, %Scope{} = scope) do
    context
    |> adapter().get_user_capabilities(scope)
    |> normalize()
  end

  @doc """
  The capabilities the scope's principal holds on each of many funds, as a map of fund
  id to capabilities. Same rules as `get_user_capabilities/2` on a fund, batched for
  list pages. An adapter without the batched form is asked per fund.
  """
  @spec get_funds_capabilities([AllocatorOne.Funds.Fund.t()], Scope.t()) :: %{binary() => user_capabilities()}
  def get_funds_capabilities(funds, %Scope{} = scope) do
    adapter = adapter()

    if Code.ensure_loaded?(adapter) and function_exported?(adapter, :get_funds_capabilities, 2) do
      funds
      |> adapter.get_funds_capabilities(scope)
      |> Map.new(fn {id, caps} -> {id, normalize(caps)} end)
    else
      Map.new(funds, &{&1.id, get_user_capabilities(&1, scope)})
    end
  end

  @doc """
  The capabilities the scope's principal holds on each of many jobs, as a map of job
  id to capabilities. Same rules as `get_user_capabilities/2` on a job, batched for
  list pages. An adapter without the batched form is asked per job.
  """
  @spec get_jobs_capabilities([AllocatorOne.WorkInVenture.Job.t()], Scope.t()) :: %{binary() => user_capabilities()}
  def get_jobs_capabilities(jobs, %Scope{} = scope) do
    adapter = adapter()

    if Code.ensure_loaded?(adapter) and function_exported?(adapter, :get_jobs_capabilities, 2),
      do: adapter.get_jobs_capabilities(jobs, scope),
      else: Map.new(jobs, &{&1.id, get_user_capabilities(&1, scope)})
  end

  @doc """
  Checks whether the given capability is in the list of current capabilities.
  """
  @spec has_capability?(Cap.Capability.t() | [Cap.Capability.t()], user_capabilities()) :: boolean()
  defdelegate has_capability?(capabilities, current_capabilities), to: Cap

  defp normalize(capabilities) do
    capabilities
    |> List.flatten()
    |> Enum.filter(& &1)
  end

  defp adapter do
    Application.get_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesImpl)
  end
end
