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
  alias AllocatorOne.Authorization.Cap.Capability
  alias AllocatorOne.Authorization.CapabilitiesImpl

  defmodule DeferredCapability do
    @moduledoc """
    A deferred authz capability. Should never be created directly in application code.
    Always use `deferred/2` to create deferred capabilities.
    """
    @type t :: %__MODULE__{name: atom(), satisfied?: (-> bool())}

    defstruct [:name, :satisfied?]
  end

  @type context :: any() | nil

  @type user_capabilities :: [Capability.t() | DeferredCapability.t()]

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
  @spec deferred(list(Capability.t()), (-> bool())) :: list(DeferredCapability.t())
  def deferred(capabilities, callback) when is_list(capabilities) and is_function(callback, 0) do
    Enum.map(capabilities, fn %Capability{name: name} -> %DeferredCapability{name: name, satisfied?: callback} end)
  end

  @doc """
  Returns the capabilities the scope's principal holds in the given context.
  """
  @spec get_user_capabilities(context(), Scope.t()) :: user_capabilities()
  def get_user_capabilities(context, %Scope{} = scope), do: compute(context, scope)

  defp compute(context, %Scope{} = scope) do
    context
    |> adapter().get_user_capabilities(scope)
    |> List.flatten()
    |> Enum.filter(& &1)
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
  @spec has_capability?(Capability.t(), user_capabilities()) :: boolean()
  def has_capability?(%Capability{name: name}, current_capabilities) do
    case Enum.find(current_capabilities, &(&1.name == name)) do
      nil -> false
      %Capability{} -> true
      %DeferredCapability{satisfied?: satisfied?} -> satisfied?.()
    end
  end

  @spec has_capability?(list(Capability.t()), user_capabilities()) :: boolean()
  def has_capability?(capabilities, current_capabilities) when is_list(capabilities) do
    Enum.all?(capabilities, &has_capability?(&1, current_capabilities))
  end

  defp adapter do
    Application.get_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesImpl)
  end
end
