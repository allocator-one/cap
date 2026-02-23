defmodule AllocatorOne.Authorization.Capabilities do
  @moduledoc """
  Provides capabilities for users based on context (e.g., Org).

  Uses an adapter pattern for testability via Mox.
  """

  alias AllocatorOne.Accounts.User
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

  @callback get_user_capabilities(context(), User.t() | nil) :: user_capabilities()

  @doc """
  Defers the given capabilities with the given predicate function.
  The predicate function will only be executed if and when the capability is checked.
  This can be used to defer expensive capability checks for an authz context until and if they are required.

  Example:

    get_user_capabilities(%Fund{} = fund, %User{} = user) do
      [
        deferred(~CAP(view_fund_profile), fn -> Funds.invited_to_fund?(fund, user) end)
      ]
    end

  """
  @spec deferred(list(Capability.t()), (-> bool())) :: list(DeferredCapability.t())
  def deferred(capabilities, callback) when is_list(capabilities) and is_function(callback, 0) do
    Enum.map(capabilities, fn %Capability{name: name} -> %DeferredCapability{name: name, satisfied?: callback} end)
  end

  @doc """
  Returns a list of capabilities for the given user in the given context.
  """
  @spec get_user_capabilities(context(), User.t() | nil) :: user_capabilities()
  def get_user_capabilities(context, user) do
    context
    |> adapter().get_user_capabilities(user)
    |> List.flatten()
    |> Enum.filter(& &1)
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
