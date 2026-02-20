defmodule AllocatorOne.Authorization.Capabilities do
  @moduledoc """
  Provides capabilities for users based on context (e.g., Org).

  Uses an adapter pattern for testability via Mox.
  """

  alias AllocatorOne.Accounts.User
  alias AllocatorOne.Authorization.CapabilitiesImpl

  defmodule Capability do
    @moduledoc """
    A authz capability. Should never be created directly in application code.
    Always use the ~CAP sigil to create capabilities.
    """
    @type t :: %__MODULE__{name: atom()}

    defstruct [:name]
  end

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

  @capabilities [
    # Org - (admins only)
    :manage_orgs,
    :manage_resolutions,
    :manage_investment_vehicles,

    # Org - (all members)
    :view_resolutions,
    :view_investment_vehicles,
    :manage_investment_vehicle_portfolios,

    # Fund
    :view_periodic_reports,
    :view_vehicle_profile,

    # ShareholderResolutions.Vote
    :view_resolution_vote,
    :sign_resolution_vote,
    :answer_resolution_vote,

    # Task
    :manage_tasks,

    # ShareLink
    :download_share_link_files,

    # nil
    :platform_admin
  ]

  @test_capabilities [
    :read,
    :write,
    :read_items,
    :write_items,
    :manage_organizations,
    :read_organizations
  ]

  defp valid_capability?(capability) when is_atom(capability) do
    available_capabilities =
      if Utils.Config.get!(:env) == :test,
        do: @capabilities ++ @test_capabilities,
        else: @capabilities

    capability in available_capabilities
  end

  defp ensure_valid_capability!(capability) when is_atom(capability) do
    if not valid_capability?(capability) do
      raise ArgumentError, "unknown capability \"#{capability}\""
    end

    capability
  end

  # this should only be used internally at compile-time
  # sobelow_skip ["DOS.StringToAtom"]
  defp ensure_valid_capability!(capability) when is_binary(capability) do
    ensure_valid_capability!(String.to_atom(capability))
  end

  defmacro sigil_CAP({:<<>>, _, [capabilities_string]}, []) do
    capabilities =
      capabilities_string
      |> String.split()
      |> Enum.map(&ensure_valid_capability!/1)

    Enum.map(
      capabilities,
      fn name ->
        quote do
          %Capability{name: unquote(name)}
        end
      end
    )
  end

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
  Checks whether the given capability is in the list of current capabilities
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
