defmodule AllocatorOne.Authorization.Capabilities do
  @moduledoc """
  Provides capabilities for users based on context (e.g., Org).

  Uses an adapter pattern for testability via Mox.
  """

  alias AllocatorOne.Accounts.User
  alias AllocatorOne.Authorization.CapabilitiesImpl

  defmodule Capability do
    @moduledoc false
    @type t :: %__MODULE__{name: atom()}

    defstruct [:name]
  end

  @type context :: any() | nil

  @callback get_user_capabilities(context(), User.t() | nil) :: [Capability.t()]

  @capabilities [
    # org admins
    :manage_orgs,
    :manage_resolutions,
    :manage_investment_vehicles,

    # org members
    :view_resolutions,
    :view_investment_vehicles,
    :manage_investment_vehicle_portfolios,

    # resolution vote
    :view_resolution_vote,
    :sign_resolution_vote,
    :answer_resolution_vote,

    # tasks
    :manage_tasks,

    # platform admin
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

  defmacro sigil_CAP({:<<>>, _, [capabilities_string]}, []) do
    capabilities =
      for string <- String.split(capabilities_string) do
        capability = String.to_atom(string)

        available_capabilities =
          if Utils.Config.get!(:env) == :test,
            do: @capabilities ++ @test_capabilities,
            else: @capabilities

        if capability not in available_capabilities do
          raise ArgumentError, "unknown capability \"#{capability}\""
        end

        capability
      end

    quote do
      Enum.map(unquote(capabilities), &%Capability{name: &1})
    end
  end

  @doc """
  Returns a list of capabilities for the given user in the given context.
  """
  @spec get_user_capabilities(context(), User.t() | nil) :: [Capability.t()]
  def get_user_capabilities(context, user) do
    adapter().get_user_capabilities(context, user)
  end

  @doc """
  Checks whether the given capability is in the list of current capabilities
  """
  @spec has_capability?(Capability.t(), list(Capability.t())) :: boolean()
  def has_capability?(%Capability{} = capability, current_capabilities) do
    capability in current_capabilities
  end

  @spec has_capability?(list(Capability.t()), list(Capability.t())) :: boolean()
  def has_capability?(capabilities, current_capabilities) when is_list(capabilities) do
    Enum.all?(capabilities, &has_capability?(&1, current_capabilities))
  end

  defp adapter do
    Application.get_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesImpl)
  end
end
